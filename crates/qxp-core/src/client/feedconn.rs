//! Connection to the Poste feed. No Noise layer and no
//! account: the connection watches label prefixes (`WATCH_*`: one entry per
//! conversation epoch and invitation for each slot it serves, see
//! `crate::label`), receives every item of those buckets and the signed
//! checkpoints, keeps the items whose MAC is ours, and proves each one
//! before it is released with the inclusion path the Poste pushes after the
//! checkpoint covering it (`PROOF` batches, see `crate::feed`). It asks no
//! proof per item: only the consistency of each checkpoint.
//!
//! One live connection per slot, each opened with a fresh
//! subscription token and naming nothing of the one before. At a time drawn
//! uniformly in the rotation window before the slot ends, the connection of
//! the next slot opens; the old one runs on until the Poste closes it at the
//! end of its slot plus the window, so items sealed late in it still
//! arrive. Each connection watches only its slot, so two of them share no
//! entry. A connection lost early is replaced by one for the same slot,
//! which gets the slot's items again from its start (deduplicated by
//! sequence number). Right after its slot starts, a connection whose
//! predecessor is gone also watches the slot before (deposits sealed at its
//! end arrive during the rotation window).
//!
//! Slots missed while offline (below the first slot a live connection
//! serves and not yet known complete, `watch_from_slot`) are fetched on a
//! separate, one-shot catch-up connection with its own token, a few slots
//! at a time and oldest first, so the epochs a commit starts are known
//! before the slots after it are asked. It closes once every request was
//! answered (`END`) and proven. A live connection never carries the
//! entries of a missed slot.
//!
//! Witnesses cosign the anchors signed at a multiple of
//! `witness_anchor_ms` (`FEED_COSIGNATURE` after the anchor), not the
//! checkpoints between them, which are trusted on the Poste's signature
//! and their consistency with the ones before. A checkpoint signed after
//! an anchor time is held until that anchor (or a later one) comes with
//! enough cosignatures: a split view shown between two anchors is caught
//! at the next one. The first checkpoint of a feed connection opened after
//! a missed anchor counts from the next.
//!
//! The socket is kept outside the [`Client`] so a platform can wait for the
//! next frame without holding the client (the web worker serializes calls to
//! the client and must not block them while the feed is idle).

use crate::model::{Alarm, ConversationId};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::ops::RangeInclusive;
use std::pin::Pin;

use futures::future::{select, Either};


use qxp_wire::body::{
    CheckpointGet, ErrorBody, ErrorCode, FeedCosignature, Goaway, Item, Proof, ProofBatch, ProofReq, Subscribe, Subscribed, Watch, WatchEntry, PING_LEN,
    PROOF_CONSISTENCY, SUBSCRIBE_CATCH_UP, SUBSCRIBE_LEN, SUBSCRIBE_LIVE, WATCH_MAX_ENTRIES, WATCH_MAX_LEN,
};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane};

use super::rpc::{hello_message, parse_welcome, HANDSHAKE_TIMEOUT_MS};
use super::channel::ChannelConn;
use super::transport::Socket;
use super::Client;
use crate::checkpoint::{SignedCheckpoint, VerifiedCheckpoint};
use crate::feed::{ItemOutcome, Need};
use crate::tokens::Context;
use crate::{CoreError, Result};

/// Feed checkpoints held for witness cosignatures at most; beyond, the
/// oldest is dropped and counted.
pub const UNWITNESSED_KEPT: usize = 16;
/// Tree heads whose witness cosignatures are kept: the anchors of a day
/// or more and the finals of an epoch window.
pub const COSIGNED_KEPT: usize = 32;

/// After a failed attempt to open the next slot's connection, the next
/// attempt waits this long (the old connection keeps serving meanwhile).
pub const ROTATION_RETRY_MS: u64 = 1_000;
/// Reconnection backoff bounds.
pub const BACKOFF_BASE_MS: u64 = 1_000;
pub const BACKOFF_MAX_MS: u64 = 60_000;
/// Silence after which the connection is considered dead, on a transport
/// that sees the WebSocket control frames: the Poste pings every 60 s and
/// any frame received, a ping included, restarts the timer.
pub const FEED_IDLE_TIMEOUT_MS: u64 = 150_000;
/// The same in a browser, which does not see pings (WHATWG WebSockets §5:
/// "not currently exposed in the API"): longer than the 15-min checkpoint
/// cadence of the Poste plus its 10 s heartbeat. The web client also
/// reconnects at once on `online`/`offline` and `visibilitychange`.
pub const FEED_IDLE_TIMEOUT_BROWSER_MS: u64 = 960_000;

/// Whether a transport shows WebSocket control frames (RFC 6455 §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFrames {
    /// Pings are seen: they count as activity (native clients).
    Seen,
    /// Pings are answered below the API and never seen (browsers).
    Hidden,
}

impl ControlFrames {
    /// Feed silence after which the connection is considered dead.
    #[must_use]
    pub const fn feed_idle_timeout_ms(self) -> u64 {
        match self {
            Self::Seen => FEED_IDLE_TIMEOUT_MS,
            Self::Hidden => FEED_IDLE_TIMEOUT_BROWSER_MS,
        }
    }
}

/// Missed slots are fetched back this far at most: the Poste keeps items
/// 7 days (retention), and a day more covers clock offsets. Older ones
/// are reported lost at once.
pub const CATCH_UP_MAX_MS: u64 = 8 * 86_400_000;
const DAY_MS: u64 = 86_400_000;

/// `WATCH_SET`/`WATCH_ADD` requests remembered for a refusal (the Poste
/// answers a refusal at once, so only the latest ones matter).
pub const WATCH_REQUESTS_KEPT: usize = 64;

/// One live connection, serving one slot (memory only).
pub(crate) struct Live {
    socket: Box<dyn Socket>,
    /// Names it to the verifier (memory only).
    id: u64,
    /// Full index of the slot it serves.
    slot: u64,
    /// The connection of the slot before is still open: it brings the
    /// earlier slots, this one watches its own alone.
    previous_open: bool,
    /// Proofs asked on this connection, by request id.
    requests: HashMap<u64, Need>,
    /// Entries this connection watches.
    watch_sent: HashSet<WatchEntry>,
    /// No `WATCH_SET` sent yet.
    watch_fresh: bool,
    /// Entries of the last `WATCH_SET`/`WATCH_ADD` sent, by request id, so
    /// a refusal can be undone (at most [`WATCH_REQUESTS_KEPT`]).
    watch_requests: VecDeque<(u64, Vec<WatchEntry>)>,
    /// `PING` sent after the latest entries added; its `PONG` means their
    /// stored items were all received.
    catch_up_fence: Option<u64>,
    /// Every stored item of the entries sent so far was received.
    caught_up: bool,
    /// The Poste closed it at the end of its slot (`GOAWAY` `Expired`).
    expired: bool,
    /// Lowest slot whose entries it watched: once it is complete, every
    /// slot from there to its own is.
    low_slot: u64,
    /// Set on a catch-up connection.
    catch_up: Option<CatchUp>,
}

/// What a catch-up connection fetches (memory only).
pub(crate) struct CatchUp {
    /// The missed slots (full indexes).
    slots: RangeInclusive<u64>,
    /// The slots asked now: a few at a time, oldest first, never across a
    /// day (the Poste purges whole days).
    group: RangeInclusive<u64>,
    /// Requests not answered yet (`END` or `ERROR`), with their slots.
    awaiting: HashMap<u64, RangeInclusive<u64>>,
    /// The `FEED_COSIGNATURES_GET` of this connection, not answered yet:
    /// its request id and epochs.
    cosignatures_asked: Option<(u64, RangeInclusive<u64>)>,
    /// That request was sent (once per catch-up connection).
    cosignatures_sent: bool,
}

/// The feed: the live connection of the current slot and, during the
/// rotation window, the one of the slot before.
pub struct FeedConn {
    live: Live,
    closing: Option<Live>,
    /// Server time at which the next slot's connection opens.
    rotate_at: u64,
    catch_up: Option<Live>,
    /// No catch-up connection is opened before this time (after one
    /// failed or ended early).
    catch_up_retry_at: u64,
    /// Server time before which no catch-up connection opens: drawn at
    /// random in the rotation window after the live connection opened, so
    /// the Poste cannot tie the catch-up (whose entries link it to the old
    /// connection) to the new live one by when it opens.
    catch_up_at: u64,
}

/// Which connection of the feed a frame came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Live,
    Closing,
    CatchUp,
    Channel,
}

/// What an item received on the feed is to this client.
enum ItemClass {
    /// With its conversation and epoch; none for an own deposit still
    /// expected, or an item of no conversation.
    Ours(Option<(ConversationId, u64)>),
    /// Its label slot is not one the connection serves.
    WrongSlot,
    /// Another conversation's item in one of our buckets.
    Foreign,
}

/// What the caller should do after a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedStatus {
    Continue,
    /// Close and reconnect (after [`reconnect_delay`]).
    Reconnect,
}

impl FeedConn {
    /// Closes every connection of the feed.
    pub async fn close(mut self) {
        if let Some(mut old) = self.closing.take() {
            old.socket.close().await;
        }
        if let Some(mut catch_up) = self.catch_up.take() {
            catch_up.socket.close().await;
        }
        self.live.socket.close().await;
    }

    /// Full index of the slot the newest connection serves.
    #[must_use]
    pub fn slot(&self) -> u64 {
        self.live.slot
    }

    /// Live connections open now (two during a rotation).
    #[must_use]
    pub fn connections(&self) -> usize {
        1 + usize::from(self.closing.is_some())
    }

    /// A catch-up connection is open.
    #[must_use]
    pub fn catching_up(&self) -> bool {
        self.catch_up.is_some()
    }

    fn watched(&self) -> usize {
        self.live.watch_sent.len() + self.closing.as_ref().map_or(0, |c| c.watch_sent.len())
    }
}

/// Why [`Client::wait_feed`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedWake {
    /// Frames came and the feed fell quiet (or a checkpoint is to be asked
    /// again): save, show the events, call again.
    Quiet,
    /// The maintenance tick came with work due: run [`Client::maintenance`].
    Maintenance,
    /// The wake future completed (a request waits for the client).
    Woken,
    /// Nothing heard for [`Client::feed_idle_timeout_ms`]: reconnect.
    Silent,
    /// Close and reconnect (after [`reconnect_delay`]).
    Reconnect,
    /// The channel reader connection was closed or refused (see
    /// [`Client::wait_feed_and_channel`]): close it and open it again after
    /// a backoff. The feed connection stays usable.
    ChannelReconnect,
}

/// Exponential backoff with full jitter (`attempt` starts at 0).
#[must_use]
pub fn reconnect_delay(attempt: u32) -> u64 {
    let cap = BACKOFF_BASE_MS
        .saturating_mul(1u64 << attempt.min(16))
        .min(BACKOFF_MAX_MS);
    crate::kdf::random_below(cap.max(1)).unwrap_or(cap / 2) + 250
}

/// Wait before reconnecting after a `GOAWAY` asking for `retry_after_ms`:
/// that hint (at most [`BACKOFF_MAX_MS`]) plus up to a quarter more drawn
/// at random, so that clients given the same hint do not return together.
/// 0 (no hint): no wait beyond the platform's own backoff.
#[must_use]
pub fn goaway_wait(retry_after_ms: u32) -> u64 {
    let hint = u64::from(retry_after_ms).min(BACKOFF_MAX_MS);
    if hint == 0 {
        return 0;
    }
    hint + crate::kdf::random_below(hint / 4 + 1).unwrap_or(0)
}

/// A transport failure of the feed connection asks for a reconnection.
fn reconnect_on_transport(status: Result<FeedStatus>) -> Result<FeedStatus> {
    match status {
        Err(e) if super::messaging::is_transport(&e) => Ok(FeedStatus::Reconnect),
        other => other,
    }
}

/// A checkpoint request left unanswered this long means the connection,
/// although open, no longer serves (see [`Client::feed_stall_check`]).
pub const FEED_PROBE_TIMEOUT_MS: u64 = 20_000;

fn single_request(code: u8, body: &[u8]) -> Result<Vec<u8>> {
    single_request_rid(code, 1, body)
}

fn single_request_rid(code: u8, rid: u64, body: &[u8]) -> Result<Vec<u8>> {
    let mut builder = MessageBuilder::new(Direction::ClientToServer);
    builder.push(code, Flags::must_understand(), rid, body)?;
    Ok(builder.finish()?)
}

impl Client {
    /// Feed silence after which the platform reconnects.
    #[must_use]
    pub fn feed_idle_timeout_ms(&self) -> u64 {
        self.platform.control_frames().feed_idle_timeout_ms()
    }

    /// Opens the feed: a live connection for the current slot (`HELLO`/
    /// `WELCOME`, then `SUBSCRIBE` with one subscription token). It replaces
    /// every earlier connection.
    ///
    /// Refused with `Remote(Quota)` (no network use) while the backoff after
    /// a refusal of the Poste runs: the platform waits and retries.
    pub async fn connect_feed(&mut self) -> Result<FeedConn> {
        if self.now() < self.feed_retry_at {
            return Err(CoreError::Remote(ErrorCode::Quota as u16));
        }
        if self.state.ext.feed_split_view {
            return Err(CoreError::State("feed split view not acknowledged"));
        }
        self.verifier.connection_opened();
        self.feed_behind_since = None;
        self.feed_probe_at = None;
        self.live_from = None;
        self.witness_due = None;
        self.feed_complete = false;
        self.backlog_not_come(&(0..=u64::MAX));
        let live = self.open_live(None, false, None).await?;
        if self.state.ext.watch_from_slot.is_none() {
            // The first connection of this client: nothing before what it
            // watches can be ours (the slot before only inside the window
            // after the boundary, for deposits sealed just before it).
            let first = *self.slots_of(&live).start();
            self.raise_watch_floor(first);
        }
        self.note_absence();
        let rotate_at = self.rotation_time(live.slot);
        self.watch_entries = live.watch_sent.len();
        let window = self.slots.rotation_window_ms();
        let delay = if window == 0 { 0 } else { crate::kdf::random_below(window).unwrap_or(window / 2) };
        self.defer_session_rotation();
        self.defer_overdue();
        Ok(FeedConn {
            live,
            closing: None,
            rotate_at,
            catch_up: None,
            catch_up_retry_at: 0,
            catch_up_at: self.server_now_ms().saturating_add(delay),
        })
    }

    /// The missed slots: from the watch floor to the slot before the first
    /// one a live connection serves. Empty when nothing was missed. The
    /// slot just before the live one waits until the Poste closed it
    /// ([`Self::previous_slot_closed`]): a catch-up asked earlier would miss
    /// the deposits it still admits.
    #[must_use]
    pub fn catch_up_slots(&self, conn: &FeedConn) -> Option<RangeInclusive<u64>> {
        let floor = self.state.ext.watch_from_slot?;
        let mut first = *self.slots_of(&conn.live).start();
        if let Some(old) = &conn.closing {
            first = first.min(*self.slots_of(old).start());
        }
        let last = if first == conn.live.slot && !self.previous_slot_closed(first) { first.checked_sub(2)? } else { first.checked_sub(1)? };
        (floor <= last).then_some(floor..=last)
    }

    /// Time until a catch-up waiting for its drawn time or for the Poste
    /// to close the slot before the live one may start
    /// ([`Self::catch_up_slots`]).
    fn next_catch_up_ms(&self, conn: &FeedConn) -> Option<u64> {
        if conn.catch_up.is_some() {
            return None;
        }
        let slot = conn.live.slot;
        let due = if self.catch_up_slots(conn).is_some() {
            conn.catch_up_at
        } else if conn.closing.is_none() && self.state.ext.watch_from_slot.is_some_and(|f| f < slot) {
            self.previous_slot_closes_at(slot).max(conn.catch_up_at)
        } else {
            return None;
        };
        Some(due.saturating_sub(self.server_now_ms())).filter(|ms| *ms > 0)
    }

    /// Opens the catch-up connection when slots were missed and none is
    /// open. Slots older than [`CATCH_UP_MAX_MS`] are reported lost.
    async fn ensure_catch_up(&mut self, conn: &mut FeedConn) {
        if conn.catch_up.is_some() || self.now() < conn.catch_up_retry_at || self.now() < self.feed_retry_at || self.server_now_ms() < conn.catch_up_at {
            return;
        }
        let Some(missed) = self.catch_up_slots(conn) else {
            return;
        };
        let reach = (CATCH_UP_MAX_MS / self.slots.slot_ms()).clamp(1, crate::label::CATCH_UP_SLOTS);
        let oldest = missed.end().saturating_add(1).saturating_sub(reach);
        if *missed.start() < oldest {
            self.slots_lost(*missed.start()..=oldest - 1);
            self.backlog_lost(oldest);
            self.raise_watch_floor(oldest);
        }
        let slots = (*missed.start()).max(oldest)..=*missed.end();
        if self.label_keys(false).is_ok_and(|k| k.is_empty()) {
            // Nothing could be ours in them.
            self.backlog_lost(u64::MAX);
            self.raise_watch_floor(slots.end().saturating_add(1));
            return;
        }
        match self.open_live(Some(conn.live.slot), false, Some(slots)).await {
            Ok(catch_up) => {
                self.feed_counts.catch_ups += 1;
                conn.catch_up = Some(catch_up);
            }
            Err(e) => {
                self.last_error = Some(format!("catch-up connection: {e}"));
                conn.catch_up_retry_at = self.now().saturating_add(BACKOFF_BASE_MS);
            }
        }
    }

    fn slots_lost(&mut self, slots: RangeInclusive<u64>) {
        self.changes_missed();
        self.push_event(super::ClientEvent::Lost {
            from_slot: *slots.start(),
            to_slot: *slots.end(),
        });
    }

    /// The slots asked together from `start`: as many as one request
    /// holds the entries of, within one day and the missed range.
    fn catch_up_group(&self, start: u64, last: u64) -> Result<RangeInclusive<u64>> {
        let keys = self.label_keys(false)?.len().max(1);
        let per_request = u64::try_from((WATCH_MAX_ENTRIES / keys).max(1)).unwrap_or(1);
        let day_end = (self.slots.slot_start_ms(start) / DAY_MS + 1).saturating_mul(DAY_MS);
        let day_last = crate::label::slot_index(day_end - 1, self.slots.slot_ms());
        let end = last.min(day_last).min(start.saturating_add(per_request - 1));
        Ok(start..=end)
    }

    /// Time until the connection of the next slot opens (0: due now).
    #[must_use]
    pub fn next_rotation_ms(&self, conn: &FeedConn) -> u64 {
        conn.rotate_at.saturating_sub(self.server_now_ms())
    }

    /// When the connection of the slot after `slot` opens: a time drawn
    /// uniformly in the rotation window before `slot` ends, so the
    /// connections of all clients change over that window and not at one
    /// instant.
    fn rotation_time(&self, slot: u64) -> u64 {
        let end = self.slots.slot_start_ms(slot.saturating_add(1));
        let window = self.slots.rotation_window_ms();
        let offset = if window == 0 { 0 } else { crate::kdf::random_below(window).unwrap_or(window / 2) };
        end.saturating_sub(window).saturating_add(offset)
    }

    /// Opens a live connection for `slot` (`None`: the current slot after
    /// `WELCOME` set the clock), or with `catch_up` a catch-up connection
    /// for those missed slots, and sends its entries.
    async fn open_live(&mut self, slot: Option<u64>, previous_open: bool, catch_up: Option<RangeInclusive<u64>>) -> Result<Live> {
        let catch_up = match catch_up {
            Some(missed) => Some(CatchUp {
                group: self.catch_up_group(*missed.start(), *missed.end())?,
                slots: missed,
                awaiting: HashMap::new(),
                cosignatures_asked: None,
                cosignatures_sent: false,
            }),
            None => None,
        };
        let mode = if catch_up.is_some() { SUBSCRIBE_CATCH_UP } else { SUBSCRIBE_LIVE };
        let mut socket = self.platform.connect(&self.config.poste_feed_url).await?;
        let (slot, rest) = match self.subscribe_on(socket.as_mut(), slot, mode).await {
            Ok(v) => v,
            Err(e) => {
                socket.close().await;
                return Err(e);
            }
        };
        self.feed_heard_at = self.now();
        let mut live = Live {
            socket,
            id: self.next_feed_rid(),
            slot,
            previous_open,
            requests: HashMap::new(),
            watch_sent: HashSet::new(),
            watch_fresh: true,
            watch_requests: VecDeque::new(),
            catch_up_fence: None,
            caught_up: false,
            expired: false,
            low_slot: slot,
            catch_up,
        };
        let opened = match self.update_watch(&mut live).await {
            Ok(()) => match rest {
                Some(frame) => Box::pin(self.handle_records(&mut live, &frame)).await,
                None => Ok(FeedStatus::Continue),
            },
            Err(e) => Err(e),
        };
        match opened {
            Ok(FeedStatus::Continue) => {
                let slots = live.catch_up.as_ref().map_or(slot..=slot, |c| c.slots.clone());
                self.backlog_asked(&slots);
                Ok(live)
            }
            Ok(FeedStatus::Reconnect) => {
                live.socket.close().await;
                Err(CoreError::Network("feed refused"))
            }
            Err(e) => {
                live.socket.close().await;
                Err(e)
            }
        }
    }

    /// `HELLO`/`WELCOME`, then `SUBSCRIBE`. Returns the full slot served and
    /// the records that followed `SUBSCRIBED` in its message, if any.
    async fn subscribe_on(&mut self, socket: &mut dyn Socket, slot: Option<u64>, mode: u8) -> Result<(u64, Option<Vec<u8>>)> {
        socket.send(hello_message(Plane::Poste)?).await?;
        let frame = socket
            .recv(HANDSHAKE_TIMEOUT_MS)
            .await?
            .ok_or(CoreError::Network("closed during handshake"))?;
        let welcome = parse_welcome(&frame)?;
        self.note_welcome(&welcome);
        let slot = slot.unwrap_or_else(|| self.slot_now());
        let token = self.take_token(Context::Subscribe).await?;
        let mut body = [0u8; SUBSCRIBE_LEN];
        Subscribe {
            feed_id: self.config.feed_id,
            mode,
            slot: (slot & 0xffff) as u16,
            from_seq: 0,
            token: &token,
        }
        .encode(&mut body)?;
        socket.send(single_request(op::SUBSCRIBE, &body)?).await?;

        let frame = socket
            .recv(HANDSHAKE_TIMEOUT_MS)
            .await?
            .ok_or(CoreError::Network("closed during subscription"))?;
        let parsed = decode_message(&frame, Direction::ServerToClient)?;
        let first = parsed.first().ok_or(CoreError::Invalid)?;
        match first.op {
            op::SUBSCRIBED if first.rid == 1 => {
                let subscribed = Subscribed::decode(first.body)?;
                if u64::from(subscribed.slot) != slot & 0xffff {
                    return Err(CoreError::Invalid);
                }
                // Records following SUBSCRIBED in the same message are
                // processed by the caller.
                let rest = (parsed.len() > 1).then(|| frame.clone());
                Ok((slot, rest))
            }
            op::ERROR => Err(CoreError::Remote(ErrorBody::decode(first.body)?.code)),
            _ => Err(CoreError::Invalid),
        }
    }

    /// Opens the next slot's connection when its time has come. The old
    /// one keeps serving its slot until the Poste closes it; a failure is
    /// retried shortly, and if the old one closes first the platform
    /// reconnects.
    async fn rotate(&mut self, conn: &mut FeedConn) {
        if conn.closing.is_some() || self.server_now_ms() < conn.rotate_at {
            return;
        }
        let open = self.slots.live_slots_at(self.server_now_ms());
        let next = conn.live.slot.saturating_add(1).max(*open.start());
        if !open.contains(&next) {
            conn.rotate_at = self.server_now_ms().saturating_add(ROTATION_RETRY_MS);
            return;
        }
        let previous_open = next == conn.live.slot.saturating_add(1);
        match self.open_live(Some(next), previous_open, None).await {
            Ok(live) => {
                // An anchor that passed without its cosignatures: they went
                // to the connections of the new slot open at that time, and
                // this one opens after them. As on a reconnection, the next
                // anchor is awaited from here, also when checkpoints from
                // before it are still to be read on the old connection;
                // kept, every checkpoint until it (two hours) would be held.
                self.witness_floor = self.server_now_ms();
                if self.witness_due.is_some_and(|due| due <= self.witness_floor) {
                    self.witness_due = None;
                }
                conn.rotate_at = self.rotation_time(next);
                let old = std::mem::replace(&mut conn.live, live);
                if previous_open {
                    conn.closing = Some(old);
                } else {
                    self.retire(old).await;
                }
            }
            Err(e) => {
                self.last_error = Some(format!("next slot connection: {e}"));
                conn.rotate_at = self.server_now_ms().saturating_add(ROTATION_RETRY_MS);
            }
        }
    }

    /// A connection that ended. Its unanswered requests may be asked on
    /// another one. Closed by the Poste at the end of its slot with every
    /// stored item of its entries received, it leaves nothing of its slots
    /// unseen.
    async fn retire(&mut self, mut old: Live) {
        self.settle(&mut old);
        old.socket.close().await;
    }

    fn settle(&mut self, ended: &mut Live) {
        for (_, need) in ended.requests.drain() {
            self.verifier.forget_request(&need);
        }
        self.verifier.connection_closed(ended.id);
        if ended.expired && ended.caught_up && !self.verifier.refetches_of(ended.id) && self.complete_below(ended) {
            self.raise_watch_floor(ended.slot.saturating_add(1));
        }
    }

    /// Every slot below those `conn` watched is known complete, so once
    /// it has all of its own, so are those up to its slot. A live
    /// connection with a catch-up still running below it does not qualify.
    fn complete_below(&self, conn: &Live) -> bool {
        conn.catch_up.is_none() && self.state.ext.watch_from_slot.is_none_or(|f| f >= conn.low_slot)
    }

    /// Slots before `slot` hold nothing unseen, except what could not be
    /// kept: the floor stays there.
    fn raise_watch_floor(&mut self, slot: u64) {
        let slot = self.backlog_slot().map_or(slot, |owed| slot.min(owed));
        let floor = self.state.ext.watch_from_slot;
        if floor.is_none_or(|f| f < slot) {
            self.state.ext.watch_from_slot = Some(slot);
            self.dirty = true;
        }
    }

    /// Processes one frame of the connection `conn`.
    ///
    /// A request that cannot be sent means the connection is gone (the
    /// Poste closed it): `Reconnect`.
    async fn handle_feed_frame(&mut self, conn: &mut Live, frame: &[u8]) -> Result<FeedStatus> {
        if self.state.ext.feed_split_view {
            return Ok(FeedStatus::Reconnect);
        }
        let status = match Box::pin(self.handle_records(conn, frame)).await {
            Ok(FeedStatus::Continue) => self.update_watch(conn).await.map(|()| FeedStatus::Continue),
            other => other,
        };
        reconnect_on_transport(status)
    }

    async fn handle_records(&mut self, conn: &mut Live, frame: &[u8]) -> Result<FeedStatus> {
        self.feed_counts.frames += 1;
        self.feed_heard_at = self.now();
        let parsed = decode_message(frame, Direction::ServerToClient)?;
        let records: Vec<(u8, bool, u64, Vec<u8>)> = parsed
            .records()
            .filter(|r| r.op != op::SUBSCRIBED)
            .map(|r| (r.op, r.flags.is_end(), r.rid, r.body.to_vec()))
            .collect();
        for (code, end, rid, body) in records {
            if let Some(c) = conn.catch_up.as_mut().filter(|c| c.cosignatures_asked.as_ref().is_some_and(|(r, _)| *r == rid)) {
                // The finals' cosignatures asked on this catch-up.
                if code == op::FEED_COSIGNATURE {
                    self.note_cosignature(&body);
                }
                if end || code == op::ERROR {
                    if let Some((_, epochs)) = c.cosignatures_asked.take() {
                        self.settle_unwitnessed_finals(&epochs);
                    }
                }
                continue;
            }
            if end {
                if let Some(c) = conn.catch_up.as_mut() {
                    c.awaiting.remove(&rid);
                }
            }
            if self.state.ext.feed_split_view {
                return Ok(FeedStatus::Reconnect);
            }
            match code {
                op::ITEM => {
                    self.feed_counts.items += 1;
                    match Item::decode(&body).map(|item| self.classify(conn, item.label).map(|class| (class, item))) {
                        Ok(Ok((ItemClass::Ours(Some(room)), item))) => {
                            let label = item.label.try_into().map_err(|_| CoreError::Invalid)?;
                            if self.needs_no_place(room, label, item.seq) {
                                self.feed_serves();
                                self.feed_counts.repeated += 1;
                                continue;
                            }
                        }
                        Ok(Ok((ItemClass::Ours(None), _))) | Err(_) => {}
                        Ok(Ok((ItemClass::WrongSlot, _))) => {
                            self.drops.wrong_slot += 1;
                            continue;
                        }
                        Ok(Ok((ItemClass::Foreign, _))) => {
                            self.feed_counts.foreign += 1;
                            continue;
                        }
                        Ok(Err(e)) => return Err(e),
                    }
                    self.feed_serves();
                    match self.verifier.on_item(&body, conn.id) {
                        Ok(ItemOutcome::Kept | ItemOutcome::Overflow) => {}
                        Ok(ItemOutcome::Duplicate) => self.feed_counts.repeated += 1,
                        Ok(ItemOutcome::TooOld) => self.drops.too_old += 1,
                        Err(_) => {
                            self.feed_counts.rejected += 1;
                            self.verifier.reset_pending();
                            return Ok(FeedStatus::Reconnect);
                        }
                    }
                    for (seq, label) in self.verifier.take_dropped() {
                        self.owe(self.room_of_label(&label), &label, seq);
                    }
                }
                op::CHECKPOINT => {
                    self.feed_counts.checkpoints += 1;
                    self.feed_serves();
                    let epoch = SignedCheckpoint::decode_unverified(&body).map(|cp| cp.epoch);
                    if self.feed_checkpoint(conn, body).await? == FeedStatus::Reconnect {
                        return Ok(FeedStatus::Reconnect);
                    }
                    if let (Ok(epoch), Some(c)) = (epoch, conn.catch_up.as_ref()) {
                        if !c.cosignatures_sent {
                            self.ask_final_cosignatures(conn, epoch).await?;
                        }
                    }
                }
                op::FEED_COSIGNATURE => {
                    if self.note_cosignature(&body) && self.drain_unwitnessed(conn).await? == FeedStatus::Reconnect {
                        return Ok(FeedStatus::Reconnect);
                    }
                }
                op::PROOF if rid == 0 => {
                    // Paths pushed after the checkpoint that covers our
                    // items, not an answer.
                    let Ok(batch) = ProofBatch::decode(&body) else {
                        self.feed_counts.rejected += 1;
                        self.last_error = Some("unreadable pushed proof".into());
                        return Ok(FeedStatus::Reconnect);
                    };
                    let paths = batch.iter().map(|(seq, hashes)| (seq, hashes.iter().collect()));
                    self.verifier.on_paths(batch.epoch, batch.tree_size, paths);
                }
                op::PROOF => {
                    let Some(Need::Consistency { checkpoint, from_size }) = conn.requests.remove(&rid) else {
                        continue;
                    };
                    let proof = Proof::decode(&body)?;
                    if proof.kind != PROOF_CONSISTENCY {
                        return Ok(FeedStatus::Reconnect);
                    }
                    let hashes: Vec<[u8; 32]> = proof.hashes.iter().collect();
                    match self.verifier.on_consistency(&checkpoint, from_size, &hashes) {
                        Ok(()) => {
                            self.verifier.note_feed_checkpoint(&checkpoint);
                            self.feed_counts.verified += 1;
                            self.dirty = true;
                            self.confirm_group_commits(None);
                            self.settle_ker_rooms();
                            self.confirm_poll_actions(None);
                        }
                        Err(CoreError::MerkleMismatch) => {
                            // The operator signed a tree that does not
                            // extend the one we verified.
                            self.alarm(Alarm::FeedEquivocation);
                            return Ok(FeedStatus::Reconnect);
                        }
                        Err(e) => return Err(e),
                    }
                }
                op::SIGNAL => self.on_signal(&body),
                op::PING => {
                    let mut builder = MessageBuilder::new(Direction::ClientToServer);
                    builder.push(op::PONG, Flags::NONE, rid, &body)?;
                    conn.socket.send(builder.finish()?).await?;
                }
                op::PONG if conn.catch_up_fence == Some(rid) => {
                    conn.catch_up_fence = None;
                    conn.caught_up = true;
                }
                op::GOAWAY => {
                    // Only the end of the slot is a normal close; anything
                    // else (a server failure, a body we cannot read) leaves
                    // the slot to be fetched again. The end comes at a
                    // known time: announced well before it, it proves
                    // nothing about the slot (counted).
                    let goaway = Goaway::decode(&body);
                    // A stopping Poste spreads its clients' returns.
                    let wait = goaway.as_ref().map_or(0, |g| goaway_wait(g.retry_after_ms));
                    if wait > 0 {
                        self.feed_retry_at = self.feed_retry_at.max(self.now().saturating_add(wait));
                    }
                    let expired = goaway.is_ok_and(|g| g.reason == ErrorCode::Expired as u16);
                    let due = self.slots.live_close_ms(conn.slot).saturating_sub(self.slots.rotation_window_ms() / 2);
                    conn.expired = expired && self.server_now_ms() >= due;
                    if expired && !conn.expired {
                        self.feed_counts.rejected += 1;
                        self.last_error = Some("end of slot announced before its time".into());
                    }
                    return Ok(FeedStatus::Reconnect);
                }
                op::ERROR => {
                    let Ok(error) = ErrorBody::decode(&body) else {
                        return Ok(FeedStatus::Reconnect);
                    };
                    let asked = conn.catch_up.as_mut().and_then(|c| c.awaiting.remove(&rid));
                    if let Some(slots) = asked.filter(|_| error.code == ErrorCode::NotFound as u16) {
                        // Beyond the Poste's retention.
                        self.slots_lost(slots);
                        continue;
                    }
                    if let Some(need) = conn.requests.remove(&rid) {
                        // Askable again: on the connection of the next
                        // slot when this one is the old one closing (no
                        // reconnection clears it then).
                        self.verifier.forget_request(&need);
                        self.last_error = Some(format!("consistency proof refused: error {}", error.code));
                        self.alarm(Alarm::FeedProofRefused);
                        return Ok(FeedStatus::Reconnect);
                    }
                    if error.code == ErrorCode::Quota as u16 {
                        self.on_watch_or_rate_refused(conn, rid, error.retry_after_ms);
                    } else if error.code == ErrorCode::WrongSlot as u16 {
                        // Entries of a slot this connection does not serve:
                        // the Poste closes it.
                        self.last_error = Some("feed entries refused for their slot".into());
                        return Ok(FeedStatus::Reconnect);
                    }
                    // Not about a proof: the Poste closes the connection
                    // when the refusal ends it (its label or rate limit),
                    // and keeps it when it is full; a reconnection here
                    // would only repeat the refused request.
                }
                // Unknown optional records are ignored.
                _ => {}
            }
            if self.release_settled().await? == FeedStatus::Reconnect {
                return Ok(FeedStatus::Reconnect);
            }
        }
        Ok(FeedStatus::Continue)
    }

    /// Hands over the items pushed paths proved. A path that does not hold
    /// its item means the operator showed this client an item the signed
    /// tree does not have there: the genuine one comes with the slot on
    /// the next connection.
    async fn release_settled(&mut self) -> Result<FeedStatus> {
        let settled = self.verifier.take_settled();
        if !settled.items.is_empty() {
            self.dirty = true;
            self.on_verified(settled.items).await?;
        }
        if settled.missing > 0 {
            // Their paths were due with the checkpoint covering them; the
            // next connection of their slot brings them again.
            self.drops.proof_missing += settled.missing;
            self.alarm(Alarm::FeedProofRefused);
        }
        if settled.refused > 0 {
            self.feed_counts.rejected += settled.refused;
            self.alarm(Alarm::FeedEquivocation);
            return Ok(FeedStatus::Reconnect);
        }
        Ok(FeedStatus::Continue)
    }

    /// `QUOTA` for a request that is not a proof. For one of our last
    /// `WATCH_SET`/`WATCH_ADD`, the Poste did not apply it: its entries are
    /// sent again after the backoff, and the catch-up fence that followed
    /// it proves nothing.
    fn on_watch_or_rate_refused(&mut self, conn: &mut Live, rid: u64, retry_after_ms: u32) {
        let refused = conn.watch_requests.iter().position(|(r, _)| *r == rid);
        self.on_feed_refused(refused.is_some(), retry_after_ms);
        if let Some((_, entries)) = refused.and_then(|i| conn.watch_requests.remove(i)) {
            let entries: HashSet<WatchEntry> = entries.into_iter().collect();
            conn.watch_sent.retain(|e| !entries.contains(e));
            conn.catch_up_fence = None;
            conn.caught_up = false;
        }
    }

    /// Slots whose entries `conn` watches.
    fn slots_of(&self, conn: &Live) -> RangeInclusive<u64> {
        match &conn.catch_up {
            Some(c) => c.group.clone(),
            // Its own slot alone: an entry of the slot before would link
            // it to the connection that watched it. A slot left incomplete
            // goes to the catch-up connection.
            None => conn.slot..=conn.slot,
        }
    }

    /// Whether an item just received is ours: an own deposit, or under one
    /// of the entries of this connection with our MAC. Anything else is
    /// never kept pending, so nothing this client sends depends on it.
    fn classify(&mut self, conn: &Live, label: &[u8]) -> Result<ItemClass> {
        let Ok(label) = <&[u8; 32]>::try_from(label) else {
            return Ok(ItemClass::Foreign);
        };
        if self.state.pending.iter().any(|p| p.label == *label) {
            return Ok(ItemClass::Ours(None));
        }
        // Every slot the connection watched, not those it watches now: an
        // item the Poste pushed before it read our `WATCH_DEL` (or that we
        // read after the rotation window, on a slow link) came under an
        // entry it still held.
        let slots = match &conn.catch_up {
            Some(c) => c.group.clone(),
            None => conn.low_slot..=conn.slot,
        };
        let field = crate::label::label_slot(label);
        if !slots.contains(&crate::label::full_slot(field, *slots.end())) {
            return Ok(ItemClass::WrongSlot);
        }
        let map = self.entries_for(slots)?;
        let mut lengths: Vec<u8> = map.entries.keys().map(WatchEntry::bits).collect();
        lengths.sort_unstable();
        lengths.dedup();
        let recipients: Vec<super::Recipient> = lengths
            .into_iter()
            .filter_map(|bits| WatchEntry::of_label(label, bits).ok())
            .filter_map(|e| map.entries.get(&e))
            .flatten()
            .cloned()
            .collect();
        for recipient in &recipients {
            if self.keys_of(recipient)?.is_some_and(|k| k.matches(label)) {
                return Ok(ItemClass::Ours(Self::room_of(recipient)));
            }
        }
        Ok(ItemClass::Foreign)
    }

    /// Sends the `PROOF_REQ` of a need on `conn`.
    async fn ask(&mut self, conn: &mut Live, need: Need) -> Result<()> {
        let Need::Consistency { checkpoint, from_size } = &need;
        let request = ProofReq {
            kind: PROOF_CONSISTENCY,
            feed_id: checkpoint.feed_id,
            epoch: checkpoint.epoch,
            size_a: *from_size,
            size_b: checkpoint.tree_size,
        };
        let rid = self.next_feed_rid();
        let mut builder = MessageBuilder::new(Direction::ClientToServer);
        builder.push(op::PROOF_REQ, Flags::must_understand(), rid, &request.encode())?;
        conn.socket.send(builder.finish()?).await?;
        conn.requests.insert(rid, need);
        Ok(())
    }

    fn next_feed_rid(&mut self) -> u64 {
        self.feed_rid = self.feed_rid.wrapping_add(1).max(2);
        self.feed_rid
    }

    /// The Poste refused this connection (`watch`: our entry set is over
    /// its limit; else its request rate). The next connection waits a
    /// growing backoff.
    fn on_feed_refused(&mut self, watch: bool, retry_after_ms: u32) {
        self.feed_refusals = self.feed_refusals.saturating_add(1);
        let mut wait = reconnect_delay(self.feed_refusals).max(u64::from(retry_after_ms));
        if watch {
            self.feed_counts.watch_refused += 1;
            self.last_error = Some("feed entry set refused (over the watch limit of the Poste)".into());
        } else {
            wait = wait.max(BACKOFF_BASE_MS);
            self.last_error = Some("feed request rate refused".into());
        }
        self.feed_retry_at = self.now().saturating_add(wait);
    }

    /// Once `conn` received the stored items of all its entries, the
    /// rotation window of its slot is over (no deposit sealed in an earlier
    /// slot comes any more) and no older connection may still hold unread
    /// items, the slots before its own hold nothing unseen.
    fn advance_watch_floor(&mut self, conn: &Live) {
        if conn.caught_up && !conn.previous_open && self.previous_slot_closed(conn.slot) && !self.verifier.refetches_of(conn.id) && self.complete_below(conn) {
            self.raise_watch_floor(conn.slot);
        }
    }

    /// Whether `conn` watches the epoch of `keys`.
    fn watches(&self, conn: &Live, keys: &crate::label::EpochKeys) -> bool {
        self.entry_of(keys, conn.slot).is_ok_and(|entry| conn.watch_sent.contains(&entry))
    }

    /// Sends the changes of the entries `conn` watches (`WATCH_SET` on a
    /// new connection, then `WATCH_ADD`/`WATCH_DEL`), in bounded batches.
    async fn update_watch(&mut self, conn: &mut Live) -> Result<()> {
        if conn.catch_up.is_some() {
            return self.update_catch_up(conn).await;
        }
        self.advance_watch_floor(conn);
        let slots = self.slots_of(conn);
        conn.low_slot = conn.low_slot.min(*slots.start());
        let wanted: HashSet<WatchEntry> = self.entries_for(slots)?.entries.keys().copied().collect();
        let fresh = conn.watch_fresh;
        let mut added: Vec<WatchEntry> = wanted.difference(&conn.watch_sent).copied().collect();
        let removed: Vec<WatchEntry> = conn.watch_sent.difference(&wanted).copied().collect();
        // After a refusal, no entry is added before the backoff ends.
        if self.now() < self.feed_retry_at {
            for chunk in removed.chunks(WATCH_MAX_ENTRIES) {
                self.send_watch(conn, op::WATCH_DEL, chunk).await?;
            }
            conn.watch_sent.retain(|e| wanted.contains(e));
            return Ok(());
        }
        added.sort_unstable();
        if !added.is_empty() {
            // Their stored items come now, not live.
            self.live_from = None;
        }
        let mut first = fresh;
        if fresh && added.is_empty() {
            self.send_watch(conn, op::WATCH_SET, &[]).await?;
            conn.caught_up = true;
        }
        // Removals first: the set held by the Poste never exceeds the
        // limit between two records.
        for chunk in removed.chunks(WATCH_MAX_ENTRIES) {
            self.send_watch(conn, op::WATCH_DEL, chunk).await?;
        }
        for chunk in added.chunks(WATCH_MAX_ENTRIES) {
            let code = if first { op::WATCH_SET } else { op::WATCH_ADD };
            first = false;
            self.send_watch(conn, code, chunk).await?;
        }
        conn.watch_fresh = false;
        conn.watch_sent = wanted;
        Ok(())
    }

    /// Sends the entries of the catch-up connection's group not asked yet
    /// (a commit fetched may have started an epoch whose items sit in the
    /// later slots of the group). Nothing is ever removed: the Poste holds
    /// catch-up entries only while it answers them.
    async fn update_catch_up(&mut self, conn: &mut Live) -> Result<()> {
        let Some(group) = conn.catch_up.as_ref().map(|c| c.group.clone()) else {
            return Ok(());
        };
        if self.now() < self.feed_retry_at {
            return Ok(());
        }
        let mut added: Vec<WatchEntry> = self.entries_for(group)?.entries.keys().filter(|e| !conn.watch_sent.contains(e)).copied().collect();
        added.sort_unstable();
        for chunk in added.chunks(WATCH_MAX_ENTRIES) {
            self.send_watch(conn, op::WATCH_ADD, chunk).await?;
            conn.watch_sent.extend(chunk.iter().copied());
        }
        conn.watch_fresh = false;
        Ok(())
    }

    /// Whether the catch-up connection has all of its group: every entry
    /// asked and answered, every item proven.
    fn catch_up_settled(&mut self, conn: &Live) -> Result<bool> {
        let Some(c) = conn.catch_up.as_ref() else {
            return Ok(false);
        };
        if !c.awaiting.is_empty() || c.cosignatures_asked.is_some() || !conn.requests.is_empty() || self.verifier.holds_items_of(conn.id) {
            return Ok(false);
        }
        let group = c.group.clone();
        Ok(self.entries_for(group)?.entries.keys().all(|e| conn.watch_sent.contains(e)))
    }

    /// Moves the catch-up connection to its next group once one is
    /// settled, and closes it after the last.
    async fn catch_up_progress(&mut self, conn: &mut FeedConn) -> Result<()> {
        loop {
            let Some(c) = conn.catch_up.as_mut() else {
                return Ok(());
            };
            if !self.catch_up_settled(c)? {
                return Ok(());
            }
            let Some((group, slots)) = c.catch_up.as_ref().map(|s| (s.group.clone(), s.slots.clone())) else {
                return Ok(());
            };
            let mut start = group.end().saturating_add(1);
            if start > *slots.end() {
                // Every slot was read: what waited in the Kêr rooms is
                // applied, and the epochs it opens are fetched here too.
                let oldest = conn.closing.as_ref().unwrap_or(&conn.live);
                let before = self.ker_epoch_from.take();
                if !self.verifier.refetches_of(c.id) {
                    self.backlog_came(&slots);
                }
                if conn.live.caught_up && oldest.caught_up && start >= *self.slots_of(oldest).start() {
                    self.feed_complete = true;
                    let released = self.release_ker_held().await;
                    self.feed_complete = false;
                    released?;
                    self.backlog_read(|client, keys| client.watches(&conn.live, keys));
                }
                let opened = self.ker_epoch_from;
                // The live connections take the new entries too.
                self.ker_epoch_from = opened.or(before);
                match opened.filter(|from| from <= slots.end()) {
                    Some(from) => start = from.max(*slots.start()),
                    None => {
                        self.end_catch_up(conn, true).await;
                        return Ok(());
                    }
                }
            }
            let next = self.catch_up_group(start, *slots.end())?;
            if let Some(state) = c.catch_up.as_mut() {
                state.group = next;
            }
            self.update_watch(c).await?;
        }
    }

    /// Closes the catch-up connection. Complete, its slots are known
    /// complete; otherwise what it left is fetched again by the next one.
    async fn end_catch_up(&mut self, conn: &mut FeedConn, complete: bool) {
        let Some(catch_up) = conn.catch_up.take() else {
            return;
        };
        let id = catch_up.id;
        let slots = catch_up.catch_up.as_ref().map(|c| c.slots.clone());
        self.retire(catch_up).await;
        match slots {
            Some(slots) if complete && !self.verifier.refetches_of(id) => {
                self.raise_watch_floor(slots.end().saturating_add(1));
                // The Kêr rooms still wait for the slots after these:
                // fetched now, the rest would find no place again.
                if !self.ker_held.is_empty() && self.backlog_in(slots) {
                    let now = self.server_now_ms();
                    conn.catch_up_at = conn.catch_up_at.max(self.previous_slot_closes_at(conn.live.slot)).max(now.saturating_add(BACKOFF_BASE_MS));
                }
            }
            slots => {
                if let Some(slots) = slots {
                    self.backlog_not_come(&slots);
                }
                self.verifier.refetch_now(id);
                conn.catch_up_retry_at = self.now().saturating_add(BACKOFF_BASE_MS);
            }
        }
    }

    async fn send_watch(&mut self, conn: &mut Live, code: u8, entries: &[WatchEntry]) -> Result<()> {
        let mut body = vec![0u8; WATCH_MAX_LEN];
        let n = Watch::encode(entries, &mut body)?;
        let rid = self.next_feed_rid();
        let mut builder = MessageBuilder::new(Direction::ClientToServer);
        builder.push(code, Flags::must_understand(), rid, &body[..n])?;
        if code != op::WATCH_DEL {
            if conn.watch_requests.len() >= WATCH_REQUESTS_KEPT {
                conn.watch_requests.pop_front();
            }
            conn.watch_requests.push_back((rid, entries.to_vec()));
        }
        if let Some(c) = conn.catch_up.as_mut() {
            // Answered by a record with this request id and `END`.
            c.awaiting.insert(rid, c.group.clone());
        } else if !entries.is_empty() {
            // The Poste sends the stored items of entries added, and what
            // it routed under entries removed, first; the answer to a
            // request sent after them means they all arrived.
            let fence = self.next_feed_rid();
            builder.push(op::PING, Flags::NONE, fence, &[0u8; PING_LEN])?;
            conn.catch_up_fence = Some(fence);
            conn.caught_up = false;
        }
        conn.socket.send(builder.finish()?).await
    }

    /// A checkpoint of the feed connection. One the witnesses do not
    /// allow yet is held (see [`Self::witness_allows`]) and its items stay
    /// unshown.
    async fn feed_checkpoint(&mut self, conn: &mut Live, body: Vec<u8>) -> Result<FeedStatus> {
        let verified = VerifiedCheckpoint::verify(&body, &self.keys.checkpoint);
        // A checkpoint with a bad signature is refused by the verifier below.
        if let Ok(cp) = &verified {
            if !self.witness_allows(cp) {
                self.hold_unwitnessed(cp, body);
                return Ok(FeedStatus::Continue);
            }
            self.note_witnessed(cp);
        }
        match verified.and_then(|cp| self.verifier.on_verified_checkpoint(cp, conn.id)) {
            Ok(need) => {
                self.dirty = true;
                if let Some(need) = need {
                    self.ask(conn, need).await?;
                }
                // Proven before the next record, so the checkpoints after
                // it on this connection are proven from it.
                self.unbased_due().await?;
                Ok(FeedStatus::Continue)
            }
            Err(CoreError::MerkleMismatch) => {
                // Two signed roots for one size of one epoch.
                self.alarm(Alarm::FeedEquivocation);
                Ok(FeedStatus::Reconnect)
            }
            Err(CoreError::BadSignature | CoreError::UntrustedKey) => {
                self.alarm(Alarm::FeedBadSignature);
                Ok(FeedStatus::Reconnect)
            }
            Err(e) => {
                self.feed_counts.rejected += 1;
                self.last_error = Some(format!("checkpoint refused: {e}"));
                Ok(FeedStatus::Reconnect)
            }
        }
    }

    /// Whether the witnesses allow trusting a verified checkpoint: an
    /// anchor of theirs needs enough of their cosignatures; any other
    /// checkpoint must not be signed after the next anchor due.
    pub(crate) fn witness_allows(&self, cp: &SignedCheckpoint) -> bool {
        if cp.time_ms.is_multiple_of(self.config.witness_anchor_ms()) {
            return self.cosigned(cp);
        }
        self.witness_due.is_none_or(|due| cp.time_ms <= due)
    }

    /// Whether the cosignatures received for `cp` are enough.
    pub(crate) fn cosigned(&self, cp: &SignedCheckpoint) -> bool {
        let received = self.cosignatures.get(&(cp.epoch, cp.tree_size)).map_or(&[][..], Vec::as_slice);
        self.keys.witnesses.check_feed_cosignatures(cp, received).is_ok()
    }

    /// A feed checkpoint is trusted: the next anchor due is the first one
    /// after it, or after the cosigned anchor it is. The checkpoints held
    /// before a cosigned anchor will not be: it covers what they did.
    fn note_witnessed(&mut self, cp: &SignedCheckpoint) {
        let period = self.config.witness_anchor_ms();
        let next = (cp.time_ms.max(self.witness_floor) / period + 1).saturating_mul(period);
        if !cp.time_ms.is_multiple_of(period) {
            self.witness_due.get_or_insert(next);
            return;
        }
        self.witness_due = Some(self.witness_due.map_or(next, |due| due.max(next)));
        let before = self.unwitnessed.len();
        self.unwitnessed.retain(|b| SignedCheckpoint::decode_unverified(b).is_ok_and(|held| held.time_ms >= cp.time_ms));
        self.feed_counts.rejected += (before - self.unwitnessed.len()) as u64;
    }

    fn hold_unwitnessed(&mut self, cp: &SignedCheckpoint, body: Vec<u8>) {
        if !cp.time_ms.is_multiple_of(self.config.witness_anchor_ms()) {
            self.last_error = Some("checkpoint without enough witness cosignatures".into());
        }
        if self.unwitnessed.len() >= UNWITNESSED_KEPT {
            self.unwitnessed.pop_front();
            self.feed_counts.rejected += 1;
        }
        self.unwitnessed.push_back(body);
    }

    /// Takes a `FEED_COSIGNATURE` body into the cache; true when it is new.
    /// Its signature is checked with the checkpoint it cosigns.
    pub(crate) fn note_cosignature(&mut self, body: &[u8]) -> bool {
        let Ok(cosig) = FeedCosignature::decode(body) else {
            self.feed_counts.rejected += 1;
            self.last_error = Some("unreadable witness cosignature".into());
            return false;
        };
        if cosig.feed_id != self.config.feed_id {
            self.feed_counts.rejected += 1;
            return false;
        }
        let key = (cosig.epoch, cosig.tree_size);
        if !self.cosignatures.contains_key(&key) && self.cosignatures.len() >= COSIGNED_KEPT {
            evict_one(&mut self.cosignatures);
        }
        let held = self.cosignatures.entry(key).or_default();
        if held.iter().any(|b| b == body) || held.len() >= crate::translog::MAX_WITNESSES {
            return false;
        }
        held.push(body.to_vec());
        self.keep_final_cosignatures();
        true
    }

    /// Once on a catch-up connection, after its first checkpoint shows the
    /// current `epoch`: one request for the cosignatures of the finals of
    /// the epoch window before it, the same for every catch-up client
    /// (the connection already shows the Poste the slots it missed). The
    /// answer goes to the cache; a final counted unchecked for lack of
    /// them is settled when it ends.
    async fn ask_final_cosignatures(&mut self, conn: &mut Live, epoch: u64) -> Result<()> {
        let rid = self.next_feed_rid();
        let window = self.config.feed_epoch_window.clamp(1, qxp_wire::body::MAX_EPOCH_WINDOW);
        let Some(c) = conn.catch_up.as_mut() else {
            return Ok(());
        };
        c.cosignatures_sent = true;
        let Some(top) = epoch.checked_sub(1) else {
            return Ok(());
        };
        c.cosignatures_asked = Some((rid, top.saturating_sub(u64::from(window) - 1)..=top));
        let request = qxp_wire::body::FeedCosignaturesGet { feed_id: self.config.feed_id, epoch: top, window };
        conn.socket.send(single_request_rid(op::FEED_COSIGNATURES_GET, rid, &request.encode())?).await
    }

    /// Takes again the checkpoints held for cosignatures, in order, from
    /// the latest held anchor now cosigned (it covers those before it).
    async fn drain_unwitnessed(&mut self, conn: &mut Live) -> Result<FeedStatus> {
        let held = std::mem::take(&mut self.unwitnessed);
        let period = self.config.witness_anchor_ms();
        let times: Vec<Option<u64>> = held.iter().map(|b| SignedCheckpoint::decode_unverified(b).ok().map(|cp| cp.time_ms)).collect();
        let floor = held
            .iter()
            .filter_map(|b| SignedCheckpoint::decode_unverified(b).ok())
            .filter(|cp| cp.time_ms.is_multiple_of(period) && self.cosigned(cp))
            .map(|cp| cp.time_ms)
            .max()
            .unwrap_or(0);
        for (body, time) in held.into_iter().zip(times) {
            if time.is_none_or(|t| t < floor) {
                self.feed_counts.rejected += 1;
                continue;
            }
            if self.feed_checkpoint(conn, body).await? == FeedStatus::Reconnect {
                return Ok(FeedStatus::Reconnect);
            }
        }
        Ok(FeedStatus::Continue)
    }

    /// Reads and processes frames until the feed stays silent for
    /// `idle_ms` (returns `Continue`) or asks for a reconnection. Opens the
    /// next slot's connection when its time comes and reads both until the
    /// Poste closes the old one.
    /// The feed shows a checkpoint covering our items only when it sends
    /// one of them, so a head known from our deposits or the request
    /// channel may be ahead of it for a while. Once that lasts
    /// `feed_stall_ms`, a `CHECKPOINT_GET` checks that the connection still
    /// serves: unanswered after [`FEED_PROBE_TIMEOUT_MS`], the connection
    /// is counted stalled and replaced. A browser never sees the pings
    /// that keep such a socket open.
    async fn feed_stall_check(&mut self, conn: &mut Live) -> Result<FeedStatus> {
        let now = self.now();
        if let Some(sent) = self.feed_probe_at {
            if now.saturating_sub(sent) < FEED_PROBE_TIMEOUT_MS {
                return Ok(FeedStatus::Continue);
            }
            self.feed_probe_at = None;
            self.feed_counts.stalls += 1;
            self.last_error = Some("feed stalled: a checkpoint request went unanswered".into());
            return Ok(FeedStatus::Reconnect);
        }
        if self.known_head() <= self.verifier.latest_feed_end() {
            self.feed_behind_since = None;
            return Ok(FeedStatus::Continue);
        }
        let since = *self.feed_behind_since.get_or_insert(now);
        if now.saturating_sub(since) < self.config.feed_stall_ms {
            return Ok(FeedStatus::Continue);
        }
        let rid = self.next_feed_rid();
        let latest = CheckpointGet::latest(self.config.feed_id).encode();
        conn.socket.send(single_request_rid(op::CHECKPOINT_GET, rid, &latest)?).await?;
        self.feed_probe_at = Some(now);
        Ok(FeedStatus::Continue)
    }

    /// An item or a checkpoint came: the connection serves (a catch-up
    /// may hold the answer back), and the wait starts again.
    fn feed_serves(&mut self) {
        if self.feed_probe_at.take().is_some() {
            self.feed_behind_since = Some(self.now());
        }
    }

    /// Highest position known to exist on the Poste: our acknowledged
    /// deposits and the latest checkpoint verified on any channel.
    fn known_head(&self) -> u64 {
        let acked = self.state.pending.iter().filter_map(|p| p.acked_seq).map(|s| s + 1).max().unwrap_or(0);
        self.verifier.head_end().max(acked)
    }

    /// Time until [`Self::feed_stall_check`] has something to do.
    fn next_stall_check_ms(&self) -> Option<u64> {
        let now = self.now();
        let at = match (self.feed_probe_at, self.feed_behind_since) {
            (Some(sent), _) => sent.saturating_add(FEED_PROBE_TIMEOUT_MS),
            (None, Some(since)) => since.saturating_add(self.config.feed_stall_ms),
            (None, None) => return None,
        };
        Some(at.saturating_sub(now))
    }

    pub async fn sync_feed(&mut self, conn: &mut FeedConn, idle_ms: u64) -> Result<FeedStatus> {
        let status = match Box::pin(self.read_feed(conn, idle_ms, None, std::pin::pin!(futures::future::pending()), None)).await {
            Ok(FeedWake::Reconnect) => Ok(FeedStatus::Reconnect),
            Ok(_) => Ok(FeedStatus::Continue),
            Err(e) => reconnect_on_transport(Err(e)),
        };
        self.watch_entries = conn.watched();
        status
    }

    /// Reads the feed like [`Self::sync_feed`], but returns at a quiet
    /// point only after frames came; otherwise it sleeps until one of:
    /// a frame, the next maintenance tick with work due (see
    /// [`Self::next_maintenance_tick`] on the grid `(last_ms, period_ms)`),
    /// `wake`, or the silence limit. A platform that called `sync_feed`
    /// and `maintenance` on a fixed period sends the same frames at the
    /// same times this way (shaped messages excepted, which leave at their
    /// drawn time), without the periodic wake-ups.
    pub async fn wait_feed(
        &mut self,
        conn: &mut FeedConn,
        quiet_ms: u64,
        grid: (u64, u64),
        wake: impl Future<Output = ()>,
    ) -> Result<FeedWake> {
        self.wait_feed_and_channel(conn, quiet_ms, grid, wake, None).await
    }

    /// [`Self::wait_feed`] that also reads the channel reader connection,
    /// so that one wait covers both sockets: its posts count as frames
    /// (`Quiet` follows them) and its failure returns `ChannelReconnect`.
    pub async fn wait_feed_and_channel(
        &mut self,
        conn: &mut FeedConn,
        quiet_ms: u64,
        grid: (u64, u64),
        wake: impl Future<Output = ()>,
        channel: Option<&mut ChannelConn>,
    ) -> Result<FeedWake> {
        let status = match Box::pin(self.read_feed(conn, quiet_ms, Some(grid), std::pin::pin!(wake), channel)).await {
            Err(e) => reconnect_on_transport(Err(e)).map(|_| FeedWake::Reconnect),
            other => other,
        };
        self.watch_entries = conn.watched();
        status
    }

    /// The live connections watch the entries of the epochs held now.
    async fn update_watches(&mut self, conn: &mut FeedConn) -> Result<()> {
        self.update_watch(&mut conn.live).await?;
        if let Some(old) = conn.closing.as_mut() {
            if let Err(e) = self.update_watch(old).await {
                // The old connection is gone; the new one takes its slots.
                self.last_error = Some(format!("closing feed connection: {e}"));
                self.drop_closing(conn).await?;
            }
        }
        Ok(())
    }

    /// The work [`Self::sync_feed`] does on each call before reading.
    async fn feed_turn(&mut self, conn: &mut FeedConn) -> Result<FeedStatus> {
        if self.state.ext.feed_split_view {
            return Ok(FeedStatus::Reconnect);
        }
        // Conversations may have changed since the last call.
        self.update_watches(conn).await?;
        // Entries refused earlier may be asked again now.
        self.catch_up_progress(conn).await?;
        self.unbased_due().await?;
        // Items a checkpoint of the request channel released meanwhile.
        if self.release_settled().await? == FeedStatus::Reconnect {
            self.end_feed(conn).await;
            return Ok(FeedStatus::Reconnect);
        }
        Ok(FeedStatus::Continue)
    }

    /// `grid`: `None` returns `Quiet` once silent for `idle_ms`.
    async fn read_feed(
        &mut self,
        conn: &mut FeedConn,
        idle_ms: u64,
        grid: Option<(u64, u64)>,
        mut wake: Pin<&mut impl Future<Output = ()>>,
        mut channel: Option<&mut ChannelConn>,
    ) -> Result<FeedWake> {
        if self.feed_turn(conn).await? == FeedStatus::Reconnect {
            return Ok(FeedWake::Reconnect);
        }
        let mut idle_until = Some(self.now().saturating_add(idle_ms));
        let mut frames = false;
        loop {
            self.rotate(conn).await;
            self.ensure_catch_up(conn).await;
            // In a rotation the old connection and the new one bring their
            // own slot each; what both delivered ends where the earlier one
            // does (`FeedVerifier::feed_end`).
            if self.ker_epoch_from.take().is_some() {
                self.update_watches(conn).await?;
            }
            let slot = conn.live.slot;
            if conn.live.caught_up && !self.verifier.refetches_of(conn.live.id) {
                self.backlog_came(&(slot..=slot));
            }
            let oldest = conn.closing.as_ref().unwrap_or(&conn.live);
            self.feed_complete = conn.catch_up.is_none() && conn.live.caught_up && oldest.caught_up && self.complete_below(oldest);
            self.release_ker_held().await?;
            if self.ker_epoch_from.is_some() {
                continue;
            }
            if self.feed_complete {
                self.backlog_read(|client, keys| client.watches(&conn.live, keys));
                // What found no place in the slot being served: a new
                // connection brings that slot again.
                if self.backlog_in(slot..=u64::MAX) {
                    self.end_feed(conn).await;
                    return Ok(FeedWake::Reconnect);
                }
            }
            self.expire_typing();
            if self.feed_stall_check(&mut conn.live).await? == FeedStatus::Reconnect {
                self.end_feed(conn).await;
                return Ok(FeedWake::Reconnect);
            }
            let now = self.now();
            let mut until = idle_until;
            if let Some((last_ms, period_ms)) = grid {
                let silent_at = self.feed_heard_at.saturating_add(self.feed_idle_timeout_ms());
                if now >= silent_at {
                    return Ok(FeedWake::Silent);
                }
                let tick = self.next_maintenance_tick(last_ms, period_ms);
                if tick.is_some_and(|t| now >= t) {
                    return Ok(FeedWake::Maintenance);
                }
                until = [until, tick, Some(silent_at)].into_iter().flatten().min();
            }
            if let Some(c) = channel.as_deref_mut() {
                // The reader asks again for the cosignatures of a kept head.
                if self.retry_waiting_head(c).await? == FeedStatus::Reconnect {
                    c.broken = true;
                    return Ok(FeedWake::ChannelReconnect);
                }
            }
            let left = until.map_or(u64::MAX, |t| t.saturating_sub(now));
            let head_retry = channel.as_deref().and_then(|c| self.channel_head_retry_ms(c.log.as_ref()));
            let mut wait = [self.next_typing_expiry_ms(), self.next_stall_check_ms(), head_retry, self.next_catch_up_ms(conn)]
                .into_iter()
                .flatten()
                .fold(left, u64::min);
            if conn.closing.is_none() {
                wait = wait.min(self.next_rotation_ms(conn));
            }
            let (source, received) = {
                let wait = wait.max(1);
                let mut sources = vec![Source::Live];
                let mut pending = vec![conn.live.socket.recv(wait)];
                if let Some(old) = conn.closing.as_mut() {
                    sources.push(Source::Closing);
                    pending.push(old.socket.recv(wait));
                }
                if let Some(catch_up) = conn.catch_up.as_mut() {
                    sources.push(Source::CatchUp);
                    pending.push(catch_up.socket.recv(wait));
                }
                let reader = channel.as_deref_mut();
                let posted = async move {
                    match reader {
                        Some(c) => c.recv(wait).await,
                        None => futures::future::pending().await,
                    }
                };
                match select(select(futures::future::select_all(pending), Box::pin(posted)), wake.as_mut()).await {
                    Either::Left((Either::Left(((received, index, _), _)), _)) => {
                        (sources.get(index).copied().unwrap_or(Source::Live), received)
                    }
                    Either::Left((Either::Right((posted, _)), _)) => (Source::Channel, posted),
                    Either::Right(((), _)) => return Ok(FeedWake::Woken),
                }
            };
            if source == Source::Channel {
                let Some(c) = channel.as_deref_mut() else { continue };
                match received {
                    Ok(Some(frame)) => match self.channel_frame(c, &frame).await {
                        Ok(FeedStatus::Continue) => {
                            frames = true;
                            idle_until = Some(self.now().saturating_add(idle_ms));
                        }
                        Ok(FeedStatus::Reconnect) | Err(_) => {
                            c.broken = true;
                            return Ok(FeedWake::ChannelReconnect);
                        }
                    },
                    Err(CoreError::Timeout) => {}
                    Ok(None) | Err(_) => {
                        c.broken = true;
                        return Ok(FeedWake::ChannelReconnect);
                    }
                }
                continue;
            }
            if source == Source::CatchUp && !matches!(received, Err(CoreError::Timeout)) {
                let ended = match received {
                    Ok(Some(frame)) => match conn.catch_up.as_mut() {
                        Some(c) => self.handle_feed_frame(c, &frame).await? == FeedStatus::Reconnect,
                        None => false,
                    },
                    Ok(None) | Err(_) => true,
                };
                if ended {
                    self.end_catch_up(conn, false).await;
                } else {
                    self.catch_up_progress(conn).await?;
                }
                frames = true;
                idle_until = Some(self.now().saturating_add(idle_ms));
                continue;
            }
            if source == Source::Closing && !matches!(received, Err(CoreError::Timeout)) {
                let ended = match received {
                    Ok(Some(frame)) => match conn.closing.as_mut() {
                        Some(old) => self.handle_feed_frame(old, &frame).await? == FeedStatus::Reconnect,
                        None => false,
                    },
                    Ok(None) | Err(_) => true,
                };
                if ended {
                    self.drop_closing(conn).await?;
                }
                frames = true;
                idle_until = Some(self.now().saturating_add(idle_ms));
                continue;
            }
            // A frame of the newest connection, or silence on either.
            match received {
                Ok(Some(frame)) => {
                    if self.handle_feed_frame(&mut conn.live, &frame).await? == FeedStatus::Reconnect {
                        self.end_feed(conn).await;
                        return Ok(FeedWake::Reconnect);
                    }
                    frames = true;
                    idle_until = Some(self.now().saturating_add(idle_ms));
                }
                Ok(None) => {
                    self.end_feed(conn).await;
                    return Ok(FeedWake::Reconnect);
                }
                Err(CoreError::Timeout) => {
                    self.caught_up(conn.live.caught_up && conn.catch_up.is_none());
                    if idle_until.is_some_and(|t| self.now() >= t) {
                        // Accepted for a whole idle period: refusals are over.
                        self.feed_refusals = 0;
                        if grid.is_none() || frames {
                            return Ok(FeedWake::Quiet);
                        }
                        idle_until = None;
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The old connection ended: the new one takes the slots it may have
    /// left unseen. Its unanswered proofs are not asked here: they name
    /// checkpoints of the old connection.
    async fn drop_closing(&mut self, conn: &mut FeedConn) -> Result<()> {
        if let Some(old) = conn.closing.take() {
            let id = old.id;
            self.retire(old).await;
            // What it left unproven comes again on the catch-up
            // connection, once the Poste closed its slot: the watch floor
            // stays below it.
            self.verifier.refetch_now(id);
        }
        conn.live.previous_open = false;
        self.update_watch(&mut conn.live).await
    }

    /// The newest connection ended: the feed is reopened by the platform.
    /// What the connections leave behind is settled now.
    async fn end_feed(&mut self, conn: &mut FeedConn) {
        if let Some(old) = conn.closing.take() {
            self.retire(old).await;
        }
        self.end_catch_up(conn, false).await;
        self.settle(&mut conn.live);
    }
}

/// Removes one tree head from a full cosignature cache: the oldest one
/// below a later head of its epoch, or else the oldest. The largest head
/// of each epoch may be its final, which the next check of the epoch
/// window needs.
fn evict_one<V>(cache: &mut std::collections::BTreeMap<(u64, u64), V>) {
    let superseded = cache.keys().zip(cache.keys().skip(1)).find(|(a, b)| a.0 == b.0).map(|(a, _)| *a);
    match superseded {
        Some(old) => {
            cache.remove(&old);
        }
        None => {
            cache.pop_first();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_head_of_each_epoch_is_evicted_last() {
        let mut cache: std::collections::BTreeMap<(u64, u64), ()> = [(3, 9), (4, 2), (4, 5), (5, 1), (5, 7)].into_iter().map(|k| (k, ())).collect();
        let mut gone = Vec::new();
        for _ in 0..5 {
            let before: Vec<_> = cache.keys().copied().collect();
            evict_one(&mut cache);
            gone.extend(before.into_iter().filter(|k| !cache.contains_key(k)));
        }
        assert_eq!(gone, [(4, 2), (5, 1), (3, 9), (4, 5), (5, 7)]);
    }

    #[test]
    fn a_goaway_hint_is_waited_with_a_quarter_of_jitter() {
        assert_eq!(goaway_wait(0), 0);
        for hint in [1u32, 400, 9_999] {
            for _ in 0..200 {
                let wait = goaway_wait(hint);
                assert!((u64::from(hint)..=u64::from(hint) * 5 / 4).contains(&wait), "{hint}: {wait}");
            }
        }
        // A hostile or broken hint does not stop the feed for long.
        assert!(goaway_wait(u32::MAX) <= BACKOFF_MAX_MS * 5 / 4);
    }
}

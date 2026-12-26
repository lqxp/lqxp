//! A feed connection. Public connection
//! without Noise and without any account: it receives only the items of
//! the labels it watches, and the signed checkpoints that let it prove
//! them.
//!
//! - `SUBSCRIBE` names one slot and a fresh token; nothing
//!   in it points to an earlier connection. It is accepted for the current
//!   slot, or for the next one inside the rotation window before it
//!   starts. The connection closes itself with `GOAWAY` (`Expired`) at the
//!   end of its slot plus the rotation window, so the client rotates to a
//!   new connection every slot.
//! - After `SUBSCRIBED`: the current checkpoint.
//! - `WATCH_SET`/`WATCH_ADD`/`WATCH_DEL`: label prefixes (entries) of the
//!   connection's slot, and while the rotation window after its start
//!   runs, of the slot before (deposits sealed at its end). The set lives
//!   in memory only, in this task and in the hub's watch index (never
//!   written, never logged, forgotten with the connection), and is bounded
//!   per connection and globally ([`WatchBudget`]). Entries added get every
//!   stored item of their slot (the label holds the slot, so no position
//!   in the feed is needed), then live ones; an entry added again gets its
//!   slot again.
//! - A catch-up connection (`SUBSCRIBE` mode catch-up) gets no live item.
//!   Its entries name slots before the one subscribed (at most
//!   [`CATCH_UP_SLOTS`] back); each `WATCH_SET`/`WATCH_ADD` is answered with
//!   the stored items of its entries and what proves them, and ends with
//!   the current checkpoint carrying the request id and `END`. The entries
//!   are held in the global budget only while their request is served. A
//!   request naming a slot beyond retention gets `ERROR(NotFound)`.
//! - A checkpoint is pushed at once when it covers an item sent here and
//!   not yet covered, followed by the inclusion paths of those items at its
//!   size (`PROOF` batches, request id 0): the client proves them without
//!   asking. Every connection also gets the checkpoints of epoch boundaries
//!   and the anchors, signed every `checkpoint_push_ms` (default
//!   [`CHECKPOINT_PUSH_MS`]). The witness cosignatures of an anchor
//!   (`FEED_COSIGNATURE`, those of every `witness_anchor_ms`) follow it on
//!   the connection of the slot in progress, and on a connection opened
//!   while it is the latest anchor; the connection of the slot before,
//!   still open, does not get them twice.
//! - A WebSocket ping goes every `feed_ping_ms` (default [`FEED_PING_MS`]);
//!   a connection silent for two intervals (no pong) while no data went
//!   out for one interval is dropped.
//! - `PROOF_REQ` (consistency only, any retained epoch) and
//!   `CHECKPOINT_GET` are answered on the connection. Inclusion is never
//!   asked here: the paths are pushed.
//! - A typing `SIGNAL` relayed by the Poste is routed like an item and goes
//!   out at once; one that finds the queue full is lost, not caught up.
//! - `SUBSCRIBE` mode channel opens a reader of the public channel log
//!   instead, from the leaf it names (`super::channel`).
//!
//! Live items reach a connection only when one of its entries matches
//! (the index routes each deposit); every connection receives the
//! checkpoints. The live queue of a connection is bounded. A connection
//! that falls behind it continues from the database (its watched items
//! since the last live item it handled), then rejoins: it is never dropped
//! for being slow, and never receives an item twice unless two of its
//! entries overlap.

use std::collections::{HashMap, HashSet};
#[cfg(all(test, qxp_loom))]
use loom::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, qxp_loom)))]
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use qxp_wire::body::{
    CheckpointGet, ErrorCode, FeedCosignaturesGet, Goaway, Proof, ProofBatch, ProofReq, Subscribe, Subscribed, Watch, WatchEntry, HASH_LEN, LABEL_LEN,
    LATEST_EPOCH, PROOF_BATCH_HEAD_LEN, PROOF_BATCH_MAX_LEN, PROOF_CONSISTENCY, PROOF_INCLUSION, PROOF_MAX_LEN, SUBSCRIBE_CATCH_UP, SUBSCRIBE_CHANNEL,
    WATCH_MAX_ENTRIES,
};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane};
use qxp_core::label::{full_slot, SlotParams, CATCH_UP_SLOTS, MAX_TAG_BITS, MIN_BUCKET_BITS, TAG_OFFSET_BITS};
use tokio::sync::broadcast::error::RecvError;

use super::feed::{FeedHub, FeedMsg, Published, Snapshot, CATCH_UP_PAGE};
use super::watch::{Queued, Watching};
use super::Poste;
use crate::ws::{error_message, parse_first_flight, reply, welcome_message, Conn, Recv, FIRST_MESSAGE_TIMEOUT_MS};
use crate::{now_ms, PlaneError, PlaneResult};

/// Time allowed for `SUBSCRIBE` after `WELCOME`.
const SUBSCRIBE_TIMEOUT_MS: u64 = 10_000;
/// The connection is checked for client messages this often while idle.
const CLIENT_POLL_MS: u64 = 60_000;
/// Period of the anchor checkpoints every connection receives. With its
/// consistency proof, 4 per hour keep an idle client under the 69 KB/h
/// budget (tests/idle_budget.rs).
pub const CHECKPOINT_PUSH_MS: u64 = 900_000;
/// At the end of its slot, a connection waits this long for the last
/// consistency requests of its client, and this long in all.
const LAST_REQUEST_WAIT_MS: u64 = 1_000;
const LAST_REQUESTS_MS: u64 = 5_000;
/// Items sent here and not yet covered by a checkpoint sent, at most.
/// Checkpoints come every few seconds while items do; beyond (a stalled
/// checkpointer) an item goes without its path and the client fetches it
/// again.
const PUSHED_MAX: usize = 65_536;
/// WebSocket ping interval of a feed connection.
pub const FEED_PING_MS: u64 = 60_000;
/// Requests (`WATCH_*`, `PROOF_REQ`, `CHECKPOINT_GET`, `PING`) per second
/// and connection, beyond those earned by what was sent to it.
const REQUESTS_PER_SECOND: u32 = 64;
/// Requests earned by each `CHECKPOINT` sent: a client checks each new
/// checkpoint against one before it (a consistency `PROOF_REQ`), so a
/// burst of checkpoints may ask more than the per-second rate. Items earn
/// nothing: their paths are pushed.
const REQUESTS_PER_CHECKPOINT_SENT: u32 = 1;
/// Earned requests held at most.
const REQUEST_CREDIT_MAX: u32 = 64;

/// Entry lengths served: the slot, class and tag of a slot label
/// (`qxp_core::label`, 17 bits plus a tag of 8 to 30 bits), or the first
/// 64 bits of a label. Shorter prefixes would let one connection ask for a
/// large share of the feed: the shortest takes 1/2^25 of it.
#[must_use]
pub fn entry_length_served(bits: u8) -> bool {
    let slot_entry = TAG_OFFSET_BITS + MIN_BUCKET_BITS..=TAG_OFFSET_BITS + MAX_TAG_BITS;
    bits == 64 || slot_entry.contains(&bits)
}
/// Clients told to go away when the server stops are asked to wait a
/// random time below this before they come back (they also draw their own
/// delay), so that they do not all reconnect at once.
pub const STOP_SPREAD_MS: u64 = 10_000;

type Label = [u8; LABEL_LEN];

/// Entries held by all feed connections (watched, or remembered as caught
/// up), against a global maximum (`max_watch_labels_total`).
pub struct WatchBudget {
    used: AtomicUsize,
    max: usize,
}

impl WatchBudget {
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            max,
        }
    }

    #[must_use]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    fn take(&self, n: usize) -> bool {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = used.checked_add(n).filter(|t| *t <= self.max) else {
                return false;
            };
            match self.used.compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(now) => used = now,
            }
        }
    }

    /// Only what a [`Held`] took comes back, so this never goes below zero.
    fn give_back(&self, n: usize) {
        self.used.fetch_sub(n, Ordering::AcqRel);
    }
}

/// The share of the [`WatchBudget`] one connection holds, given back when
/// the connection ends, however it ends.
struct Held<'a> {
    budget: &'a WatchBudget,
    count: usize,
}

impl Held<'_> {
    fn take(&mut self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let ok = self.budget.take(n);
        if ok {
            self.count += n;
        }
        ok
    }

    fn give_back(&mut self, n: usize) {
        let n = n.min(self.count);
        self.budget.give_back(n);
        self.count -= n;
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.budget.give_back(self.count);
    }
}

/// What a `SUBSCRIBE` asked for.
enum Subscription {
    /// A slot of the feed (full index), and whether to catch up on it.
    Feed { slot: u64, catch_up: bool },
    /// A public log, from this leaf index.
    Channel(Arc<super::channel::ChannelHub>, u64),
}

/// Serves one feed connection.
pub async fn serve(poste: Arc<Poste>, mut conn: Conn) {
    let Recv::Frame(first) = conn.recv(FIRST_MESSAGE_TIMEOUT_MS).await else {
        conn.close().await;
        return;
    };
    let Some(rid) = parse_first_flight(&first, Plane::Poste) else {
        conn.close().await;
        return;
    };
    if !conn.send(welcome_message(rid, &poste.welcome())).await {
        return;
    }
    let Recv::Frame(request) = conn.recv(SUBSCRIBE_TIMEOUT_MS).await else {
        conn.close().await;
        return;
    };
    let (rid, slot, catch_up) = match subscription(&poste, &request).await {
        Ok((rid, Subscription::Feed { slot, catch_up })) => (rid, slot, catch_up),
        Ok((rid, Subscription::Channel(hub, from))) => {
            super::channel::serve_reader(&poste, hub, conn, rid, from).await;
            return;
        }
        Err((rid, code)) => {
            let _ = conn.send(error_message(rid, code, 0)).await;
            conn.close().await;
            return;
        }
    };
    // Subscribe to the live feed before the snapshot: nothing is missed.
    let live = poste.hub.subscribe();
    let snap = poste.hub.snapshot().await;
    let subscribed = Subscribed {
        slot: slot_field(slot),
        head_seq: snap.next_seq,
    };
    let Some(msg) = reply(op::SUBSCRIBED, rid, &subscribed.encode()) else {
        return;
    };
    if !conn.send(msg).await {
        return;
    }
    let closes_in = poste.slots.live_close_ms(slot).saturating_sub(now_ms());
    let mut session = Session {
        hub: &poste.hub,
        max_watch: poste.max_watch_labels,
        conn,
        live,
        watch: poste.hub.watch.connect(),
        signals_sent: &poste.signals.delivered,
        floor: HashMap::new(),
        held: Held {
            budget: &poste.watch_budget,
            count: 0,
        },
        slot,
        catch_up,
        slots: &poste.slots,
        retention_days: poste.hub.settings().retention_days,
        refusals: &poste.slot_refusals,
        faults: &poste.feed_refusals,
        failed: &poste.feeds_failed,
        closes_at: tokio::time::Instant::now() + Duration::from_millis(closes_in),
        next_queued: snap.next_seq,
        pushed: Vec::new(),
        ping_every: Duration::from_millis(poste.feed_ping_ms),
        finals_sent: HashSet::new(),
        checkpoint_sent: None,
        window: (Instant::now(), 0),
        credit: 0,
    };
    // The latest anchor first: every connection received it, so the
    // client proves the current checkpoint from it without naming one an
    // earlier connection of its own saw.
    if let Some(anchor) = snap.anchor_msg.as_ref().filter(|a| !Arc::ptr_eq(a, &snap.checkpoint_msg)) {
        if !session.send_checkpoint(anchor, false).await {
            session.conn.close().await;
            return;
        }
    }
    if !session.send_checkpoint(&snap.checkpoint_msg, true).await || !session.send_cosignatures(&snap.anchor_cosignatures).await {
        session.conn.close().await;
        return;
    }
    let late = session.run(poste.stopping(), poste.maintenance.watch()).await;
    if late {
        poste.late_subscribers.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The current checkpoint of a snapshot, with no path computed.
fn published(snap: &Snapshot) -> Published {
    Published {
        epoch: snap.checkpoint.epoch,
        first_seq: snap.checkpoint.first_seq,
        tree_size: snap.checkpoint.tree_size,
        to_all: false,
        msg: snap.checkpoint_msg.clone(),
        cosignatures: Vec::new(),
        paths: HashMap::new(),
    }
}

/// The 16-bit slot field of a full slot index.
fn slot_field(slot: u64) -> u16 {
    (slot & 0xffff) as u16
}

/// Parses `SUBSCRIBE`: a live slot open now, then its token (spent). The
/// slot is checked first, so a client whose clock is off loses no token.
/// A channel subscription names the channel feed and spends its token.
async fn subscription(poste: &Poste, request: &[u8]) -> Result<(u64, Subscription), (u64, ErrorCode)> {
    let parsed = decode_message(request, Direction::ClientToServer).map_err(|_| (0, ErrorCode::Invalid))?;
    let record = parsed.first().ok_or((0, ErrorCode::Invalid))?;
    if parsed.len() != 1 {
        return Err((record.rid, ErrorCode::Invalid));
    }
    let rid = record.rid;
    if record.op == op::LOG_SUBSCRIBE {
        // The token first: a lookup of a log, and its load from the
        // database, are paid for.
        let sub = qxp_wire::body::LogSubscribe::decode(record.body).map_err(|_| (rid, ErrorCode::Invalid))?;
        let id = qxp_core::channel::ChannelId(sub.log.try_into().map_err(|_| (rid, ErrorCode::Invalid))?);
        poste
            .spend_token(qxp_core::tokens::Context::Subscribe, sub.token)
            .await
            .map_err(|code| (rid, code))?;
        let hub = poste.logs.get(&id).await.map_err(|_| (rid, ErrorCode::Unavailable))?.ok_or((rid, ErrorCode::NotFound))?;
        return Ok((rid, Subscription::Channel(hub, sub.from_seq)));
    }
    if record.op != op::SUBSCRIBE {
        return Err((rid, ErrorCode::Invalid));
    }
    let sub = Subscribe::decode(record.body).map_err(|_| (rid, ErrorCode::Invalid))?;
    if sub.mode == SUBSCRIBE_CHANNEL {
        let Some(hub) = poste.channel.as_ref().filter(|c| c.feed_id() == sub.feed_id) else {
            return Err((rid, ErrorCode::NotFound));
        };
        poste
            .spend_token(qxp_core::tokens::Context::Subscribe, sub.token)
            .await
            .map_err(|code| (rid, code))?;
        return Ok((rid, Subscription::Channel(hub.clone(), sub.from_seq)));
    }
    if sub.feed_id != poste.hub.settings().feed_id {
        return Err((rid, ErrorCode::NotFound));
    }
    let open = poste.slots.live_slots_at(now_ms());
    let slot = full_slot(sub.slot, *open.end());
    if !open.contains(&slot) {
        poste.slot_refusals.fetch_add(1, Ordering::Relaxed);
        return Err((rid, ErrorCode::WrongSlot));
    }
    poste
        .spend_token(qxp_core::tokens::Context::Subscribe, sub.token)
        .await
        .map_err(|code| (rid, code))?;
    Ok((rid, Subscription::Feed { slot, catch_up: sub.mode == SUBSCRIBE_CATCH_UP }))
}

/// State of one connection, in memory only.
struct Session<'a> {
    hub: &'a FeedHub,
    max_watch: usize,
    conn: Conn,
    /// Checkpoints (every connection receives them).
    live: tokio::sync::broadcast::Receiver<FeedMsg>,
    /// Entries, and the queue of live items and signals routed here.
    watch: Watching<'a>,
    /// Typing signals sent to this connection (Poste counter).
    signals_sent: &'a AtomicU64,
    /// Entries added during the connection: their stored items below this
    /// sequence number were sent by the catch-up, not live.
    floor: HashMap<WatchEntry, u64>,
    /// Budget share: `watch.len()` entries.
    held: Held<'a>,
    /// The slot served (full index). A catch-up connection serves the
    /// slots before it instead, and nothing live.
    slot: u64,
    catch_up: bool,
    slots: &'a SlotParams,
    retention_days: u32,
    /// Count of slot refusals of the Poste.
    refusals: &'a std::sync::atomic::AtomicU64,
    /// Count of connections closed for a refused record.
    faults: &'a std::sync::atomic::AtomicU64,
    /// Count of connections the server failed to serve.
    failed: &'a std::sync::atomic::AtomicU64,
    /// End of the slot plus the rotation window.
    closes_at: tokio::time::Instant,
    /// Every item routed here below this sequence number was handled.
    next_queued: u64,
    /// Items sent here whose path did not go out yet (at most
    /// [`PUSHED_MAX`]).
    pushed: Vec<u64>,
    ping_every: Duration,
    /// Past epochs whose final checkpoint was sent.
    finals_sent: HashSet<u64>,
    /// The last checkpoint of the current epoch sent here.
    checkpoint_sent: Option<Arc<Vec<u8>>>,
    /// Request rate: start of the current second, requests in it.
    window: (Instant, u32),
    /// Requests earned by the items and checkpoints sent, spent beyond
    /// the per-second rate.
    credit: u32,
}

/// What a client frame asked.
enum Asked {
    Continue,
    Close,
}

/// What a `WATCH_*` did.
enum Watched {
    /// Applied, or refused for a full server (the client retries).
    Done,
    /// Beyond this connection's quota: closed.
    Over,
    /// The connection is gone.
    Lost,
}

/// How a subscribed connection ended.
#[derive(PartialEq, Eq)]
enum End {
    /// The client or the hub closed it.
    Closed,
    /// The server could not serve it.
    Failed,
    /// The client misbehaved.
    Refused,
    /// Its slot and rotation window are over.
    Expired,
    /// The server is stopping: the client may come back, after a while.
    Stopping,
    /// Maintenance: the client may come back after this many seconds.
    Maintenance(u32),
}

impl Session<'_> {
    /// Sends a checkpoint; with `skip_repeat`, not when it is the last one
    /// sent here (the client holds it, and a connection catching up from
    /// the database would otherwise get the current one after every catch
    /// up).
    async fn send_checkpoint(&mut self, msg: &Arc<Vec<u8>>, skip_repeat: bool) -> bool {
        if skip_repeat && self.checkpoint_sent.as_ref().is_some_and(|last| Arc::ptr_eq(last, msg) || last == msg) {
            return true;
        }
        if !self.conn.send(msg.to_vec()).await {
            return false;
        }
        self.checkpoint_sent = Some(msg.clone());
        self.earn();
        true
    }

    /// Whether this connection serves the slot in progress: the one of
    /// the slot before, open for the rotation window, gets no
    /// cosignatures (its client has them on the new one).
    fn serves_current_slot(&self) -> bool {
        qxp_core::label::slot_index(now_ms(), self.slots.slot_ms()) == self.slot
    }

    /// Sends witness cosignatures, after what was queued before them.
    async fn send_cosignatures(&mut self, msgs: &[Arc<Vec<u8>>]) -> bool {
        for msg in msgs {
            if !self.conn.send(msg.to_vec()).await {
                return false;
            }
        }
        true
    }

    /// `FEED_COSIGNATURES_GET`: the cosignatures of the finals of an epoch
    /// window, one message each, the last one flagged `END`.
    async fn on_final_cosignatures(&mut self, rid: u64, body: &[u8]) -> PlaneResult<bool> {
        let Ok(get) = FeedCosignaturesGet::decode(body) else {
            return Ok(false);
        };
        let answer = if get.feed_id == self.hub.settings().feed_id {
            let bodies = self.hub.final_cosignatures(get.epoch, get.window).await?;
            super::rpc::one_per_message(op::FEED_COSIGNATURE, rid, &bodies)
        } else {
            Err((ErrorCode::NotFound, 0))
        };
        let msgs = answer.unwrap_or_else(|(code, retry)| vec![error_message(rid, code, retry)]);
        for msg in msgs {
            if !self.conn.send(msg).await {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn send_final(&mut self, epoch: u64) -> PlaneResult<bool> {
        if !self.finals_sent.insert(epoch) {
            return Ok(true);
        }
        match self.hub.stored_checkpoint(epoch, true).await? {
            Some(cp) => {
                let sent = self.conn.send(cp).await;
                self.earn();
                Ok(sent)
            }
            None => Ok(true),
        }
    }

    /// Serves until the connection ends; true when it fell behind the live
    /// queue at least once.
    /// `stopping` changes (to true) when the server stops; `maintenance`
    /// holds the retry delay once maintenance starts.
    async fn run(mut self, mut stopping: tokio::sync::watch::Receiver<bool>, mut maintenance: tokio::sync::watch::Receiver<Option<u32>>) -> bool {
        let mut late = false;
        // A stop that came before this connection subscribed is seen too.
        stopping.mark_changed();
        let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + self.ping_every, self.ping_every);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let end = loop {
            tokio::select! {
                retry = crate::limits::Maintenance::started(&mut maintenance) => break End::Maintenance(retry),
                routed = self.watch.recv() => {
                    let Some(routed) = routed else { break End::Closed };
                    match self.on_routed(routed, true).await {
                        Ok(Some(lagged)) => late |= lagged,
                        Ok(None) | Err(_) => break End::Failed,
                    }
                }
                msg = self.live.recv(), if !self.catch_up => {
                    // Items before the checkpoint were routed before it was
                    // broadcast: send them first so it covers them.
                    match self.drain_queue().await {
                        Ok(Some(lagged)) => late |= lagged,
                        Ok(None) | Err(_) => break End::Failed,
                    }
                    match msg {
                        Ok(FeedMsg::Checkpoint(cp)) => {
                            let covers = self.pushed.iter().any(|s| *s < cp.end());
                            if (covers || cp.to_all) && !matches!(self.send_covering(&cp, false).await, Ok(true)) {
                                break End::Failed;
                            }
                            if self.serves_current_slot() && !self.send_cosignatures(&cp.cosignatures).await {
                                break End::Failed;
                            }
                        }
                        Ok(FeedMsg::Cosignatures(late)) => {
                            if self.serves_current_slot() && !self.send_cosignatures(&late.msgs).await {
                                break End::Failed;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            // Checkpoints were skipped: the current one covers
                            // what they did.
                            if !self.pushed.is_empty() && !self.send_latest_checkpoint().await {
                                break End::Failed;
                            }
                        }
                        Err(RecvError::Closed) => break End::Closed,
                    }
                    // The drained items and the checkpoint leave in one write.
                    if !self.conn.flush().await {
                        break End::Failed;
                    }
                },
                incoming = self.conn.recv(CLIENT_POLL_MS) => match incoming {
                    Recv::Frame(frame) => match self.on_client(&frame).await {
                        Ok(Asked::Continue) => {}
                        Ok(Asked::Close) => {
                            self.faults.fetch_add(1, Ordering::Relaxed);
                            break End::Refused;
                        }
                        Err(_) => break End::Failed,
                    },
                    Recv::Timeout => {}
                    Recv::Closed | Recv::Bad => break End::Closed,
                },
                () = tokio::time::sleep_until(self.closes_at) => {
                    // Deposits of this slot are admitted until this time,
                    // and one admitted just before it may still be
                    // committing: it is routed here before the goodbye.
                    let close_ms = self.slots.live_close_ms(self.slot);
                    let early = close_ms.saturating_sub(now_ms());
                    if early > 0 {
                        tokio::time::sleep(Duration::from_millis(early)).await;
                    }
                    self.hub.deposits_routed().await;
                    // Items routed until now go out before the goodbye,
                    // with the checkpoint that covers them.
                    match self.drain_queue().await {
                        Ok(Some(lagged)) => late |= lagged,
                        Ok(None) | Err(_) => break End::Failed,
                    }
                    if !self.cover_before_close().await {
                        break End::Failed;
                    }
                    self.answer_last_requests().await;
                    break End::Expired;
                }
                // An error means the Poste is gone.
                changed = stopping.changed() => {
                    if changed.is_err() || *stopping.borrow_and_update() {
                        break End::Stopping;
                    }
                }
                _ = ping.tick() => {
                    // Two pings unanswered while no data flowed: the client
                    // or its network is gone. A slow reader is never
                    // dropped here.
                    if self.conn.silence() >= 2 * self.ping_every && self.conn.since_sent() >= self.ping_every {
                        break End::Closed;
                    }
                    if !self.conn.ping().await {
                        break End::Failed;
                    }
                }
            }
        };
        let reason = match end {
            End::Expired => Some((ErrorCode::Expired, 0)),
            End::Failed => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                Some((ErrorCode::Unavailable, 1_000))
            }
            End::Stopping => {
                let spread = qxp_core::kdf::random_below(STOP_SPREAD_MS).unwrap_or(STOP_SPREAD_MS / 2);
                Some((ErrorCode::Unavailable, u32::try_from(spread).unwrap_or(u32::MAX)))
            }
            End::Maintenance(secs) => Some((ErrorCode::Unavailable, secs.saturating_mul(1_000))),
            End::Closed | End::Refused => None,
        };
        if let Some((code, retry_after_ms)) = reason {
            let goaway = Goaway {
                reason: code as u16,
                retry_after_ms,
            };
            if let Some(msg) = reply(op::GOAWAY, 0, &goaway.encode()) {
                let _ = self.conn.send(msg).await;
            }
        }
        self.conn.close().await;
        late
    }

    /// Sends a routed item if still wanted, then, once the queue is empty
    /// after a drop, the rest from the database. `Some(lagged)` while the
    /// connection holds, `lagged` when it had fallen behind. Without
    /// `flush` the frame is only queued.
    async fn on_routed(&mut self, queued: Queued, flush: bool) -> PlaneResult<Option<bool>> {
        match queued {
            Queued::Item(routed) if routed.seq >= self.next_queued => {
                self.next_queued = routed.seq + 1;
                if self.wanted(routed.seq, &routed.label) {
                    if !self.write(routed.msg.bytes(), flush).await {
                        return Ok(None);
                    }
                    self.note_pushed(routed.seq);
                }
            }
            Queued::Item(_) => {}
            Queued::Signal(msg) => {
                if !self.write(msg.bytes(), flush).await {
                    return Ok(None);
                }
                self.signals_sent.fetch_add(1, Ordering::Relaxed);
            }
        }
        if self.watch.take_lagging() {
            return Ok(self.continue_from_database().await?.then_some(true));
        }
        Ok(Some(false))
    }

    async fn write(&mut self, frame: Bytes, flush: bool) -> bool {
        if flush {
            self.conn.send(frame).await
        } else {
            self.conn.queue(frame).await
        }
    }

    /// Queues every routed item already waiting; the caller flushes.
    async fn drain_queue(&mut self) -> PlaneResult<Option<bool>> {
        let mut lagged = false;
        while let Some(routed) = self.watch.try_recv() {
            match self.on_routed(routed, false).await? {
                Some(l) => lagged |= l,
                None => return Ok(None),
            }
        }
        if self.watch.take_lagging() {
            return Ok(self.continue_from_database().await?.then_some(true));
        }
        Ok(Some(lagged))
    }

    /// Waits, a bounded time, for a checkpoint covering the items sent
    /// here and sends it with their paths: the connection after this one
    /// does not carry them.
    async fn cover_before_close(&mut self) -> bool {
        let wait = Duration::from_millis(2 * self.hub.settings().checkpoint_interval_ms + 1_000);
        let deadline = tokio::time::Instant::now() + wait;
        while !self.pushed.is_empty() {
            match tokio::time::timeout_at(deadline, self.live.recv()).await {
                Ok(Ok(FeedMsg::Checkpoint(cp))) if cp.to_all || self.pushed.iter().any(|s| *s < cp.end()) => {
                    if !matches!(self.send_covering(&cp, false).await, Ok(true)) {
                        return false;
                    }
                }
                Ok(Ok(FeedMsg::Checkpoint(_) | FeedMsg::Cosignatures(_))) => {}
                Ok(Err(RecvError::Lagged(_))) => {
                    if !self.send_latest_checkpoint().await {
                        return false;
                    }
                }
                Ok(Err(RecvError::Closed)) | Err(_) => break,
            }
        }
        true
    }

    /// Answers what the client asks about the checkpoints just sent (their
    /// consistency proofs) before the goodbye: their paths name items of
    /// this connection only, so no later connection can prove them. Stops
    /// after [`LAST_REQUEST_WAIT_MS`] of silence, or [`LAST_REQUESTS_MS`]
    /// in all.
    async fn answer_last_requests(&mut self) {
        let deadline = Instant::now() + Duration::from_millis(LAST_REQUESTS_MS);
        while Instant::now() < deadline {
            match self.conn.recv(LAST_REQUEST_WAIT_MS).await {
                Recv::Frame(frame) => {
                    if !matches!(self.on_client(&frame).await, Ok(Asked::Continue)) {
                        return;
                    }
                }
                Recv::Timeout | Recv::Closed | Recv::Bad => return,
            }
        }
    }

    async fn send_latest_checkpoint(&mut self) -> bool {
        let snap = self.hub.snapshot().await;
        matches!(self.send_covering(&published(&snap), true).await, Ok(true))
    }

    fn note_pushed(&mut self, seq: u64) {
        if self.pushed.len() < PUSHED_MAX {
            self.pushed.push(seq);
        }
    }

    /// Sends `cp` (with `skip_repeat`, not when it is the last one sent
    /// here), then the paths at its size of the items sent here that it
    /// covers. Items of an earlier epoch get that epoch's final checkpoint
    /// and their paths against it first.
    async fn send_covering(&mut self, cp: &Published, skip_repeat: bool) -> PlaneResult<bool> {
        let end = cp.end();
        let mut older: Vec<u64> = self.pushed.extract_if(.., |s| *s < end).collect();
        older.sort_unstable();
        older.dedup();
        let current = older.split_off(older.partition_point(|s| *s < cp.first_seq));
        while let Some(&seq) = older.first() {
            let Some((epoch, first_seq)) = self.hub.epoch_of(seq).await? else {
                // Purged with its epoch: nothing proves it any more.
                older.remove(0);
                continue;
            };
            let next = self.hub.epoch_start(epoch + 1).await?.unwrap_or(cp.first_seq);
            let group: Vec<u64> = older.drain(..older.partition_point(|s| *s < next).max(1)).collect();
            let Some(size) = self.hub.final_size(epoch).await? else {
                continue;
            };
            if !self.send_final(epoch).await? {
                return Ok(false);
            }
            let paths = Self::paths_of(self.hub, &group, epoch, first_seq, size, None).await;
            if !self.send_paths(epoch, size, &paths).await {
                return Ok(false);
            }
        }
        if !self.send_checkpoint(&cp.msg, skip_repeat).await {
            return Ok(false);
        }
        let paths = Self::paths_of(self.hub, &current, cp.epoch, cp.first_seq, cp.tree_size, Some(&cp.paths)).await;
        Ok(self.send_paths(cp.epoch, cp.tree_size, &paths).await)
    }

    /// Inclusion paths of `seqs` in the tree of `epoch` at `size`: computed
    /// with the checkpoint, else asked from the hub. One the hub cannot
    /// give (a past tree not rebuilt in time) is left out; the client
    /// fetches its item again.
    async fn paths_of(
        hub: &FeedHub,
        seqs: &[u64],
        epoch: u64,
        first_seq: u64,
        size: u64,
        computed: Option<&HashMap<u64, Vec<[u8; HASH_LEN]>>>,
    ) -> Vec<(u64, Vec<[u8; HASH_LEN]>)> {
        let mut out = Vec::with_capacity(seqs.len());
        for &seq in seqs {
            if let Some(path) = computed.and_then(|c| c.get(&seq)) {
                out.push((seq, path.clone()));
            } else if let Ok(path) = hub.proof(PROOF_INCLUSION, epoch, seq - first_seq, size).await {
                out.push((seq, path));
            }
        }
        out
    }

    /// `PROOF` batches (request id 0), as many paths in each as fit.
    async fn send_paths(&mut self, epoch: u64, size: u64, paths: &[(u64, Vec<[u8; HASH_LEN]>)]) -> bool {
        let mut out = [0u8; PROOF_BATCH_MAX_LEN];
        let mut rest = paths;
        while !rest.is_empty() {
            let mut len = PROOF_BATCH_HEAD_LEN;
            let mut n = 0;
            while let Some((_, hashes)) = rest.get(n) {
                let next = len + 9 + hashes.len() * HASH_LEN;
                if next > PROOF_BATCH_MAX_LEN || n == usize::from(u8::MAX) {
                    break;
                }
                len = next;
                n += 1;
            }
            // A path holds at most 64 hashes (2 057 bytes): one always fits.
            let (batch, tail) = rest.split_at(n.max(1));
            rest = tail;
            let refs: Vec<(u64, &[[u8; HASH_LEN]])> = batch.iter().map(|(seq, h)| (*seq, h.as_slice())).collect();
            let Ok(n) = ProofBatch::encode(epoch, size, &refs, &mut out) else {
                return false;
            };
            let Some(msg) = reply(op::PROOF, 0, &out[..n]) else {
                return false;
            };
            if !self.conn.send(msg).await {
                return false;
            }
        }
        true
    }

    /// Whether a live item goes to this connection: one of its entries
    /// matches, and none whose catch-up already sent it.
    fn wanted(&self, seq: u64, label: &Label) -> bool {
        let mut any = false;
        for entry in self.watch.matching(label) {
            if self.floor.get(&entry).is_some_and(|floor| seq < *floor) {
                return false;
            }
            any = true;
        }
        any
    }

    /// Behind the live queue (routing to it resumed): the watched items
    /// since the last routed item handled, from the database.
    async fn continue_from_database(&mut self) -> PlaneResult<bool> {
        let snap = self.hub.snapshot().await;
        let from = self.next_queued;
        let entries: Vec<(WatchEntry, u64)> = self.watch.iter().map(|e| (*e, from)).collect();
        let sent = self.send_stored(&entries, snap.next_seq, &snap, true).await?;
        self.next_queued = snap.next_seq;
        Ok(sent)
    }

    /// Sends the stored items of `entries` (each from its own sequence
    /// number) below `to`, page by page, then the checkpoints needed to
    /// prove them. With `live_rules`, only the items [`Self::wanted`] would
    /// send live (catching up a queue that overflowed).
    async fn send_stored(&mut self, entries: &[(WatchEntry, u64)], to: u64, snap: &Snapshot, live_rules: bool) -> PlaneResult<bool> {
        let covering = published(snap);
        let wanted: Vec<(WatchEntry, u64)> = entries.iter().copied().filter(|(_, from)| *from < to).collect();
        for chunk in wanted.chunks(WATCH_MAX_ENTRIES) {
            let mut after = chunk.iter().map(|(_, from)| *from).min().unwrap_or(to);
            loop {
                let page = self.hub.items_of_entries(chunk, after, to, CATCH_UP_PAGE).await?;
                let full = page.len() == CATCH_UP_PAGE;
                let mut any = false;
                for (seq, label, msg) in page {
                    after = seq + 1;
                    if live_rules && !self.wanted(seq, &label) {
                        continue;
                    }
                    // One write per WRITE_BUFFER instead of one per item.
                    if !self.conn.queue(msg).await {
                        return Ok(false);
                    }
                    any = true;
                    self.note_pushed(seq);
                }
                // Each page is proven before the next is read, so the
                // client never holds more than a page unproven. The
                // current checkpoint covers what it can; the next live one
                // covers the rest.
                if any && !self.send_covering(&covering, true).await? {
                    return Ok(false);
                }
                // The checkpoint above is skipped when the client already
                // holds it, and the page may hold nothing it covers.
                if any && !self.conn.flush().await {
                    return Ok(false);
                }
                if !full {
                    break;
                }
            }
        }
        Ok(true)
    }

    fn earn(&mut self) {
        self.credit = self.credit.saturating_add(REQUESTS_PER_CHECKPOINT_SENT).min(REQUEST_CREDIT_MAX);
    }

    fn rate_ok(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.window.0) >= Duration::from_secs(1) {
            self.window = (now, 0);
        }
        self.window.1 = self.window.1.saturating_add(1);
        if self.window.1 <= REQUESTS_PER_SECOND {
            return true;
        }
        if self.credit == 0 {
            return false;
        }
        self.credit -= 1;
        true
    }

    async fn on_client(&mut self, frame: &[u8]) -> PlaneResult<Asked> {
        let Ok(parsed) = decode_message(frame, Direction::ClientToServer) else {
            return Ok(Asked::Close);
        };
        let records: Vec<(u8, u64, Vec<u8>)> = parsed.records().map(|r| (r.op, r.rid, r.body.to_vec())).collect();
        // A message without records is charged like a request: a flood of
        // padding would otherwise cost the server for free.
        if records.is_empty() && !self.rate_ok() {
            return Ok(Asked::Close);
        }
        for (code, rid, body) in records {
            if !self.rate_ok() {
                let _ = self.conn.send(error_message(rid, ErrorCode::Quota, 1_000)).await;
                return Ok(Asked::Close);
            }
            let ok = match code {
                op::WATCH_SET | op::WATCH_ADD | op::WATCH_DEL => {
                    let Ok(watch) = Watch::decode(&body) else {
                        return Ok(Asked::Close);
                    };
                    let entries: Vec<WatchEntry> = watch.iter().collect();
                    if entries.iter().any(|e| !entry_length_served(e.bits())) {
                        let _ = self.conn.send(error_message(rid, ErrorCode::Invalid, 0)).await;
                        return Ok(Asked::Close);
                    }
                    if code != op::WATCH_DEL && !entries.iter().all(|e| self.slot_served(e)) {
                        self.refusals.fetch_add(1, Ordering::Relaxed);
                        let _ = self.conn.send(error_message(rid, ErrorCode::WrongSlot, 0)).await;
                        return Ok(Asked::Close);
                    }
                    match self.on_watch(code, rid, &entries).await? {
                        Watched::Done => true,
                        Watched::Over => return Ok(Asked::Close),
                        Watched::Lost => false,
                    }
                }
                op::PROOF_REQ => self.on_proof(rid, &body).await,
                // Only a catch-up connection shows that its client missed
                // slots; on a live one the request would tell it too.
                op::FEED_COSIGNATURES_GET if self.catch_up => self.on_final_cosignatures(rid, &body).await?,
                op::CHECKPOINT_GET => {
                    // Final checkpoints come on the request channel only.
                    if CheckpointGet::decode(&body).map(|g| g.epoch) != Ok(LATEST_EPOCH) {
                        return Ok(Asked::Close);
                    }
                    let snap = self.hub.snapshot().await;
                    match reply(op::CHECKPOINT, rid, &snap.checkpoint.encode()?) {
                        Some(msg) => self.conn.send(msg).await,
                        None => false,
                    }
                }
                op::PING => {
                    let mut builder = MessageBuilder::new(Direction::ServerToClient);
                    if builder.push(op::PONG, Flags::NONE, rid, &body).is_err() {
                        return Ok(Asked::Close);
                    }
                    match builder.finish() {
                        Ok(msg) => self.conn.send(msg).await,
                        Err(_) => false,
                    }
                }
                op::PONG => true,
                _ => return Ok(Asked::Close),
            };
            if !ok {
                return Ok(Asked::Close);
            }
        }
        Ok(Asked::Continue)
    }

    /// Removes `entries`. Those of the slot before may still be matched by
    /// a deposit admitted before its window closed and committing now:
    /// such items are routed and queued here first, so that what the
    /// client reads before the answer to its next request is complete.
    async fn unwatch_all(&mut self, entries: &[WatchEntry]) -> PlaneResult<bool> {
        if entries.iter().any(|e| self.slot_of(e) < self.slot) {
            self.hub.deposits_routed().await;
            if self.drain_queue().await?.is_none() {
                return Ok(false);
            }
        }
        for entry in entries {
            self.unwatch(entry);
        }
        Ok(true)
    }

    fn unwatch(&mut self, entry: &WatchEntry) {
        self.watch.remove(entry);
        self.floor.remove(entry);
        self.held.give_back(1);
    }

    /// Full slot index of an entry (every served entry length covers the
    /// slot field).
    fn slot_of(&self, entry: &WatchEntry) -> u64 {
        let field = u16::try_from(entry.prefix() >> 48).unwrap_or(u16::MAX);
        full_slot(field, self.slot)
    }

    /// Whether `entry` names a slot this connection serves: a live one its
    /// slot, and the slot before until one window after that slot's own
    /// connections closed (clock offset and transit); a catch-up one the
    /// slots before its own.
    fn slot_served(&self, entry: &WatchEntry) -> bool {
        let field = u16::try_from(entry.prefix() >> 48).unwrap_or(u16::MAX);
        let latest = if self.catch_up { self.slot.saturating_sub(1) } else { self.slot };
        let slot = full_slot(field, latest);
        if self.catch_up {
            return slot >= self.slot.saturating_sub(CATCH_UP_SLOTS);
        }
        let previous_open = now_ms() < self.slots.live_close_ms(self.slot.saturating_sub(1)).saturating_add(self.slots.rotation_window_ms());
        slot == self.slot || (slot.saturating_add(1) == self.slot && previous_open)
    }

    /// Whether the items of `slot` may have been purged (retention deletes
    /// whole days of items).
    fn purged(&self, slot: u64) -> bool {
        let day = qxp_core::client::day_of(self.slots.slot_start_ms(slot));
        let today = qxp_core::client::day_of(now_ms());
        day < today.saturating_sub(self.retention_days)
    }

    /// Changes the watched set; catches up the entries added.
    async fn on_watch(&mut self, code: u8, rid: u64, entries: &[WatchEntry]) -> PlaneResult<Watched> {
        if self.catch_up {
            return self.on_catch_up(code, rid, entries).await;
        }
        if code == op::WATCH_DEL {
            let removed: Vec<WatchEntry> = entries.iter().copied().filter(|e| self.watch.contains(e)).collect();
            return Ok(if self.unwatch_all(&removed).await? { Watched::Done } else { Watched::Lost });
        }
        // `entries` are distinct (`Watch::decode`).
        let added: Vec<WatchEntry> = entries.iter().copied().filter(|e| !self.watch.contains(e)).collect();
        let removed: Vec<WatchEntry> = if code == op::WATCH_SET {
            let keep: HashSet<&WatchEntry> = entries.iter().collect();
            self.watch.iter().copied().filter(|e| !keep.contains(e)).collect()
        } else {
            Vec::new()
        };
        if self.watch.len() - removed.len() + added.len() > self.max_watch {
            let _ = self.conn.send(error_message(rid, ErrorCode::Quota, 0)).await;
            return Ok(Watched::Over);
        }
        if !self.held.take(added.len()) {
            // The server is full, not this connection's fault: the set is
            // unchanged and the connection goes on.
            let sent = self.conn.send(error_message(rid, ErrorCode::Quota, 1_000)).await;
            return Ok(if sent { Watched::Done } else { Watched::Lost });
        }
        if !self.unwatch_all(&removed).await? {
            return Ok(Watched::Lost);
        }
        if added.is_empty() {
            return Ok(Watched::Done);
        }
        // Routed before the snapshot: items deposited until it come from
        // the database, later ones from the queue; those in both are
        // skipped by the floor.
        self.watch.add(&added);
        let snap = self.hub.snapshot().await;
        let to = snap.next_seq.max(self.next_queued);
        let catch_up: Vec<(WatchEntry, u64)> = added.iter().map(|e| (*e, 0)).collect();
        self.floor.retain(|_, floor| *floor > self.next_queued);
        let sent = self.send_stored(&catch_up, to, &snap, false).await?;
        if to > self.next_queued {
            for entry in &added {
                self.floor.insert(*entry, to);
            }
        }
        Ok(if sent { Watched::Done } else { Watched::Lost })
    }

    /// A `WATCH_*` of a catch-up connection: the stored items of the
    /// entries, proven, then the current checkpoint with the request id and
    /// `END`. The entries count in the global budget only meanwhile.
    async fn on_catch_up(&mut self, code: u8, rid: u64, entries: &[WatchEntry]) -> PlaneResult<Watched> {
        if code == op::WATCH_DEL {
            return Ok(Watched::Done);
        }
        if entries.iter().any(|e| self.purged(self.slot_of(e))) {
            let sent = self.conn.send(error_message(rid, ErrorCode::NotFound, 0)).await;
            return Ok(if sent { Watched::Done } else { Watched::Lost });
        }
        if !self.held.take(entries.len()) {
            let sent = self.conn.send(error_message(rid, ErrorCode::Quota, 1_000)).await;
            return Ok(if sent { Watched::Done } else { Watched::Lost });
        }
        let snap = self.hub.snapshot().await;
        let catch_up: Vec<(WatchEntry, u64)> = entries.iter().map(|e| (*e, 0)).collect();
        let sent = self.send_stored(&catch_up, snap.next_seq, &snap, false).await;
        self.held.give_back(entries.len());
        // Items deposited after the snapshot's checkpoint (the end of the
        // window of the slot before) wait for the next one and its paths.
        if !sent? || !self.cover_before_close().await {
            return Ok(Watched::Lost);
        }
        let snap = self.hub.snapshot().await;
        let mut builder = MessageBuilder::new(Direction::ServerToClient);
        let last = builder
            .push(op::CHECKPOINT, Flags::end(), rid, &snap.checkpoint.encode()?)
            .and_then(|()| builder.finish())
            .map_err(|_| PlaneError::State("checkpoint message"))?;
        let sent = self.conn.send(last).await;
        if sent {
            self.checkpoint_sent = Some(snap.checkpoint_msg.clone());
            self.earn();
        }
        Ok(if sent { Watched::Done } else { Watched::Lost })
    }

    async fn on_proof(&mut self, rid: u64, body: &[u8]) -> bool {
        let Ok(req) = ProofReq::decode(body) else {
            return false;
        };
        if req.kind != PROOF_CONSISTENCY {
            // Inclusion paths are pushed; asking one per item would tell
            // which items are ours.
            let _ = self.conn.send(error_message(rid, ErrorCode::Invalid, 0)).await;
            return false;
        }
        if req.feed_id != self.hub.settings().feed_id {
            return self.conn.send(error_message(rid, ErrorCode::NotFound, 0)).await;
        }
        let hashes = match self.hub.proof(req.kind, req.epoch, req.size_a, req.size_b).await {
            Ok(h) => h,
            Err(ErrorCode::Unavailable) => return self.conn.send(error_message(rid, ErrorCode::Unavailable, 1_000)).await,
            Err(code) => return self.conn.send(error_message(rid, code, 0)).await,
        };
        let mut out = [0u8; PROOF_MAX_LEN];
        let Ok(n) = Proof::encode(req.kind, &hashes, &mut out) else {
            return self.conn.send(error_message(rid, ErrorCode::Unavailable, 0)).await;
        };
        match reply(op::PROOF, rid, &out[..n]) {
            Some(msg) => self.conn.send(msg).await,
            None => false,
        }
    }
}

#[cfg(all(test, qxp_loom))]
mod loom_tests {
    use super::*;

    #[test]
    fn watch_budget_never_passes_its_max_and_drains() {
        loom::model(|| {
            let budget = loom::sync::Arc::new(WatchBudget::new(3));
            let other = {
                let budget = budget.clone();
                loom::thread::spawn(move || {
                    let mut held = Held { budget: &budget, count: 0 };
                    let took = held.take(2);
                    held.give_back(1);
                    took
                })
            };
            let mut held = Held { budget: &budget, count: 0 };
            let took = held.take(2);
            // Two holders of 2 never at once.
            assert!(budget.used() <= 3);
            drop(held);
            let took = [took, other.join().unwrap()];
            // The first taker always finds the budget empty.
            assert!(took.contains(&true));
            assert_eq!(budget.used(), 0);
        });
    }
}

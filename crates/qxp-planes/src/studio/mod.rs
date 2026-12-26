//! The Studio: call signalling, `/v2/studio`.
//!
//! A member connects through Noise hybridNK (the Poste's static key, under
//! the plane name `studio` in the prologue), joins a call reference with a
//! call token and is given a random session id and peer number. The
//! Studio then relays sealed signals and media states between the members
//! of that reference. It holds the members of running calls in memory
//! only: no table, no log line, nothing about a call outlives its last
//! member. It never sees who a member is, which conversation a call
//! belongs to, or what the boxes say.
//!
//! Every map, queue and rate is bounded; a member must pay a new token
//! every [`TOKEN_PERIOD_MS`] and is dropped when silent for [`IDLE_MS`] or
//! when it does not read what it is sent.
//!
//! With a media relay ([`StudioMedia`]), a member opens a media session by
//! a `CALL_SIGNAL` to [`RELAY_PEER`]: Pons admits it against its bandwidth
//! budget, the Studio hands out time-limited TURN credentials, answers the
//! member's one SDP offer and tells it which stream arrives on which of its
//! receive slots. Media then flows over UDP between the member and Pons.
//! A member that opens with the native transport (the app through Tor) is
//! given a token instead and carries whole frames on one TLS stream
//! (ALPN `qxp-media/1`) that the front ends and passes to Pons.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use qxp_core::kdf::ct_eq;
use qxp_core::tokens::Context;
use qxp_pons::turn::{TurnCredentials, TurnSecret};
use qxp_pons::udp::PonsHandle;
use qxp_pons::{CallKey, Layer, LayerChoice, MediaMask, MemberId, PeerNo, PonsError, RosterLine, StreamId, TrackKind};
use qxp_wire::body::{
    CallJoin, CallJoined, CallLeave, CallRefused, CallRole, CallRoster, CallSignal, ErrorCode, LayerSelect, MediaState,
    RefusalReason, MediaTransport, RelayBox, RelayKind, RosterChange, RosterEntry, StreamKind, StreamLine, StreamLines, TurnGrant, CALL_REF_LEN,
    CALL_ROSTER_LEN, CALL_SESSION_LEN, CALL_SIGNAL_LEN, CALL_TOKEN_LEN, LAYER_OFF, MEDIA_AUDIO, MEDIA_SCREEN, MEDIA_VIDEO,
    NATIVE_TOKEN_LEN, RELAY_PEER, ROSTER_MAX, SIGNAL_BOX_LEN, STREAMS_MAX,
};
use qxp_wire::{op, Plane};
use tokio::sync::mpsc;

use crate::limits::Bucket;
use crate::poste::Poste;
use crate::ws::{accept_noise, check_upgrade, error_message, reply, Conn, NextRequest, NoiseConn, Request};

/// Largest frame a member sends: a `CALL_SIGNAL` message and its AEAD tag.
pub const STUDIO_MAX_FRAME: usize = 16_384 + 16;
/// Calls running at once.
pub const MAX_CALLS: usize = 4_096;
/// Members of all calls together.
pub const MAX_MEMBERS: usize = 16_384;
/// Members of one call (voice rooms of a 1 000-member group).
pub const MAX_PEERS: u16 = 1_000;
/// Time to send `CALL_JOIN` after the handshake.
pub const JOIN_TIMEOUT_MS: u64 = 10_000;
/// A call token pays this long of membership.
pub const TOKEN_PERIOD_MS: u32 = 300_000;
/// Delay past the period before a member without a new token is dropped.
pub const TOKEN_GRACE_MS: u64 = 30_000;
/// Silence after which a member is dropped (clients ping every 30 s).
pub const IDLE_MS: u64 = 90_000;
/// Messages waiting for one member; a member that lets it fill is dropped
/// rather than slowing the others.
pub const OUTBOX: usize = 64;
/// Records per second one member may send, and its burst.
pub const RECORDS_PER_SECOND: u32 = 20;
pub const RECORDS_BURST: u32 = 40;
/// Bytes a member may have relayed, in KiB: a signal costs 16 KiB per
/// recipient, so a broadcast in a full call costs about 16 000 KiB; the
/// burst allows one, the rate one every half minute.
pub const MEMBER_KIB_PER_SECOND: u32 = 512;
pub const MEMBER_KIB_BURST: u32 = 16_384;
/// Bytes all members together may have relayed, in KiB (32 Mbit/s, a
/// third of the target server's link).
pub const STUDIO_KIB_PER_SECOND: u32 = 4_096;
pub const STUDIO_KIB_BURST: u32 = 32_768;
/// Refused records after which the member is dropped.
pub const MAX_REFUSALS: u32 = 64;
/// How often a member with a media session is told about stream changes.
pub const STREAMS_PUSH_MS: u64 = 200;
/// When a refused layer upgrade may be asked again.
pub const LAYER_RETRY_MS: u32 = 10_000;

/// Timing of memberships (the constants above; tests shorten them).
#[derive(Debug, Clone, Copy)]
pub struct StudioTimes {
    pub token_period_ms: u32,
    pub token_grace_ms: u64,
}

impl Default for StudioTimes {
    fn default() -> Self {
        Self { token_period_ms: TOKEN_PERIOD_MS, token_grace_ms: TOKEN_GRACE_MS }
    }
}

impl StudioTimes {
    fn paid_until(self) -> Instant {
        Instant::now() + Duration::from_millis(u64::from(self.token_period_ms) + self.token_grace_ms)
    }
}

/// Counts of what the Studio did and refused: totals, nothing about who
/// or which call.
#[derive(Default)]
pub struct StudioCounters {
    pub joins: AtomicU64,
    pub refused_token: AtomicU64,
    pub refused_capacity: AtomicU64,
    pub refused_full: AtomicU64,
    pub expired: AtomicU64,
    pub rate_limited: AtomicU64,
    pub invalid: AtomicU64,
    /// Members dropped because they did not read their queue.
    pub slow_dropped: AtomicU64,
    /// Members dropped for too many refused records.
    pub abusive_dropped: AtomicU64,
    pub relayed: AtomicU64,
    /// Media sessions Pons admitted.
    pub media_sessions: AtomicU64,
    /// Requests to the relay refused (bad box, offer, layers).
    pub media_refused: AtomicU64,
    /// Call references a member closed (`CALL_CLOSE`).
    pub closed: AtomicU64,
}

impl StudioCounters {
    fn add(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

struct Member {
    outbox: mpsc::Sender<Arc<[u8]>>,
}

#[derive(Default)]
struct Registry {
    calls: HashMap<[u8; CALL_REF_LEN], HashMap<u32, Member>>,
    members: usize,
}

/// The media relay behind the Studio and the TURN server in front of it.
pub struct StudioMedia {
    pub pons: PonsHandle,
    /// Shared with the TURN server (`static-auth-secret`).
    pub turn_secret: TurnSecret,
    /// TURN URLs handed to members, separated by spaces.
    pub turn_urls: String,
}

/// The Studio plane.
pub struct Studio {
    poste: Arc<Poste>,
    allowed_origins: Vec<String>,
    registry: Mutex<Registry>,
    /// Relayed bytes of every member (KiB).
    egress: Bucket,
    times: StudioTimes,
    media: Option<StudioMedia>,
    pub counters: StudioCounters,
}

/// One joined member, as the connection task sees it.
struct Membership {
    call_ref: [u8; CALL_REF_LEN],
    peer: u32,
    session: [u8; CALL_SESSION_LEN],
    /// What the member said it sends (`CALL_JOIN`), for admission.
    sends: MediaMask,
}

/// What changes during a membership.
struct Live {
    paid_until: Instant,
    /// The member's media session in Pons.
    pons: Option<MemberId>,
}

impl Studio {
    /// The Studio relies on the Poste for its Noise key and the spent-token
    /// registry (one registry for every token).
    #[must_use]
    pub fn new(poste: Arc<Poste>, allowed_origins: Vec<String>, times: StudioTimes, media: Option<StudioMedia>) -> Arc<Self> {
        Arc::new(Self {
            poste,
            allowed_origins,
            registry: Mutex::new(Registry::default()),
            egress: Bucket::new(STUDIO_KIB_PER_SECOND, STUDIO_KIB_BURST),
            times,
            media,
            counters: StudioCounters::default(),
        })
    }

    /// Calls running now (a count).
    #[must_use]
    pub fn active_calls(&self) -> usize {
        self.registry.lock().map_or(0, |r| r.calls.len())
    }

    /// Members of all calls now (a count).
    #[must_use]
    pub fn active_members(&self) -> usize {
        self.registry.lock().map_or(0, |r| r.members)
    }

    fn enter(&self, call_ref: [u8; CALL_REF_LEN], sends: MediaMask, outbox: mpsc::Sender<Arc<[u8]>>) -> Result<(Membership, Vec<u32>), RefusalReason> {
        let mut registry = self.registry.lock().map_err(|_| RefusalReason::CapacityFull)?;
        let registry = &mut *registry;
        if registry.members >= MAX_MEMBERS || (!registry.calls.contains_key(&call_ref) && registry.calls.len() >= MAX_CALLS) {
            return Err(RefusalReason::CapacityFull);
        }
        let call = registry.calls.entry(call_ref).or_default();
        if call.len() >= usize::from(MAX_PEERS) {
            return Err(RefusalReason::SessionFull);
        }
        let session = qxp_core::kdf::random::<CALL_SESSION_LEN>().map_err(|_| RefusalReason::CapacityFull)?;
        let peer = loop {
            let p = u32::from_be_bytes(qxp_core::kdf::random::<4>().map_err(|_| RefusalReason::CapacityFull)?);
            if p != 0 && p != RELAY_PEER && !call.contains_key(&p) {
                break p;
            }
        };
        let joined = roster_message(&[RosterEntry { peer, change: RosterChange::Joined }]);
        let dropped = self.fan_out(call, &joined, 0);
        let others: Vec<u32> = call.keys().copied().collect();
        call.insert(peer, Member { outbox });
        registry.members = registry.members + 1 - dropped;
        Ok((Membership { call_ref, peer, session, sends }, others))
    }

    /// Removes a member and tells the others (nothing to do when it was
    /// already evicted for a full queue: that was announced then).
    fn leave(&self, m: &Membership) {
        let Ok(mut registry) = self.registry.lock() else {
            return;
        };
        let registry = &mut *registry;
        let Some(call) = registry.calls.get_mut(&m.call_ref) else {
            return;
        };
        if call.remove(&m.peer).is_some() {
            registry.members -= 1 + self.announce_left(call, vec![m.peer]);
        }
        if call.is_empty() {
            registry.calls.remove(&m.call_ref);
        }
    }

    /// Drops every member of `m`'s call reference (`CALL_CLOSE`): each one
    /// is told `Closed`, and its task ends once it read its queue, closing
    /// its media session in Pons. Any member may do it: a host closes the
    /// old reference when it removes a member, so the removed
    /// member keeps no membership and no media session the call still
    /// uses. The Studio learns nothing more than that the reference ended.
    fn close(&self, m: &Membership) {
        let Ok(mut registry) = self.registry.lock() else {
            return;
        };
        let registry = &mut *registry;
        let Some(call) = registry.calls.remove(&m.call_ref) else {
            return;
        };
        let msg: Arc<[u8]> = refused(0, RefusalReason::Closed).into();
        for (peer, member) in &call {
            if *peer != m.peer {
                // A full queue is dropped all the same.
                let _ = member.outbox.try_send(msg.clone());
            }
        }
        registry.members -= call.len();
        StudioCounters::add(&self.counters.closed);
    }

    /// Queues `msg` for each member of `call` but `except`. A member whose
    /// queue is full loses its place at once (its task ends when it sees
    /// its queue closed) and the others are told. Returns how many lost it.
    fn fan_out(&self, call: &mut HashMap<u32, Member>, msg: &Arc<[u8]>, except: u32) -> usize {
        let slow: Vec<u32> = call
            .iter()
            .filter(|(p, member)| **p != except && member.outbox.try_send(msg.clone()).is_err())
            .map(|(p, _)| *p)
            .collect();
        self.evict(call, slow)
    }

    fn evict(&self, call: &mut HashMap<u32, Member>, slow: Vec<u32>) -> usize {
        for p in &slow {
            call.remove(p);
            StudioCounters::add(&self.counters.slow_dropped);
        }
        slow.len() + self.announce_left(call, slow)
    }

    /// Tells the members that `gone` left; returns how many more were
    /// evicted on the way.
    fn announce_left(&self, call: &mut HashMap<u32, Member>, gone: Vec<u32>) -> usize {
        let mut evicted = 0;
        for chunk in gone.chunks(ROSTER_MAX) {
            let entries: Vec<RosterEntry> = chunk.iter().map(|p| RosterEntry { peer: *p, change: RosterChange::Left }).collect();
            evicted += self.fan_out(call, &roster_message(&entries), 0);
        }
        evicted
    }

    /// Relays a sealed body from `m` to `to` (0: every other member),
    /// paid from the member's and the Studio's byte budgets.
    fn relay(&self, m: &Membership, budget: &Bucket, code: u8, to: u32, body: &[u8]) -> Relay {
        let Ok(mut registry) = self.registry.lock() else {
            return Relay::NotFound;
        };
        let registry = &mut *registry;
        let Some(call) = registry.calls.get_mut(&m.call_ref) else {
            return Relay::NotFound;
        };
        let Some(msg) = reply(code, 0, body) else {
            return Relay::NotFound;
        };
        let recipients = if to == 0 { call.len().saturating_sub(1) } else { usize::from(call.contains_key(&to) && to != m.peer) };
        if recipients == 0 && to != 0 {
            return Relay::NotFound;
        }
        let kib = u32::try_from(recipients * msg.len().div_ceil(1_024)).unwrap_or(u32::MAX);
        if let Err(wait) = budget.take_n(kib).and_then(|()| self.egress.take_n(kib)) {
            return Relay::Quota(wait);
        }
        let msg: Arc<[u8]> = msg.into();
        if to == 0 {
            registry.members -= self.fan_out(call, &msg, m.peer);
        } else if call.get(&to).is_some_and(|member| member.outbox.try_send(msg).is_err()) {
            registry.members -= self.evict(call, vec![to]);
        }
        StudioCounters::add(&self.counters.relayed);
        Relay::Done
    }
}

enum Relay {
    Done,
    NotFound,
    /// Over a byte budget; retry after this many ms.
    Quota(u32),
}

fn deadline_in(ms: u64) -> tokio::time::Instant {
    tokio::time::Instant::now() + std::time::Duration::from_millis(ms)
}

fn roster_message(entries: &[RosterEntry]) -> Arc<[u8]> {
    let mut body = [0u8; CALL_ROSTER_LEN];
    // Callers pass at most ROSTER_MAX entries with non-zero peers.
    if CallRoster::encode(entries, &mut body).is_err() {
        return Arc::from(&[][..]);
    }
    reply(op::CALL_ROSTER, 0, &body).unwrap_or_default().into()
}

fn refused(rid: u64, reason: RefusalReason) -> Vec<u8> {
    let body = CallRefused { reason, retry_after_ms: 0 }.encode();
    reply(op::CALL_REFUSED, rid, &body).unwrap_or_default()
}

/// Routes of the Studio.
pub fn router(studio: Arc<Studio>) -> Router {
    Router::new().route("/v2/studio", get(upgrade)).with_state(studio)
}

async fn upgrade(State(studio): State<Arc<Studio>>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    if let Err(status) = check_upgrade(&headers, &studio.allowed_origins) {
        return status.into_response();
    }
    if let Some(refusal) = studio.poste.maintenance.refusal() {
        return refusal;
    }
    ws.protocols([qxp_wire::SUBPROTOCOL])
        .write_buffer_size(crate::ws::WRITE_BUFFER)
        .max_write_buffer_size(crate::ws::MAX_WRITE_BUFFER)
        .max_message_size(STUDIO_MAX_FRAME)
        .max_frame_size(STUDIO_MAX_FRAME)
        .on_upgrade(move |socket| serve(studio, Conn::new(socket)))
}

async fn serve(studio: Arc<Studio>, conn: Conn) {
    let welcome = studio.poste.welcome();
    let Some(mut noise) = accept_noise(conn, Plane::Studio, studio.poste.noise_keys(), &welcome).await else {
        return;
    };
    let (outbox, inbox) = mpsc::channel(OUTBOX);
    let Some(membership) = join(&studio, &mut noise, outbox).await else {
        noise.conn.close().await;
        return;
    };
    let media = run(&studio, &mut noise, &membership, inbox).await;
    if let (Some(member), Some(m)) = (media, &studio.media) {
        // Fails only when the relay task is gone, and its members with it.
        m.pons.leave(member).await.ok();
    }
    studio.leave(&membership);
    noise.conn.close().await;
}

/// Waits for the one `CALL_JOIN`, pays it and enters the call.
async fn join(studio: &Studio, noise: &mut NoiseConn, outbox: mpsc::Sender<Arc<[u8]>>) -> Option<Membership> {
    let NextRequest::Records(records) = noise.next(Plane::Studio, deadline_in(JOIN_TIMEOUT_MS)).await else {
        return None;
    };
    let [request] = records.as_slice() else {
        return None;
    };
    if request.op != op::CALL_JOIN {
        return None;
    }
    let Ok(j) = CallJoin::decode(&request.body) else {
        StudioCounters::add(&studio.counters.invalid);
        noise.send(&error_message(request.rid, ErrorCode::Invalid, 0)).await;
        return None;
    };
    if studio.poste.spend_token(Context::Call, j.token).await.is_err() {
        StudioCounters::add(&studio.counters.refused_token);
        noise.send(&refused(request.rid, RefusalReason::TokenInvalid)).await;
        return None;
    }
    let sends = match j.role {
        CallRole::Speaker => MediaMask { audio: j.media & MEDIA_AUDIO != 0, video: j.media & (MEDIA_VIDEO | MEDIA_SCREEN) != 0 },
        CallRole::Listener => MediaMask::default(),
    };
    let (membership, others) = match studio.enter(j.call_ref, sends, outbox) {
        Ok(entered) => entered,
        Err(reason) => {
            StudioCounters::add(match reason {
                RefusalReason::SessionFull => &studio.counters.refused_full,
                _ => &studio.counters.refused_capacity,
            });
            noise.send(&refused(request.rid, reason)).await;
            return None;
        }
    };
    StudioCounters::add(&studio.counters.joins);
    let joined = CallJoined {
        session: membership.session,
        peer: membership.peer,
        token_renew_ms: studio.times.token_period_ms,
        max_peers: MAX_PEERS,
    };
    let sent = match reply(op::CALL_JOINED, request.rid, &joined.encode()) {
        Some(msg) => noise.send(&msg).await,
        None => false,
    };
    // The members already there, after the join answer.
    let mut ok = sent;
    for chunk in others.chunks(ROSTER_MAX) {
        if !ok {
            break;
        }
        let entries: Vec<RosterEntry> = chunk.iter().map(|p| RosterEntry { peer: *p, change: RosterChange::Joined }).collect();
        ok = noise.send(&roster_message(&entries)).await;
    }
    if !ok {
        studio.leave(&membership);
        return None;
    }
    Some(membership)
}

/// Relays between the member and its call until it leaves, goes silent,
/// stops paying, stops reading or abuses. Returns the member's media
/// session, for the caller to close.
async fn run(studio: &Studio, noise: &mut NoiseConn, m: &Membership, mut inbox: mpsc::Receiver<Arc<[u8]>>) -> Option<MemberId> {
    let records = Bucket::new(RECORDS_PER_SECOND, RECORDS_BURST);
    let relayed = Bucket::new(MEMBER_KIB_PER_SECOND, MEMBER_KIB_BURST);
    let mut live = Live { paid_until: studio.times.paid_until(), pons: None };
    let mut refusals = 0u32;
    let mut streams_tick = tokio::time::interval(Duration::from_millis(STREAMS_PUSH_MS));
    streams_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if !serve_member(studio, noise, m, &mut inbox, &records, &relayed, &mut live, &mut refusals, &mut streams_tick).await {
            return live.pons;
        }
    }
}

/// One turn of [`run`]; false when the membership ends.
#[allow(clippy::too_many_arguments)]
async fn serve_member(
    studio: &Studio,
    noise: &mut NoiseConn,
    m: &Membership,
    inbox: &mut mpsc::Receiver<Arc<[u8]>>,
    records: &Bucket,
    relayed: &Bucket,
    live: &mut Live,
    refusals: &mut u32,
    streams_tick: &mut tokio::time::Interval,
) -> bool {
    let idle_left = IDLE_MS.saturating_sub(u64::try_from(noise.conn.silence().as_millis()).unwrap_or(u64::MAX));
    tokio::select! {
        queued = inbox.recv() => match queued {
            Some(msg) => {
                if !noise.send(&msg).await {
                    return false;
                }
            }
            // Dropped from the call (its queue was full).
            None => return false,
        },
        () = tokio::time::sleep_until(live.paid_until.into()) => {
            StudioCounters::add(&studio.counters.expired);
            noise.send(&refused(0, RefusalReason::Expired)).await;
            return false;
        }
        _ = streams_tick.tick(), if live.pons.is_some() => {
            return push_streams(studio, noise, live).await;
        }
        next = noise.next(Plane::Studio, deadline_in(idle_left.max(1))) => {
            let NextRequest::Records(requests) = next else {
                return false;
            };
            for request in requests {
                let answer = match records.take() {
                    Err(wait) => {
                        StudioCounters::add(&studio.counters.rate_limited);
                        Step::Refuse(error_message(request.rid, ErrorCode::Quota, wait))
                    }
                    Ok(()) => handle(studio, m, relayed, &request, live).await,
                };
                match answer {
                    Step::Quiet => {}
                    Step::Answer(msg) => {
                        if !noise.send(&msg).await {
                            return false;
                        }
                    }
                    Step::Refuse(msg) => {
                        *refusals += 1;
                        if *refusals > MAX_REFUSALS {
                            StudioCounters::add(&studio.counters.abusive_dropped);
                            return false;
                        }
                        if !noise.send(&msg).await {
                            return false;
                        }
                    }
                    Step::End(msg) => {
                        if let Some(msg) = msg {
                            noise.send(&msg).await;
                        }
                        return false;
                    }
                }
            }
        }
    }
    true
}

enum Step {
    Quiet,
    Answer(Vec<u8>),
    /// An answer that counts toward [`MAX_REFUSALS`].
    Refuse(Vec<u8>),
    /// The membership ends, after an optional last message.
    End(Option<Vec<u8>>),
}

async fn handle(studio: &Studio, m: &Membership, relayed: &Bucket, r: &Request, live: &mut Live) -> Step {
    let invalid = |studio: &Studio| {
        StudioCounters::add(&studio.counters.invalid);
        Step::Refuse(error_message(r.rid, ErrorCode::Invalid, 0))
    };
    match r.op {
        op::CALL_SIGNAL | op::MEDIA_STATE => {
            let to = match r.op {
                op::CALL_SIGNAL => CallSignal::decode(&r.body).map(|s| s.peer),
                _ => match MediaState::decode(&r.body) {
                    // A media state is for everyone.
                    Ok(s) if s.peer == 0 => Ok(0),
                    _ => Err(qxp_wire::WireError::BadField),
                },
            };
            let Ok(to) = to else {
                return invalid(studio);
            };
            if to == RELAY_PEER {
                return media_request(studio, m, live, r).await;
            }
            // The same body with the sender in place of the recipient.
            let mut body = r.body.clone();
            body[..4].copy_from_slice(&m.peer.to_be_bytes());
            match studio.relay(m, relayed, r.op, to, &body) {
                Relay::Done => Step::Quiet,
                Relay::NotFound => Step::Refuse(error_message(r.rid, ErrorCode::NotFound, 0)),
                Relay::Quota(wait) => {
                    StudioCounters::add(&studio.counters.rate_limited);
                    Step::Refuse(error_message(r.rid, ErrorCode::Quota, wait))
                }
            }
        }
        op::CALL_TOKEN => {
            if r.body.len() != CALL_TOKEN_LEN {
                return invalid(studio);
            }
            if studio.poste.spend_token(Context::Call, &r.body).await.is_err() {
                StudioCounters::add(&studio.counters.refused_token);
                return Step::End(Some(refused(r.rid, RefusalReason::TokenInvalid)));
            }
            live.paid_until = studio.times.paid_until();
            let joined =
                CallJoined { session: m.session, peer: m.peer, token_renew_ms: studio.times.token_period_ms, max_peers: MAX_PEERS };
            reply(op::CALL_JOINED, r.rid, &joined.encode()).map_or(Step::Quiet, Step::Answer)
        }
        op::CALL_LEAVE => match CallLeave::decode(&r.body) {
            Ok(leave) if ct_eq(&leave.session, &m.session) => Step::End(None),
            Ok(_) => {
                StudioCounters::add(&studio.counters.invalid);
                Step::Refuse(error_message(r.rid, ErrorCode::Unauthorized, 0))
            }
            Err(_) => invalid(studio),
        },
        op::CALL_CLOSE => match CallLeave::decode(&r.body) {
            Ok(close) if ct_eq(&close.session, &m.session) => {
                studio.close(m);
                Step::End(None)
            }
            Ok(_) => {
                StudioCounters::add(&studio.counters.invalid);
                Step::Refuse(error_message(r.rid, ErrorCode::Unauthorized, 0))
            }
            Err(_) => invalid(studio),
        },
        op::PING => reply(op::PONG, r.rid, &r.body).map_or(Step::Quiet, Step::Answer),
        op::LAYER_SELECT if studio.media.is_some() => select_layers(studio, live, r).await,
        // A second join, layers without a media relay, anything else.
        _ => {
            StudioCounters::add(&studio.counters.invalid);
            Step::Refuse(error_message(r.rid, ErrorCode::Unsupported, 0))
        }
    }
}

fn media_refused(studio: &Studio, rid: u64, code: ErrorCode, retry_after_ms: u32) -> Step {
    StudioCounters::add(&studio.counters.media_refused);
    Step::Refuse(error_message(rid, code, retry_after_ms))
}

/// A `CALL_SIGNAL` from the relay carrying `kind` and `content`.
fn relay_message(rid: u64, kind: RelayKind, content: &[u8]) -> Option<Vec<u8>> {
    let mut sealed = vec![0u8; SIGNAL_BOX_LEN];
    RelayBox { kind, content }.encode(&mut sealed).ok()?;
    let mut body = vec![0u8; CALL_SIGNAL_LEN];
    CallSignal { peer: RELAY_PEER, sealed: &sealed }.encode(&mut body).ok()?;
    reply(op::CALL_SIGNAL, rid, &body)
}

/// A member's request to the media relay: open its session, or its offer.
async fn media_request(studio: &Studio, m: &Membership, live: &mut Live, r: &Request) -> Step {
    let Some(media) = &studio.media else {
        return media_refused(studio, r.rid, ErrorCode::Unsupported, 0);
    };
    let Ok(request) = CallSignal::decode(&r.body).and_then(|s| RelayBox::decode(s.sealed)) else {
        return media_refused(studio, r.rid, ErrorCode::Invalid, 0);
    };
    match request.kind {
        RelayKind::Open if live.pons.is_none() => {
            let Ok(transport) = MediaTransport::decode(request.content) else {
                return media_refused(studio, r.rid, ErrorCode::Invalid, 0);
            };
            let (call, peer) = (CallKey(m.call_ref), PeerNo(m.peer));
            let admitted = match transport {
                MediaTransport::WebRtc => media.pons.admit(call, peer, m.sends).await.map(|a| (a, None)),
                MediaTransport::Native => media.pons.admit_native(call, peer, m.sends).await.map(|(a, t)| (a, Some(t))),
            };
            let token = match admitted {
                Ok((admitted, token)) => {
                    live.pons = Some(admitted.member);
                    token
                }
                Err(e @ (PonsError::CapacityFull | PonsError::SessionFull)) => {
                    let (reason, counter) = if e == PonsError::SessionFull {
                        (RefusalReason::SessionFull, &studio.counters.refused_full)
                    } else {
                        (RefusalReason::CapacityFull, &studio.counters.refused_capacity)
                    };
                    StudioCounters::add(counter);
                    return Step::End(Some(refused(r.rid, reason)));
                }
                Err(_) => return media_refused(studio, r.rid, ErrorCode::Unavailable, 0),
            };
            StudioCounters::add(&studio.counters.media_sessions);
            if let Some(token) = token {
                let mut content = [0u8; NATIVE_TOKEN_LEN];
                content[..16].copy_from_slice(&token.id);
                content[16..].copy_from_slice(&token.secret);
                return match relay_message(r.rid, RelayKind::Native, &content) {
                    Some(msg) => Step::Answer(msg),
                    None => media_refused(studio, r.rid, ErrorCode::Unavailable, 0),
                };
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let Ok(credentials) = TurnCredentials::mint(&media.turn_secret, now) else {
                return media_refused(studio, r.rid, ErrorCode::Unavailable, 0);
            };
            let grant = TurnGrant {
                expires: credentials.expires,
                username: &credentials.username,
                password: &credentials.password,
                urls: &media.turn_urls,
            };
            match grant.encode().ok().and_then(|content| relay_message(r.rid, RelayKind::Turn, &content)) {
                Some(msg) => Step::Answer(msg),
                None => media_refused(studio, r.rid, ErrorCode::Unavailable, 0),
            }
        }
        RelayKind::Offer => {
            let Some(member) = live.pons else {
                return media_refused(studio, r.rid, ErrorCode::NotFound, 0);
            };
            let Ok(sdp) = std::str::from_utf8(request.content) else {
                return media_refused(studio, r.rid, ErrorCode::Invalid, 0);
            };
            match media.pons.accept_offer(member, sdp.to_owned()).await {
                Ok(answer) => match relay_message(r.rid, RelayKind::Answer, answer.as_bytes()) {
                    Some(msg) => Step::Answer(msg),
                    None => media_refused(studio, r.rid, ErrorCode::Unavailable, 0),
                },
                // Pons dropped a session that never connected; the member
                // may open a new one.
                Err(PonsError::UnknownMember) => {
                    live.pons = None;
                    media_refused(studio, r.rid, ErrorCode::NotFound, 0)
                }
                Err(_) => media_refused(studio, r.rid, ErrorCode::Invalid, 0),
            }
        }
        RelayKind::Screen => {
            let Some(member) = live.pons else {
                return media_refused(studio, r.rid, ErrorCode::NotFound, 0);
            };
            let admitted = match media.pons.admit_screen(member).await {
                Ok(()) => 1,
                Err(PonsError::CapacityFull) => {
                    StudioCounters::add(&studio.counters.refused_capacity);
                    0
                }
                Err(_) => return media_refused(studio, r.rid, ErrorCode::Unavailable, 0),
            };
            match relay_message(r.rid, RelayKind::ScreenAdmission, &[admitted]) {
                Some(msg) => Step::Answer(msg),
                None => media_refused(studio, r.rid, ErrorCode::Unavailable, 0),
            }
        }
        // A second open, or a kind only the relay sends.
        _ => media_refused(studio, r.rid, ErrorCode::Invalid, 0),
    }
}

async fn select_layers(studio: &Studio, live: &mut Live, r: &Request) -> Step {
    let Some(media) = &studio.media else {
        return media_refused(studio, r.rid, ErrorCode::Unsupported, 0);
    };
    let Ok(select) = LayerSelect::decode(&r.body) else {
        return media_refused(studio, r.rid, ErrorCode::Invalid, 0);
    };
    let Some(member) = live.pons else {
        return media_refused(studio, r.rid, ErrorCode::NotFound, 0);
    };
    let choices: Option<Vec<(StreamId, LayerChoice)>> = select
        .choices()
        .iter()
        .map(|c| {
            let choice = if c.layer == LAYER_OFF { LayerChoice::Off } else { LayerChoice::Layer(Layer::new(c.layer)?) };
            Some((StreamId(c.stream), choice))
        })
        .collect();
    let Some(choices) = choices else {
        return media_refused(studio, r.rid, ErrorCode::Invalid, 0);
    };
    match media.pons.select_layers(member, choices).await {
        Ok(()) => Step::Quiet,
        // The stream keeps its layer; the call goes on.
        Err(PonsError::CapacityFull) => media_refused(studio, r.rid, ErrorCode::Quota, LAYER_RETRY_MS),
        Err(PonsError::UnknownMember) => {
            live.pons = None;
            media_refused(studio, r.rid, ErrorCode::NotFound, 0)
        }
        Err(_) => media_refused(studio, r.rid, ErrorCode::Unavailable, 0),
    }
}

/// Sends the member the stream changes Pons queued for it; false when the
/// connection is gone.
async fn push_streams(studio: &Studio, noise: &mut NoiseConn, live: &Live) -> bool {
    let (Some(media), Some(member)) = (&studio.media, live.pons) else {
        return true;
    };
    let Ok(lines) = media.pons.take_roster(member).await else {
        return true;
    };
    for chunk in lines.chunks(STREAMS_MAX) {
        let wire: Vec<StreamLine<'_>> = chunk
            .iter()
            .map(|line| match line {
                RosterLine::Added { stream, owner, kind, screen, slot } => {
                    let kind = match (kind, screen) {
                        (TrackKind::Audio, _) => StreamKind::Audio,
                        (TrackKind::Video, false) => StreamKind::Video,
                        (TrackKind::Video, true) => StreamKind::Screen,
                    };
                    StreamLine::Added { stream: stream.0, owner: owner.0, kind, slot }
                }
                RosterLine::Removed { stream } => StreamLine::Removed { stream: stream.0 },
            })
            .collect();
        let Some(msg) = StreamLines::encode(&wire).ok().and_then(|content| relay_message(0, RelayKind::Streams, &content)) else {
            StudioCounters::add(&studio.counters.media_refused);
            continue;
        };
        if !noise.send(&msg).await {
            return false;
        }
    }
    true
}

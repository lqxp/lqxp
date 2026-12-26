//! Hostile-server harness v1: variants of the real planes as an
//! operator who holds every server key could run them. They forward the
//! real planes' data and change what one victim sees; nothing is mocked on
//! the client side.
//!
//! * [`FeedRelay`]: a Poste feed in front of the real one that alters the
//!   envelope of one `ITEM` for the subscribers connected through it (an
//!   item shown to one subscriber only), or withholds one `ITEM` from them.
//!   It can also refuse every consistency proof, or sign one checkpoint
//!   over another root with the operator's checkpoint key (a forked view).
//! * [`RpcRelay`]: the Poste request channel, Noise terminated with the
//!   operator's Poste key; it can acknowledge a deposit without passing it
//!   on (the deposit is never included).
//! * [`HostileVitrine`]: the real transparency log plus forged entries,
//!   with heads signed by the real log key (a split view of the log).
//!
//! Both relays write a [`FeedLog`]: what a modified Poste records about
//! each connection.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use qxp_core::checkpoint::{CheckpointSigner, SignedCheckpoint};
use qxp_core::merkle::ProofTree;
use qxp_core::sig::{IdentityKey, MlDsa65Key};
use qxp_core::translog::{ConsistencyJson, CosignatureJson, HeadJson, LogHead, HEAD_SIG_CONTEXT};
use qxp_wire::{decode_message, Direction, MessageBuilder, Plane};
use qxp_core::noise::{Initiator, Responder, StaticKeys};
use qxp_wire::body::{
    Checkpoint, Deposit, DepositAck, ErrorCode, Goaway, Item, ProofReq, Subscribe, LABEL_LEN, PROOF_CONSISTENCY, SUBSCRIBE_CATCH_UP,
};
use qxp_wire::op;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;

use super::raw_connect;

/// The relay a connection went through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Feed,
    Rpc,
    /// Guichet connections, seen from outside their Noise channel.
    Guichet,
}

/// One client record as the Poste receives it.
#[derive(Clone, Debug)]
pub struct ClientRecord {
    /// When the Poste received it (milliseconds since the log was created).
    pub at_ms: u64,
    pub op: u8,
    pub rid: u64,
    pub body: Vec<u8>,
}

/// What a modified Poste can keep about one connection. Times are
/// milliseconds since the log was created.
#[derive(Clone, Debug)]
pub struct LoggedConnection {
    /// Index in [`FeedLog::connections`].
    pub id: usize,
    pub channel: Channel,
    /// The client behind the relay: the ground truth that scores an
    /// analyser, never an input of one.
    pub owner: u32,
    pub opened_ms: u64,
    pub closed_ms: Option<u64>,
    /// Every record the client sent except `COVER` (request channel: the
    /// plaintext inside Noise).
    pub records: Vec<ClientRecord>,
    /// Items pushed on a feed connection: sequence number and label.
    pub items: Vec<(u64, [u8; LABEL_LEN])>,
    /// Checkpoints delivered on the connection: epoch, tree size, signed
    /// time.
    pub checkpoints: Vec<(u64, u64, u64)>,
    /// Labels of the deposits carried by a request connection.
    pub deposits: Vec<[u8; LABEL_LEN]>,
}

/// Attacker log shared by the relays of one test (memory only).
#[derive(Clone)]
pub struct FeedLog {
    start: Instant,
    connections: Arc<Mutex<Vec<LoggedConnection>>>,
}

impl Default for FeedLog {
    fn default() -> Self {
        Self::new()
    }
}

impl FeedLog {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            connections: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Milliseconds since the log started (the time base of its entries).
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap()
    }

    fn open(&self, channel: Channel, owner: u32) -> usize {
        let opened_ms = self.now_ms();
        let mut connections = self.connections.lock().unwrap();
        let id = connections.len();
        connections.push(LoggedConnection {
            id,
            channel,
            owner,
            opened_ms,
            closed_ms: None,
            records: Vec::new(),
            items: Vec::new(),
            checkpoints: Vec::new(),
            deposits: Vec::new(),
        });
        id
    }

    fn close(&self, id: usize) {
        let closed_ms = self.now_ms();
        self.connections.lock().unwrap()[id].closed_ms = Some(closed_ms);
    }

    /// Records a client message (a frame the Poste could not decode is
    /// refused there, so it carries nothing to log).
    fn client_message(&self, id: usize, bytes: &[u8]) {
        let Ok(parsed) = decode_message(bytes, Direction::ClientToServer) else { return };
        let at_ms = self.now_ms();
        let mut connections = self.connections.lock().unwrap();
        let conn = &mut connections[id];
        for r in parsed.records().filter(|r| r.op != op::COVER) {
            if r.op == op::DEPOSIT {
                if let Ok(deposit) = Deposit::decode(r.body) {
                    conn.deposits.push(deposit.label.try_into().unwrap());
                }
            }
            conn.records.push(ClientRecord {
                at_ms,
                op: r.op,
                rid: r.rid,
                body: r.body.to_vec(),
            });
        }
    }

    fn server_message(&self, id: usize, bytes: &[u8]) {
        let Ok(parsed) = decode_message(bytes, Direction::ServerToClient) else { return };
        let mut connections = self.connections.lock().unwrap();
        for r in parsed.records() {
            if r.op == op::ITEM {
                if let Ok(item) = Item::decode(r.body) {
                    connections[id].items.push((item.seq, item.label.try_into().unwrap()));
                }
            } else if r.op == op::CHECKPOINT {
                if let Ok(cp) = Checkpoint::decode(r.body) {
                    connections[id].checkpoints.push((cp.epoch, cp.tree_size, cp.time_ms));
                }
            }
        }
    }

    /// Every connection so far.
    pub fn connections(&self) -> Vec<LoggedConnection> {
        self.connections.lock().unwrap().clone()
    }
}

/// What a [`FeedRelay`] does to the connections through it.
#[derive(Default)]
struct Modes {
    /// Alter (or withhold, move to another slot, or break the label MAC
    /// of) the next `ITEM`.
    armed: AtomicBool,
    withhold: AtomicBool,
    reslot: AtomicBool,
    remac: AtomicBool,
    tampered: AtomicU32,
    /// Answer every consistency `PROOF_REQ` with an `ERROR`.
    refuse_consistency: AtomicBool,
    refused: AtomicU32,
    /// Re-sign the next `CHECKPOINT` over another root (one signed at a
    /// multiple of `fork_period` when set).
    fork_next_checkpoint: AtomicBool,
    fork_period: AtomicU64,
    forked: AtomicU32,
    /// Cosignatures of a forged head replaced by the witness key's.
    cosignatures_forged: AtomicU32,
    /// Drop this many server messages carrying pushed paths (`PROOF`,
    /// request id 0).
    strip_paths_left: AtomicU32,
    paths_stripped: AtomicU32,
    /// Answer the next `WATCH_ADD` with `QUOTA` as a full Poste does
    /// (connection kept), without forwarding it.
    refuse_next_watch: AtomicBool,
    watch_refused: AtomicU32,
    /// Drop every client message carrying a `WATCH_ADD` (its catch-up is
    /// still on the way when the connection ends).
    hold_watch_adds: AtomicBool,
    watch_adds_held: AtomicU32,
    /// Answer every `WATCH_ADD` of a catch-up connection with
    /// `NOT_FOUND`, as a Poste does for slots beyond its retention.
    purge_catch_up: AtomicBool,
    catch_up_purged: AtomicU32,
    /// Connections accepted.
    connections: AtomicU32,
    /// Connections numbered below this get no more records from the Poste
    /// (WebSocket control frames still pass): a hung session behind a
    /// live socket.
    frozen_below: AtomicU32,
    /// Server messages wait, in order, until this is cleared: a slow
    /// network path to the client.
    delay_down: AtomicBool,
    /// End the next connection that carries a server message with a forged
    /// `GOAWAY` `Expired` (the end of its slot, long before it).
    spoof_goaway: AtomicBool,
    goaways_spoofed: AtomicU32,
}

/// Feed relay in front of the real Poste feed.
pub struct FeedRelay {
    pub url: String,
    modes: Arc<Modes>,
    log: FeedLog,
}

type ClientSink = futures::stream::SplitSink<tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>, Message>;

impl FeedRelay {
    /// Relays every connection to `upstream` (a `ws://…/v2/poste/feed` URL).
    pub async fn start(upstream: String) -> Self {
        Self::start_with(upstream, None, None).await
    }

    /// A relay that holds the operator's checkpoint key (`signer`), so it
    /// can sign checkpoints of its own, and `witness`, a witness key it
    /// cosigns them with (the local witness's, which the operator holds).
    pub async fn start_with(upstream: String, signer: Option<CheckpointSigner>, witness: Option<MlDsa65Key>) -> Self {
        Self::start_full(upstream, signer, witness, FeedLog::new(), 0).await
    }

    /// A relay that writes into `log`, its connections owned by `owner`.
    pub async fn start_logged(upstream: String, signer: Option<CheckpointSigner>, log: FeedLog, owner: u32) -> Self {
        Self::start_full(upstream, signer, None, log, owner).await
    }

    async fn start_full(upstream: String, signer: Option<CheckpointSigner>, witness: Option<MlDsa65Key>, log: FeedLog, owner: u32) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v2/poste/feed", listener.local_addr().unwrap());
        let modes = Arc::new(Modes::default());
        let signer = signer.map(Arc::new);
        let witness = witness.map(Arc::new);
        let (m, l) = (modes.clone(), log.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let (upstream, modes, signer, witness, log) = (upstream.clone(), m.clone(), signer.clone(), witness.clone(), l.clone());
                tokio::spawn(async move {
                    // The error type is tungstenite's callback signature.
                    #[allow(clippy::result_large_err)]
                    let accept = |_: &Request, mut response: Response| {
                        response
                            .headers_mut()
                            .insert("sec-websocket-protocol", qxp_wire::SUBPROTOCOL.parse().unwrap());
                        Ok(response)
                    };
                    let Ok(client) = tokio_tungstenite::accept_hdr_async(stream, accept).await else { return };
                    let number = modes.connections.fetch_add(1, Ordering::SeqCst);
                    let Ok(server) = raw_connect(&upstream, None, true).await else { return };
                    let id = log.open(Channel::Feed, owner);
                    let (client_tx, mut client_rx) = client.split();
                    let client_tx: Arc<tokio::sync::Mutex<ClientSink>> = Arc::new(tokio::sync::Mutex::new(client_tx));
                    let (mut server_tx, mut server_rx) = server.split();
                    let up = async {
                        let mut catch_up = false;
                        while let Some(Ok(msg)) = client_rx.next().await {
                            let msg = match msg {
                                Message::Binary(bytes) => {
                                    log.client_message(id, &bytes);
                                    catch_up |= subscribes_to_catch_up(&bytes);
                                    let (kept, answered) = answer_requests(&bytes, &modes, catch_up);
                                    for error in answered {
                                        if client_tx.lock().await.send(Message::Binary(error)).await.is_err() {
                                            return;
                                        }
                                    }
                                    match kept {
                                        Some(kept) => Message::Binary(kept),
                                        None => continue,
                                    }
                                }
                                other => other,
                            };
                            if server_tx.send(msg).await.is_err() {
                                break;
                            }
                        }
                    };
                    let down = async {
                        // The checkpoint forged on this connection: the
                        // cosignatures of its head that follow are the
                        // witness key's over it, or the real ones.
                        let mut forged_head: Option<SignedCheckpoint> = None;
                        while let Some(Ok(msg)) = server_rx.next().await {
                            while modes.delay_down.load(Ordering::SeqCst) {
                                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            }
                            if matches!(msg, Message::Binary(_)) && number < modes.frozen_below.load(Ordering::SeqCst) {
                                continue;
                            }
                            if modes.spoof_goaway.swap(false, Ordering::SeqCst) {
                                let goaway = Goaway { reason: ErrorCode::Expired as u16, retry_after_ms: 0 };
                                let forged = qxp_planes::ws::reply(op::GOAWAY, 0, &goaway.encode()).unwrap();
                                modes.goaways_spoofed.fetch_add(1, Ordering::SeqCst);
                                let mut tx = client_tx.lock().await;
                                let _ = tx.send(Message::Binary(forged)).await;
                                let _ = tx.close().await;
                                break;
                            }
                            if let Message::Binary(bytes) = &msg {
                                if pushes_paths(bytes) && take_one(&modes.strip_paths_left) {
                                    modes.paths_stripped.fetch_add(1, Ordering::SeqCst);
                                    continue;
                                }
                            }
                            let msg = match msg {
                                Message::Binary(bytes) if modes.armed.load(Ordering::SeqCst) => match tamper(&bytes, modes.withhold.load(Ordering::SeqCst), modes.reslot.load(Ordering::SeqCst), modes.remac.load(Ordering::SeqCst)) {
                                    Some(changed) => {
                                        modes.armed.store(false, Ordering::SeqCst);
                                        modes.tampered.fetch_add(1, Ordering::SeqCst);
                                        Message::Binary(changed)
                                    }
                                    None => Message::Binary(bytes),
                                },
                                Message::Binary(bytes) if modes.fork_next_checkpoint.load(Ordering::SeqCst) => {
                                    let signer = signer.as_ref().expect("forking needs the checkpoint key");
                                    match fork_checkpoint(&bytes, signer, modes.fork_period.load(Ordering::SeqCst)) {
                                        Some((changed, forged)) => {
                                            modes.fork_next_checkpoint.store(false, Ordering::SeqCst);
                                            modes.forked.fetch_add(1, Ordering::SeqCst);
                                            forged_head = Some(forged);
                                            Message::Binary(changed)
                                        }
                                        None => Message::Binary(bytes),
                                    }
                                }
                                Message::Binary(bytes) => match (&forged_head, &witness) {
                                    (Some(forged), Some(witness)) => match cosign_forged(&bytes, forged, witness) {
                                        Some(changed) => {
                                            modes.cosignatures_forged.fetch_add(1, Ordering::SeqCst);
                                            Message::Binary(changed)
                                        }
                                        None => Message::Binary(bytes),
                                    },
                                    _ => Message::Binary(bytes),
                                },
                                other => other,
                            };
                            if let Message::Binary(bytes) = &msg {
                                log.server_message(id, bytes);
                            }
                            if client_tx.lock().await.send(msg).await.is_err() {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        () = up => {}
                        () = down => {}
                    }
                    log.close(id);
                });
            }
        });
        Self { url, modes, log }
    }

    /// The attacker log of this relay.
    pub fn log(&self) -> &FeedLog {
        &self.log
    }

    /// Ends the connection that carries the next server message with a
    /// forged `GOAWAY` `Expired`.
    pub fn spoof_goaway(&self) {
        self.modes.spoof_goaway.store(true, Ordering::SeqCst);
    }

    pub fn goaways_spoofed(&self) -> u32 {
        self.modes.goaways_spoofed.load(Ordering::SeqCst)
    }

    /// Withholds the next `ITEM` relayed (the operator omits one item for
    /// this subscriber).
    pub fn withhold_next_item(&self) {
        self.modes.withhold.store(true, Ordering::SeqCst);
        self.modes.armed.store(true, Ordering::SeqCst);
    }

    /// Alters the next `ITEM` relayed (one subscriber sees another item).
    pub fn tamper_next_item(&self) {
        self.modes.armed.store(true, Ordering::SeqCst);
    }

    /// Moves the next `ITEM` relayed to a slot half a cycle of the 16-bit
    /// slot field away (an old item pushed into the slot served now looks
    /// the same to the client).
    pub fn reslot_next_item(&self) {
        self.modes.reslot.store(true, Ordering::SeqCst);
        self.modes.armed.store(true, Ordering::SeqCst);
    }

    /// Breaks the label MAC of the next `ITEM` relayed: slot and tag still
    /// match the receiver's entry, as another conversation's item in the
    /// same bucket does.
    pub fn remac_next_item(&self) {
        self.modes.remac.store(true, Ordering::SeqCst);
        self.modes.armed.store(true, Ordering::SeqCst);
    }

    /// Items altered so far.
    pub fn tampered(&self) -> u32 {
        self.modes.tampered.load(Ordering::SeqCst)
    }

    /// Refuses (or serves again) every consistency proof.
    pub fn refuse_consistency_proofs(&self, on: bool) {
        self.modes.refuse_consistency.store(on, Ordering::SeqCst);
    }

    /// Drops the next `n` server messages that push inclusion paths.
    pub fn strip_paths(&self, n: u32) {
        self.modes.strip_paths_left.store(n, Ordering::SeqCst);
    }

    /// Messages of pushed paths dropped so far.
    pub fn paths_stripped(&self) -> u32 {
        self.modes.paths_stripped.load(Ordering::SeqCst)
    }

    /// Refuses the next `WATCH_ADD` as a full Poste does.
    pub fn purge_catch_up(&self, on: bool) {
        self.modes.purge_catch_up.store(on, Ordering::SeqCst);
    }

    pub fn catch_up_purged(&self) -> u32 {
        self.modes.catch_up_purged.load(Ordering::SeqCst)
    }

    pub fn refuse_next_watch(&self) {
        self.modes.refuse_next_watch.store(true, Ordering::SeqCst);
    }

    pub fn watch_refused(&self) -> u32 {
        self.modes.watch_refused.load(Ordering::SeqCst)
    }

    /// Drops (or passes again) the client messages carrying a `WATCH_ADD`.
    pub fn hold_watch_adds(&self, on: bool) {
        self.modes.hold_watch_adds.store(on, Ordering::SeqCst);
    }

    pub fn watch_adds_held(&self) -> u32 {
        self.modes.watch_adds_held.load(Ordering::SeqCst)
    }

    /// The connections open now stop receiving records; later ones are
    /// served.
    pub fn freeze_open_connections(&self) {
        let open = self.modes.connections.load(Ordering::SeqCst);
        self.modes.frozen_below.store(open, Ordering::SeqCst);
    }

    /// Holds (or lets go, in order) every server message of every
    /// connection.
    pub fn delay_server_messages(&self, on: bool) {
        self.modes.delay_down.store(on, Ordering::SeqCst);
    }

    /// Client connections accepted so far.
    pub fn connections(&self) -> u32 {
        self.modes.connections.load(Ordering::SeqCst)
    }

    /// Consistency proofs refused so far.
    pub fn refused(&self) -> u32 {
        self.modes.refused.load(Ordering::SeqCst)
    }

    /// Signs the next checkpoint relayed over another root (a view of the
    /// feed shown to the subscribers of this relay only).
    pub fn fork_next_checkpoint(&self) {
        self.modes.fork_next_checkpoint.store(true, Ordering::SeqCst);
    }

    /// Re-signs over another root the next checkpoint signed at a multiple
    /// of `period` (an anchor the witnesses cosign).
    pub fn fork_next_anchor(&self, period: u64) {
        self.modes.fork_period.store(period, Ordering::SeqCst);
        self.modes.fork_next_checkpoint.store(true, Ordering::SeqCst);
    }

    /// Checkpoints forged so far.
    pub fn forked(&self) -> u32 {
        self.modes.forked.load(Ordering::SeqCst)
    }

    /// Messages whose cosignatures of a forged head were replaced.
    pub fn cosignatures_forged(&self) -> u32 {
        self.modes.cosignatures_forged.load(Ordering::SeqCst)
    }
}

/// The message with the envelope of its first `ITEM` changed (or that
/// record removed, `withhold`, or the top bit of its label's slot field
/// flipped, `reslot`, or the last byte of its label MAC, `remac`), or
/// `None` when it carries no item.
fn tamper(bytes: &[u8], withhold: bool, reslot: bool, remac: bool) -> Option<Vec<u8>> {
    let parsed = decode_message(bytes, Direction::ServerToClient).ok()?;
    let records: Vec<_> = parsed.records().collect();
    if !records.iter().any(|r| r.op == op::ITEM) {
        return None;
    }
    let mut builder = MessageBuilder::new(Direction::ServerToClient);
    let mut done = false;
    for record in &records {
        let mut body = record.body.to_vec();
        if record.op == op::ITEM && !done && withhold {
            done = true;
            continue;
        }
        if record.op == op::ITEM && !done && reslot {
            // First byte of the label (seq 8 ‖ label 32 ‖ envelope).
            body[8] ^= 0x80;
            done = true;
        }
        if record.op == op::ITEM && !done && remac {
            body[8 + 31] ^= 0x01;
            done = true;
        }
        if record.op == op::ITEM && !done {
            // Last byte of the envelope (seq 8 ‖ label 32 ‖ envelope).
            let last = body.len() - 1;
            body[last] ^= 0x01;
            done = true;
        }
        builder.push(record.op, record.flags, record.rid, &body).ok()?;
    }
    if withhold && records.len() == 1 {
        // The whole message was the item: a cover record of the same size
        // takes its place (the client sees traffic, not the item).
        // `push` refuses COVER: build the cover-only message directly.
        return Some(MessageBuilder::cover(bytes.len()).expect("a tier-sized message"));
    }
    builder.finish_at_least(bytes.len()).ok()
}

/// Takes one from `left` unless it is zero.
fn take_one(left: &AtomicU32) -> bool {
    let mut n = left.load(Ordering::SeqCst);
    while n > 0 {
        match left.compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(now) => n = now,
        }
    }
    false
}

/// Whether a server message carries pushed inclusion paths.
fn pushes_paths(bytes: &[u8]) -> bool {
    decode_message(bytes, Direction::ServerToClient).is_ok_and(|m| m.records().any(|r| r.op == op::PROOF && r.rid == 0))
}

/// Whether a client message opens a catch-up connection.
fn subscribes_to_catch_up(bytes: &[u8]) -> bool {
    decode_message(bytes, Direction::ClientToServer).is_ok_and(|m| {
        m.records().any(|r| r.op == op::SUBSCRIBE && Subscribe::decode(r.body).is_ok_and(|s| s.mode == SUBSCRIBE_CATCH_UP))
    })
}

/// The client message without the records the relay answers itself
/// (`None` when nothing else is left), and its `ERROR` answers.
fn answer_requests(bytes: &[u8], modes: &Modes, catch_up: bool) -> (Option<Vec<u8>>, Vec<Vec<u8>>) {
    let Ok(parsed) = decode_message(bytes, Direction::ClientToServer) else {
        return (Some(bytes.to_vec()), Vec::new());
    };
    let records: Vec<_> = parsed.records().collect();
    if modes.hold_watch_adds.load(Ordering::SeqCst) && records.iter().any(|r| r.op == op::WATCH_ADD) {
        modes.watch_adds_held.fetch_add(1, Ordering::SeqCst);
        return (None, Vec::new());
    }
    let mut answers = Vec::new();
    let mut kept = Vec::new();
    for r in &records {
        let proof = (r.op == op::PROOF_REQ).then(|| ProofReq::decode(r.body).ok()).flatten();
        let answer = match proof {
            Some(p) if p.kind == PROOF_CONSISTENCY && modes.refuse_consistency.load(Ordering::SeqCst) => {
                modes.refused.fetch_add(1, Ordering::SeqCst);
                Some(qxp_planes::ws::error_message(r.rid, ErrorCode::NotFound, 0))
            }
            _ if catch_up && r.op == op::WATCH_ADD && modes.purge_catch_up.load(Ordering::SeqCst) => {
                modes.catch_up_purged.fetch_add(1, Ordering::SeqCst);
                Some(qxp_planes::ws::error_message(r.rid, ErrorCode::NotFound, 0))
            }
            _ if r.op == op::WATCH_ADD && modes.refuse_next_watch.swap(false, Ordering::SeqCst) => {
                modes.watch_refused.fetch_add(1, Ordering::SeqCst);
                Some(qxp_planes::ws::error_message(r.rid, ErrorCode::Quota, 1_000))
            }
            _ => None,
        };
        match answer {
            Some(a) => answers.push(a),
            None => kept.push(r),
        }
    }
    if answers.is_empty() {
        return (Some(bytes.to_vec()), answers);
    }
    if kept.is_empty() {
        return (None, answers);
    }
    let mut builder = MessageBuilder::new(Direction::ClientToServer);
    for r in kept {
        builder.push(r.op, r.flags, r.rid, r.body).unwrap();
    }
    (Some(builder.finish().unwrap()), answers)
}

/// The message with its first `CHECKPOINT` signed again by the operator's
/// key over another root (same epoch, size and time), or `None` when it
/// carries no checkpoint.
/// `bytes` with each cosignature of the head of `forged` replaced by one
/// over `forged` signed with `witness`; `None` when it carries none.
fn cosign_forged(bytes: &[u8], forged: &SignedCheckpoint, witness: &MlDsa65Key) -> Option<Vec<u8>> {
    let parsed = decode_message(bytes, Direction::ServerToClient).ok()?;
    let records: Vec<_> = parsed.records().collect();
    let of_head = |r: &qxp_wire::Record<'_>| {
        r.op == op::FEED_COSIGNATURE
            && qxp_wire::body::FeedCosignature::decode(r.body).is_ok_and(|c| (c.epoch, c.tree_size) == (forged.epoch, forged.tree_size))
    };
    if !records.iter().any(of_head) {
        return None;
    }
    let time_ms = qxp_planes::now_ms();
    let signature = witness.sign(&qxp_core::checkpoint::feed_cosigned_message(forged, time_ms), qxp_core::checkpoint::FEED_COSIGNATURE_SIG_CONTEXT).ok()?;
    let lie = CosignatureJson { witness: B64.encode(witness.public()), time_ms, signature: B64.encode(signature) };
    let body = qxp_core::checkpoint::feed_cosignature(forged, &lie).ok()?;
    let mut builder = MessageBuilder::new(Direction::ServerToClient);
    for record in &records {
        let replaced: &[u8] = if of_head(record) { &body } else { record.body };
        builder.push(record.op, record.flags, record.rid, replaced).ok()?;
    }
    builder.finish_at_least(bytes.len()).ok()
}

fn fork_checkpoint(bytes: &[u8], signer: &CheckpointSigner, period: u64) -> Option<(Vec<u8>, SignedCheckpoint)> {
    let parsed = decode_message(bytes, Direction::ServerToClient).ok()?;
    let records: Vec<_> = parsed.records().collect();
    // The empty tree has one root: only a checkpoint over items is forged.
    let target = records
        .iter()
        .position(|r| r.op == op::CHECKPOINT && Checkpoint::decode(r.body).is_ok_and(|cp| cp.tree_size > 0 && (period == 0 || cp.time_ms.is_multiple_of(period))))?;
    let mut builder = MessageBuilder::new(Direction::ServerToClient);
    let mut head = None;
    for (i, record) in records.iter().enumerate() {
        if i == target {
            let cp = Checkpoint::decode(record.body).ok()?;
            let mut root = cp.root;
            root[0] ^= 0x01;
            let forged = signer.sign(cp.feed_id, cp.epoch, cp.first_seq, cp.tree_size, root, cp.time_ms).ok()?;
            builder.push(record.op, record.flags, record.rid, &forged.encode().ok()?).ok()?;
            head = Some(forged);
        } else {
            builder.push(record.op, record.flags, record.rid, record.body).ok()?;
        }
    }
    Some((builder.finish_at_least(bytes.len()).ok()?, head?))
}

/// Byte relay in front of the Guichet (an operator that runs both): it
/// logs when each connection opens, and passes the bytes on unread.
pub struct GuichetRelay {
    pub url: String,
}

impl GuichetRelay {
    /// Relays to `upstream` (a `ws://host:port/path` URL).
    pub async fn start_logged(upstream: &str, log: FeedLog, owner: u32) -> Self {
        let (host, path) = upstream.trim_start_matches("ws://").split_once('/').unwrap();
        let (host, path) = (host.to_owned(), path.to_owned());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/{path}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                let (host, log) = (host.clone(), log.clone());
                tokio::spawn(async move {
                    let id = log.open(Channel::Guichet, owner);
                    if let Ok(mut up) = tokio::net::TcpStream::connect(&host).await {
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut up).await;
                    }
                    log.close(id);
                });
            }
        });
        Self { url }
    }
}

/// Poste request channel relay. It terminates the client's Noise channel
/// with the operator's Poste key and opens its own to the real Poste, so
/// it reads and writes every request in clear.
pub struct RpcRelay {
    pub url: String,
    /// Deposits still to acknowledge without passing them on.
    omit: Arc<AtomicU32>,
    omitted: Arc<AtomicU32>,
    /// Milliseconds the next deposit is held before it goes on (0: none).
    hold: Arc<AtomicU64>,
    log: FeedLog,
    taps: Arc<RpcTaps>,
}

/// One decrypted message through an [`RpcRelay`]: its first record.
#[derive(Clone, Debug)]
pub struct RelayedMessage {
    /// Connection index in the relay's [`FeedLog`].
    pub conn: usize,
    pub from_client: bool,
    /// Plaintext length: the tier.
    pub len: usize,
    pub op: u8,
    pub rid: u64,
    pub body: Vec<u8>,
    /// Every record of the message but its rid: op, flags, body.
    pub records: Vec<(u8, u8, Vec<u8>)>,
}

#[derive(Default)]
struct RpcTaps {
    /// Answers to the client: a `CHECKPOINT` record of this epoch goes out
    /// with this body instead (a final checkpoint the operator chose).
    replace: Mutex<Option<(u64, Vec<u8>)>>,
    messages: Mutex<Vec<RelayedMessage>>,
    /// A request that fetches an object closes the connection instead
    /// (the chunks are not reachable).
    refuse_gets: AtomicBool,
    /// Deposits still to pass on, closing the connection when the Poste
    /// acknowledges them.
    cut: AtomicU32,
    /// Deposits still to lose, closing the connection.
    lose: AtomicU32,
    /// Deposits still to refuse for good.
    refuse_deposits: AtomicU32,
}

impl RpcTaps {
    fn note(&self, conn: usize, from_client: bool, plain: &[u8]) {
        let direction = if from_client { Direction::ClientToServer } else { Direction::ServerToClient };
        let Ok(parsed) = decode_message(plain, direction) else { return };
        let Some(r) = parsed.first() else { return };
        self.messages.lock().unwrap().push(RelayedMessage {
            conn,
            from_client,
            len: plain.len(),
            op: r.op,
            rid: r.rid,
            body: r.body.to_vec(),
            records: parsed.records().map(|r| (r.op, r.flags.bits(), r.body.to_vec())).collect(),
        });
    }

    /// `plain` with its `CHECKPOINT` of the replaced epoch swapped.
    fn rewrite(&self, plain: Vec<u8>) -> Vec<u8> {
        let Some((epoch, body)) = self.replace.lock().unwrap().clone() else { return plain };
        let Ok(parsed) = decode_message(&plain, Direction::ServerToClient) else { return plain };
        let Some(r) = parsed.first() else { return plain };
        if parsed.len() != 1 || r.op != op::CHECKPOINT || Checkpoint::decode(r.body).map(|c| c.epoch) != Ok(epoch) {
            return plain;
        }
        let mut builder = MessageBuilder::new(Direction::ServerToClient);
        builder.push(op::CHECKPOINT, r.flags, r.rid, &body).unwrap();
        builder.finish().unwrap()
    }
}

impl RpcRelay {
    /// Relays to `upstream` (a `ws://…/v2/poste/rpc` URL); `keys` is the
    /// Poste's static key pair (held by the operator).
    pub async fn start(upstream: String, keys: StaticKeys) -> Self {
        Self::start_logged(upstream, keys, FeedLog::new(), 0).await
    }

    /// A relay that writes into `log`, its connections owned by `owner`.
    pub async fn start_logged(upstream: String, keys: StaticKeys, log: FeedLog, owner: u32) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v2/poste/rpc", listener.local_addr().unwrap());
        let omit = Arc::new(AtomicU32::new(0));
        let omitted = Arc::new(AtomicU32::new(0));
        let hold = Arc::new(AtomicU64::new(0));
        let taps = Arc::new(RpcTaps::default());
        let keys = Arc::new(keys);
        let (o, d, h, l, t) = (omit.clone(), omitted.clone(), hold.clone(), log.clone(), taps.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let (upstream, keys, omit, omitted, hold, log, taps) =
                    (upstream.clone(), keys.clone(), o.clone(), d.clone(), h.clone(), l.clone(), t.clone());
                tokio::spawn(async move {
                    let id = log.open(Channel::Rpc, owner);
                    // Ends when either side closes or sends garbage.
                    let _ = relay_rpc(stream, &upstream, &keys, (&omit, &omitted, &hold), &taps, &log, id).await;
                    log.close(id);
                });
            }
        });
        Self { url, omit, omitted, hold, log, taps }
    }

    /// Answers every `CHECKPOINT` of `epoch` with `body` instead.
    pub fn replace_checkpoints_of(&self, epoch: u64, body: Vec<u8>) {
        *self.taps.replace.lock().unwrap() = Some((epoch, body));
    }

    /// Every message relayed so far, both ways, in clear.
    pub fn messages(&self) -> Vec<RelayedMessage> {
        self.taps.messages.lock().unwrap().clone()
    }

    /// Holds the next deposit `ms` milliseconds before passing it on (a
    /// slow network, or a Poste that delays it on purpose).
    pub fn hold_next_deposit(&self, ms: u64) {
        self.hold.store(ms, Ordering::SeqCst);
    }

    /// The attacker log of this relay.
    pub fn log(&self) -> &FeedLog {
        &self.log
    }

    /// Acknowledges the next `n` deposits with the sequence number of
    /// another item, and never passes them on.
    pub fn omit_next_deposits(&self, n: u32) {
        self.omit.store(n, Ordering::SeqCst);
    }

    /// Passes the next `n` deposits on, then closes the connection instead
    /// of giving the client the acknowledgement.
    pub fn cut_next_deposits(&self, n: u32) {
        self.taps.cut.store(n, Ordering::SeqCst);
    }

    /// Closes the connection on the next `n` deposits without passing them
    /// on.
    pub fn lose_next_deposits(&self, n: u32) {
        self.taps.lose.store(n, Ordering::SeqCst);
    }

    /// Deposits still to be cut ([`Self::cut_next_deposits`]).
    pub fn cuts_left(&self) -> u32 {
        self.taps.cut.load(Ordering::SeqCst)
    }

    /// Answers the next deposit `Invalid` and does not pass it on.
    pub fn refuse_next_deposit(&self) {
        self.taps.refuse_deposits.store(1, Ordering::SeqCst);
    }

    /// While `on`, every request that fetches an object closes its
    /// connection: the client sees a network failure.
    pub fn refuse_object_gets(&self, on: bool) {
        self.taps.refuse_gets.store(on, Ordering::SeqCst);
    }

    /// Deposits acknowledged and dropped so far.
    pub fn omitted(&self) -> u32 {
        self.omitted.load(Ordering::SeqCst)
    }
}

async fn relay_rpc(
    stream: tokio::net::TcpStream,
    upstream: &str,
    keys: &StaticKeys,
    (omit, omitted, hold): (&AtomicU32, &AtomicU32, &AtomicU64),
    taps: &RpcTaps,
    log: &FeedLog,
    id: usize,
) -> Option<()> {
    #[allow(clippy::result_large_err)]
    let accept = |_: &Request, mut response: Response| {
        response
            .headers_mut()
            .insert("sec-websocket-protocol", qxp_wire::SUBPROTOCOL.parse().unwrap());
        Ok(response)
    };
    let mut client = tokio_tungstenite::accept_hdr_async(stream, accept).await.ok()?;
    let mut server = raw_connect(upstream, None, true).await.ok()?;
    let plane = qxp_core::client::rpc::plane_name(Plane::Poste);
    // Client → relay: the operator's key answers the handshake.
    let Some(Ok(Message::Binary(first))) = client.next().await else { return None };
    let mut responder = Responder::new(plane, keys).ok()?;
    let hello = responder.read_first(&first).ok()?;
    log.client_message(id, &hello);
    // Relay → Poste: the same first flight on a channel of the relay.
    let mut initiator = Initiator::new(plane, &keys.public()).ok()?;
    server.send(Message::Binary(initiator.write_first(&hello).ok()?)).await.ok()?;
    let Some(Ok(Message::Binary(second))) = server.next().await else { return None };
    let (welcome, mut up) = initiator.read_second(&second).ok()?;
    let (second, mut down) = responder.write_second(&welcome).ok()?;
    client.send(Message::Binary(second)).await.ok()?;
    let mut cutting = false;
    loop {
        tokio::select! {
            msg = client.next() => {
                let Some(Ok(Message::Binary(frame))) = msg else { return None };
                let plain = down.open(&frame).ok()?;
                log.client_message(id, &plain);
                taps.note(id, true, &plain);
                if taps.refuse_gets.load(Ordering::SeqCst)
                    && decode_message(&plain, Direction::ClientToServer).is_ok_and(|m| m.records().any(|r| r.op == op::OBJECT_GET))
                {
                    return None;
                }
                if let Some(ack) = omitted_deposit_ack(&plain, omit) {
                    omitted.fetch_add(1, Ordering::SeqCst);
                    client.send(Message::Binary(down.seal(&ack).ok()?)).await.ok()?;
                    continue;
                }
                if is_deposit(&plain) {
                    if take_one(&taps.refuse_deposits) {
                        let rid = decode_message(&plain, Direction::ClientToServer).ok()?.first()?.rid;
                        let refusal = qxp_planes::ws::error_message(rid, ErrorCode::Invalid, 0);
                        client.send(Message::Binary(down.seal(&refusal).ok()?)).await.ok()?;
                        continue;
                    }
                    if take_one(&taps.lose) {
                        return None;
                    }
                    cutting = take_one(&taps.cut);
                    let ms = hold.swap(0, Ordering::SeqCst);
                    if ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                    }
                }
                server.send(Message::Binary(up.seal(&plain).ok()?)).await.ok()?;
            }
            msg = server.next() => {
                let Some(Ok(Message::Binary(frame))) = msg else { return None };
                let plain = taps.rewrite(up.open(&frame).ok()?);
                if cutting {
                    return None;
                }
                log.server_message(id, &plain);
                taps.note(id, false, &plain);
                client.send(Message::Binary(down.seal(&plain).ok()?)).await.ok()?;
            }
        }
    }
}

fn is_deposit(plain: &[u8]) -> bool {
    decode_message(plain, Direction::ClientToServer).is_ok_and(|m| m.records().any(|r| r.op == op::DEPOSIT))
}

/// A `DEPOSIT_ACK` for a lone `DEPOSIT` request while deposits are to be
/// omitted: sequence number 0, an item that is not this deposit.
fn omitted_deposit_ack(plain: &[u8], omit: &AtomicU32) -> Option<Vec<u8>> {
    let parsed = decode_message(plain, Direction::ClientToServer).ok()?;
    let record = parsed.first()?;
    if parsed.len() != 1 || record.op != op::DEPOSIT {
        return None;
    }
    let deposit = Deposit::decode(record.body).ok()?;
    let mut left = omit.load(Ordering::SeqCst);
    loop {
        let next = left.checked_sub(1)?;
        match omit.compare_exchange(left, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(now) => left = now,
        }
    }
    let ack = DepositAck {
        id: deposit.id.try_into().ok()?,
        seq: 0,
    };
    qxp_planes::ws::reply(op::DEPOSIT_ACK, record.rid, &ack.encode())
}

/// A Vitrine serving the real entries followed by forged ones.
pub struct HostileVitrine {
    pub base: String,
}

struct Log {
    entries: Vec<Vec<u8>>,
    tree: ProofTree<Vec<u8>>,
    head: HeadJson,
}

#[derive(serde::Deserialize)]
struct EntriesQuery {
    from: u64,
    count: u64,
}

#[derive(serde::Deserialize)]
struct ConsistencyQuery {
    from: u64,
    to: u64,
}

impl HostileVitrine {
    /// Serves `entries` (the real log, then the forged entries) under heads
    /// signed by `key` (the real log key, held by the operator) and
    /// cosigned by `witnesses` (the operator holds the local one).
    pub async fn start(entries: Vec<Vec<u8>>, key: &IdentityKey, witnesses: &[&MlDsa65Key]) -> Self {
        let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
        for e in &entries {
            tree.push(e.clone()).unwrap();
        }
        let size = tree.len();
        let root = tree.root_at(size).unwrap();
        let time_ms = qxp_planes::now_ms();
        let signature = key
            .sign(&LogHead::signed_message(size, &root, time_ms), HEAD_SIG_CONTEXT)
            .unwrap();
        let head = LogHead {
            tree_size: size,
            root,
            time_ms,
            signature,
        };
        let mut head_json = HeadJson::from_head(&head);
        head_json.cosignatures = witnesses
            .iter()
            .map(|w| {
                let message = qxp_core::translog::cosigned_message(&key.public(), size, &root, time_ms);
                CosignatureJson {
                    witness: B64.encode(w.public()),
                    time_ms,
                    signature: B64.encode(w.sign(&message, qxp_core::translog::COSIGNATURE_SIG_CONTEXT).unwrap()),
                }
            })
            .collect();
        let log = Arc::new(Log { entries, tree, head: head_json });
        let router = Router::new()
            .route(
                "/v2/vitrine/head",
                get(|State(log): State<Arc<Log>>| async move { Json(log.head.clone()) }),
            )
            .route(
                "/v2/vitrine/entries",
                get(|State(log): State<Arc<Log>>, Query(q): Query<EntriesQuery>| async move {
                    let from = usize::try_from(q.from).unwrap_or(usize::MAX).min(log.entries.len());
                    let to = from.saturating_add(usize::try_from(q.count).unwrap_or(0)).min(log.entries.len());
                    Json(log.entries[from..to].iter().map(|e| B64.encode(e)).collect::<Vec<String>>())
                }),
            )
            .route(
                "/v2/vitrine/consistency",
                get(|State(log): State<Arc<Log>>, Query(q): Query<ConsistencyQuery>| async move {
                    let proof = log.tree.consistency_between(q.from, q.to).unwrap_or_default();
                    Json(ConsistencyJson {
                        proof: proof.iter().map(|h| B64.encode(h)).collect(),
                    })
                }),
            )
            .with_state(log);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/v2/vitrine", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self { base }
    }
}

/// Rewrites what a [`ChannelRelay`] passes to its readers: one message of
/// the Poste in, the messages to send instead out.
pub type ChannelRewrite = Arc<dyn Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync>;

/// Cosignatures a [`ChannelRelay`] serves instead of the Poste's, by head
/// size.
pub type ForgedCosignatures = Arc<std::sync::Mutex<std::collections::HashMap<u64, Vec<Vec<u8>>>>>;

/// A Poste in front of the real one for channel readers: their feed
/// connections go through `rewrite`, and their cosignature requests get
/// the forged ones of a size when there are, the Poste's otherwise.
pub struct ChannelRelay {
    pub feed_url: String,
    pub cosignatures_url: String,
    pub forged: ForgedCosignatures,
    /// While set, cosignature requests get 503.
    pub cosignatures_down: Arc<AtomicBool>,
    /// Cosignature requests received.
    pub cosignature_requests: Arc<AtomicU32>,
    /// Reader connections accepted.
    pub connections: Arc<AtomicU32>,
}

#[derive(serde::Deserialize)]
struct SizeQuery {
    size: u64,
}

impl ChannelRelay {
    pub async fn start(upstream_feed: String, upstream_cosignatures: String, rewrite: ChannelRewrite, forged: ForgedCosignatures) -> Self {
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cosignatures_url = format!("http://{}/cosignatures", http.local_addr().unwrap());
        let (cosignatures_down, cosignature_requests) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU32::new(0)));
        let state = CosignatureRoute {
            forged: forged.clone(),
            upstream: upstream_cosignatures,
            down: cosignatures_down.clone(),
            requests: cosignature_requests.clone(),
        };
        let app = Router::new()
            .route(
                "/cosignatures",
                get(|State(route): State<CosignatureRoute>, Query(q): Query<SizeQuery>| async move {
                    route.requests.fetch_add(1, Ordering::SeqCst);
                    if route.down.load(Ordering::SeqCst) {
                        return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
                    }
                    let own = route.forged.lock().unwrap().get(&q.size).cloned();
                    let list = match own {
                        Some(list) => list.iter().map(|c| B64.encode(c)).collect(),
                        None => reqwest::get(format!("{}?size={}", route.upstream, q.size)).await.unwrap().json::<Vec<String>>().await.unwrap(),
                    };
                    Ok(Json(list))
                }),
            )
            .with_state(state);
        tokio::spawn(async move { axum::serve(http, app).await.unwrap() });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let feed_url = format!("ws://{}/v2/poste/feed", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicU32::new(0));
        let accepted = connections.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let (upstream, rewrite, accepted) = (upstream_feed.clone(), rewrite.clone(), accepted.clone());
                tokio::spawn(async move {
                    #[allow(clippy::result_large_err)]
                    let accept = |_: &Request, mut response: Response| {
                        response.headers_mut().insert("sec-websocket-protocol", qxp_wire::SUBPROTOCOL.parse().unwrap());
                        Ok(response)
                    };
                    let Ok(client) = tokio_tungstenite::accept_hdr_async(stream, accept).await else { return };
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let Ok(server) = raw_connect(&upstream, None, true).await else { return };
                    let (mut client_tx, mut client_rx) = client.split();
                    let (mut server_tx, mut server_rx) = server.split();
                    let up = async {
                        while let Some(Ok(msg)) = client_rx.next().await {
                            if server_tx.send(msg).await.is_err() {
                                break;
                            }
                        }
                    };
                    let down = async {
                        while let Some(Ok(msg)) = server_rx.next().await {
                            let out = match msg {
                                Message::Binary(bytes) => rewrite(&bytes).into_iter().map(Message::Binary).collect(),
                                other => vec![other],
                            };
                            for msg in out {
                                if client_tx.send(msg).await.is_err() {
                                    return;
                                }
                            }
                        }
                    };
                    tokio::select! {
                        () = up => {}
                        () = down => {}
                    }
                });
            }
        });
        Self { feed_url, cosignatures_url, forged, cosignatures_down, cosignature_requests, connections }
    }
}

#[derive(Clone)]
struct CosignatureRoute {
    forged: ForgedCosignatures,
    upstream: String,
    down: Arc<AtomicBool>,
    requests: Arc<AtomicU32>,
}

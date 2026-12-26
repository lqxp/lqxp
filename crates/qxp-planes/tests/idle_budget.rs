//! The data an idle client exchanges, and a delivery that does not wait
//! for the keep-alive cadence.
//!
//! - The idle budget is < 50 MB/month = 50 000 000 B / 720 h = 69 444 B/h,
//!   both directions. Measured on real WebSocket bytes of a real client with
//!   SCALED intervals (an hour per test is too slow), then brought back to
//!   the production cadence: bytes per ping × pings per hour plus bytes per
//!   checkpoint period × checkpoint periods per hour, plus one slot
//!   rotation an hour (a new connection for each slot, the
//!   old one open until the end of the rotation window), plus the witness
//!   cosignatures of the anchors (`FEED_COSIGNATURE`), plus
//!   the check of the final checkpoints and their cosignatures on the
//!   request channel after each daily feed rotation. With the server's own
//!   witness only (the launch case), and with 3 of 4 independent ones.
//! - An item for a watched label is pushed with its covering checkpoint at
//!   once (production cadence: a 15-min wait would time the test out).
//! - A feed client that answers no ping is dropped.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{pair, received, send, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::Client;
use qxp_planes::poste::subscriber::{CHECKPOINT_PUSH_MS, FEED_PING_MS};
use qxp_wire::body::{Proof, ProofReq, PROOF_BATCH_MAX_LEN, PROOF_CONSISTENCY};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 50 MB/month over 720 h.
const BUDGET_BYTES_PER_HOUR: u64 = 50_000_000 / 720;
const HOUR_MS: u64 = 3_600_000;
/// Feed epochs rotate once a day; each rotation pushes two boundary
/// checkpoints (the final one of the old epoch, the first of the new).
const BOUNDARY_CHECKPOINTS_PER_DAY: u64 = 2;
/// Feed rotations a day, as above: the daily epoch.
const ROTATIONS_PER_DAY: u64 = 1;
/// A feed at the default global rate (50 deposits/s) fills a 65 536-item
/// epoch 66 times a day, plus the daily rotation; the epoch check runs at
/// most once a UTC day whatever the count.
const SATURATED_ROTATIONS_PER_DAY: u64 = 67;
const CHECKS_PER_DAY_MAX: u64 = 1;
const DAY_MS: u64 = 86_400_000;

const WS_PING: u8 = 0x9;
const WS_PONG: u8 = 0xA;
const WS_BINARY: u8 = 0x2;

/// One WebSocket frame seen on the wire.
#[derive(Debug, Clone)]
struct Frame {
    at: Instant,
    conn: usize,
    /// Client to server.
    up: bool,
    opcode: u8,
    /// Header plus payload, as sent (RFC 6455 §5.2).
    wire: usize,
    /// `qxp.2` records of a binary frame.
    ops: Vec<u8>,
    /// Hashes of a `PROOF` record.
    proof_hashes: usize,
}

#[derive(Default)]
struct Seen {
    /// Request path of each connection.
    paths: Vec<String>,
    frames: Vec<Frame>,
    /// Raw TCP payload bytes: (time, connection, up, bytes).
    raw: Vec<(Instant, usize, bool, usize)>,
}

/// A loopback TCP proxy that parses the WebSocket frames passing through
/// it (both directions) and records their sizes: real bytes of a real
/// client, control frames included.
struct Meter {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Seen>>,
}

/// Incremental parser of one direction of a WebSocket connection.
struct Parser {
    up: bool,
    http_done: bool,
    buf: Vec<u8>,
}

impl Parser {
    /// Complete frames in the data received so far: (opcode, wire length,
    /// unmasked payload).
    fn push(&mut self, data: &[u8]) -> Vec<(u8, usize, Vec<u8>)> {
        self.buf.extend_from_slice(data);
        if !self.http_done {
            let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                return Vec::new();
            };
            self.buf.drain(..end + 4);
            self.http_done = true;
        }
        let mut out = Vec::new();
        loop {
            let b = &self.buf;
            if b.len() < 2 {
                break;
            }
            let opcode = b[0] & 0x0f;
            assert!(b[0] & 0x80 != 0 && opcode != 0, "fragmented frame: not expected from tungstenite");
            let masked = b[1] & 0x80 != 0;
            assert_eq!(masked, self.up, "RFC 6455 §5.1: client frames masked, server frames not");
            let (len, mut head) = match b[1] & 0x7f {
                126 if b.len() >= 4 => (usize::from(u16::from_be_bytes([b[2], b[3]])), 4),
                127 if b.len() >= 10 => (usize::try_from(u64::from_be_bytes(b[2..10].try_into().unwrap())).unwrap(), 10),
                126 | 127 => break,
                n => (usize::from(n), 2),
            };
            let mask: Option<[u8; 4]> = if masked {
                if b.len() < head + 4 {
                    break;
                }
                let m = b[head..head + 4].try_into().unwrap();
                head += 4;
                Some(m)
            } else {
                None
            };
            if b.len() < head + len {
                break;
            }
            let mut payload = b[head..head + len].to_vec();
            if let Some(m) = mask {
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= m[i % 4];
                }
            }
            out.push((opcode, head + len, payload));
            self.buf.drain(..head + len);
        }
        out
    }
}

impl Meter {
    async fn start(target: std::net::SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Arc<Mutex<Seen>> = Arc::default();
        let s = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((inbound, _)) = listener.accept().await else { return };
                let Ok(outbound) = TcpStream::connect(target).await else { continue };
                let conn = {
                    let mut seen = s.lock().unwrap();
                    seen.paths.push(String::new());
                    seen.paths.len() - 1
                };
                let (ri, wi) = inbound.into_split();
                let (ro, wo) = outbound.into_split();
                tokio::spawn(pump(ri, wo, conn, true, s.clone()));
                tokio::spawn(pump(ro, wi, conn, false, s.clone()));
            }
        });
        Self { addr, seen }
    }
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    conn: usize,
    up: bool,
    seen: Arc<Mutex<Seen>>,
) {
    let mut parser = Parser { up, http_done: false, buf: Vec::new() };
    let mut buf = vec![0u8; 128 * 1024];
    let mut first = true;
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let at = Instant::now();
        let data = &buf[..n];
        {
            let mut seen = seen.lock().unwrap();
            if up && first {
                // Request line: `GET <path> HTTP/1.1`.
                let path = String::from_utf8_lossy(data).split_whitespace().nth(1).unwrap_or("").to_owned();
                seen.paths[conn] = path;
            }
            seen.raw.push((at, conn, up, n));
            for (opcode, wire, payload) in parser.push(data) {
                let mut ops = Vec::new();
                let mut proof_hashes = 0;
                // RPC frames are Noise ciphertext: only the feed is plain.
                if opcode == WS_BINARY && seen.paths[conn].ends_with("/feed") {
                    let direction = if up { Direction::ClientToServer } else { Direction::ServerToClient };
                    // Not a message: left without ops, so counted as
                    // unexpected by the test.
                    if let Ok(parsed) = decode_message(&payload, direction) {
                        for r in parsed.records() {
                            if r.op == op::PROOF {
                                proof_hashes = Proof::decode(r.body).map_or(0, |p| p.hashes.len());
                            }
                            ops.push(r.op);
                        }
                    }
                }
                seen.frames.push(Frame { at, conn, up, opcode, wire, ops, proof_hashes });
            }
        }
        first = false;
        if to.write_all(data).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

/// Runs an idle client as a platform does (background work, then the feed)
/// until `until`; the feed connection must stay up.
async fn idle(carol: &mut Client, feed: &mut FeedConn, until: Instant) -> Result<(), Box<dyn std::error::Error>> {
    while Instant::now() < until {
        // Surface background-work errors instead of swallowing them: a
        // transient `maintenance()` failure can schedule an RPC that would
        // otherwise land inside the measurement window unseen.
        carol.maintenance().await?;
        let status = carol.sync_feed(feed, 100).await?;
        if status != FeedStatus::Continue {
            return Err("the idle feed connection was dropped".into());
        }
    }
    Ok(())
}

/// Bytes on the wire of the frames matching `f`, and their count.
fn total(frames: &[&Frame], f: impl Fn(&Frame) -> bool) -> (u64, u64) {
    frames.iter().filter(|x| f(x)).fold((0, 0), |(b, n), x| (b + x.wire as u64, n + 1))
}

/// Idle data budget, measured with scaled intervals.
///
/// Scale: ping every `PING_MS` instead of 60 s, a non-covering checkpoint
/// every `PUSH_MS` instead of 15 min, for `PERIODS` checkpoint periods,
/// slots of `SLOT_MS` instead of an hour (so the measurement sees slot
/// rotations: what one costs is the same at any slot length).
/// What is measured per ping and per checkpoint period does not depend on
/// the interval: the frames are the same (an empty ping and its pong; a
/// `CHECKPOINT`, the client's `PROOF_REQ` and the `PROOF`), each `qxp.2`
/// message padded to its tier. A consistency proof holds at
/// most 64 hashes (`MAX_PROOF_HASHES`, 2 050 bytes); the budget is checked
/// with every `PROOF` charged at that size's tier.
///
/// The feed grows during the measurement (another client sends messages
/// for its own labels), so each checkpoint needs a real consistency proof.
///
/// Every anchor of the test is cosigned; the cosignatures are charged at
/// the production rate, `threshold` of them every `witnessAnchorMs` of
/// the threshold (one every two hours, whatever the threshold) and at
/// each final.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_client_stays_within_the_data_budget() {
    Box::pin(idle_client_within_budget(0)).await;
}

/// The same with four independent witnesses, three of them required.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_client_stays_within_the_data_budget_under_three_witnesses() {
    Box::pin(idle_client_within_budget(4)).await;
}

/// The idle budget with `independent` witnesses (none: the server's own).
async fn idle_client_within_budget(independent: usize) {
    const PING_MS: u64 = 2_000;
    const PUSH_MS: u64 = 10_000;
    const PERIODS: u64 = 3;
    const SLOT_MS: u64 = 15_000;
    const WINDOW_MS: u64 = 3_000;
    let dir = std::env::temp_dir().join(format!("qxp-idle-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let mut keys = Vec::new();
    let mut listeners = Vec::new();
    for i in 0..independent {
        keys.push(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, qxp_planes::witness::load_key(&dir.join(format!("w{i}.key")), true).unwrap().public()));
        listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let planes = Planes::start(Options {
        feed_ping_ms: PING_MS,
        checkpoint_push_ms: PUSH_MS,
        slot_ms: SLOT_MS,
        rotation_window_ms: WINDOW_MS,
        witnesses: keys,
        feed_witnesses: listeners.iter().map(|l| format!("http://{}", l.local_addr().unwrap())).collect(),
        witness_anchor_ms: Some(PUSH_MS),
        ..Options::default()
    })
    .await;
    for (i, listener) in listeners.into_iter().enumerate() {
        common::start_witness(&planes, &dir, i, listener).await;
    }
    let (a, b) = pair(&planes).await;
    // The growing pair does not follow the feed: only Carol's feed counts.
    b.feed.close().await;
    let common::Peer { client: mut alice, feed: alice_feed, contact } = a;
    alice_feed.close().await;

    // Carol: an idle client (no conversation, nothing watched), every
    // connection of hers through the meter.
    let meter = Meter::start(planes.proxy.addr).await;
    let mut config = planes.client_config();
    let epoch_window = u64::from(config.feed_epoch_window);
    let threshold = u64::from(config.witness_threshold);
    assert_eq!(threshold, if independent == 0 { 1 } else { 3 });
    let ours = format!("ws://{}", meter.addr);
    for url in [&mut config.guichet_url, &mut config.poste_rpc_url, &mut config.poste_feed_url] {
        *url = url.replacen(&planes.ws_base, &ours, 1);
    }
    let mut carol = Client::new(config, NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut feed = carol.connect_feed().await.unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let local = tokio::task::LocalSet::new();
    let measured = local
        .run_until(async {
            // The feed grows: Alice sends to Bob all along.
            let growing = stop.clone();
            let grower = tokio::task::spawn_local(async move {
                let mut i = 0u32;
                while !growing.load(Ordering::SeqCst) {
                    i += 1;
                    send(&mut alice, &contact, &format!("grow-{i:04}")).await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                i
            });
            // Warm-up: one checkpoint period, the tree already growing.
            idle(&mut carol, &mut feed, Instant::now() + Duration::from_millis(PUSH_MS)).await.unwrap();
            // The measurement starts 2 s after a slot boundary: the
            // connection of each slot opens in the rotation window before
            // it, so the window then holds the openings of exactly its
            // two boundaries, whatever the phase of the slots. Started at
            // any time, a boundary in its first 3 s could have opened its
            // connection before it, and the last one's after its end.
            let phase = qxp_planes::now_ms() % SLOT_MS;
            idle(&mut carol, &mut feed, Instant::now() + Duration::from_millis((SLOT_MS + 2_000 - phase) % SLOT_MS)).await.unwrap();
            // Warm-up + drain before the measurement boundary (the `idle(PUSH_MS)`
            // warm-up and realignment above plus this settle `maintenance`): let any
            // background work finish so no `/v2/poste/rpc` request is
            // outstanding or scheduled at `start`, without moving `start`
            // off the slot boundary + 2 s.
            carol.maintenance().await.unwrap();
            // Precise boundary: `start` is the instant after the drain; any
            // RPC already in flight has fully drained, so raw bytes recorded
            // after `start` are appended after `raw_at_start` and counted;
            // raw recorded before it is not. Nothing is lost, nothing arbitrary.
            let (raw_at_start, frames_at_start) = {
                let seen = meter.seen.lock().unwrap();
                (seen.raw.len(), seen.frames.len())
            };
            let size_start = carol.feed_state().tree_size();
            let verified_start = carol.diagnostics().feed_counts.verified;
            let start = Instant::now();
            let end = start + Duration::from_millis(PERIODS * PUSH_MS);
            idle(&mut carol, &mut feed, end).await.unwrap();
            let size_end = carol.feed_state().tree_size();
            let verified = carol.diagnostics().feed_counts.verified - verified_start;
            stop.store(true, Ordering::SeqCst);
            let sent = grower.await.unwrap();
            // A day later the feed rotates: the client checks the final
            // checkpoints once, on the request channel.
            let rotated_at = Instant::now();
            planes.poste.hub.tick_at(qxp_planes::now_ms() + DAY_MS).await.unwrap();
            let deadline = rotated_at + Duration::from_secs(60);
            let answered = || {
                let seen = meter.seen.lock().unwrap();
                seen.frames.iter().any(|f| f.at >= rotated_at && !f.up && f.opcode == WS_BINARY && !seen.paths[f.conn].ends_with("/feed"))
            };
            while !answered() {
                assert!(Instant::now() < deadline, "no check of the final checkpoints after the rotation");
                idle(&mut carol, &mut feed, Instant::now() + Duration::from_millis(200)).await.unwrap();
            }
            idle(&mut carol, &mut feed, Instant::now() + Duration::from_secs(1)).await.unwrap();
            (start, end, size_start, size_end, verified, sent, rotated_at, raw_at_start, frames_at_start)
        })
        .await;
    let (start, end, size_start, size_end, verified, sent, rotated_at, raw_at_start, _frames_at_start) = measured;

    let seen = std::mem::take(&mut *meter.seen.lock().unwrap());
    let is_feed = |c: usize| seen.paths[c].ends_with("/feed");
    let feeds: Vec<usize> = (0..seen.paths.len()).filter(|c| is_feed(*c)).collect();
    let first_frame = |c: usize| seen.frames.iter().find(|f| f.conn == c).map(|f| f.at);
    // Connections opened during the measurement: one per slot rotation.
    let opened: Vec<usize> = feeds.iter().copied().filter(|c| first_frame(*c).is_some_and(|at| at >= start && at < end)).collect();
    let window: Vec<&Frame> = seen.frames.iter().filter(|f| f.at >= start && f.at < end && is_feed(f.conn)).collect();
    // Only raw appended after `raw_at_start`, in `[start,end)`, non-feed.
    let others: u64 = seen
        .raw
        .get(raw_at_start..)
        .unwrap_or(&[])
        .iter()
        .filter(|(at, c, _, _)| *at >= start && *at < end && !is_feed(*c))
        .map(|(_, _, _, n)| *n as u64)
        .sum();
    let raw_feed: u64 = seen
        .raw
        .iter()
        .filter(|(at, c, _, _)| *at >= start && *at < end && is_feed(*c))
        .map(|(_, _, _, n)| *n as u64)
        .sum();

    let has = |f: &Frame, code: u8| f.opcode == WS_BINARY && f.ops.contains(&code);
    // A new connection's first checkpoints (the latest anchor, then the
    // current one, sent right after SUBSCRIBED) and its consistency check
    // belong to the rotation, not to the checkpoint cadence.
    let opening = |f: &Frame, code: u8| {
        if !opened.contains(&f.conn) {
            return false;
        }
        if code == op::CHECKPOINT && !f.up && has(f, code) {
            // The Poste sends them before the session loop starts, and
            // that loop sends the first ping one interval later: the
            // checkpoints before the connection's first ping, by order
            // on the wire (a time bound after the first frame, 500 ms,
            // took a periodic checkpoint for an opening one, and the
            // other way round, when the machine was loaded).
            let down: Vec<&&Frame> = window.iter().filter(|x| x.conn == f.conn && !x.up).collect();
            let first_ping = down.iter().position(|x| x.opcode == WS_PING).unwrap_or(down.len());
            return down[..first_ping].iter().filter(|x| has(x, code)).take(2).any(|x| std::ptr::eq(**x, f));
        }
        window.iter().find(|x| x.conn == f.conn && x.up == f.up && has(x, code)).is_some_and(|x| std::ptr::eq(*x, f))
    };
    let periodic = |f: &Frame, code: u8| has(f, code) && !opening(f, code);
    let (ping_b, pings) = total(&window, |f| !f.up && f.opcode == WS_PING);
    let (pong_b, pongs) = total(&window, |f| f.up && f.opcode == WS_PONG);
    let (cp_b, cps) = total(&window, |f| !f.up && periodic(f, op::CHECKPOINT));
    let (req_b, reqs) = total(&window, |f| f.up && periodic(f, op::PROOF_REQ));
    let (proof_b, proofs) = total(&window, |f| !f.up && periodic(f, op::PROOF));
    let (cosig_b, cosigs) = total(&window, |f| !f.up && has(f, op::FEED_COSIGNATURE));
    let steady = ping_b + pong_b + cp_b + req_b + proof_b;
    // Everything else on the feed connections: upgrades, HELLO/WELCOME,
    // SUBSCRIBE/SUBSCRIBED, WATCH_SET, first checkpoints and their proofs,
    // GOAWAY and close frames of the old connections. Cosignatures are
    // charged on their own below.
    let rotation_b = raw_feed - steady - cosig_b;
    let rotation_ops: Vec<(bool, u8, usize, Vec<u8>)> = window
        .iter()
        .filter(|f| {
            !matches!(f.opcode, WS_PING | WS_PONG)
                && !periodic(f, op::CHECKPOINT)
                && !periodic(f, op::PROOF_REQ)
                && !periodic(f, op::PROOF)
                && !has(f, op::FEED_COSIGNATURE)
        })
        .map(|f| (f.up, f.opcode, f.wire, f.ops.clone()))
        .collect();
    let allowed = [op::HELLO, op::WELCOME, op::SUBSCRIBE, op::SUBSCRIBED, op::WATCH_SET, op::CHECKPOINT, op::PROOF_REQ, op::PROOF, op::GOAWAY, op::COVER];
    let unexpected: Vec<&(bool, u8, usize, Vec<u8>)> =
        rotation_ops.iter().filter(|(_, opcode, _, ops)| *opcode == WS_BINARY && ops.iter().any(|o| !allowed.contains(o))).collect();
    let hashes: Vec<usize> = window.iter().filter(|f| has(f, op::PROOF)).map(|f| f.proof_hashes).collect();
    let sizes = |f: &dyn Fn(&Frame) -> bool| -> Vec<usize> {
        let mut v: Vec<usize> = window.iter().filter(|x| f(x)).map(|x| x.wire).collect();
        v.sort_unstable();
        v.dedup();
        v
    };

    // Scaled cadence held: one ping per interval and connection, at least
    // one periodic checkpoint, one rotation per slot boundary.
    let expected_pings = PERIODS * PUSH_MS / PING_MS;
    assert!(pings + 2 >= expected_pings, "{pings} pings for {expected_pings}");
    assert!(pongs + 2 >= pings, "{pongs} pongs for {pings} pings");
    assert!(cps >= 1, "no periodic checkpoint");
    let boundaries = PERIODS * PUSH_MS / SLOT_MS;
    let rotations = opened.len() as u64;
    assert!((boundaries..=boundaries + 1).contains(&rotations), "{rotations} connections opened for {boundaries} slot boundaries: {:?}", seen.paths);
    // Every checkpoint was checked for consistency against a grown tree,
    // except an anchor that came on both connections of a rotation: the
    // second copy is a size already verified, and needs no proof.
    assert_eq!(reqs, proofs, "a proof for each request");
    let cp_frames: Vec<(usize, u128, bool)> = window
        .iter()
        .filter(|f| !f.up && has(f, op::CHECKPOINT))
        .map(|f| (f.conn, f.at.saturating_duration_since(start).as_millis(), opening(f, op::CHECKPOINT)))
        .collect();
    assert!(
        reqs >= 1 && reqs <= cps && cps <= reqs + rotations,
        "{reqs} consistency proofs for {cps} checkpoints; checkpoints (connection, ms after start, opening): {cp_frames:?}"
    );
    assert!(verified >= reqs, "{verified} consistency proofs verified for {reqs} asked");
    assert!(size_end > size_start, "the feed must grow during the measurement");
    assert!(unexpected.is_empty(), "unexpected frames of an idle client: {unexpected:?}");
    // Each cosignature alone in a message of the 4 608 tier, at least one
    // anchor's worth of them.
    assert!(cosigs >= threshold, "{cosigs} cosignatures for a threshold of {threshold}");
    assert_eq!(sizes(&|f| has(f, op::FEED_COSIGNATURE)), [4_612], "one cosignature per 4 608 message");
    let other_conns: Vec<(&str, u128)> = (0..seen.paths.len())
        .filter(|c| !is_feed(*c) && seen.raw.iter().any(|(at, x, _, _)| x == c && *at >= start && *at < end))
        .map(|c| (seen.paths[c].as_str(), seen.raw.iter().find(|(_, x, _, _)| *x == c).map_or(0, |(at, ..)| at.saturating_duration_since(start).as_millis())))
        .collect();
    assert_eq!(others, 0, "an idle client opened other connections (path, ms after start): {other_conns:?}; {:?}", carol.diagnostics());

    // Production cadence: one connection an hour, alive from a random
    // time in the 2-min window before its slot to 2 min after it (64 min
    // at most): 64 pings, the 4 periodic checkpoints of its life (at 15,
    // 30, 45 and 60 min), the daily epoch boundaries (charged as full
    // periods), and its opening and closing.
    let per_ping = (ping_b + pong_b) as f64 / pings as f64;
    // Each checkpoint charged with a proof, whether one was needed or not.
    let per_period = cp_b as f64 / cps as f64 + (req_b + proof_b) as f64 / reqs as f64;
    let per_rotation = rotation_b as f64 / rotations as f64;
    let overlap_ms = 2 * qxp_core::label::PROVISIONAL_SLOT_SETTINGS.rotation_window_ms;
    let pings_h = ((HOUR_MS + overlap_ms) / FEED_PING_MS) as f64;
    let periods_h = (HOUR_MS / CHECKPOINT_PUSH_MS) as f64 + BOUNDARY_CHECKPOINTS_PER_DAY as f64 / 24.0;
    // Not on loopback: the TLS 1.3 handshake of each new connection with
    // X25519MLKEM768 (estimate: 1 216 B key share up, 1 120 B down, a
    // certificate chain of about 3 kB and the finished messages).
    const TLS_HANDSHAKE_EST: f64 = 6_200.0;
    // The epoch check: every byte of the request channel after the
    // rotation (upgrade and handshake when a connection was opened), one
    // final checkpoint per message. The test feed has fewer rotated
    // epochs than the window: each missing final is charged one more
    // message of the size measured.
    let check: Vec<&Frame> = seen.frames.iter().filter(|f| f.at >= rotated_at && !is_feed(f.conn)).collect();
    let check_raw: u64 = seen.raw.iter().filter(|(at, c, _, _)| *at >= rotated_at && !is_feed(*c)).map(|(_, _, _, n)| *n as u64).sum();
    let check_conns = (0..seen.paths.len()).filter(|c| !is_feed(*c) && first_frame(*c).is_some_and(|at| at >= rotated_at)).count() as u64;
    // The finals only: their cosignatures came on the feed at the
    // rotation (a final is an anchor), so the client asks for none.
    let final_frame = check.iter().filter(|f| !f.up && f.opcode == WS_BINARY).map(|f| f.wire as u64).max().unwrap();
    let finals = check.iter().filter(|f| !f.up && f.opcode == WS_BINARY && f.wire as u64 == final_frame).count() as u64;
    assert!((1..=epoch_window).contains(&finals), "{finals} final checkpoints for a window of {epoch_window}");
    let per_check = check_raw + (epoch_window - finals) * final_frame;
    let per_check_tls = per_check as f64 + check_conns as f64 * TLS_HANDSHAKE_EST;
    let checks_h = ROTATIONS_PER_DAY as f64 / 24.0;
    // `threshold` cosignatures every production anchor period, and those
    // of the final pushed at each rotation.
    let per_cosig = cosig_b as f64 / cosigs as f64;
    let anchors_h = HOUR_MS as f64 / qxp_core::client::max_witness_anchor_ms(u32::try_from(threshold).unwrap()) as f64 + checks_h;
    let witness_h = per_cosig * threshold as f64 * anchors_h;
    let per_hour = per_ping * pings_h + per_period * periods_h + per_rotation + TLS_HANDSHAKE_EST + per_check_tls * checks_h + witness_h;
    // The test tree is small (a few hashes per proof, smallest tier). A
    // daily epoch holds up to 65 536 items: charge every PROOF at the tier
    // of the largest one the wire allows (a batch of pushed paths).
    let mut largest = MessageBuilder::new(Direction::ServerToClient);
    largest.push(op::PROOF, Flags::NONE, u64::MAX, &[0u8; PROOF_BATCH_MAX_LEN]).unwrap();
    let largest_proof = largest.finish().unwrap().len() as u64 + 4;
    let worst_period = cp_b as f64 / cps as f64 + req_b as f64 / reqs as f64 + largest_proof as f64;
    let (open_proof_b, open_proofs) = total(&window, |f| !f.up && opening(f, op::PROOF));
    assert_eq!(open_proofs, rotations, "one consistency proof per new connection");
    let worst_rotation = per_rotation - open_proof_b as f64 / open_proofs as f64 + largest_proof as f64;
    let worst_hour = per_ping * pings_h + worst_period * periods_h + worst_rotation + TLS_HANDSHAKE_EST + per_check_tls * checks_h + witness_h;
    // Saturated feed: the epoch checks it costs, capped. The two boundary
    // checkpoints every rotation pushes on the feed connection, and the
    // final's cosignatures after them, are left at the daily rotation's
    // here: they come from the feed's rotation rate, not from the epoch
    // check, and are a separate item of the budget.
    let capped_h = CHECKS_PER_DAY_MAX.min(SATURATED_ROTATIONS_PER_DAY) as f64 / 24.0;
    let saturated_hour = per_hour + per_check_tls * (capped_h - checks_h);
    let saturated_worst = worst_hour + per_check_tls * (capped_h - checks_h);
    eprintln!("idle budget, witness threshold {threshold} (scaled: ping {PING_MS} ms, checkpoint {PUSH_MS} ms, slot {SLOT_MS} ms, {PERIODS} periods):");
    eprintln!("  ping frames {pings} x {:?} B = {ping_b} B; pong frames {pongs} x {:?} B = {pong_b} B", sizes(&|f| f.opcode == WS_PING), sizes(&|f| f.opcode == WS_PONG));
    eprintln!("  CHECKPOINT {cps} x {:?} B = {cp_b} B", sizes(&|f| has(f, op::CHECKPOINT)));
    eprintln!("  PROOF_REQ {reqs} x {:?} B = {req_b} B", sizes(&|f| has(f, op::PROOF_REQ)));
    eprintln!("  PROOF {proofs} x {:?} B = {proof_b} B, hashes per proof {hashes:?}", sizes(&|f| has(f, op::PROOF)));
    eprintln!("  rotations {rotations}: {rotation_b} B ({per_rotation:.0} B each, upgrade and close included); frames {rotation_ops:?}");
    eprintln!("  raw TCP payload of the feed {raw_feed} B, other connections {others} B");
    eprintln!(
        "  epoch check after a rotation: {check_raw} B on {check_conns} new connection(s), frames {:?}; {finals} final(s) of {final_frame} B, window {epoch_window}: {per_check} B, {per_check_tls:.0} B with TLS (est.), x {ROTATIONS_PER_DAY}/day",
        check.iter().map(|f| (f.up, f.opcode, f.wire)).collect::<Vec<_>>()
    );
    eprintln!(
        "  witness cosignatures: {cosigs} x {per_cosig:.0} B in the measurement; {threshold} per anchor x {anchors_h:.3} anchors and finals/h = {witness_h:.0} B/h"
    );
    eprintln!("  verified tree {size_start} -> {size_end} items ({sent} messages sent by Alice)");
    eprintln!(
        "  per ping {per_ping:.1} B x {pings_h} + per checkpoint period {per_period:.1} B x {periods_h:.3} + rotation {per_rotation:.0} B + TLS {TLS_HANDSHAKE_EST} B (est.) + epoch check {per_check_tls:.0} B x {checks_h:.4} + cosignatures {witness_h:.0} B = {per_hour:.0} B/h (budget {BUDGET_BYTES_PER_HOUR} B/h)"
    );
    eprintln!("  with every PROOF at the largest ({largest_proof} B): period {worst_period:.0} B, rotation {worst_rotation:.0} B, {worst_hour:.0} B/h");
    eprintln!("  per day: {:.0} B, worst {:.0} B", per_hour * 24.0, worst_hour * 24.0);
    eprintln!(
        "  saturated feed ({SATURATED_ROTATIONS_PER_DAY} rotations/day, {CHECKS_PER_DAY_MAX} check/day, boundary checkpoints not charged): {saturated_hour:.0} B/h, worst {saturated_worst:.0} B/h ({:.0} B/day)",
        saturated_worst * 24.0
    );
    eprintln!("  not measured: TCP/IP headers and ACKs, TLS records (loopback, plain ws); cover items of shared buckets");
    // With the witness cosignatures of the anchors: the base at most 48 500 B/h, leaving
    // room for the cover items of shared buckets; the worst case in
    // budget.
    let check_h = per_check_tls * checks_h;
    let parts = format!("epoch check {check_h:.0} B/h, cosignatures {witness_h:.0} B/h of it");
    for (case, base, worst) in [("daily rotation", per_hour, worst_hour), ("saturated feed", saturated_hour, saturated_worst)] {
        assert!(base <= 48_500.0, "{case}: {base:.0} B/h over the 48 500 B/h base ({parts})");
        assert!(worst < BUDGET_BYTES_PER_HOUR as f64, "{case}: {worst:.0} B/h over the budget ({parts})");
    }
    feed.close().await;
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Delivery is not slower. At the production cadence (an anchor every
/// 15 min), an item for a watched label is pushed with its covering
/// checkpoint and its inclusion path at once, and released after the
/// checkpoint's consistency proof: the client asks nothing per item.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_comes_with_its_covering_checkpoint_at_once() {
    let options = Options::default();
    assert_eq!((options.checkpoint_push_ms, options.feed_ping_ms), (CHECKPOINT_PUSH_MS, FEED_PING_MS));
    let planes = Planes::start(options).await;
    let relay = common::hostile::FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut a, mut b) = common::pair_with_config(&planes, bob_config).await;
    for i in 1..=3 {
        let before = b.client.diagnostics().feed_counts.checkpoints;
        let text = format!("now-{i}");
        let t0 = Instant::now();
        send(&mut a.client, &a.contact, &text).await;
        sync_until(&mut b.client, &mut b.feed, "the message", |c| received(c, &b.contact, &text)).await;
        let took = t0.elapsed();
        assert!(b.client.diagnostics().feed_counts.checkpoints > before, "released without a new checkpoint");
        // The checkpointer signs every 200 ms in tests; 15 min would time
        // `sync_until` out at 60 s.
        assert!(took < Duration::from_secs(10), "message {i} took {took:?}");
        eprintln!("message {i} delivered and proven in {took:?}");
    }
    let d = b.client.diagnostics();
    assert_eq!(d.drops.proof_missing, 0);
    let asked: Vec<ProofReq> = relay
        .log()
        .connections()
        .iter()
        .flat_map(|c| c.records.iter().filter(|r| r.op == op::PROOF_REQ).map(|r| ProofReq::decode(&r.body).unwrap()))
        .collect();
    assert!(asked.iter().all(|p| p.kind == PROOF_CONSISTENCY), "{asked:?}");
    assert!(asked.len() as u64 <= d.feed_counts.checkpoints, "{} requests for {} checkpoints", asked.len(), d.feed_counts.checkpoints);
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// The Poste drops a feed connection that answers no ping (a client
/// that never reads sends no pong); one that reads stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_client_that_answers_no_ping_is_dropped() {
    const PING_MS: u64 = 500;
    let planes = Planes::start(Options {
        feed_ping_ms: PING_MS,
        ..Options::default()
    })
    .await;
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut dave = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    dave.register("dave", "dave long password", "Dave").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    let mut dave_feed = dave.connect_feed().await.unwrap();
    // Dave does not read for six intervals; Carol does.
    let until = Instant::now() + Duration::from_millis(6 * PING_MS);
    while Instant::now() < until {
        assert_eq!(carol.sync_feed(&mut carol_feed, 50).await.unwrap(), FeedStatus::Continue);
    }
    let t0 = Instant::now();
    // Closed by the Poste: its close frame, or a reset once Dave's queued
    // pongs hit the closed socket.
    match dave.sync_feed(&mut dave_feed, 5_000).await {
        Ok(FeedStatus::Reconnect) | Err(qxp_core::CoreError::Network(_)) => {}
        other => panic!("Dave was not dropped: {other:?}"),
    }
    assert!(t0.elapsed() < Duration::from_secs(2), "the close was already queued");
    carol_feed.close().await;
    dave_feed.close().await;
    planes.cleanup().await;
}

/// Bytes on the wire of every connection of a meter, both directions.
fn meter_bytes(meter: &Meter) -> u64 {
    meter.seen.lock().unwrap().raw.iter().map(|(_, _, _, n)| *n as u64).sum()
}

/// Receipts against the budget (B1). Receipts only
/// answer messages and count as message traffic: an idle
/// client sends and receives none, so the idle budget does not move (the
/// idle test above sees no frame but pings and checkpoints; here an idle
/// minute after the exchange deposits nothing). Measured on the real
/// sockets of two clients, everything included (token refills, the
/// sender's own item, checkpoints): a receipt carried by a reply costs
/// nothing beyond the reply; one that leaves alone costs one deposit and
/// one item, no more than a text. The overhead per message received is
/// printed for both, with the hourly figure at the load-test rate of
/// (50 items per user per day) when every receipt leaves
/// alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipts_leave_the_idle_budget_unchanged() {
    const ITEMS_PER_USER_PER_DAY: f64 = 50.0;
    const ROUNDS: usize = 4;
    // Inside one slot: a rotation (the last two minutes of an hour with the
    // default slots) adds a connection per client to whichever phase it
    // falls in.
    let planes = Planes::start(Options::one_slot()).await;
    let (alice_meter, bob_meter) = (Meter::start(planes.proxy.addr).await, Meter::start(planes.proxy.addr).await);
    let through = |meter: &Meter, receipt_delay_ms: (u64, u64)| {
        let mut config = planes.client_config();
        let ours = format!("ws://{}", meter.addr);
        for url in [&mut config.guichet_url, &mut config.poste_rpc_url, &mut config.poste_feed_url] {
            *url = url.replacen(&planes.ws_base, &ours, 1);
        }
        config.receipt_delay_ms = Some(receipt_delay_ms);
        config
    };
    // Bob's receipts leave alone after 1-4 s; Alice's would wait 10 min,
    // so hers ride on her replies.
    let (mut a, mut b) = common::pair_of(
        through(&alice_meter, (600_000, 600_000)),
        NativePlatform::boxed(),
        through(&bob_meter, (1_000, 4_000)),
        NativePlatform::boxed(),
    )
    .await;
    for client in [&mut a.client, &mut b.client] {
        let mut s = client.settings();
        s.read_receipts = true;
        client.set_settings(s);
    }
    let read_on = |c: &Client, contact: &str, text: &str| {
        let records = c.messages(contact);
        c.message_views(&records)
            .iter()
            .zip(&records)
            .any(|(v, r)| r.text() == Some(text) && v.status == qxp_core::model::MessageState::Read)
    };
    let both = || meter_bytes(&alice_meter) + meter_bytes(&bob_meter);
    // Lets every own item and checkpoint come back.
    async fn settle(a: &mut common::Peer, b: &mut common::Peer) {
        let until = Instant::now() + Duration::from_millis(1_500);
        while Instant::now() < until {
            a.client.sync_feed(&mut a.feed, 100).await.unwrap();
            b.client.sync_feed(&mut b.feed, 100).await.unwrap();
        }
    }
    let (mut texts, mut alone, mut replies) = (0u64, 0u64, 0u64);
    for i in 0..ROUNDS {
        // A text from Alice, its receipt from Bob alone.
        let text = format!("q-{i}");
        let start = both();
        send(&mut a.client, &a.contact, &text).await;
        sync_until(&mut a.client, &mut a.feed, "alice's text ordered", |c| c.pending_deposits() == 0).await;
        // Bob reads the feed without his background work: the receipt waits.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !received(&b.client, &b.contact, &text) {
            assert!(Instant::now() < deadline, "bob never got {text}");
            b.client.sync_feed(&mut b.feed, 200).await.unwrap();
        }
        settle(&mut a, &mut b).await;
        texts += both() - start;
        let id = b.client.messages(&b.contact).into_iter().find(|m| m.text() == Some(text.as_str())).unwrap().id;
        b.client.mark_read(qxp_core::model::ConversationId::from_text(&b.contact).unwrap(), id).unwrap();
        let start = both();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !read_on(&a.client, &a.contact, &text) {
            assert!(Instant::now() < deadline, "alice never saw {text} read: {:?}", a.client.diagnostics());
            let _ = b.client.maintenance().await;
            a.client.sync_feed(&mut a.feed, 100).await.unwrap();
            b.client.sync_feed(&mut b.feed, 100).await.unwrap();
        }
        settle(&mut a, &mut b).await;
        alone += both() - start;
        assert_eq!(b.client.diagnostics().receipts_sent, (i + 1) as u64, "one receipt, delivered and read together");

        // A text from Bob; Alice reads it and replies: the reply carries
        // her receipt.
        let text = format!("p-{i}");
        send(&mut b.client, &b.contact, &text).await;
        sync_until(&mut b.client, &mut b.feed, "bob's text ordered", |c| c.pending_deposits() == 0).await;
        sync_until(&mut a.client, &mut a.feed, "alice has it", |c| received(c, &a.contact, &text)).await;
        settle(&mut a, &mut b).await;
        let id = a.client.messages(&a.contact).into_iter().find(|m| m.text() == Some(text.as_str())).unwrap().id;
        a.client.mark_read(qxp_core::model::ConversationId::from_text(&a.contact).unwrap(), id).unwrap();
        let reply = format!("a-{i}");
        let start = both();
        send(&mut a.client, &a.contact, &reply).await;
        sync_until(&mut a.client, &mut a.feed, "alice's reply ordered", |c| c.pending_deposits() == 0).await;
        // Bob without his background work: his own receipt for the reply
        // waits, and leaves with his next one.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !(received(&b.client, &b.contact, &reply) && read_on(&b.client, &b.contact, &text)) {
            assert!(Instant::now() < deadline, "bob never saw {text} read");
            b.client.sync_feed(&mut b.feed, 100).await.unwrap();
        }
        settle(&mut a, &mut b).await;
        replies += both() - start;
    }
    let diagnostics = a.client.diagnostics();
    assert_eq!((diagnostics.receipts_sent, diagnostics.receipts_carried), (0, ROUNDS as u64), "alice's receipts all rode on replies");

    // Bob's last receipt (for Alice's last reply) leaves alone.
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.client.diagnostics().receipts_sent < ROUNDS as u64 + 1 {
        assert!(Instant::now() < deadline, "bob's last receipt");
        let _ = b.client.maintenance().await;
        b.client.sync_feed(&mut b.feed, 100).await.unwrap();
    }
    settle(&mut a, &mut b).await;
    let (diag_a, diag_b) = (a.client.diagnostics(), b.client.diagnostics());

    // An idle minute: no receipt is left to send, nothing is deposited.
    let seq = common::next_seq(&planes).await;
    let until = Instant::now() + Duration::from_secs(60);
    while Instant::now() < until {
        for p in [&mut a, &mut b] {
            let _ = p.client.maintenance().await;
            p.client.sync_feed(&mut p.feed, 200).await.unwrap();
        }
    }
    assert_eq!(common::next_seq(&planes).await, seq, "an idle pair deposits nothing");
    assert_eq!((a.client.diagnostics().receipts_sent, b.client.diagnostics().receipts_sent), (diag_a.receipts_sent, diag_b.receipts_sent));

    let rounds = ROUNDS as f64;
    let (per_text, per_alone, per_reply) = (texts as f64 / rounds, alone as f64 / rounds, replies as f64 / rounds);
    let carried_overhead = per_reply - per_text;
    let per_hour = ITEMS_PER_USER_PER_DAY / 24.0;
    eprintln!("receipts, {ROUNDS} rounds on both clients' sockets (sender + receiver):");
    eprintln!("  text {per_text:.0} B; receipt alone {per_alone:.0} B ({:.0} % of a text); reply carrying a receipt {per_reply:.0} B ({carried_overhead:+.0} B)", 100.0 * per_alone / per_text);
    eprintln!("  per message received: +{per_alone:.0} B when the receipt leaves alone, {carried_overhead:+.0} B when a reply carries it");
    eprintln!("  at {per_hour:.2} messages/h each way, every receipt alone: {:.0} B/h per client, message traffic (budget {BUDGET_BYTES_PER_HOUR} B/h covers idle only)", per_hour * per_alone);
    eprintln!("  not measured: TCP/IP headers and ACKs, TLS records (loopback, plain ws)");
    assert!(per_alone <= per_text * 1.1, "a receipt alone ({per_alone:.0} B) costs more than a text ({per_text:.0} B)");
    // Same deposit and item as a text: within the noise of refills.
    assert!(carried_overhead.abs() < 0.1 * per_text, "a carried receipt costs {carried_overhead:.0} B");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

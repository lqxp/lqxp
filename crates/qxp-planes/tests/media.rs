//! Media through the Studio and Pons, with the real planes and PostgreSQL:
//! a member opens a media session over the Studio's Noise channel, gets
//! TURN credentials and the relay's SDP answer, then talks RTP over real
//! UDP on 127.0.0.1 with Pons, which forwards payloads to the other members
//! byte for byte. Hostile requests and the admission budget.
//!
//! Run: `QXP_TEST_POSTGRES_URL=postgres://… cargo test -p qxp-planes --test media`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use common::{NativePlatform, Options, Planes};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::studio::studio_url;
use qxp_core::client::Client;
use qxp_core::noise::StaticPublic;
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_pons::native::{read_record, write_records, Down, NativeToken, Up};
use qxp_pons::turn::{TurnCredentials, TurnSecret};
use qxp_pons::TrackKind;
use qxp_wire::body::{
    CallJoin, CallJoined, CallRefused, CallRole, CallSignal, ErrorBody, ErrorCode, LayerChoice, LayerSelect, RefusalReason,
    MediaTransport, RelayBox, RelayKind, StreamLine, StreamLines, TurnGrant, CALL_JOIN_LEN, CALL_SIGNAL_LEN, LAYER_OFF, MEDIA_AUDIO, NATIVE_TOKEN_LEN,
    RELAY_PEER, SIGNAL_BOX_LEN,
};
use qxp_wire::{decode_message, op, Direction, Plane};
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::media::{Direction as MediaDirection, MediaKind, Mid};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{Extension, RtpWrite, SeqNo};
use str0m::{Candidate, Event, Input, Output, Rtc};

/// Every log event of this binary that qxp's production filter lets
/// through at `RUST_LOG=trace`, Pons and its WebRTC stack included.
fn captured_logs() -> &'static Arc<Mutex<Vec<u8>>> {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Layer as _;
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let sink = logs.clone();
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(move || LogSink(sink.clone()))
            .with_filter(qxp_planes::log_filter("trace"));
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer)).unwrap();
        logs
    })
}

struct LogSink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn poste_key(planes: &Planes) -> StaticPublic {
    let bytes = base64::engine::general_purpose::STANDARD.decode(&planes.pinned.poste_static).unwrap();
    StaticPublic::from_bytes(&bytes).unwrap()
}

async fn wallet(planes: &Planes, name: &str, tokens: u32) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(name, "a long enough password", name).await.unwrap();
    c.refill_tokens(Context::Call, qxp_planes::today(), tokens).await.unwrap();
    c
}

/// Joins `call_ref` on the Studio as an audio speaker.
async fn studio_member(planes: &Planes, wallet: &mut Client, call_ref: [u8; 32]) -> (Rpc, u32) {
    let url = studio_url(&planes.client_config().poste_rpc_url).unwrap();
    let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Studio, &poste_key(planes)).await.unwrap();
    let token = wallet.take_token(Context::Call).await.unwrap();
    let mut body = [0u8; CALL_JOIN_LEN];
    CallJoin { call_ref, token: &token, role: CallRole::Speaker, media: MEDIA_AUDIO }.encode(&mut body).unwrap();
    let answer = rpc.call(op::CALL_JOIN, &body).await.unwrap();
    assert_eq!(answer.op, op::CALL_JOINED);
    let peer = CallJoined::decode(&answer.body).unwrap().peer;
    assert_ne!(peer, RELAY_PEER);
    (rpc, peer)
}

const WEBRTC: u8 = MediaTransport::WebRtc as u8;

fn relay_body(kind: u8, content: &[u8]) -> Vec<u8> {
    let mut sealed = vec![0u8; SIGNAL_BOX_LEN];
    sealed[0] = kind;
    sealed[1..3].copy_from_slice(&(content.len() as u16).to_be_bytes());
    sealed[3..3 + content.len()].copy_from_slice(content);
    let mut body = vec![0u8; CALL_SIGNAL_LEN];
    CallSignal { peer: RELAY_PEER, sealed: &sealed }.encode(&mut body).unwrap();
    body
}

/// Asks the relay; returns the kind and content of its answer.
async fn ask_relay(rpc: &mut Rpc, kind: RelayKind, content: &[u8]) -> Result<(RelayKind, Vec<u8>), CoreError> {
    let answer = rpc.call(op::CALL_SIGNAL, &relay_body(kind as u8, content)).await?;
    assert_eq!(answer.op, op::CALL_SIGNAL, "unexpected answer op {:#x}", answer.op);
    let signal = CallSignal::decode(&answer.body).unwrap();
    assert_eq!(signal.peer, RELAY_PEER);
    let relay = RelayBox::decode(signal.sealed).unwrap();
    Ok((relay.kind, relay.content.to_vec()))
}

/// What the Studio pushed on `rpc` within `timeout_ms` of silence: stream
/// lines from the relay and error codes.
async fn pushed(rpc: &mut Rpc, timeout_ms: u64) -> (Vec<(bool, u32, u32, String)>, Vec<u16>) {
    let (mut lines, mut errors) = (Vec::new(), Vec::new());
    while let Ok(Some(plain)) = rpc.receive(timeout_ms).await {
        for r in decode_message(&plain, Direction::ServerToClient).unwrap().records() {
            match r.op {
                op::ERROR => errors.push(ErrorBody::decode(r.body).unwrap().code),
                op::CALL_SIGNAL => {
                    let s = CallSignal::decode(r.body).unwrap();
                    if s.peer != RELAY_PEER {
                        continue;
                    }
                    let relay = RelayBox::decode(s.sealed).unwrap();
                    assert_eq!(relay.kind, RelayKind::Streams);
                    for line in StreamLines::decode(relay.content).unwrap() {
                        lines.push(match line {
                            StreamLine::Added { stream, owner, slot, .. } => (true, stream, owner, slot.to_owned()),
                            StreamLine::Removed { stream } => (false, stream, 0, String::new()),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    (lines, errors)
}

/// A WebRTC member on its own 127.0.0.1 UDP socket: one sending audio
/// track, receive slots, a data channel. Its offer has no candidate, as a
/// relay-only browser shows only TURN addresses and Pons learns the source
/// from the checked STUN request.
struct Media {
    rtc: Rtc,
    socket: UdpSocket,
    addr: SocketAddr,
    own: Mid,
    slots: Vec<Mid>,
    pending: Option<SdpPendingOffer>,
    received: Vec<(Mid, Vec<u8>)>,
    seq: u64,
}

impl Media {
    fn new(slots: usize) -> (Self, String) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let mut rtc = Rtc::builder()
            .set_rtp_mode(true)
            .clear_codecs()
            .enable_opus(true, false)
            .clear_extension_map()
            .set_extension(1, Extension::RtpMid)
            .build(Instant::now());
        rtc.add_local_candidate(Candidate::host(addr, "udp").unwrap());
        let mut api = rtc.sdp_api();
        let own = api.add_media(MediaKind::Audio, MediaDirection::SendOnly, None, None, None);
        let slots = (0..slots).map(|_| api.add_media(MediaKind::Audio, MediaDirection::RecvOnly, None, None, None)).collect();
        api.add_channel("qxp".into());
        let (offer, pending) = api.apply().unwrap();
        let sdp = offer.to_sdp_string().lines().filter(|l| !l.starts_with("a=candidate:")).map(|l| format!("{l}\r\n")).collect();
        (Self { rtc, socket, addr, own, slots, pending: Some(pending), received: Vec::new(), seq: 1 }, sdp)
    }

    fn accept(&mut self, answer: &[u8]) {
        let answer = SdpAnswer::from_sdp_string(std::str::from_utf8(answer).unwrap()).unwrap();
        self.rtc.sdp_api().accept_answer(self.pending.take().unwrap(), answer).unwrap();
    }

    /// Drains str0m's output; called after every input, because in RTP
    /// mode str0m holds one received packet until the next poll.
    fn drain(&mut self) {
        loop {
            match self.rtc.poll_output().unwrap() {
                Output::Timeout(_) => break,
                Output::Transmit(t) => {
                    self.socket.send_to(&t.contents, t.destination).unwrap();
                }
                Output::Event(Event::RtpPacket(p)) => {
                    let mid = self.rtc.direct_api().stream_rx(&p.header.ssrc).map(|rx| rx.mid()).unwrap();
                    self.received.push((mid, p.payload.to_vec()));
                }
                Output::Event(_) => {}
            }
        }
    }

    fn pump(&mut self) {
        self.drain();
        let mut buf = [0u8; 2_000];
        while let Ok((n, source)) = self.socket.recv_from(&mut buf) {
            let Ok(contents) = buf[..n].try_into() else { continue };
            let input = Input::Receive(Instant::now(), Receive { proto: Protocol::Udp, source, destination: self.addr, contents });
            self.rtc.handle_input(input).unwrap();
            self.drain();
        }
        self.rtc.handle_input(Input::Timeout(Instant::now())).unwrap();
        self.drain();
    }

    fn send(&mut self, payload: &[u8]) {
        let pt = self.rtc.codec_config().params()[0].pt();
        let seq = self.seq;
        self.seq += 1;
        let own = self.own;
        let mut direct = self.rtc.direct_api();
        let tx = direct.stream_tx_by_mid(own, None).unwrap();
        tx.write_rtp(RtpWrite::new(pt, SeqNo::from(seq), (seq * 960) as u32, Instant::now(), payload.to_vec()));
    }
}

async fn pump_until(members: &mut [&mut Media], limit: Duration, done: impl Fn(&[&mut Media]) -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        for m in members.iter_mut() {
            m.pump();
        }
        if done(members) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    false
}

fn marker(i: u32) -> Vec<u8> {
    let mut p = b"SFRAME-CIPHERTEXT-".to_vec();
    p.extend_from_slice(&i.to_be_bytes());
    p.resize(86, 0xA5);
    p
}

/// Opens a media session and negotiates it; checks the TURN grant.
async fn open_media(planes: &Planes, rpc: &mut Rpc, slots: usize) -> Media {
    let (kind, grant) = ask_relay(rpc, RelayKind::Open, &[WEBRTC]).await.unwrap();
    assert_eq!(kind, RelayKind::Turn);
    let grant = TurnGrant::decode(&grant).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(grant.expires.abs_diff(now + qxp_pons::turn::TURN_TTL_SECS) <= 5, "{grant:?}");
    let (expiry, nonce) = grant.username.split_once(':').unwrap();
    assert_eq!(expiry.parse::<u64>().unwrap(), grant.expires);
    // Nothing but an expiry and 16 random bytes: no account, no call.
    assert_eq!(base64::engine::general_purpose::STANDARD.decode(nonce).unwrap().len(), 16);
    let secret = TurnSecret::new(planes.turn_secret.clone()).unwrap();
    assert!(TurnCredentials::check(&secret, grant.username, grant.password));
    assert_eq!(grant.urls, "turn:127.0.0.1:3478?transport=udp");

    let (mut media, offer) = Media::new(slots);
    let (kind, answer) = ask_relay(rpc, RelayKind::Offer, offer.as_bytes()).await.unwrap();
    assert_eq!(kind, RelayKind::Answer);
    // The relay offers its one address, never a member's.
    let pons_port = planes.pons.as_ref().unwrap().1.port();
    let answer_text = std::str::from_utf8(&answer).unwrap();
    assert!(answer_text.lines().filter(|l| l.starts_with("a=candidate:")).all(|l| l.contains(&format!(" {pons_port} typ host"))));
    assert!(!answer_text.contains(&media.addr.port().to_string()));
    media.accept(&answer);
    media
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_exchange_media_through_pons() {
    let logs = captured_logs().clone();
    let planes = Planes::start(Options { media_budget_kbps: Some(80_000), ..Options::default() }).await;
    let mut w = wallet(&planes, "media", 8).await;
    let call_ref = [0x42; 32];
    let (mut ra, peer_a) = studio_member(&planes, &mut w, call_ref).await;
    let (mut rb, _) = studio_member(&planes, &mut w, call_ref).await;
    let mut a = open_media(&planes, &mut ra, 2).await;
    let mut b = open_media(&planes, &mut rb, 2).await;
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(10), |ms| ms.iter().all(|m| m.rtc.is_connected())).await);

    // B learns which slot carries A's stream, named by A's Studio number,
    // once A sends on it.
    a.send(&marker(1_000));
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(5), |ms| !ms[1].received.is_empty()).await);
    let (lines, errors) = pushed(&mut rb, 1_000).await;
    assert!(errors.is_empty(), "{errors:?}");
    let [(true, stream, owner, slot)] = lines.as_slice() else { panic!("{lines:?}") };
    assert_eq!(*owner, peer_a);
    assert!(b.slots.iter().any(|m| m.to_string() == *slot));

    for i in 0..30 {
        a.send(&marker(i));
        a.pump();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(5), |ms| ms[1].received.len() >= 30).await);
    for i in 0..30 {
        assert!(b.received.iter().any(|(mid, p)| *p == marker(i) && b.slots.contains(mid)), "frame {i} altered or lost");
    }

    // B turns A's stream off: nothing more arrives; back on, it flows.
    let off = LayerSelect::new(&[LayerChoice { stream: *stream, layer: LAYER_OFF }]).unwrap();
    rb.push(op::LAYER_SELECT, &off.encode()).await.unwrap();
    assert_eq!(pushed(&mut rb, 300).await.1, Vec::<u16>::new());
    let before = b.received.len();
    for i in 100..110 {
        a.send(&marker(i));
        a.pump();
    }
    pump_until(&mut [&mut a, &mut b], Duration::from_millis(500), |_| false).await;
    assert_eq!(b.received.len(), before, "a stream turned off still arrived");
    let on = LayerSelect::new(&[LayerChoice { stream: *stream, layer: 0 }]).unwrap();
    rb.push(op::LAYER_SELECT, &on.encode()).await.unwrap();
    assert_eq!(pushed(&mut rb, 300).await.1, Vec::<u16>::new());
    a.send(&marker(200));
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(3), |ms| ms[1].received.iter().any(|(_, p)| *p == marker(200))).await);

    // A leaves the Studio: its media session closes and B's slot frees.
    ra.close().await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut removed = false;
    while !removed {
        assert!(Instant::now() < deadline, "B never saw A's stream removed");
        removed = pushed(&mut rb, 300).await.0.contains(&(false, *stream, 0, String::new()));
    }
    let (pons, _) = planes.pons.as_ref().unwrap();
    assert_eq!(pons.counters().await.unwrap().members, 1);
    rb.close().await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while pons.counters().await.unwrap().members != 0 {
        assert!(Instant::now() < deadline, "Pons kept a member after the Studio dropped it");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let c = pons.counters().await.unwrap();
    assert_eq!(c.budget_used_kbps, 0, "{c:?}");
    assert!(c.rtp_forwarded >= 32, "{c:?}");
    assert_eq!(planes.studio.counters.media_sessions.load(Ordering::Relaxed), 2);
    assert_eq!(planes.studio.counters.media_refused.load(Ordering::Relaxed), 0);
    // No member or relay address in any log line the server would write.
    let logs = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    let pons_port = planes.pons.as_ref().unwrap().1.port();
    for port in [pons_port, a.addr.port(), b.addr.port()] {
        assert!(!logs.contains(&format!(":{port}")), "port {port} logged");
    }
    assert!(!logs.contains("127.0.0.1"), "an address was logged");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_media_requests_are_refused_and_counted() {
    let planes = Planes::start(Options { media_budget_kbps: Some(80_000), ..Options::default() }).await;
    let mut w = wallet(&planes, "mallory", 8).await;
    let call_ref = [0x24; 32];
    let (mut m, _) = studio_member(&planes, &mut w, call_ref).await;
    let (mut other, _) = studio_member(&planes, &mut w, call_ref).await;
    let refused = |r: Result<(RelayKind, Vec<u8>), CoreError>| match r {
        Err(CoreError::Remote(code)) => code,
        other => panic!("{other:?}"),
    };

    // An offer before the session, and boxes only the relay may send.
    let (_, offer) = Media::new(1);
    assert_eq!(refused(ask_relay(&mut m, RelayKind::Offer, offer.as_bytes()).await), ErrorCode::NotFound as u16);
    for kind in [RelayKind::Turn, RelayKind::Answer, RelayKind::Streams, RelayKind::Native] {
        assert_eq!(refused(ask_relay(&mut m, kind, b"").await), ErrorCode::Invalid as u16, "{kind:?}");
    }
    // An unknown kind, junk after the content, opens that name no
    // transport or one that does not exist.
    let unknown = relay_body(9, b"");
    let mut trailing = relay_body(RelayKind::Open as u8, &[WEBRTC]);
    trailing[4 + SIGNAL_BOX_LEN - 1] = 1;
    let opens = [&b""[..], b"x", &[2], &[WEBRTC, 0]].map(|c| relay_body(RelayKind::Open as u8, c));
    for body in [unknown, trailing].into_iter().chain(opens) {
        assert_eq!(m.call(op::CALL_SIGNAL, &body).await.err(), Some(CoreError::Remote(ErrorCode::Invalid as u16)));
    }
    // Layers before any session.
    let select = LayerSelect::new(&[LayerChoice { stream: 1, layer: 0 }]).unwrap();
    m.push(op::LAYER_SELECT, &select.encode()).await.unwrap();
    assert_eq!(pushed(&mut m, 300).await.1, [ErrorCode::NotFound as u16]);

    // The session opens once.
    assert_eq!(ask_relay(&mut m, RelayKind::Open, &[WEBRTC]).await.unwrap().0, RelayKind::Turn);
    assert_eq!(refused(ask_relay(&mut m, RelayKind::Open, &[WEBRTC]).await), ErrorCode::Invalid as u16);
    // Offers that would show an address or who speaks, or are not text.
    let host = offer.replacen("a=mid:", "a=candidate:1 1 udp 2130706431 192.168.1.20 50000 typ host\r\na=mid:", 1);
    let level = offer.replacen("a=mid:", "a=extmap:9 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\na=mid:", 1);
    let dtx = offer.replacen("a=mid:", "a=fmtp:111 minptime=10;usedtx=1\r\na=mid:", 1);
    for bad in [host.as_bytes(), level.as_bytes(), &[0xff, 0xfe, b'v'], b"v=0\r\ngarbage"] {
        assert_eq!(refused(ask_relay(&mut m, RelayKind::Offer, bad).await), ErrorCode::Invalid as u16);
    }
    // A layer that does not exist.
    let mut select = LayerSelect::new(&[LayerChoice { stream: 1, layer: 0 }]).unwrap().encode();
    select[5] = 7;
    m.push(op::LAYER_SELECT, &select).await.unwrap();
    assert_eq!(pushed(&mut m, 300).await.1, [ErrorCode::Invalid as u16]);
    // DTX goes through in every media session; a second offer still does not.
    assert_eq!(ask_relay(&mut m, RelayKind::Offer, dtx.as_bytes()).await.unwrap().0, RelayKind::Answer);
    assert_eq!(refused(ask_relay(&mut m, RelayKind::Offer, offer.as_bytes()).await), ErrorCode::Invalid as u16);

    // None of it reached the other member: requests to the relay are
    // never relayed.
    let (lines, errors) = pushed(&mut other, 300).await;
    assert!(lines.is_empty() && errors.is_empty(), "{lines:?} {errors:?}");
    assert_eq!(planes.studio.counters.media_refused.load(Ordering::Relaxed), 19);

    // A spent call token opens nothing.
    let url = studio_url(&planes.client_config().poste_rpc_url).unwrap();
    let token = w.take_token(Context::Call).await.unwrap();
    for attempt in 0..2 {
        let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Studio, &poste_key(&planes)).await.unwrap();
        let mut body = [0u8; CALL_JOIN_LEN];
        CallJoin { call_ref, token: &token, role: CallRole::Speaker, media: MEDIA_AUDIO }.encode(&mut body).unwrap();
        let answer = rpc.call(op::CALL_JOIN, &body).await.unwrap();
        if attempt == 0 {
            assert_eq!(answer.op, op::CALL_JOINED);
        } else {
            assert_eq!(answer.op, op::CALL_REFUSED);
            assert_eq!(CallRefused::decode(&answer.body).unwrap().reason, RefusalReason::TokenInvalid);
        }
        rpc.close().await;
    }
    m.close().await;
    other.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_refuses_sessions_past_the_budget() {
    // A second audio member costs 172 kbit/s (86 each way); 200 holds one
    // such call.
    let planes = Planes::start(Options { media_budget_kbps: Some(200), ..Options::default() }).await;
    let mut w = wallet(&planes, "crowd", 8).await;
    let (mut a, _) = studio_member(&planes, &mut w, [1; 32]).await;
    let (mut b, _) = studio_member(&planes, &mut w, [1; 32]).await;
    assert_eq!(ask_relay(&mut a, RelayKind::Open, &[WEBRTC]).await.unwrap().0, RelayKind::Turn);
    assert_eq!(ask_relay(&mut b, RelayKind::Open, &[WEBRTC]).await.unwrap().0, RelayKind::Turn);

    // Another call: its first member costs nothing, its second is over.
    let (mut c, _) = studio_member(&planes, &mut w, [2; 32]).await;
    let (mut d, _) = studio_member(&planes, &mut w, [2; 32]).await;
    assert_eq!(ask_relay(&mut c, RelayKind::Open, &[WEBRTC]).await.unwrap().0, RelayKind::Turn);
    let answer = d.call(op::CALL_SIGNAL, &relay_body(RelayKind::Open as u8, &[WEBRTC])).await.unwrap();
    assert_eq!(answer.op, op::CALL_REFUSED);
    assert_eq!(CallRefused::decode(&answer.body).unwrap().reason, RefusalReason::CapacityFull);
    // The refused member is out of the Studio too.
    assert!(matches!(d.receive(5_000).await, Ok(None) | Err(_)));
    assert_eq!(planes.studio.counters.refused_capacity.load(Ordering::Relaxed), 1);
    let (pons, _) = planes.pons.as_ref().unwrap();
    let counters = pons.counters().await.unwrap();
    assert_eq!((counters.members, counters.budget_used_kbps, counters.refused_capacity), (3, 172, 1), "{counters:?}");

    // When the first call ends, its budget serves the next one.
    a.close().await;
    b.close().await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while pons.counters().await.unwrap().budget_used_kbps != 0 {
        assert!(Instant::now() < deadline, "budget not released");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (mut e, _) = studio_member(&planes, &mut w, [2; 32]).await;
    assert_eq!(ask_relay(&mut e, RelayKind::Open, &[WEBRTC]).await.unwrap().0, RelayKind::Turn);
    c.close().await;
    e.close().await;
    planes.cleanup().await;
}

/// A native member's stream to Pons, as the front would hand it over once
/// TLS ends.
async fn native_stream(planes: &Planes, rpc: &mut Rpc) -> tokio::io::DuplexStream {
    let (kind, token) = ask_relay(rpc, RelayKind::Open, &[MediaTransport::Native as u8]).await.unwrap();
    assert_eq!(kind, RelayKind::Native);
    assert_eq!(token.len(), NATIVE_TOKEN_LEN);
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    planes.pons.as_ref().unwrap().0.serve_native(theirs);
    let mut ours = ours;
    let hello = Up::Hello(NativeToken { id: token[..16].try_into().unwrap(), secret: token[16..].try_into().unwrap() });
    write_records(&mut ours, &[hello.encode()]).await.unwrap();
    ours
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_members_join_with_the_token_the_studio_hands_out() {
    let planes = Planes::start(Options { media_budget_kbps: Some(80_000), ..Options::default() }).await;
    let mut w = wallet(&planes, "tor-app", 4).await;
    let call_ref = [0x33; 32];
    let (mut a, peer_a) = studio_member(&planes, &mut w, call_ref).await;
    let (mut b, _) = studio_member(&planes, &mut w, call_ref).await;
    let mut a_stream = native_stream(&planes, &mut a).await;
    let mut b_stream = native_stream(&planes, &mut b).await;
    // The session is open: no second open, and no SDP on a native session.
    assert_eq!(ask_relay(&mut a, RelayKind::Open, &[MediaTransport::Native as u8]).await.err(), Some(CoreError::Remote(ErrorCode::Invalid as u16)));
    let (_, offer) = Media::new(1);
    assert_eq!(ask_relay(&mut a, RelayKind::Offer, offer.as_bytes()).await.err(), Some(CoreError::Remote(ErrorCode::Invalid as u16)));

    let payload = b"SFRAME-over-tor".to_vec();
    let track = Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 };
    write_records(&mut a_stream, &[track.encode()]).await.unwrap();
    // read_record is not cancel-safe: b's records come through a task.
    let (b_records, mut b_down) = tokio::sync::mpsc::channel(64);
    let b_reader = tokio::spawn(async move {
        while let Ok(record) = read_record(&mut b_stream).await {
            if b_records.send(record).await.is_err() {
                break;
            }
        }
    });
    // b may attach after a's first frames: a sends until one arrives as sent.
    let mut received = None;
    for i in 1..=100u32 {
        let frame = Up::Frame { track: 0, layer: 0, timestamp: i * 960, payload: payload.clone() };
        write_records(&mut a_stream, &[frame.encode()]).await.unwrap();
        if let Ok(Some((kind, body))) = tokio::time::timeout(Duration::from_millis(50), b_down.recv()).await {
            if let Down::Frame { stream, payload: p, .. } = Down::decode(kind, &body).unwrap() {
                assert_eq!(&p[..], &payload[..]);
                received = Some(stream.0);
                break;
            }
        }
    }
    let stream = received.expect("no frame from a reached b");
    // The Studio tells b that this stream is a's.
    let (lines, errors) = pushed(&mut b, 500).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert!(lines.iter().any(|l| l.0 && l.1 == stream && l.2 == peer_a), "{lines:?}");
    let pons = &planes.pons.as_ref().unwrap().0;
    let c = pons.counters().await.unwrap();
    assert_eq!((c.members, c.native_refused, c.native_no_hello), (2, 0, 0), "{c:?}");

    // Leaving the Studio ends the media session and closes the stream.
    a.close().await;
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if read_record(&mut a_stream).await.is_err() {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "native stream still open after the member left");
    b.close().await;
    b_reader.abort();
    planes.cleanup().await;
}

/// A screen shared in an audio call: both members joined with audio only,
/// so the sharer asks the relay to admit its screen line first; then its
/// screen reaches the other member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_audio_member_shares_its_screen_once_the_relay_admits_it() {
    let planes = Planes::start(Options { media_budget_kbps: Some(80_000), ..Options::default() }).await;
    let mut w = wallet(&planes, "screen-in-audio", 4).await;
    let call_ref = [0x34; 32];
    let (mut a, peer_a) = studio_member(&planes, &mut w, call_ref).await;
    let (mut b, _) = studio_member(&planes, &mut w, call_ref).await;
    let mut a_stream = native_stream(&planes, &mut a).await;
    let mut b_stream = native_stream(&planes, &mut b).await;
    assert_eq!(ask_relay(&mut a, RelayKind::Screen, &[]).await.unwrap(), (RelayKind::ScreenAdmission, vec![1]));

    let screen = Up::Track { track: 1, kind: TrackKind::Video, layers: 1 };
    write_records(&mut a_stream, &[screen.encode()]).await.unwrap();
    let (b_records, mut b_down) = tokio::sync::mpsc::channel(64);
    let b_reader = tokio::spawn(async move {
        while let Ok(record) = read_record(&mut b_stream).await {
            if b_records.send(record).await.is_err() {
                break;
            }
        }
    });
    let payload = b"SFRAME-screen".to_vec();
    let mut received = None;
    for i in 1..=100u32 {
        let frame = Up::Frame { track: 1, layer: 0, timestamp: i * 6000, payload: payload.clone() };
        write_records(&mut a_stream, &[frame.encode()]).await.unwrap();
        if let Ok(Some((kind, body))) = tokio::time::timeout(Duration::from_millis(50), b_down.recv()).await {
            if let Down::Frame { stream, payload: p, .. } = Down::decode(kind, &body).unwrap() {
                assert_eq!(&p[..], &payload[..]);
                received = Some(stream.0);
                break;
            }
        }
    }
    let stream = received.expect("a's screen never reached b");
    let (lines, errors) = pushed(&mut b, 500).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert!(lines.iter().any(|l| l.0 && l.1 == stream && l.2 == peer_a), "{lines:?}");
    let c = planes.pons.as_ref().unwrap().0.counters().await.unwrap();
    assert_eq!((c.members, c.native_malformed, c.refused_sources), (2, 0, 0), "{c:?}");
    a.close().await;
    b.close().await;
    b_reader.abort();
    planes.cleanup().await;
}

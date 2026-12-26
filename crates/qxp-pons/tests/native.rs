//! The `NativeTor` stream type against a real Pons task: native members on
//! in-memory streams, WebRTC members over UDP on 127.0.0.1.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{config, connect, pump_until, relay, Member};
use qxp_pons::native::{read_record, write_records, Down, NativeToken, Up, FLAG_MARKER, FLAG_PACKET, HELLO_TIMEOUT};
use qxp_pons::udp::{PonsHandle, MAX_PENDING_HELLO};
use qxp_pons::{CallKey, MediaMask, PeerNo, RosterLine, TrackKind};
use tokio::io::{AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};

const CALL: CallKey = CallKey([9; 32]);
const AUDIO: MediaMask = MediaMask { audio: true, video: false };
const AUDIO_VIDEO: MediaMask = MediaMask { audio: true, video: true };

struct Native {
    reader: ReadHalf<DuplexStream>,
    writer: WriteHalf<DuplexStream>,
}

impl Native {
    fn open(pons: &PonsHandle) -> Self {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        pons.serve_native(theirs);
        let (reader, writer) = tokio::io::split(ours);
        Self { reader, writer }
    }

    async fn join(pons: &PonsHandle, peer: u32, media: MediaMask) -> Self {
        let (_, token) = pons.admit_native(CALL, PeerNo(peer), media).await.unwrap();
        let mut n = Self::open(pons);
        n.send(&[Up::Hello(token)]).await;
        n
    }

    async fn send(&mut self, ups: &[Up]) {
        let records: Vec<Vec<u8>> = ups.iter().map(Up::encode).collect();
        write_records(&mut self.writer, &records).await.unwrap();
    }

    async fn recv(&mut self) -> Option<Down> {
        let (kind, body) = tokio::time::timeout(Duration::from_secs(5), read_record(&mut self.reader)).await.ok()?.ok()?;
        Some(Down::decode(kind, &body).unwrap())
    }

    /// The next record that is not a key-frame request.
    async fn recv_media(&mut self) -> Down {
        loop {
            match self.recv().await.expect("stream closed or silent") {
                Down::Keyframe { .. } => {}
                d => return d,
            }
        }
    }

    /// True once Pons closed the stream.
    async fn closed(&mut self) -> bool {
        matches!(tokio::time::timeout(Duration::from_secs(5), read_record(&mut self.reader)).await, Ok(Err(_)))
    }
}

fn frame(track: u8, i: u32) -> Up {
    let mut payload = b"SFRAME-".to_vec();
    payload.extend_from_slice(&i.to_be_bytes());
    payload.extend_from_slice(&[0x5A; 60]);
    Up::Frame { track, layer: 0, timestamp: i * 960, payload }
}

fn payload_of(up: &Up) -> &[u8] {
    match up {
        Up::Frame { payload, .. } => payload,
        _ => unreachable!(),
    }
}

/// Waits until Pons has handled everything sent so far.
async fn settle(pons: &PonsHandle) {
    for _ in 0..3 {
        pons.counters().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_and_statements_cross_between_native_members() {
    let (pons, _) = relay(config).await;
    let mut a = Native::join(&pons, 1, AUDIO).await;
    let mut b = Native::join(&pons, 2, AUDIO).await;
    a.send(&[Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 }]).await;
    b.send(&[Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 }]).await;
    settle(&pons).await;

    let sent: Vec<Up> = (0..50).map(|i| frame(0, i)).collect();
    a.send(&sent).await;
    let mut seqs = Vec::new();
    for up in &sent {
        let Down::Frame { layer, flags, seq, payload, .. } = b.recv_media().await else { panic!("not a frame") };
        assert_eq!((layer, flags), (0, FLAG_MARKER));
        assert_eq!(&payload[..], payload_of(up), "frame altered or out of order");
        seqs.push(seq);
    }
    assert!(seqs.windows(2).all(|w| w[1] == w[0].wrapping_add(1)), "{seqs:?}");

    b.send(&[frame(0, 7)]).await;
    let Down::Frame { payload, .. } = a.recv_media().await else { panic!("not a frame") };
    assert_eq!(&payload[..], payload_of(&frame(0, 7)));

    a.send(&[Up::Channel(b"statement".to_vec())]).await;
    assert_eq!(b.recv_media().await, Down::Channel { sender: PeerNo(1), data: b"statement".to_vec() });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roster_names_native_streams_and_key_frame_requests_reach_the_sender() {
    let (pons, _) = relay(config).await;
    let (a_admitted, a_token) = pons.admit_native(CALL, PeerNo(1), AUDIO_VIDEO).await.unwrap();
    let (b_admitted, b_token) = pons.admit_native(CALL, PeerNo(2), AUDIO).await.unwrap();
    let mut a = Native::open(&pons);
    a.send(&[Up::Hello(a_token), Up::Track { track: 1, kind: TrackKind::Video, layers: 3 }]).await;
    let mut b = Native::open(&pons);
    b.send(&[Up::Hello(b_token)]).await;
    settle(&pons).await;

    let roster = pons.take_roster(b_admitted.member).await.unwrap();
    let [RosterLine::Added { stream, owner, kind, .. }] = roster.as_slice() else { panic!("{roster:?}") };
    assert_eq!((*owner, *kind), (PeerNo(1), TrackKind::Video));
    assert!(pons.take_roster(a_admitted.member).await.unwrap().is_empty());

    // Layer 2 is not selected: while layer 0 is sent, only layer 0
    // reaches the receiver (a lone layer 2 would stand in for it).
    a.send(&[Up::Frame { track: 1, layer: 0, timestamp: 1, payload: vec![0; 300] }]).await;
    a.send(&[Up::Frame { track: 1, layer: 2, timestamp: 1, payload: vec![2; 900] }]).await;
    let Down::Frame { stream: got, layer, payload, .. } = b.recv_media().await else { panic!("not a frame") };
    assert_eq!((got, layer, payload.len()), (*stream, 0, 300));

    b.send(&[Up::Keyframe { stream: *stream }]).await;
    assert_eq!(a.recv().await, Some(Down::Keyframe { track: 1, layer: 0 }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_and_webrtc_members_hear_each_other() {
    let (pons, _) = relay(config).await;
    let admitted = pons.admit(CALL, PeerNo(1), AUDIO).await.unwrap();
    let (mut web, offer) = Member::with_video_slots(admitted.clone(), 1, 1);
    let answer = pons.accept_offer(admitted.member, offer).await.unwrap();
    web.accept(&answer);
    connect(&mut [&mut web]).await;
    let mut app = Native::join(&pons, 2, AUDIO_VIDEO).await;
    app.send(&[
        Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 },
        Up::Track { track: 1, kind: TrackKind::Video, layers: 1 },
    ])
    .await;
    settle(&pons).await;

    // App to browser: each audio frame is one RTP payload, unchanged.
    let sent: Vec<Up> = (0..20).map(|i| frame(0, i)).collect();
    app.send(&sent).await;
    let ok = pump_until(&mut [&mut web], Duration::from_secs(5), |ms| ms[0].received.len() >= 20).await;
    assert!(ok, "browser received {}", web.received.len());
    for up in &sent {
        assert!(web.received.iter().any(|(mid, p)| web.slots.contains(mid) && p == payload_of(up)), "frame lost or altered");
    }

    // App video cannot be packetized for a browser: dropped and counted.
    app.send(&[Up::Frame { track: 1, layer: 0, timestamp: 0, payload: vec![1; 500] }]).await;
    settle(&pons).await;
    assert_eq!(pons.counters().await.unwrap().native_video_to_webrtc, 1);

    // Browser to app: RTP payloads arrive flagged as packets.
    for i in 0..10u32 {
        web.send_rtp(&i.to_be_bytes());
        web.pump();
    }
    let mut got = Vec::new();
    for _ in 0..100 {
        if got.len() == 10 {
            break;
        }
        web.pump();
        if let Ok(Some(Down::Frame { flags, payload, .. })) = tokio::time::timeout(Duration::from_millis(50), app.recv()).await {
            assert_eq!(flags & FLAG_PACKET, FLAG_PACKET);
            got.push(payload.to_vec());
        }
    }
    for i in 0..10u32 {
        assert!(got.contains(&i.to_be_bytes().to_vec()));
    }

    // Statements cross both ways with the true sender.
    app.send(&[Up::Channel(b"from-app".to_vec())]).await;
    let ok = pump_until(&mut [&mut web], Duration::from_secs(5), |ms| !ms[0].channel_messages.is_empty()).await;
    assert!(ok);
    assert_eq!(web.channel_messages[0], [&2u32.to_be_bytes()[..], b"from-app"].concat());
    assert!(web.send_channel(b"from-web"));
    web.pump();
    let mut heard = false;
    for _ in 0..100 {
        web.pump();
        if let Ok(Some(Down::Channel { sender, data })) = tokio::time::timeout(Duration::from_millis(50), app.recv()).await {
            assert_eq!((sender, data.as_slice()), (PeerNo(1), &b"from-web"[..]));
            heard = true;
            break;
        }
    }
    assert!(heard, "statement from the browser never reached the app");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_tokens_and_reused_tokens_are_refused() {
    let (pons, _) = relay(config).await;
    let (_, token) = pons.admit_native(CALL, PeerNo(1), AUDIO).await.unwrap();

    let mut wrong_secret = Native::open(&pons);
    wrong_secret.send(&[Up::Hello(NativeToken { id: token.id, secret: [0; 16] })]).await;
    assert!(wrong_secret.closed().await);
    let mut unknown = Native::open(&pons);
    unknown.send(&[Up::Hello(NativeToken { id: [1; 16], secret: token.secret })]).await;
    assert!(unknown.closed().await);

    let mut first = Native::open(&pons);
    first.send(&[Up::Hello(token.clone())]).await;
    settle(&pons).await;
    let mut second = Native::open(&pons);
    second.send(&[Up::Hello(token)]).await;
    assert!(second.closed().await);
    assert_eq!(pons.counters().await.unwrap().native_refused, 3);

    // A connection must start with HELLO.
    let mut no_hello = Native::open(&pons);
    no_hello.send(&[frame(0, 1)]).await;
    assert!(no_hello.closed().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_breaking_records_close_the_member() {
    let (pons, _) = relay(config).await;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("video on an audio-only admission", Up::Track { track: 0, kind: TrackKind::Video, layers: 1 }.encode()),
        ("audio with two layers", Up::Track { track: 0, kind: TrackKind::Audio, layers: 2 }.encode()),
        ("frame on an undeclared track", frame(3, 0).encode()),
        ("second hello", Up::Hello(NativeToken { id: [0; 16], secret: [0; 16] }).encode()),
        ("unknown record type", vec![0x7F, 0, 0, 1, 0]),
        ("length above the limit", vec![0x03, 0xFF, 0xFF, 0xFF]),
    ];
    for (i, (case, bytes)) in cases.iter().enumerate() {
        let mut n = Native::join(&pons, 10 + i as u32, AUDIO).await;
        n.writer.write_all(bytes).await.unwrap();
        n.writer.flush().await.unwrap();
        assert!(n.closed().await, "{case}: stream still open");
    }
    settle(&pons).await;
    let c = pons.counters().await.unwrap();
    // The oversize length is refused by the reader before Pons sees a record.
    assert_eq!(c.native_malformed, 5, "{c:?}");
    assert_eq!(c.members, 0, "{c:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_closes_the_stream_and_frees_the_budget() {
    let (pons, _) = relay(config).await;
    let mut a = Native::join(&pons, 1, AUDIO).await;
    let (b_admitted, b_token) = pons.admit_native(CALL, PeerNo(2), AUDIO).await.unwrap();
    let mut b = Native::open(&pons);
    b.send(&[Up::Hello(b_token)]).await;
    a.send(&[Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 }]).await;
    settle(&pons).await;
    assert!(pons.counters().await.unwrap().budget_used_kbps > 0);

    pons.leave(b_admitted.member).await.unwrap();
    assert!(b.closed().await);
    a.writer.shutdown().await.unwrap();
    settle(&pons).await;
    let c = pons.counters().await.unwrap();
    assert_eq!((c.members, c.budget_used_kbps), (0, 0), "{c:?}");
}

/// A stream that never sends anything; true once Pons closed it.
async fn closed_silent(stream: &mut DuplexStream, wait: Duration) -> bool {
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(wait, tokio::io::AsyncReadExt::read(stream, &mut byte)).await;
    matches!(read, Ok(Ok(0) | Err(_)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_connections_cannot_keep_members_out() {
    let (pons, _) = relay(config).await;
    let open_silent = |pons: &PonsHandle| {
        let (ours, theirs) = tokio::io::duplex(64);
        pons.serve_native(theirs);
        ours
    };
    // Silent streams fill every place; each one past the bound closes the
    // oldest waiting one.
    let mut silent: Vec<DuplexStream> = (0..MAX_PENDING_HELLO).map(|_| open_silent(&pons)).collect();
    let extra: Vec<DuplexStream> = (0..16).map(|_| open_silent(&pons)).collect();
    for s in &mut silent[..16] {
        assert!(closed_silent(s, Duration::from_secs(5)).await, "the oldest silent stream was kept");
    }
    assert!(!closed_silent(&mut silent[16], Duration::from_millis(100)).await, "a younger stream was closed");
    assert_eq!(pons.counters().await.unwrap().native_pending_evicted, 16);

    // A member joins while a flood keeps the bound full, at ten times the
    // rate that used to hold every place (256 streams per 10 s).
    let flood = {
        let pons = pons.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                held.push(open_silent(&pons));
                if held.len() > 4 * MAX_PENDING_HELLO {
                    held.drain(..MAX_PENDING_HELLO);
                }
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut member = Native::join(&pons, 1, AUDIO).await;
    member.send(&[Up::Channel(b"still here".to_vec())]).await;
    settle(&pons).await;
    let c = pons.counters().await.unwrap();
    flood.abort();
    assert_eq!(c.members, 1, "{c:?}");
    assert!(c.native_pending_evicted > 16, "{c:?}");
    assert!(!member.closed().await, "the member was evicted after its HELLO");

    // A HELLO header announcing more than a token is refused before its
    // body is read or allocated.
    let mut big = Native::open(&pons);
    big.writer.write_all(&[0x01, 0x02, 0x00, 0x00]).await.unwrap();
    big.writer.flush().await.unwrap();
    assert!(big.closed().await);

    // Silent streams left alone are closed after the HELLO time.
    let (mut last, theirs) = tokio::io::duplex(64);
    let before = pons.counters().await.unwrap().native_no_hello;
    pons.serve_native(theirs);
    assert!(closed_silent(&mut last, HELLO_TIMEOUT + Duration::from_secs(5)).await);
    let c = pons.counters().await.unwrap();
    assert!(c.native_no_hello > before, "{c:?}");
    let mut back = Native::open(&pons);
    back.send(&[Up::Hello(NativeToken { id: [3; 16], secret: [3; 16] })]).await;
    assert!(back.closed().await);
    drop((silent, extra));
}

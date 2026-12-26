//! One member, one session: what breaks there stays there. The relay runs
//! every call of the server in one task.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use common::{config, connect, join, pump_until, relay, Member};
use qxp_pons::hostile::Fault;
use qxp_pons::native::{read_record, write_records, Down, Up, MAX_PACKET};
use qxp_pons::{CallKey, MediaMask, PeerNo, Pons, TrackKind};

const ONE: CallKey = CallKey([1; 32]);
const OTHER: CallKey = CallKey([2; 32]);
const AUDIO: MediaMask = MediaMask { audio: true, video: false };

fn sound(payload: Vec<u8>) -> Up {
    Up::Frame { track: 0, layer: 0, timestamp: 0, payload }
}

/// A sound frame goes to browsers in one datagram. One that does not fit
/// closes its sender; the browser of its call and the other calls go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sound_frame_no_datagram_holds_closes_only_its_sender() {
    let (pons, _) = relay(config).await;
    let mut web = join(&pons, ONE, 1, 4).await;
    let (mut a, mut b) = (join(&pons, OTHER, 1, 1).await, join(&pons, OTHER, 2, 1).await);
    connect(&mut [&mut web, &mut a, &mut b]).await;

    for (peer, size) in [(2, 3_000), (3, 131_066), (4, MAX_PACKET + 1)] {
        let (_, token) = pons.admit_native(ONE, PeerNo(peer), AUDIO).await.unwrap();
        let (mut app, theirs) = tokio::io::duplex(1 << 20);
        pons.serve_native(theirs);
        let track = Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 };
        // The largest one that fits arrives.
        let fits = vec![peer as u8; MAX_PACKET];
        let first = [Up::Hello(token), track, sound(fits.clone())].map(|u| u.encode());
        write_records(&mut app, &first).await.unwrap();
        let ok = pump_until(&mut [&mut web], Duration::from_secs(5), |ms| ms[0].received.iter().any(|(_, p)| *p == fits)).await;
        assert!(ok, "the largest sound frame did not arrive");

        write_records(&mut app, &[sound(vec![7; size]).encode()]).await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(5), async { while read_record(&mut app).await.is_ok() {} }).await;
        // Time for the browser's session to send whatever it was given.
        pump_until(&mut [&mut web], Duration::from_millis(100), |_| false).await;
        let c = pons.counters().await.expect("the relay stopped");
        assert!(closed.is_ok(), "{size} bytes: the sender is still there");
        assert_eq!((c.members, c.stack_faults), (3, 0), "{size} bytes: {c:?}");
    }

    a.send_rtp(b"still here");
    let ok = pump_until(&mut [&mut a, &mut b], Duration::from_secs(5), |ms| !ms[1].received.is_empty()).await;
    assert!(ok, "another call lost its sound");
}

/// The relay without its task: one round of members and relay.
fn turn(pons: &mut Pons, socket: &std::net::UdpSocket, members: &mut [&mut Member]) {
    for m in members.iter_mut() {
        m.pump();
    }
    let mut buf = [0u8; 2_000];
    while let Ok((n, source)) = socket.recv_from(&mut buf) {
        pons.receive(Instant::now(), source, &buf[..n]);
    }
    pons.handle_timeout(Instant::now());
    while let Some((to, datagram)) = pons.poll_transmit() {
        socket.send_to(&datagram, to).unwrap();
    }
}

fn turns(pons: &mut Pons, socket: &std::net::UdpSocket, members: &mut [&mut Member], done: impl Fn(&[&mut Member]) -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        turn(pons, socket, members);
        if done(members) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

fn browser(pons: &mut Pons, call: CallKey, peer: u32) -> Member {
    let admitted = pons.admit(call, PeerNo(peer), AUDIO, Instant::now()).unwrap();
    let (mut m, offer) = Member::new(admitted.clone(), 2);
    m.accept(&pons.accept_offer(admitted.member, &offer).unwrap());
    m
}

/// Whatever the checks before it missed: a real panic of the WebRTC stack,
/// here on a payload its buffer cannot hold, ends that session alone.
#[test]
fn a_panic_of_the_webrtc_stack_ends_one_session() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let mut pons = Pons::new(config(socket.local_addr().unwrap())).unwrap();
    let mut broken = browser(&mut pons, ONE, 1);
    let (mut a, mut b) = (browser(&mut pons, OTHER, 1), browser(&mut pons, OTHER, 2));
    let (_, token) = pons.admit_native(ONE, PeerNo(2), AUDIO, Instant::now()).unwrap();
    let app = pons.attach_native(&token).unwrap();
    assert!(turns(&mut pons, &socket, &mut [&mut broken, &mut a, &mut b], |ms| ms.iter().all(|m| m.connected)));
    let send = |pons: &mut Pons, up: &Up| {
        let r = up.encode();
        pons.native_record(Instant::now(), app, r[0], &r[4..]);
    };
    send(&mut pons, &Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 });

    pons.set_fault(Some(Fault::Oversize));
    send(&mut pons, &sound(vec![1; 60]));
    pons.set_fault(None);
    // The first pass meets the panic, the next one removes the member.
    turn(&mut pons, &socket, &mut [&mut a, &mut b]);
    turn(&mut pons, &socket, &mut [&mut a, &mut b]);
    let c = pons.counters();
    assert_eq!((c.stack_faults, c.members), (1, 3), "{c:?}");

    // The other call goes on, and so does the rest of this one.
    a.send_rtp(b"still here");
    assert!(turns(&mut pons, &socket, &mut [&mut a, &mut b], |ms| !ms[1].received.is_empty()), "another call lost its sound");
    let mut back = browser(&mut pons, ONE, 1);
    assert!(turns(&mut pons, &socket, &mut [&mut back], |ms| ms[0].connected), "the member cannot come back");
    while pons.poll_native().is_some() {}
    back.send_rtp(b"back");
    turn(&mut pons, &socket, &mut [&mut back]);
    turn(&mut pons, &socket, &mut [&mut back]);
    let heard = std::iter::from_fn(|| pons.poll_native()).any(|(_, r)| matches!(Down::decode(r[0], &r[4..]), Ok(Down::Frame { payload, .. }) if payload[..] == *b"back"));
    assert!(heard, "the app no longer hears its call");
    assert_eq!(pons.counters().stack_faults, 1);
}

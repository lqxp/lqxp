//! Calls through the real planes: ringing and answers as MLS messages in
//! the feed, membership and sealed signalling on the Studio, hostile
//! members, and nothing about a call left in the database or the logs.
//!
//! Run: `QXP_TEST_POSTGRES_URL=postgres://… cargo test -p qxp-planes --test calls`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use common::{pair, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::call::machine::Answer;
use qxp_core::call::{CallCap, CallNonce, SenderEntry, SignalKind, SignalSender, SignedAnnouncement, ANNOUNCEMENT_LEN};
use qxp_core::client::calls::{CallConn, CallStatus};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::studio::{studio_url, StudioEvent, StudioLink};
use qxp_core::client::Client;
use qxp_core::mls::{validate_key_package, CheckedWelcome, Device, Group, Incoming, Members, Provider};
use qxp_core::content::{CallControl, CallInvite};
use qxp_core::model::{
    CallEnd, CallId, CallMedia, CallPeer, CallState, CallTransport, ClientEvent, ContentType, ConversationId, MediaFlags,
    PeerChange, RelayMessage,
};
use qxp_pons::native::{write_records, NativeToken, Up};
use qxp_core::client::rpc::hello_message;
use qxp_core::noise::{Initiator, StaticPublic};
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_wire::body::{
    CallJoin, CallRole, CallSignal, ErrorBody, ErrorCode, RefusalReason, CALL_JOIN_LEN, CALL_SIGNAL_LEN, MEDIA_AUDIO,
    SIGNAL_BOX_LEN,
};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane};
use futures::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use sqlx::Row;

const AUDIO: CallMedia = CallMedia { audio: true, video: false, screen: false };

/// Every log event of this test binary that the production filter lets
/// through at `RUST_LOG=trace` (checked for call data by
/// `nothing_about_a_call_is_stored_or_logged`).
fn captured_logs() -> &'static Arc<Mutex<Vec<u8>>> {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Layer as _;
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let sink = logs.clone();
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(move || Writer(sink.clone()))
            .with_filter(qxp_planes::log_filter("trace"));
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer)).unwrap();
        logs
    })
}

struct Writer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn state(client: &Client, call: &CallId) -> Option<CallState> {
    client.call_view(call).map(|v| v.state)
}

fn verified_peers(client: &Client, call: &CallId) -> usize {
    client.call_view(call).map_or(0, |v| v.peers.iter().filter(|p| p.verified).count())
}

/// Runs the Studio link (and the background work) until `done` holds,
/// keeping every event.
async fn call_until(client: &mut Client, conn: &mut CallConn, events: &mut Vec<ClientEvent>, what: &str, done: impl Fn(&Client, &[ClientEvent]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        events.extend(client.take_events());
        if done(client, events) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?}", client.diagnostics().calls);
        // Errors of the background work are retried by the next round.
        let _ = client.maintenance().await;
        client.sync_call(conn, 200).await.unwrap();
    }
}

/// Reads the feed until `done` holds, keeping every event.
async fn feed_until(peer: &mut Peer, events: &mut Vec<ClientEvent>, what: &str, done: impl Fn(&Client) -> bool) {
    sync_until(&mut peer.client, &mut peer.feed, what, done).await;
    events.extend(peer.client.take_events());
}

async fn studio_drained(planes: &Planes) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while planes.studio.active_members() != 0 || planes.studio.active_calls() != 0 {
        assert!(Instant::now() < deadline, "the Studio still holds a call");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn conversation(peer: &Peer) -> ConversationId {
    ConversationId::from_text(&peer.contact).unwrap()
}

/// Drives both members' Studio links in turn until `done` holds for each.
#[allow(clippy::too_many_arguments)]
async fn both_until(
    a: &mut Client,
    a_conn: &mut CallConn,
    ea: &mut Vec<ClientEvent>,
    b: &mut Client,
    b_conn: &mut CallConn,
    eb: &mut Vec<ClientEvent>,
    what: &str,
    done: impl Fn(&Client, &[ClientEvent]) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        ea.extend(a.take_events());
        eb.extend(b.take_events());
        if done(a, ea) && done(b, eb) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?} {:?}", a.diagnostics().calls, b.diagnostics().calls);
        a.sync_call(a_conn, 100).await.unwrap();
        b.sync_call(b_conn, 100).await.unwrap();
    }
}

/// Alice calls Bob, Bob answers; both members verified on the Studio.
async fn connected(planes: &Planes) -> (Peer, Peer, CallId, CallConn, CallConn, Vec<ClientEvent>, Vec<ClientEvent>) {
    let (mut a, mut b) = pair(planes).await;
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    let call = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    assert_eq!(state(&a.client, &call), Some(CallState::Calling));
    let mut a_conn = a.client.connect_call(&call).await.unwrap();
    assert_eq!(planes.studio.active_members(), 1);
    feed_until(&mut b, &mut eb, "bob rings", |c| state(c, &call) == Some(CallState::Ringing)).await;
    assert!(eb.contains(&ClientEvent::CallIncoming { call, conversation: conversation(&b), media: AUDIO }));
    b.client.accept_call(&call).await.unwrap();
    let mut b_conn = b.client.connect_call(&call).await.unwrap();
    both_until(&mut a.client, &mut a_conn, &mut ea, &mut b.client, &mut b_conn, &mut eb, "both verify the other", |c, _| {
        verified_peers(c, &call) == 1
    })
    .await;
    (a, b, call, a_conn, b_conn, ea, eb)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_to_one_call_rings_connects_and_hangs_up() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b, call, mut a_conn, mut b_conn, mut ea, mut eb) = connected(&planes).await;

    for (client, conn, events) in [(&a.client, &a_conn, &ea), (&b.client, &b_conn, &eb)] {
        let view = client.call_view(&call).unwrap();
        assert_eq!(view.state, CallState::Active);
        assert_eq!(view.peer, Some(conn.peer()));
        assert_eq!(view.peers.len(), 1);
        assert!(events.iter().any(|e| matches!(e, ClientEvent::CallPeer { change: PeerChange::Verified, .. })));
        // The member's frame key is installed from its announcement.
        assert_eq!(client.call_keys(&call), 1);
    }
    let bob_seen_by_alice = a.client.call_view(&call).unwrap().peers[0].clone();
    let alice_seen_by_bob = b.client.call_view(&call).unwrap().peers[0].clone();
    assert_eq!(bob_seen_by_alice.peer, b_conn.peer());
    assert_eq!(alice_seen_by_bob.peer, a_conn.peer());
    assert_ne!(bob_seen_by_alice.leaf, alice_seen_by_bob.leaf);
    assert_ne!(a_conn.kid(), b_conn.kid());

    // Session data both ways, to everyone and to one member.
    a.client.send_call_signal(&mut a_conn, None, b"v=0 offer").await.unwrap();
    let from = a_conn.peer();
    call_until(&mut b.client, &mut b_conn, &mut eb, "bob gets the offer", |_, ev| {
        ev.iter().any(|e| matches!(e, ClientEvent::CallSignal { from: f, payload, .. } if *f == from && payload.0 == b"v=0 offer"))
    })
    .await;
    b.client.send_call_signal(&mut b_conn, Some(a_conn.peer()), b"v=0 answer").await.unwrap();
    b.client.set_media_state(&mut b_conn, MediaFlags { microphone: true, ..MediaFlags::default() }).await.unwrap();
    let bob = b_conn.peer();
    call_until(&mut a.client, &mut a_conn, &mut ea, "alice gets the answer and bob's microphone", |_, ev| {
        ev.iter().any(|e| matches!(e, ClientEvent::CallSignal { payload, .. } if payload.0 == b"v=0 answer"))
            && ev.contains(&ClientEvent::CallMediaState { call, peer: bob, media: MediaFlags { microphone: true, ..MediaFlags::default() } })
    })
    .await;
    assert!(a.client.send_call_signal(&mut a_conn, None, &vec![0; SIGNAL_BOX_LEN]).await.is_err());

    // Alice hangs up: Bob sees her leave the Studio, then her hang-up.
    a.client.hang_up(&call, Some(a_conn)).await.unwrap();
    ea.extend(a.client.take_events());
    assert_eq!(ea.last(), Some(&ClientEvent::CallState { call, state: CallState::Ended { end: CallEnd::HungUp } }));
    assert!(a.client.call_view(&call).is_none());
    call_until(&mut b.client, &mut b_conn, &mut eb, "bob sees alice leave", |_, ev| {
        ev.contains(&ClientEvent::CallPeer { call, peer: from, change: PeerChange::Left })
    })
    .await;
    feed_until(&mut b, &mut eb, "bob reads the hang-up", |c| c.call_view(&call).is_none()).await;
    assert!(eb.contains(&ClientEvent::CallState { call, state: CallState::Ended { end: CallEnd::RemoteHungUp } }));
    assert_eq!(b.client.sync_call(&mut b_conn, 10).await.unwrap(), CallStatus::Ended);
    b.client.close_call(b_conn).await;
    studio_drained(&planes).await;
    for client in [&a.client, &b.client] {
        let counts = client.diagnostics().calls;
        assert_eq!((counts.forged, counts.replayed, counts.announcements_refused, counts.messages_dropped), (0, 0, 0, 0), "{counts:?}");
    }
    assert_eq!(planes.studio.counters.joins.load(std::sync::atomic::Ordering::Relaxed), 2);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declined_and_cancelled_calls_end_on_both_sides() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (mut ea, mut eb) = (Vec::new(), Vec::new());

    let call = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    feed_until(&mut b, &mut eb, "bob rings", |c| state(c, &call) == Some(CallState::Ringing)).await;
    b.client.decline_call(&call).await.unwrap();
    assert!(b.client.call_view(&call).is_none());
    feed_until(&mut a, &mut ea, "alice reads the decline", |c| c.call_view(&call).is_none()).await;
    assert!(ea.contains(&ClientEvent::CallState { call, state: CallState::Ended { end: CallEnd::Declined } }));
    // A ring that ended cannot be answered.
    assert_eq!(b.client.accept_call(&call).await, Err(CoreError::NotFound));

    let video = CallMedia { audio: true, video: true, screen: false };
    let second = a.client.start_call(&a.contact, video).await.unwrap();
    assert_ne!(second, call);
    feed_until(&mut b, &mut eb, "bob rings again", |c| state(c, &second) == Some(CallState::Ringing)).await;
    assert!(eb.contains(&ClientEvent::CallIncoming { call: second, conversation: conversation(&b), media: video }));
    a.client.cancel_call(&second).await.unwrap();
    feed_until(&mut b, &mut eb, "bob reads the cancel", |c| c.call_view(&second).is_none()).await;
    assert!(eb.contains(&ClientEvent::CallState { call: second, state: CallState::Ended { end: CallEnd::Cancelled } }));

    // A blocked contact cannot be called, and its rings never show.
    b.client.block(&b.contact).unwrap();
    let third = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    a.client.send_text(&a.contact, "after the call").await.unwrap();
    feed_until(&mut b, &mut eb, "bob drops the blocked ring", |c| c.diagnostics().drops.blocked >= 2).await;
    assert!(b.client.call_view(&third).is_none());
    assert_eq!(b.client.start_call(&b.contact, AUDIO).await, Err(CoreError::Blocked));
    planes.cleanup().await;
}

struct Member {
    p: Provider,
    d: Device,
    g: Group,
}

/// Three members of one MLS group at the same epoch.
fn trio(day: u32) -> (Member, Member, Member) {
    let pa = Provider::default();
    let a = Device::create(&pa, day).unwrap();
    let mut ga = Group::create(&pa, &a).unwrap();
    let mut joined = Vec::new();
    for _ in 0..2 {
        let p = Provider::default();
        let d = Device::create(&p, day).unwrap();
        let (kp, _) = validate_key_package(&pa, &d.key_package(&p).unwrap()).unwrap();
        let (commit, welcome) = ga.add(&pa, &a, kp).unwrap();
        ga.merge_pending(&pa).unwrap();
        for m in &mut joined {
            let m: &mut Member = m;
            assert!(matches!(m.g.process(&m.p, &commit, Members::Certified).unwrap(), Incoming::CommitMerged { .. }));
        }
        let g = CheckedWelcome::new(&p, &welcome, qxp_planes::today()).unwrap().join(&p).unwrap();
        joined.push(Member { p, d, g });
    }
    let c = joined.pop().unwrap();
    let b = joined.pop().unwrap();
    (Member { p: pa, d: a, g: ga }, b, c)
}

fn poste_key(planes: &Planes) -> StaticPublic {
    let bytes = base64::engine::general_purpose::STANDARD.decode(&planes.pinned.poste_static).unwrap();
    StaticPublic::from_bytes(&bytes).unwrap()
}

/// A logged-in client whose wallet pays the joins of the group test.
async fn wallet(planes: &Planes, name: &str, tokens: u32) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(name, "a long enough password", name).await.unwrap();
    c.refill_tokens(Context::Call, qxp_planes::today(), tokens).await.unwrap();
    c
}

async fn join(planes: &Planes, wallet: &mut Client, cap: &CallCap) -> StudioLink {
    let token = wallet.take_token(Context::Call).await.unwrap();
    let url = studio_url(&planes.client_config().poste_rpc_url).unwrap();
    StudioLink::join(NativePlatform::boxed().as_ref(), &url, &poste_key(planes), cap, &token, CallRole::Speaker, MEDIA_AUDIO).await.unwrap()
}

/// Events of a link until `done` holds on everything seen so far.
async fn link_until(link: &mut StudioLink, seen: &mut Vec<StudioEvent>, what: &str, done: impl Fn(&[StudioEvent]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done(seen) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {seen:?}");
        match link.next(200).await {
            Ok(events) => seen.extend(events),
            Err(CoreError::Timeout) => {}
            Err(e) => panic!("{what}: {e}"),
        }
    }
}

/// Announcement and peer binding of a member's entry.
fn announce(m: &Member, cap: &CallCap, peer: u32) -> Vec<u8> {
    let entry = SenderEntry::join(&m.g, &m.p, cap.call_ref()).unwrap();
    let (announcement, signer) = SignedAnnouncement::sign(&entry, &m.d).unwrap();
    let mut payload = announcement.encode();
    payload.extend_from_slice(&signer.sign_peer(&cap.call_ref(), peer).unwrap());
    payload
}

/// The leaf `payload` names, if it verifies in `m`'s group as peer `from`.
fn verified_leaf(m: &Member, cap: &CallCap, from: u32, payload: &[u8]) -> Option<u32> {
    let (a, binding) = payload.split_at(ANNOUNCEMENT_LEN);
    let v = SignedAnnouncement::decode(a).ok()?.verify(&m.g, &m.p, &cap.call_ref()).ok()?;
    v.verify_peer(&cap.call_ref(), from, binding).ok()?;
    Some(v.leaf)
}

fn announced(seen: &[StudioEvent]) -> Vec<(u32, Vec<u8>)> {
    seen.iter()
        .filter_map(|e| match e {
            StudioEvent::Signal { from, signal } if signal.kind == SignalKind::Announce => Some((*from, signal.payload.clone())),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_call_of_three_joins_announces_and_leaves() {
    let planes = Planes::start(Options::default()).await;
    let day = qxp_planes::today();
    let mut w = wallet(&planes, "wallet", 8).await;
    let (alice, bob, carol) = trio(day);
    let cap = CallCap::room(&alice.g, &alice.p, day).unwrap();
    for m in [&bob, &carol] {
        assert_eq!(CallCap::room(&m.g, &m.p, day).unwrap().call_ref(), cap.call_ref());
    }
    let members = [&alice, &bob, &carol];
    let mut links = Vec::new();
    let mut seen: Vec<Vec<StudioEvent>> = vec![Vec::new(), Vec::new(), Vec::new()];
    for (i, m) in members.iter().enumerate() {
        let mut link = join(&planes, &mut w, &cap).await;
        let payload = announce(m, &cap, link.peer());
        link.signal(0, SignalKind::Announce, &payload, 0).await.unwrap();
        links.push((link, payload));
        assert_eq!(planes.studio.active_members(), i + 1);
    }
    assert_eq!(planes.studio.active_calls(), 1);
    let peers: Vec<u32> = links.iter().map(|(l, _)| l.peer()).collect();
    // Who joined after a member hears that member's broadcast; each
    // member answers a newcomer with its announcement, as the client does.
    for i in 0..3 {
        let others: Vec<u32> = peers.iter().copied().filter(|p| *p != peers[i]).collect();
        let (link, _) = &mut links[i];
        link_until(link, &mut seen[i], "roster", |s| {
            others.iter().all(|o| s.contains(&StudioEvent::Joined(*o)))
        })
        .await;
    }
    for i in 0..3 {
        let newcomers: Vec<u32> = peers[i + 1..].to_vec();
        let (link, payload) = &mut links[i];
        for p in newcomers {
            link.signal(p, SignalKind::Announce, payload, 0).await.unwrap();
        }
    }
    // A broadcast may reach a member that joined right after it was sent,
    // so a member can hear the same sender twice; each must verify.
    for i in 0..3 {
        let others: Vec<u32> = peers.iter().copied().filter(|p| *p != peers[i]).collect();
        let (link, _) = &mut links[i];
        link_until(link, &mut seen[i], "announcements", |s| {
            others.iter().all(|o| announced(s).iter().any(|(f, _)| f == o))
        })
        .await;
        for (from, payload) in announced(&seen[i]) {
            let j = peers.iter().position(|p| *p == from).unwrap();
            assert_ne!(i, j);
            assert_eq!(verified_leaf(members[i], &cap, from, &payload), Some(members[j].g.own_leaf()), "{i} <- {j}");
        }
    }

    // Carol relays Alice's announcement under her own number: it names
    // Alice's leaf, but the peer binding is Alice's, so Bob refuses it.
    let alice_payload = links[0].1.clone();
    let carol_peer = peers[2];
    links[2].0.signal(peers[1], SignalKind::Announce, &alice_payload, 0).await.unwrap();
    let from_carol = |s: &[StudioEvent]| announced(s).into_iter().filter(|(f, _)| *f == carol_peer).count();
    let before = from_carol(&seen[1]);
    link_until(&mut links[1].0, &mut seen[1], "the relayed announcement", |s| from_carol(s) > before).await;
    let relayed = announced(&seen[1]).into_iter().rfind(|(f, _)| *f == carol_peer).unwrap();
    assert_eq!(relayed.1, alice_payload);
    assert_eq!(verified_leaf(&bob, &cap, carol_peer, &relayed.1), None);
    assert_eq!(verified_leaf(&bob, &cap, peers[0], &alice_payload), Some(alice.g.own_leaf()));

    // Bob leaves: the two others see it, and he is no longer reachable.
    let (bob_link, _) = links.remove(1);
    let bob_peer = bob_link.peer();
    bob_link.leave(0).await;
    for (k, (link, _)) in links.iter_mut().enumerate() {
        let s = &mut seen[if k == 0 { 0 } else { 2 }];
        link_until(link, s, "bob left", |s| s.contains(&StudioEvent::Left(bob_peer))).await;
    }
    assert_eq!(planes.studio.active_members(), 2);
    let (alice_link, _) = &mut links[0];
    alice_link.signal(bob_peer, SignalKind::Session, b"to bob", 0).await.unwrap();
    let mut s = Vec::new();
    // NotFound comes back as an ERROR record: counted, no event.
    let before = alice_link.counts().studio_errors;
    let deadline = Instant::now() + Duration::from_secs(10);
    while alice_link.counts().studio_errors == before {
        assert!(Instant::now() < deadline);
        if let Ok(events) = alice_link.next(200).await {
            s.extend(events);
        }
    }
    assert!(s.is_empty(), "{s:?}");
    // Carol still gets what Alice sends to everyone.
    alice_link.signal(0, SignalKind::Session, b"to all", 0).await.unwrap();
    let (carol_link, _) = &mut links[1];
    link_until(carol_link, &mut seen[2], "carol gets it", |s| {
        s.iter().any(|e| matches!(e, StudioEvent::Signal { signal, .. } if signal.payload == b"to all"))
    })
    .await;
    for (link, _) in links {
        link.leave(0).await;
    }
    studio_drained(&planes).await;
    planes.cleanup().await;
}

/// A raw Studio member: joins any call reference and sends whatever it
/// likes.
async fn raw_member(planes: &Planes, wallet: &mut Client, call_ref: [u8; 32]) -> (Rpc, u32) {
    raw_member_on(planes, NativePlatform::boxed(), wallet, call_ref).await
}

async fn raw_member_on(planes: &Planes, platform: Box<dyn qxp_core::client::Platform>, wallet: &mut Client, call_ref: [u8; 32]) -> (Rpc, u32) {
    let url = studio_url(&planes.client_config().poste_rpc_url).unwrap();
    let mut rpc = Rpc::open(platform.as_ref(), &url, Plane::Studio, &poste_key(planes)).await.unwrap();
    let token = wallet.take_token(Context::Call).await.unwrap();
    let mut body = [0u8; CALL_JOIN_LEN];
    CallJoin { call_ref, token: &token, role: CallRole::Speaker, media: MEDIA_AUDIO }.encode(&mut body).unwrap();
    let answer = rpc.call(op::CALL_JOIN, &body).await.unwrap();
    assert_eq!(answer.op, op::CALL_JOINED);
    let peer = qxp_wire::body::CallJoined::decode(&answer.body).unwrap().peer;
    (rpc, peer)
}

fn signal_body(to: u32, sealed: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; CALL_SIGNAL_LEN];
    CallSignal { peer: to, sealed }.encode(&mut body).unwrap();
    body
}

/// Error codes the Studio answered on `rpc` until `timeout_ms` of silence.
async fn errors(rpc: &mut Rpc, timeout_ms: u64) -> Vec<u16> {
    let mut codes = Vec::new();
    while let Ok(Some(plain)) = rpc.receive(timeout_ms).await {
        for r in decode_message(&plain, Direction::ServerToClient).unwrap().records() {
            if r.op == op::ERROR {
                codes.push(ErrorBody::decode(r.body).unwrap().code);
            }
        }
    }
    codes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_signals_are_refused_and_counted() {
    // Boxed: block_on keeps the test's future on the 2 MiB test thread
    // stack, and this one holds two clients, a wallet and raw members.
    Box::pin(hostile_signals()).await;
}

async fn hostile_signals() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b, call, mut a_conn, mut b_conn, mut ea, mut eb) = Box::pin(connected(&planes)).await;
    let mut w = wallet(&planes, "mallory", 16).await;
    let call_ref = *call.as_bytes();
    let (mut mallory, m_peer) = raw_member(&planes, &mut w, call_ref).await;
    let alice = a_conn.peer();
    call_until(&mut a.client, &mut a_conn, &mut ea, "alice sees mallory", |_, ev| {
        ev.contains(&ClientEvent::CallPeer { call, peer: CallPeer(m_peer), change: PeerChange::Joined })
    })
    .await;

    // Garbage, and a box sealed for another call: neither opens under
    // this call's key, and nothing reaches the user.
    let mut other_call = SignalSender::new(&CallCap::random().unwrap(), m_peer).unwrap();
    let wrong_call = other_call.seal_signal(0, SignalKind::Session, b"wrong call").unwrap();
    mallory.push(op::CALL_SIGNAL, &signal_body(0, &vec![0x5a; SIGNAL_BOX_LEN])).await.unwrap();
    mallory.push(op::CALL_SIGNAL, &signal_body(alice.0, &wrong_call)).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while a_conn.counts().forged < 2 {
        assert!(Instant::now() < deadline, "{:?}", a_conn.counts());
        a.client.sync_call(&mut a_conn, 200).await.unwrap();
    }
    ea.extend(a.client.take_events());
    assert!(!ea.iter().any(|e| matches!(e, ClientEvent::CallSignal { .. })), "{ea:?}");

    // Flood: 60 broadcasts back to back go past the record burst (40); the
    // rest is refused with QUOTA. Alice receives exactly what was relayed.
    let mut flood = SignalSender::new(&CallCap::random().unwrap(), m_peer).unwrap();
    for _ in 0..60 {
        let sealed = flood.seal_signal(0, SignalKind::Session, b"flood").unwrap();
        mallory.push(op::CALL_SIGNAL, &signal_body(0, &sealed)).await.unwrap();
    }
    let codes = errors(&mut mallory, 1_000).await;
    let quota = codes.iter().filter(|c| **c == ErrorCode::Quota as u16).count();
    assert!(quota >= 1 && quota == codes.len(), "{codes:?}");
    // Records for a member that is not there are refused too; past 64
    // refusals the Studio drops the member.
    for _ in 0..80 {
        let sealed = flood.seal_signal(1, SignalKind::Session, b"nobody").unwrap();
        if mallory.push(op::CALL_SIGNAL, &signal_body(1, &sealed)).await.is_err() {
            break;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        assert!(Instant::now() < deadline, "the abusive member was not dropped");
        match mallory.receive(1_000).await {
            Ok(None) | Err(CoreError::Network(_)) => break,
            Ok(Some(_)) | Err(_) => {}
        }
    }
    assert!(planes.studio.counters.rate_limited.load(std::sync::atomic::Ordering::Relaxed) >= 1);
    assert_eq!(planes.studio.counters.abusive_dropped.load(std::sync::atomic::Ordering::Relaxed), 1);
    call_until(&mut a.client, &mut a_conn, &mut ea, "alice sees mallory dropped", |_, ev| {
        ev.contains(&ClientEvent::CallPeer { call, peer: CallPeer(m_peer), change: PeerChange::Left })
    })
    .await;
    // The two boxes above and every relayed flood box, all refused; Alice
    // stayed in the call (her queue did not fill).
    assert_eq!(a_conn.counts().forged, 2 + 60 - quota as u64);
    assert_eq!(planes.studio.counters.slow_dropped.load(std::sync::atomic::Ordering::Relaxed), 0);

    // A second member: the wrong session, layers and a second join are
    // refused one by one; it stays in the call.
    let (mut m2, _) = raw_member(&planes, &mut w, call_ref).await;
    m2.push(op::CALL_LEAVE, &[9u8; 16]).await.unwrap();
    m2.push(op::LAYER_SELECT, &[0u8; qxp_wire::body::LAYER_SELECT_LEN]).await.unwrap();
    m2.push(op::CALL_JOIN, &[0u8; CALL_JOIN_LEN]).await.unwrap();
    m2.push(op::PING, &[0u8; 8]).await.unwrap();
    let mut codes = Vec::new();
    let mut ponged = false;
    while !ponged {
        let plain = m2.receive(5_000).await.unwrap().unwrap();
        for r in decode_message(&plain, Direction::ServerToClient).unwrap().records() {
            match r.op {
                op::ERROR => codes.push(ErrorBody::decode(r.body).unwrap().code),
                op::PONG => ponged = true,
                _ => {}
            }
        }
    }
    assert_eq!(codes, [ErrorCode::Unauthorized as u16, ErrorCode::Unsupported as u16, ErrorCode::Unsupported as u16]);

    // Oversized: a CALL_SIGNAL record one byte longer than its fixed body,
    // and a WebSocket frame over the Studio's limit. Either closes the
    // connection, and the member leaves the call.
    for oversized_frame in [false, true] {
        let members = planes.studio.active_members();
        let url = studio_url(&planes.client_config().poste_rpc_url).unwrap();
        let mut ws = common::raw_connect(&url, None, true).await.unwrap();
        let mut initiator = Initiator::new("studio", &poste_key(&planes)).unwrap();
        ws.send(Message::Binary(initiator.write_first(&hello_message(Plane::Studio).unwrap()).unwrap())).await.unwrap();
        let Some(Ok(Message::Binary(second))) = ws.next().await else { panic!("no handshake answer") };
        let (_, mut channel) = initiator.read_second(&second).unwrap();
        let token = w.take_token(Context::Call).await.unwrap();
        let mut join = [0u8; CALL_JOIN_LEN];
        CallJoin { call_ref, token: &token, role: CallRole::Speaker, media: 0 }.encode(&mut join).unwrap();
        let mut b = MessageBuilder::new(Direction::ClientToServer);
        b.push(op::CALL_JOIN, Flags::NONE, 2, &join).unwrap();
        ws.send(Message::Binary(channel.seal(&b.finish().unwrap()).unwrap())).await.unwrap();
        while planes.studio.active_members() == members {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let frame = if oversized_frame {
            vec![0u8; qxp_planes::studio::STUDIO_MAX_FRAME + 1]
        } else {
            // op, flags, rid 3, len as a two-byte varint, body, zero fill.
            let len = CALL_SIGNAL_LEN + 1;
            let mut record = vec![op::CALL_SIGNAL, 0, 3, (len & 0x7f) as u8 | 0x80, (len >> 7) as u8];
            record.resize(16_384, 0);
            channel.seal(&record).unwrap()
        };
        // The Studio may close before the frame is fully written.
        let _ = ws.send(Message::Binary(frame)).await;
        let deadline = Instant::now() + Duration::from_secs(10);
        while planes.studio.active_members() > members {
            assert!(Instant::now() < deadline, "oversized member kept (frame: {oversized_frame})");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    // Spent and missing tokens never join.
    let url = studio_url(&planes.client_config().poste_rpc_url).unwrap();
    let token = w.take_token(Context::Call).await.unwrap();
    let cap = CallCap::random().unwrap();
    let first = StudioLink::join(NativePlatform::boxed().as_ref(), &url, &poste_key(&planes), &cap, &token, CallRole::Listener, 0).await.unwrap();
    for bad in [token.clone(), vec![0u8; token.len()]] {
        let refused = StudioLink::join(NativePlatform::boxed().as_ref(), &url, &poste_key(&planes), &cap, &bad, CallRole::Listener, 0).await;
        assert_eq!(refused.err(), Some(CoreError::CallRefused(RefusalReason::TokenInvalid)));
    }
    first.leave(0).await;

    // Alice and Bob kept their call through all of it.
    b.client.send_call_signal(&mut b_conn, None, b"still here").await.unwrap();
    call_until(&mut a.client, &mut a_conn, &mut ea, "alice still hears bob", |_, ev| {
        ev.iter().any(|e| matches!(e, ClientEvent::CallSignal { payload, .. } if payload.0 == b"still here"))
    })
    .await;
    assert_eq!(state(&a.client, &call), Some(CallState::Active));
    eb.extend(b.client.take_events());
    m2.close().await;
    a.client.hang_up(&call, Some(a_conn)).await.unwrap();
    b.client.close_call(b_conn).await;
    studio_drained(&planes).await;
    planes.cleanup().await;
}

async fn spent_tokens(planes: &Planes) -> i64 {
    sqlx::query("SELECT count(*) AS n FROM spent_tokens").fetch_one(&mut planes.poste_db().await).await.unwrap().get("n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_about_a_call_is_stored_or_logged() {
    let logs = captured_logs().clone();
    let planes = Planes::start(Options::default()).await;
    let spent_before = spent_tokens(&planes).await;
    let (mut a, mut b, call, mut a_conn, b_conn, mut ea, _) = connected(&planes).await;
    a.client.send_call_signal(&mut a_conn, None, b"marker-sdp").await.unwrap();
    a.client.hang_up(&call, Some(a_conn)).await.unwrap();
    b.client.close_call(b_conn).await;
    studio_drained(&planes).await;
    ea.extend(a.client.take_events());

    // No column of any schema holds the call reference, and the only
    // trace of the two joins is two spent-token nonces.
    let mut admin = planes.database.admin().await;
    let columns = sqlx::query(
        "SELECT table_schema, table_name, column_name FROM information_schema.columns
         WHERE data_type = 'bytea' AND table_schema IN ('guichet', 'poste', 'vitrine')",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert!(columns.len() >= 10, "{}", columns.len());
    let call_ref = call.as_bytes().to_vec();
    for row in &columns {
        let (schema, table, column): (String, String, String) = (row.get(0), row.get(1), row.get(2));
        let sql = format!("SELECT count(*) AS n FROM \"{schema}\".\"{table}\" WHERE position($1 IN \"{column}\") > 0");
        let n: i64 = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(&call_ref).fetch_one(&mut admin).await.unwrap().get("n");
        assert_eq!(n, 0, "{schema}.{table}.{column} holds the call reference");
    }
    let tables: Vec<String> = sqlx::query("SELECT table_name FROM information_schema.tables WHERE table_schema = 'poste'")
        .fetch_all(&mut admin)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<String, _>(0))
        .collect();
    assert!(!tables.iter().any(|t| t.contains("call") || t.contains("studio")), "{tables:?}");
    let spent_after = spent_tokens(&planes).await;
    // Deposits (invite, accept, leave) and subscriptions spend tokens too:
    // at least the two joins are there, nothing call-shaped beside them.
    assert!(spent_after - spent_before >= 2);
    let cols: Vec<String> = sqlx::query("SELECT column_name FROM information_schema.columns WHERE table_schema = 'poste' AND table_name = 'spent_tokens' ORDER BY 1")
        .fetch_all(&mut admin)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<String, _>(0))
        .collect();
    assert_eq!(cols, ["day", "nonce"]);

    // The logs of every component in this process, at every level.
    let text = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(call.as_bytes());
    let hex: String = call.as_bytes().iter().map(|x| format!("{x:02x}")).collect();
    assert!(!text.contains(&b64) && !text.contains(&hex), "call reference in the logs");
    assert!(!text.contains("marker-sdp"));
    assert!(!text.to_lowercase().contains("studio"), "the Studio logged something");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_stops_reading_is_dropped() {
    let planes = Planes::start(Options::default()).await;
    let mut w = wallet(&planes, "pacer", 4).await;
    let call_ref = CallCap::random().unwrap().call_ref().0;
    let (mut talker, _) = raw_member(&planes, &mut w, call_ref).await;
    // A small receive buffer: what it does not read stays at the Studio.
    let (_sleeper, sleeper_peer) = raw_member_on(&planes, NativePlatform::slow_feed_reader(4_096), &mut w, call_ref).await;
    let mut sender = SignalSender::new(&CallCap::random().unwrap(), 1).unwrap();
    // At the record rate, until the Studio says the sleeper left: its queue
    // filled, or a write to it timed out.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut left = false;
    while !left {
        assert!(Instant::now() < deadline, "the sleeper was never dropped");
        let sealed = sender.seal_signal(0, SignalKind::Session, b"x").unwrap();
        talker.push(op::CALL_SIGNAL, &signal_body(sleeper_peer, &sealed)).await.unwrap();
        // Paced below the record rate (20 a second).
        while let Ok(Some(plain)) = talker.receive(60).await {
            for r in decode_message(&plain, Direction::ServerToClient).unwrap().records() {
                if r.op == op::CALL_ROSTER {
                    let roster = qxp_wire::body::CallRoster::decode(r.body).unwrap();
                    left |= roster.iter().any(|e| e.peer == sleeper_peer && e.change == qxp_wire::body::RosterChange::Left);
                }
            }
        }
    }
    assert_eq!(planes.studio.active_members(), 1);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_stops_paying_is_refused() {
    let studio = qxp_planes::studio::StudioTimes { token_period_ms: 3_000, token_grace_ms: 500 };
    let planes = Planes::start(Options { studio, ..Options::default() }).await;
    let (mut a, _b) = pair(&planes).await;
    // Registered first: the 3.5 s deadline starts at the join.
    let mut w = wallet(&planes, "freeloader", 2).await;
    let mut ea = Vec::new();
    let call = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    let mut a_conn = a.client.connect_call(&call).await.unwrap();
    let (mut freeloader, f_peer) = raw_member(&planes, &mut w, *call.as_bytes()).await;
    let before = spent_tokens(&planes).await;
    // The client renews by itself; the raw member never does.
    let mut refused = None;
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(8) {
        a.client.sync_call(&mut a_conn, 300).await.unwrap();
        if refused.is_none() {
            if let Ok(Some(plain)) = freeloader.receive(10).await {
                for r in decode_message(&plain, Direction::ServerToClient).unwrap().records() {
                    if r.op == op::CALL_REFUSED {
                        refused = Some((qxp_wire::body::CallRefused::decode(r.body).unwrap().reason, started.elapsed()));
                    }
                }
            }
        }
    }
    let (reason, after) = refused.expect("the freeloader was not refused");
    assert_eq!(reason, RefusalReason::Expired);
    assert!(after >= Duration::from_millis(3_000) && after < Duration::from_secs(6), "{after:?}");
    ea.extend(a.client.take_events());
    assert!(ea.contains(&ClientEvent::CallPeer { call, peer: CallPeer(f_peer), change: PeerChange::Left }), "{ea:?}");
    assert!(a.client.call_view(&call).is_some());
    assert_eq!(planes.studio.active_members(), 1);
    // About one renewal every 2.25 s over 8 s.
    let renewals = spent_tokens(&planes).await - before;
    assert!((3..=5).contains(&renewals), "{renewals}");
    assert_eq!(planes.studio.counters.expired.load(std::sync::atomic::Ordering::Relaxed), 1);
    a.client.close_call(a_conn).await;
    studio_drained(&planes).await;
    planes.cleanup().await;
}

/// Sends a call message written by hand, as a hostile or buggy client of
/// the contact would.
async fn send_control(peer: &mut Peer, control: &CallControl) {
    peer.client.send_content(&peer.contact, ContentType::CallEvent.code(), 1, control.encode()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_call_messages_change_nothing() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    let epoch = a.client.conversation_epoch(&a.contact).unwrap();
    let invite = CallControl::Invite(CallInvite { nonce: CallNonce([5; 32]), epoch, media: AUDIO, ring_ms: 60_000, waiting_room: false });

    send_control(&mut a, &invite).await;
    feed_until(&mut b, &mut eb, "bob rings", |c| !c.calls().is_empty()).await;
    let call = b.client.calls()[0].call;
    assert!(eb.contains(&ClientEvent::CallIncoming { call, conversation: conversation(&b), media: AUDIO }));

    // The caller answers its own call for the callee: Bob keeps ringing.
    send_control(&mut a, &CallControl::Answer(Answer::Accept, call)).await;
    send_control(&mut a, &CallControl::Answer(Answer::Decline, call)).await;
    feed_until(&mut b, &mut eb, "bob refuses both answers", |c| c.diagnostics().calls.wrong_party == 2).await;
    assert_eq!(state(&b.client, &call), Some(CallState::Ringing));

    // Once declined, the same invitation does not ring again, and one that
    // names another epoch only leaves a missed call.
    b.client.decline_call(&call).await.unwrap();
    send_control(&mut a, &invite).await;
    let stale = CallControl::Invite(CallInvite { nonce: CallNonce([6; 32]), epoch: epoch + 1, media: AUDIO, ring_ms: 60_000, waiting_room: false });
    send_control(&mut a, &stale).await;
    feed_until(&mut b, &mut eb, "bob drops the replay and the stale invitation", |c| {
        let n = c.diagnostics().calls;
        n.replayed_invites == 1 && n.stale_invites == 1
    })
    .await;
    assert!(b.client.calls().is_empty());
    assert_eq!(eb.iter().filter(|e| matches!(e, ClientEvent::CallIncoming { .. })).count(), 1);
    assert!(eb.contains(&ClientEvent::CallMissed { conversation: conversation(&b), media: AUDIO }));
    // Alice never placed that call: Bob's decline is an unknown call there.
    feed_until(&mut a, &mut ea, "alice drops the decline", |c| c.diagnostics().calls.messages_dropped == 1).await;
    assert!(ea.iter().all(|e| !matches!(e, ClientEvent::CallIncoming { .. } | ClientEvent::CallMissed { .. })));
    let counts = b.client.diagnostics().calls;
    assert_eq!((counts.superseded, counts.elsewhere, counts.messages_dropped), (0, 0, 0), "{counts:?}");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_read_after_an_epoch_change_is_sent_again() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (mut ea, mut eb) = (Vec::new(), Vec::new());

    // Bob's commit is ordered before Alice's invitation, which Alice still
    // sends in the old epoch: Bob reads it once he left that epoch.
    let before = b.client.conversation_epoch(&b.contact).unwrap();
    b.client.self_update(&b.contact).await.unwrap();
    let contact = b.contact.clone();
    feed_until(&mut b, &mut eb, "bob's commit is ordered", |c| c.conversation_epoch(&contact).unwrap() > before).await;
    assert_eq!(a.client.conversation_epoch(&a.contact).unwrap(), before);
    let call = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    let mut a_conn = a.client.connect_call(&call).await.unwrap();
    feed_until(&mut b, &mut eb, "bob reads the old-epoch invitation", |c| c.diagnostics().calls.stale_invites == 1).await;
    assert!(b.client.calls().is_empty());
    // Not missed yet: it could still ring for the rest of its time.
    assert!(!eb.iter().any(|e| matches!(e, ClientEvent::CallIncoming { .. } | ClientEvent::CallMissed { .. })));

    // Alice reads the commit ordered before her invitation while still
    // calling, and sends it again in the new epoch, once.
    let a_contact = a.contact.clone();
    feed_until(&mut a, &mut ea, "alice reads bob's commit", |c| c.conversation_epoch(&a_contact).unwrap() > before).await;
    assert_eq!(a.client.diagnostics().calls.reinvites, 1);
    feed_until(&mut b, &mut eb, "bob rings", |c| c.calls().first().is_some_and(|v| v.state == CallState::Ringing)).await;
    let bob_call = b.client.calls()[0].call;
    assert_ne!(bob_call, call, "a new epoch gives a new call ref");
    assert!(eb.contains(&ClientEvent::CallIncoming { call: bob_call, conversation: conversation(&b), media: AUDIO }));

    // Alice's handle stays; her Studio membership follows the new call ref.
    b.client.accept_call(&bob_call).await.unwrap();
    let mut b_conn = b.client.connect_call(&bob_call).await.unwrap();
    both_until(&mut a.client, &mut a_conn, &mut ea, &mut b.client, &mut b_conn, &mut eb, "both verify the other", |c, _| {
        c.calls().first().is_some_and(|v| v.peers.iter().filter(|p| p.verified).count() == 1)
    })
    .await;
    assert_eq!(state(&a.client, &call), Some(CallState::Active));
    assert_eq!(state(&b.client, &bob_call), Some(CallState::Active));

    // The waiting missed call was dropped when the invitation rang.
    b.client.maintenance().await.unwrap();
    eb.extend(b.client.take_events());
    assert!(!eb.iter().any(|e| matches!(e, ClientEvent::CallMissed { .. })));
    assert_eq!(eb.iter().filter(|e| matches!(e, ClientEvent::CallIncoming { .. })).count(), 1);
    a.client.hang_up(&call, Some(a_conn)).await.unwrap();
    b.client.close_call(b_conn).await;
    studio_drained(&planes).await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crossed_calls_meet_in_one() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (mut ea, mut eb) = (Vec::new(), Vec::new());

    // Both call before either reads the other's invitation.
    let a_call = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    let mut a_conn = a.client.connect_call(&a_call).await.unwrap();
    let b_call = b.client.start_call(&b.contact, AUDIO).await.unwrap();
    let mut b_conn = b.client.connect_call(&b_call).await.unwrap();
    assert_ne!(a_call, b_call);
    let kept = a_call.min(b_call);

    feed_until(&mut a, &mut ea, "alice settles the crossing", |c| c.diagnostics().calls.crossed == 1).await;
    feed_until(&mut b, &mut eb, "bob settles the crossing", |c| c.diagnostics().calls.crossed == 1).await;
    // The side whose call lost answers the kept one at once.
    let (kept_side, lost_side) = if kept == a_call { (&a.client, &b.client) } else { (&b.client, &a.client) };
    let lost_handle = if kept == a_call { b_call } else { a_call };
    // Its caller is calling, or connecting if it already read the answer.
    assert!(matches!(state(kept_side, &kept), Some(CallState::Calling | CallState::Connecting)));
    assert_eq!(state(lost_side, &lost_handle), Some(CallState::Connecting));
    assert_eq!(lost_side.call_view(&lost_handle).unwrap().direction, qxp_core::model::CallDirection::Incoming);

    both_until(&mut a.client, &mut a_conn, &mut ea, &mut b.client, &mut b_conn, &mut eb, "both verify the other", |c, _| {
        c.calls().first().is_some_and(|v| v.state == CallState::Active && v.peers.iter().filter(|p| p.verified).count() == 1)
    })
    .await;
    // One call on the Studio, and nothing rang on either side.
    assert_eq!(planes.studio.active_calls(), 1);
    assert_eq!((a.client.calls().len(), b.client.calls().len()), (1, 1));
    for events in [&ea, &eb] {
        assert!(!events.iter().any(|e| matches!(e, ClientEvent::CallIncoming { .. } | ClientEvent::CallMissed { .. })));
    }

    // The accept reaches the caller of the kept call through the feed too;
    // the cancel of the lost call names a call nobody rings for.
    let (keeper, keeper_feed_events) = if kept == a_call { (&mut a, &mut ea) } else { (&mut b, &mut eb) };
    feed_until(keeper, keeper_feed_events, "the keeper reads the answer and the cancel", |c| {
        c.diagnostics().calls.messages_dropped == 1
    })
    .await;
    let keeper_counts = keeper.client.diagnostics().calls;
    assert_eq!((keeper_counts.wrong_party, keeper_counts.superseded), (0, 0), "{keeper_counts:?}");
    assert_eq!(state(&keeper.client, &kept), Some(CallState::Active));

    a.client.hang_up(&a_call, Some(a_conn)).await.unwrap();
    b.client.close_call(b_conn).await;
    studio_drained(&planes).await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_member_chooses_its_media_transport() {
    let planes = Planes::start(Options { media_budget_kbps: Some(80_000), ..Options::default() }).await;
    let (mut a, mut b, _, mut a_conn, mut b_conn, mut ea, mut eb) = connected(&planes).await;
    a.client.open_call_media(&mut a_conn, CallTransport::Tor).await.unwrap();
    b.client.open_call_media(&mut b_conn, CallTransport::Direct).await.unwrap();
    let token = |ev: &[ClientEvent]| {
        ev.iter().find_map(|e| match e {
            ClientEvent::CallRelay { message: RelayMessage::Native { token }, .. } => Some(token.clone()),
            _ => None,
        })
    };
    let turn = |ev: &[ClientEvent]| ev.iter().any(|e| matches!(e, ClientEvent::CallRelay { message: RelayMessage::Turn { urls, .. }, .. } if !urls.is_empty()));
    both_until(&mut a.client, &mut a_conn, &mut ea, &mut b.client, &mut b_conn, &mut eb, "relay answers", |_, ev| {
        token(ev).is_some() || turn(ev)
    })
    .await;
    assert!(!turn(&ea) && token(&eb).is_none());
    // The token admits a native stream to Pons.
    let token = token(&ea).unwrap();
    let pons = &planes.pons.as_ref().unwrap().0;
    let (mut ours, theirs) = tokio::io::duplex(1 << 16);
    pons.serve_native(theirs);
    let hello = Up::Hello(NativeToken { id: token.0[..16].try_into().unwrap(), secret: token.0[16..].try_into().unwrap() });
    write_records(&mut ours, &[hello.encode()]).await.unwrap();
    // It admits one stream only: another one with it is closed and counted.
    // Both HELLOs race to the relay, so either stream may be the one kept.
    let (mut again, theirs) = tokio::io::duplex(1 << 16);
    pons.serve_native(theirs);
    write_records(&mut again, &[hello.encode()]).await.unwrap();
    let closed = |mut s: tokio::io::DuplexStream| async move {
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), tokio::io::AsyncReadExt::read(&mut s, &mut byte)).await;
        (matches!(read, Ok(Ok(0))), s)
    };
    // The stream kept stays open (held) until the end.
    let ((first, _ours), (second, _again)) = tokio::join!(closed(ours), closed(again));
    assert!(first != second, "exactly one of the two streams is closed: {first} {second}");
    let c = pons.counters().await.unwrap();
    assert_eq!((c.native_refused, c.native_no_hello, c.members), (1, 0, 2), "{c:?}");
    // Relay boxes are neither signals nor errors to the members.
    for conn in [&a_conn, &b_conn] {
        assert_eq!(conn.counts(), Default::default());
    }
    a.client.close_call(a_conn).await;
    b.client.close_call(b_conn).await;
    studio_drained(&planes).await;
    planes.cleanup().await;
}

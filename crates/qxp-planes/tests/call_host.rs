//! Host controls of group calls through the real planes: the
//! waiting room, admit, deny, mute-all and removal, and what a modified
//! client gets out of each.
//!
//! Run: `QXP_TEST_POSTGRES_URL=postgres://… cargo test -p qxp-planes --test call_host`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{pair, sync_until, NativePlatform, Options, Planes};
use qxp_core::call::closed::{RequestKey, GRANT_LEN};
use qxp_core::call::host::HostControl;
use qxp_core::client::calls::{CallConn, CallStatus};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::Client;
use qxp_core::content::{CallControl, CallKey};
use qxp_core::model::{
    CallEnd, CallHostEvent, CallId, CallMedia, CallState, CallTransport, ClientEvent, ConversationId, GroupKind, GroupRole, MemberRef,
    PeerChange, RelayMessage,
};
use qxp_core::CoreError;
use qxp_pons::native::{write_records, NativeToken, Up};
use std::sync::atomic::Ordering;

const AUDIO: CallMedia = CallMedia { audio: true, video: false, screen: false };

struct Member {
    client: Client,
    feed: FeedConn,
    conn: Option<CallConn>,
    events: Vec<ClientEvent>,
    /// The feed is not read: a member whose feed runs late.
    feed_paused: bool,
}

fn options() -> Options {
    Options {
        checkpoint_push_ms: 500,
        tokens_per_minute: 100_000,
        free_tokens_per_day: 100_000,
        media_budget_kbps: Some(80_000),
        ..Options::default()
    }
}

/// Accounts in one community group created by the first (its owner); the
/// second is made a moderator.
async fn group_of(planes: &Planes, logins: &[&str]) -> (Vec<Member>, ConversationId, Vec<MemberRef>) {
    let mut clients = Vec::new();
    for login in logins {
        let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
        c.register(login, "a long enough password", login).await.unwrap();
        clients.push(c);
    }
    let group = clients[0].create_group("Standup", GroupKind::Community).unwrap();
    let group_id = clients[0].group_id(group).unwrap();
    let kps: Vec<Vec<u8>> = clients[1..].iter_mut().map(|c| c.group_key_package(&group_id, "member").unwrap()).collect();
    clients[0].add_group_members(group, &kps).await.unwrap();
    let invitations = clients[0].group_invitations(group).unwrap();
    for (c, invitation) in clients[1..].iter_mut().zip(&invitations) {
        assert_eq!(c.join_group(invitation, "Standup").await.unwrap(), group);
    }
    let mut members = Vec::new();
    for mut client in clients {
        let feed = client.connect_feed().await.unwrap();
        client.take_events();
        members.push(Member { client, feed, conn: None, events: Vec::new(), feed_paused: false });
    }
    let refs: Vec<MemberRef> =
        members.iter().map(|m| m.client.group_members(group).unwrap().into_iter().find(|v| v.me).unwrap().member).collect();
    members[0].client.set_group_role(group, refs[1], Some(GroupRole::Moderator)).await.unwrap();
    let moderator = |m: &Member| m.client.group_members(group).unwrap().iter().any(|v| v.member == refs[1] && v.role == Some(GroupRole::Moderator));
    run_until(&mut members, "everyone sees the moderator", |m| m.iter().all(moderator)).await;
    (members, group, refs)
}

/// Drives the feed and the Studio link of every member until `done` holds.
async fn run_until(members: &mut [Member], what: &str, done: impl Fn(&[Member]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        for m in members.iter_mut() {
            m.events.extend(m.client.take_events());
        }
        if done(members) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        round(members).await;
    }
}

async fn round(members: &mut [Member]) {
    for m in members.iter_mut() {
        // Errors of the background work are retried by the next round.
        let _ = m.client.maintenance().await;
        let feed = if m.feed_paused { FeedStatus::Continue } else { m.client.sync_feed(&mut m.feed, 50).await.unwrap() };
        if let FeedStatus::Reconnect = feed {
            m.feed = m.client.connect_feed().await.unwrap();
        }
        if let Some(conn) = m.conn.as_mut() {
            if m.client.sync_call(conn, 50).await.unwrap() == CallStatus::Ended {
                let conn = m.conn.take().unwrap();
                m.client.close_call(conn).await;
            }
        }
        m.events.extend(m.client.take_events());
    }
}

/// Lets everything in flight arrive: nothing is expected to change.
async fn settle(members: &mut [Member]) {
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        round(members).await;
    }
}

fn state(m: &Member, call: &CallId) -> Option<CallState> {
    m.client.call_view(call).map(|v| v.state)
}

fn verified(m: &Member, call: &CallId) -> usize {
    m.client.call_view(call).map_or(0, |v| v.peers.iter().filter(|p| p.verified).count())
}

fn host_event(m: &Member, call: CallId, event: CallHostEvent) -> bool {
    m.events.contains(&ClientEvent::CallHost { call, event })
}

fn refused(m: &Member) -> u64 {
    m.client.diagnostics().calls.host_refused
}

async fn accept(m: &mut Member, call: &CallId) {
    m.client.accept_call(call).await.unwrap();
}

async fn connect(m: &mut Member, call: &CallId) {
    m.conn = Some(m.client.connect_call(call).await.unwrap());
}

/// A member a host removes loses the call even when its client is
/// modified to stay: the others move to keys and a call reference it is
/// not given, so it decrypts nothing new, nothing of it is accepted, and
/// the Studio forwards nothing between it and the call. Its own controls
/// and a grant it writes for itself are refused, and so is a host's
/// removal of a host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_loses_the_call_even_with_a_modified_client() {
    let planes = Planes::start(options()).await;
    let (mut m, group, refs) = group_of(&planes, &["alice", "bob", "carol", "dave"]).await;
    let call = m[0].client.start_call(&group.to_text(), AUDIO).await.unwrap();
    connect(&mut m[0], &call).await;
    run_until(&mut m, "the three others ring", |m| m[1..].iter().all(|x| state(x, &call) == Some(CallState::Ringing))).await;
    for x in &mut m[1..4] {
        accept(x, &call).await;
        connect(x, &call).await;
    }
    run_until(&mut m, "four members verify each other", |m| m.iter().all(|x| verified(x, &call) == 3)).await;
    let view = m[2].client.call_host_view(&call).unwrap();
    assert!(!view.waiting_room && !view.host && view.can_join && !view.must_ask);
    // Each call tile maps to its group member through the member's leaves.
    let members = m[0].client.group_members(group).unwrap();
    let mut tiles: Vec<MemberRef> = m[0]
        .client
        .call_view(&call)
        .unwrap()
        .peers
        .iter()
        .map(|p| {
            let leaf = p.leaf.unwrap();
            let owners: Vec<MemberRef> = members.iter().filter(|v| v.leaves.contains(&leaf)).map(|v| v.member).collect();
            assert_eq!(owners.len(), 1, "leaf {leaf}");
            owners[0]
        })
        .collect();
    tiles.sort_unstable();
    let mut others = refs[1..].to_vec();
    others.sort_unstable();
    assert_eq!(tiles, others);
    assert!(members.iter().all(|v| v.leaves.len() == usize::from(v.devices)));
    assert!(m[0].client.call_host_view(&call).unwrap().host && m[1].client.call_host_view(&call).unwrap().host);

    // Carol is no host: her client refuses, and the controls a modified
    // client sends anyway are refused by every honest member.
    assert!(matches!(m[2].client.remove_from_call(&call, refs[3]).await, Err(CoreError::Conflict(_))));
    assert!(matches!(m[2].client.mute_all_in_call(&call).await, Err(CoreError::Conflict(_))));
    for control in [HostControl::Remove(refs[3]), HostControl::MuteAll, HostControl::Admit(refs[3])] {
        m[2].client.send_call_control_unchecked(group, &CallControl::Host(control, call)).await.unwrap();
    }
    // A host cannot remove a host, itself included.
    assert!(matches!(m[1].client.remove_from_call(&call, refs[0]).await, Err(CoreError::Conflict(_))));
    assert!(matches!(m[0].client.remove_from_call(&call, refs[0]).await, Err(CoreError::Conflict(_))));
    m[1].client.send_call_control_unchecked(group, &CallControl::Host(HostControl::Remove(refs[0]), call)).await.unwrap();
    run_until(&mut m, "the forged controls are refused", |m| refused(&m[0]) == 4 && refused(&m[3]) == 4 && refused(&m[1]) == 3).await;
    for x in &m {
        assert_eq!(verified(x, &call), 3);
        assert!(!x.events.iter().any(|e| matches!(e, ClientEvent::CallHost { .. })), "{:?}", x.events);
        assert!(x.client.call_host_view(&call).unwrap().removed.is_empty());
    }

    // Dave's client is modified: it stays, with its keys, its Studio
    // membership and its media session in Pons (Tor transport: a token).
    m[3].client.stay_when_removed();
    let mut conn = m[3].conn.take().unwrap();
    m[3].client.open_call_media(&mut conn, CallTransport::Tor).await.unwrap();
    m[3].conn = Some(conn);
    let native = |ev: &[ClientEvent]| {
        ev.iter().find_map(|e| match e {
            ClientEvent::CallRelay { message: RelayMessage::Native { token }, .. } => Some(token.clone()),
            _ => None,
        })
    };
    run_until(&mut m, "dave gets his media token", |m| native(&m[3].events).is_some()).await;
    let token = native(&m[3].events).unwrap();
    let hello = Up::Hello(NativeToken { id: token.0[..16].try_into().unwrap(), secret: token.0[16..].try_into().unwrap() });
    let pons = planes.pons.as_ref().unwrap().0.clone();
    let (mut dave_media, theirs) = tokio::io::duplex(1 << 16);
    pons.serve_native(theirs);
    write_records(&mut dave_media, &[hello.encode()]).await.unwrap();
    let pons_members = pons.counters().await.unwrap().members;
    assert_eq!(pons_members, 1);
    // Reads Dave's media stream until Pons closes it.
    let media_closed = tokio::spawn(async move {
        let mut buf = vec![0u8; 1 << 16];
        while tokio::io::AsyncReadExt::read(&mut dave_media, &mut buf).await.is_ok_and(|n| n > 0) {}
        Instant::now()
    });
    let dave_frames = m[3].conn.as_ref().unwrap().frames();
    let dave_peer = m[3].conn.as_ref().unwrap().peer();
    let old_alice_peer = m[0].conn.as_ref().unwrap().peer();
    let old_kids: Vec<u64> = m[..3].iter().map(|x| x.conn.as_ref().unwrap().kid().0).collect();
    let old_frame = m[0].conn.as_ref().unwrap().frames().encrypt(b"before", 64, 0).unwrap();
    assert_eq!(dave_frames.decrypt_from(&old_frame, old_alice_peer.0, 0).unwrap(), b"before");
    // Encrypted under the keys Dave keeps.
    let forged = dave_frames.encrypt(b"dave", 64, 0).unwrap();

    let removed_at = Instant::now();
    m[0].client.remove_from_call(&call, refs[3]).await.unwrap();
    // The window: from the Poste's acknowledgement of the removal to the
    // Studio dropping the old call reference, then Pons Dave's session.
    run_until(&mut m, "alice closes the old call reference", |_| planes.studio.counters.closed.load(Ordering::Relaxed) >= 1).await;
    let closed_after = removed_at.elapsed();
    let media_closed_after = tokio::time::timeout(Duration::from_secs(10), media_closed).await.unwrap().unwrap() - removed_at;
    eprintln!("removal window: studio close {closed_after:?}, pons media closed {media_closed_after:?}");
    assert!(closed_after < Duration::from_secs(5) && media_closed_after < Duration::from_secs(5), "{closed_after:?} {media_closed_after:?}");
    // The old token attaches nothing any more.
    let (mut again, theirs) = tokio::io::duplex(1 << 16);
    pons.serve_native(theirs);
    write_records(&mut again, &[hello.encode()]).await.unwrap();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), tokio::io::AsyncReadExt::read(&mut again, &mut byte)).await;
    assert!(matches!(read, Ok(Ok(0))), "{read:?}");
    run_until(&mut m, "alice, bob and carol meet again without dave", |m| {
        m[..3].iter().zip(&old_kids).all(|(x, old)| {
            verified(x, &call) == 2 && x.conn.as_ref().is_some_and(|c| c.kid().0 != *old) && x.client.call_keys(&call) == 2
        })
    })
    .await;
    // Dropped by the close, Dave's client comes back to the old reference
    // after the wait, alone.
    run_until(&mut m, "dave is alone on the old call reference", |m| {
        host_event(&m[3], call, CallHostEvent::Moved) && m[3].client.call_view(&call).is_some_and(|v| v.peers.is_empty())
    })
    .await;
    for x in &m[..3] {
        assert_eq!(x.client.call_host_view(&call).unwrap().removed, vec![refs[3]]);
        assert!(x.events.contains(&ClientEvent::CallPeer { call, peer: dave_peer, change: PeerChange::Refused }));
        assert_eq!(state(x, &call), Some(CallState::Active));
    }
    assert!(host_event(&m[1], call, CallHostEvent::Admitted) && host_event(&m[2], call, CallHostEvent::Admitted));
    assert!(m[3].conn.is_some(), "the modified client is still on the Studio");

    // New media: the members read each other, Dave reads nothing with the
    // keys he kept, and nothing he encrypts is accepted.
    let alice_peer = m[0].conn.as_ref().unwrap().peer();
    let frame = m[0].conn.as_ref().unwrap().frames().encrypt(b"after", 64, 0).unwrap();
    assert_eq!(m[1].conn.as_ref().unwrap().frames().decrypt_from(&frame, alice_peer.0, 0).unwrap(), b"after");
    for peer in [old_alice_peer.0, alice_peer.0] {
        assert!(dave_frames.decrypt_from(&frame, peer, 0).is_err());
    }
    for x in &m[..3] {
        let frames = x.conn.as_ref().unwrap().frames();
        for peer in 0..16 {
            assert!(frames.decrypt_from(&forged, peer, 0).is_err());
        }
    }

    // The Studio forwards nothing between Dave and the call; his own
    // controls, his key request and a grant he writes are refused.
    let mut conn = m[3].conn.take().unwrap();
    m[3].client.send_call_signal(&mut conn, None, b"from dave").await.unwrap();
    m[3].conn = Some(conn);
    let mut conn = m[0].conn.take().unwrap();
    m[0].client.send_call_signal(&mut conn, None, b"from alice").await.unwrap();
    m[0].conn = Some(conn);
    let rotation_refused: Vec<u64> = m.iter().map(refused).collect();
    let key = RequestKey::generate().unwrap();
    for control in [
        CallControl::Host(HostControl::Admit(refs[3]), call),
        CallControl::Key(CallKey::Grant { request: [7; 32], rotation: 0, sealed: vec![0; GRANT_LEN] }, call),
    ] {
        m[3].client.send_call_control_unchecked(group, &control).await.unwrap();
    }
    // Asked for every rotation a modified client could guess.
    for rotation in [0, u64::MAX] {
        let request = CallKey::Request { key: Box::new(*key.public()), rotation };
        m[3].client.send_call_control_unchecked(group, &CallControl::Key(request, call)).await.unwrap();
    }
    let signal = |x: &Member, payload: &[u8]| {
        x.events.iter().any(|e| matches!(e, ClientEvent::CallSignal { payload: p, .. } if p.0 == payload))
    };
    run_until(&mut m, "bob and carol get alice's signal and refuse dave's admit", |m| {
        signal(&m[1], b"from alice") && signal(&m[2], b"from alice") && (0..3).all(|i| refused(&m[i]) == rotation_refused[i] + 1)
    })
    .await;
    settle(&mut m).await;
    assert!(!signal(&m[3], b"from alice"));
    for x in &m[..3] {
        assert!(!signal(x, b"from dave"));
        assert_eq!(x.client.call_host_view(&call).unwrap().removed, vec![refs[3]]);
        assert_eq!(verified(x, &call), 2);
    }
    assert!(!host_event(&m[3], call, CallHostEvent::Admitted));
    assert!(m[3].client.call_view(&call).unwrap().peers.is_empty());
    assert!(dave_frames.decrypt_from(&m[1].conn.as_ref().unwrap().frames().encrypt(b"later", 64, 0).unwrap(), 1, 0).is_err());

    for x in m.iter_mut() {
        if let Some(conn) = x.conn.take() {
            x.client.hang_up(&call, Some(conn)).await.unwrap();
        }
    }
    planes.cleanup().await;
}

/// A member whose feed runs late is dropped by the close of the old call
/// reference before it read the removal. It must not go back to that
/// reference, where the removed member's modified client waits with the
/// old keys: it waits until its feed is past the close, reads the
/// removal there and moves with the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_with_a_late_feed_does_not_go_back_to_the_removed_member() {
    let planes = Planes::start(options()).await;
    let (mut m, group, refs) = group_of(&planes, &["alice", "bob", "carol", "dave"]).await;
    let call = m[0].client.start_call(&group.to_text(), AUDIO).await.unwrap();
    connect(&mut m[0], &call).await;
    run_until(&mut m, "the three others ring", |m| m[1..].iter().all(|x| state(x, &call) == Some(CallState::Ringing))).await;
    for x in &mut m[1..4] {
        accept(x, &call).await;
        connect(x, &call).await;
    }
    run_until(&mut m, "four members verify each other", |m| m.iter().all(|x| verified(x, &call) == 3)).await;
    m[3].client.stay_when_removed();
    let old_kids: Vec<u64> = m[..2].iter().map(|x| x.conn.as_ref().unwrap().kid().0).collect();
    m[2].feed_paused = true;
    let mark = m[3].events.len();
    m[0].client.remove_from_call(&call, refs[3]).await.unwrap();
    run_until(&mut m, "alice and bob move without carol and dave", |m| {
        m[..2].iter().zip(&old_kids).all(|(x, old)| verified(x, &call) == 1 && x.conn.as_ref().is_some_and(|c| c.kid().0 != *old))
    })
    .await;
    // Longer than a feed takes to bring the removal.
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        round(&mut m).await;
    }
    assert!(m[3].client.call_view(&call).unwrap().peers.is_empty(), "carol went back to dave: {:?}", m[3].client.call_view(&call));
    let late = &m[3].events[mark..];
    assert!(!late.iter().any(|e| matches!(e, ClientEvent::CallPeer { change: PeerChange::Verified, .. })), "{late:?}");
    // Her feed catches up: she reads the removal and moves.
    m[2].feed_paused = false;
    run_until(&mut m, "carol meets alice and bob again", |m| m[..3].iter().all(|x| verified(x, &call) == 2)).await;
    settle(&mut m).await;
    assert!(m[3].client.call_view(&call).unwrap().peers.is_empty());
    for x in m.iter_mut() {
        if let Some(conn) = x.conn.take() {
            x.client.hang_up(&call, Some(conn)).await.unwrap();
        }
    }
    planes.cleanup().await;
}

/// A waiting room: a member who is not admitted holds no key of the call
/// and cannot join; hosts get the key by asking; admit, deny and mute-all
/// work from a host only, in any order a modified client tries; an
/// honest member that is removed leaves, and an old admission sent again
/// lets nobody back in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_waiting_room_keeps_the_key_from_members_not_admitted() {
    let planes = Planes::start(options()).await;
    let (mut m, group, refs) = group_of(&planes, &["alice", "bob", "carol", "dave"]).await;
    // Only a host opens a waiting room.
    assert!(matches!(m[2].client.start_call_with_waiting_room(&group.to_text(), AUDIO).await, Err(CoreError::Conflict(_))));
    let call = m[0].client.start_call_with_waiting_room(&group.to_text(), AUDIO).await.unwrap();
    connect(&mut m[0], &call).await;
    run_until(&mut m, "the three others ring", |m| m[1..].iter().all(|x| state(x, &call) == Some(CallState::Ringing))).await;
    for x in &mut m[1..4] {
        accept(x, &call).await;
        let view = x.client.call_host_view(&call).unwrap();
        assert!(view.waiting_room && view.must_ask && !view.can_join, "{view:?}");
        assert!(matches!(x.client.connect_call(&call).await, Err(CoreError::Conflict(_))), "no key, no Studio");
    }

    // Bob is a host: he asks for the key and gets it without an admission.
    m[1].client.send_join_request(&call).await.unwrap();
    run_until(&mut m, "bob holds the key", |m| host_event(&m[1], call, CallHostEvent::Admitted)).await;
    assert!(m[0].client.call_host_view(&call).unwrap().waiting.is_empty());
    connect(&mut m[1], &call).await;
    run_until(&mut m, "alice and bob verify each other", |m| verified(&m[0], &call) == 1 && verified(&m[1], &call) == 1).await;

    // Reordered: an admission before any request admits nobody, then or later.
    m[1].client.send_call_control_unchecked(group, &CallControl::Host(HostControl::Admit(refs[2]), call)).await.unwrap();
    run_until(&mut m, "the early admission is refused", |m| refused(&m[0]) == 1 && refused(&m[2]) == 1).await;
    m[2].client.send_join_request(&call).await.unwrap();
    m[3].client.send_join_request(&call).await.unwrap();
    run_until(&mut m, "carol and dave wait", |m| m[..2].iter().all(|x| x.client.call_host_view(&call).unwrap().waiting.len() == 2)).await;
    assert!(m[2].client.call_host_view(&call).unwrap().waiting_self);
    assert!(matches!(m[2].client.send_join_request(&call).await, Ok(()) | Err(CoreError::Conflict(_))));

    // Dave's modified client admits itself and Carol, denies, mutes and
    // removes: refused by all, and neither holds a key.
    let before: Vec<u64> = m.iter().map(refused).collect();
    for control in [HostControl::Admit(refs[3]), HostControl::Admit(refs[2]), HostControl::Deny(refs[2]), HostControl::MuteAll, HostControl::Remove(refs[1])] {
        m[3].client.send_call_control_unchecked(group, &CallControl::Host(control, call)).await.unwrap();
    }
    run_until(&mut m, "dave's controls are refused", |m| (0..3).all(|i| refused(&m[i]) == before[i] + 5)).await;
    // A grant only a host may send: one from Dave naming Carol's request
    // does not make the hosts forget it.
    let pending: Vec<usize> = m[..2].iter().map(|x| x.client.pending_call_grants(&call).unwrap()).collect();
    assert!(pending.iter().all(|n| *n > 0), "{pending:?}");
    let carol_request = m[2].client.own_call_request(&call).unwrap();
    let forged = CallKey::Grant { request: carol_request, rotation: 0, sealed: vec![0; GRANT_LEN] };
    m[3].client.send_call_control_unchecked(group, &CallControl::Key(forged, call)).await.unwrap();
    run_until(&mut m, "carol refuses dave's grant", |m| refused(&m[2]) == before[2] + 6).await;
    for (x, before) in m[..2].iter().zip(&pending) {
        assert_eq!(x.client.pending_call_grants(&call), Some(*before), "a non-host grant erased a host's request");
    }
    // Past the backup delay of a host that would answer an admitted member.
    tokio::time::sleep(Duration::from_millis(qxp_core::client::calls::GRANT_BACKUP_MS + 500)).await;
    settle(&mut m).await;
    for i in [2, 3] {
        assert!(!host_event(&m[i], call, CallHostEvent::Admitted));
        assert_eq!(m[i].client.call_keys(&call), 0);
        assert!(matches!(m[i].client.connect_call(&call).await, Err(CoreError::Conflict(_))));
        assert!(!m[i].events.iter().any(|e| matches!(e, ClientEvent::CallPeer { .. })), "a waiting member sees nobody");
    }
    assert_eq!(m[0].client.call_host_view(&call).unwrap().waiting.len(), 2);

    // Alice admits Carol, twice (the second is refused), and denies Dave.
    m[0].client.admit_to_call(&call, refs[2]).await.unwrap();
    assert!(matches!(m[0].client.admit_to_call(&call, refs[2]).await, Err(CoreError::Conflict(_))));
    let before = refused(&m[1]);
    m[0].client.send_call_control_unchecked(group, &CallControl::Host(HostControl::Admit(refs[2]), call)).await.unwrap();
    m[0].client.deny_from_call(&call, refs[3]).await.unwrap();
    run_until(&mut m, "carol is admitted, dave denied", |m| {
        host_event(&m[2], call, CallHostEvent::Admitted) && host_event(&m[3], call, CallHostEvent::Denied) && refused(&m[1]) == before + 1
    })
    .await;
    connect(&mut m[2], &call).await;
    run_until(&mut m, "three members verify each other", |m| m[..3].iter().all(|x| verified(x, &call) == 2)).await;
    assert!(m[1].client.call_host_view(&call).unwrap().waiting.is_empty());
    assert!(!host_event(&m[3], call, CallHostEvent::Admitted));
    assert!(matches!(m[3].client.connect_call(&call).await, Err(CoreError::Conflict(_))));

    // Mute-all is a request of a host to the members in the call.
    m[1].client.mute_all_in_call(&call).await.unwrap();
    let asked = CallHostEvent::MuteRequested { by: refs[1] };
    run_until(&mut m, "alice and carol are asked to mute", |m| host_event(&m[0], call, asked) && host_event(&m[2], call, asked)).await;
    assert!(!host_event(&m[1], call, asked) && !host_event(&m[3], call, asked));

    // Bob removes Carol: her honest client leaves; Alice and Bob go on
    // under new keys.
    let old: Vec<u64> = m[..2].iter().map(|x| x.conn.as_ref().unwrap().kid().0).collect();
    m[1].client.remove_from_call(&call, refs[2]).await.unwrap();
    run_until(&mut m, "carol is out, alice and bob meet again", |m| {
        m[2].conn.is_none()
            && m[..2].iter().zip(&old).all(|(x, old)| verified(x, &call) == 1 && x.conn.as_ref().is_some_and(|c| c.kid().0 != *old))
    })
    .await;
    assert!(host_event(&m[2], call, CallHostEvent::Removed));
    assert!(m[2].events.contains(&ClientEvent::CallState { call, state: CallState::Ended { end: CallEnd::Removed } }));
    // The old admission sent again by anyone but a host changes nothing.
    let before = refused(&m[0]);
    m[3].client.send_call_control_unchecked(group, &CallControl::Host(HostControl::Admit(refs[2]), call)).await.unwrap();
    run_until(&mut m, "the replayed admission is refused", |m| refused(&m[0]) == before + 1).await;
    assert_eq!(m[0].client.call_host_view(&call).unwrap().removed, vec![refs[2]]);
    for x in &m[..2] {
        assert_eq!(verified(x, &call), 1);
        let counts = x.client.diagnostics().calls;
        assert_eq!((counts.forged, counts.announcements_refused, counts.wrong_party), (0, 0, 0), "{counts:?}");
    }
    for x in m.iter_mut() {
        if let Some(conn) = x.conn.take() {
            x.client.hang_up(&call, Some(conn)).await.unwrap();
        }
    }
    planes.cleanup().await;
}

/// Two hosts remove two members at once, neither having read the other:
/// the removal later in the feed names the keys, the other host asks for
/// them like any member, and both meet under them without either removed
/// member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hosts_removing_at_once_meet_under_one_key() {
    let planes = Planes::start(options()).await;
    let (mut m, group, refs) = group_of(&planes, &["alice", "bob", "carol", "dave"]).await;
    let call = m[0].client.start_call(&group.to_text(), AUDIO).await.unwrap();
    connect(&mut m[0], &call).await;
    run_until(&mut m, "the three others ring", |m| m[1..].iter().all(|x| state(x, &call) == Some(CallState::Ringing))).await;
    for x in &mut m[1..4] {
        accept(x, &call).await;
        connect(x, &call).await;
    }
    run_until(&mut m, "four members verify each other", |m| m.iter().all(|x| verified(x, &call) == 3)).await;
    // No feed read between the two removals.
    m[0].client.remove_from_call(&call, refs[2]).await.unwrap();
    m[1].client.remove_from_call(&call, refs[3]).await.unwrap();
    let ended = |x: &Member| x.events.contains(&ClientEvent::CallState { call, state: CallState::Ended { end: CallEnd::Removed } });
    run_until(&mut m, "alice and bob meet again under one key, carol and dave are out", |m| {
        ended(&m[2])
            && ended(&m[3])
            && m[..2].iter().all(|x| verified(x, &call) == 1 && x.client.call_keys(&call) == 1)
    })
    .await;
    settle(&mut m).await;
    let mut both = vec![refs[2], refs[3]];
    both.sort_unstable();
    for x in &m[..2] {
        let mut removed = x.client.call_host_view(&call).unwrap().removed;
        removed.sort_unstable();
        assert_eq!(removed, both);
        assert_eq!(verified(x, &call), 1);
        assert_eq!(state(x, &call), Some(CallState::Active));
        let counts = x.client.diagnostics().calls;
        assert_eq!((counts.forged, counts.announcements_refused, counts.host_refused), (0, 0, 0), "{counts:?}");
    }
    // Alice drew first, Bob's removal came later in the feed: Alice asked.
    assert!(host_event(&m[0], call, CallHostEvent::Admitted));
    assert!(!host_event(&m[1], call, CallHostEvent::Admitted));
    assert!(m[2..].iter().all(|x| x.conn.is_none()));
    for x in m.iter_mut() {
        if let Some(conn) = x.conn.take() {
            x.client.hang_up(&call, Some(conn)).await.unwrap();
        }
    }
    planes.cleanup().await;
}

/// The Studio's `CALL_CLOSE`: only with the sender's own session, it drops
/// every member of that call reference and no other, and the reference
/// can be joined again afresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_drops_every_member_of_one_call_reference() {
    use qxp_core::client::rpc::Rpc;
    use qxp_core::client::studio::studio_url;
    use qxp_core::noise::StaticPublic;
    use qxp_core::tokens::Context;
    use qxp_wire::body::{CallJoin, CallJoined, CallLeave, CallRefused, CallRole, ErrorBody, ErrorCode, RefusalReason, CALL_JOIN_LEN, MEDIA_AUDIO};
    use qxp_wire::{decode_message, op, Direction, Plane};

    let planes = Planes::start(options()).await;
    let mut wallet = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    wallet.register("wallet", "a long enough password", "wallet").await.unwrap();
    wallet.refill_tokens(Context::Call, qxp_planes::today(), 10).await.unwrap();
    let poste = {
        use base64::Engine as _;
        StaticPublic::from_bytes(&base64::engine::general_purpose::STANDARD.decode(&planes.pinned.poste_static).unwrap()).unwrap()
    };
    let url = studio_url(&planes.client_config().poste_rpc_url).unwrap();
    async fn join(url: &str, poste: &StaticPublic, wallet: &mut Client, call_ref: [u8; 32]) -> (Rpc, [u8; 16]) {
        let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), url, Plane::Studio, poste).await.unwrap();
        let token = wallet.take_token(Context::Call).await.unwrap();
        let mut body = [0u8; CALL_JOIN_LEN];
        CallJoin { call_ref, token: &token, role: CallRole::Speaker, media: MEDIA_AUDIO }.encode(&mut body).unwrap();
        let answer = rpc.call(op::CALL_JOIN, &body).await.unwrap();
        assert_eq!(answer.op, op::CALL_JOINED);
        (rpc, CallJoined::decode(&answer.body).unwrap().session)
    }
    let (mut a, a_session) = join(&url, &poste, &mut wallet, [1; 32]).await;
    let (mut b, _) = join(&url, &poste, &mut wallet, [1; 32]).await;
    let (mut c, _) = join(&url, &poste, &mut wallet, [2; 32]).await;
    assert_eq!(planes.studio.active_members(), 3);
    // Records until the Studio closes the connection (or `ms` of silence).
    async fn read(rpc: &mut Rpc, ms: u64) -> (Vec<(u8, Vec<u8>)>, bool) {
        let mut out = Vec::new();
        loop {
            match rpc.receive(ms).await {
                Ok(Some(plain)) => {
                    out.extend(decode_message(&plain, Direction::ServerToClient).unwrap().records().map(|r| (r.op, r.body.to_vec())));
                }
                Err(CoreError::Timeout) => return (out, false),
                Ok(None) | Err(_) => return (out, true),
            }
        }
    }
    // Someone else's session closes nothing.
    b.push(op::CALL_CLOSE, &CallLeave { session: a_session }.encode()).await.unwrap();
    let (records, closed) = read(&mut b, 1_000).await;
    assert!(!closed);
    assert!(records.iter().any(|(code, body)| *code == op::ERROR && ErrorBody::decode(body).unwrap().code == ErrorCode::Unauthorized as u16), "{records:?}");
    assert_eq!(planes.studio.active_members(), 3);

    a.push(op::CALL_CLOSE, &CallLeave { session: a_session }.encode()).await.unwrap();
    let (records, closed) = read(&mut b, 5_000).await;
    assert!(closed, "{records:?}");
    assert!(records.iter().any(|(code, body)| *code == op::CALL_REFUSED && CallRefused::decode(body).unwrap().reason == RefusalReason::Closed), "{records:?}");
    assert!(read(&mut a, 5_000).await.1, "the closer is dropped too");
    assert_eq!(planes.studio.counters.closed.load(Ordering::Relaxed), 1);
    assert_eq!(planes.studio.active_members(), 1);
    assert_eq!(planes.studio.active_calls(), 1);
    // The other call is untouched; the closed reference starts afresh.
    c.push(op::PING, &[0; 8]).await.unwrap();
    assert!(!read(&mut c, 500).await.1);
    let (_d, _) = join(&url, &poste, &mut wallet, [1; 32]).await;
    assert_eq!(planes.studio.active_calls(), 2);
    planes.cleanup().await;
}

/// A one-to-one call has no host: host controls and key messages sent
/// into one are dropped and counted, and the client offers none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_to_one_call_refuses_host_controls() {
    let planes = Planes::start(options()).await;
    let (mut a, mut b) = pair(&planes).await;
    let call = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "bob rings", |c| !c.calls().is_empty()).await;
    let (alice, bob, alice_contact, bob_contact) = (&mut a.client, &mut b.client, a.contact.clone(), b.contact.clone());
    let member = MemberRef(qxp_core::model::ContactKeyId::from_bytes([9; 32]));
    assert!(alice.call_host_view(&call).is_none());
    assert!(matches!(alice.mute_all_in_call(&call).await, Err(CoreError::Invalid)));
    assert!(matches!(alice.remove_from_call(&call, member).await, Err(CoreError::Invalid)));
    assert!(matches!(bob.send_join_request(&call).await, Err(CoreError::Invalid)));
    assert!(matches!(alice.start_call_with_waiting_room(&alice_contact, AUDIO).await, Err(CoreError::Invalid)));
    let controls = [
        CallControl::Host(HostControl::MuteAll, call),
        CallControl::Host(HostControl::Remove(member), call),
        CallControl::Host(HostControl::JoinRequest, call),
    ];
    for control in &controls {
        bob.send_content(&bob_contact, qxp_core::model::ContentType::CallEvent.code(), 1, control.encode()).await.unwrap();
    }
    sync_until(alice, &mut a.feed, "alice drops the controls", |c| c.diagnostics().calls.messages_dropped >= 3).await;
    assert_eq!(alice.diagnostics().calls.messages_dropped, 3);
    assert_eq!(alice.call_view(&call).unwrap().state, CallState::Calling);
    assert!(!alice.take_events().iter().any(|e| matches!(e, ClientEvent::CallHost { .. })));
    planes.cleanup().await;
}

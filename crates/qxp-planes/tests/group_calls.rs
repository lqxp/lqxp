//! Group calls and voice rooms through the real planes: four clients in
//! one group, the ring as group messages, members coming and going on the
//! Studio, media flags and reactions, and the voice room whose call
//! reference changes with the group epoch.
//!
//! Run: `QXP_TEST_POSTGRES_URL=postgres://… cargo test -p qxp-planes --test group_calls`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{NativePlatform, Options, Planes};
use qxp_core::client::calls::{CallConn, CallStatus};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::Client;
use qxp_core::model::{
    CallEnd, CallId, CallMedia, CallPeer, CallReaction, CallState, ClientEvent, ConversationId, GroupKind, GroupRole,
    MediaFlags, PeerChange,
};

const AUDIO: CallMedia = CallMedia { audio: true, video: false, screen: false };

struct Member {
    client: Client,
    feed: FeedConn,
    conn: Option<CallConn>,
    events: Vec<ClientEvent>,
}

fn options() -> Options {
    Options { checkpoint_push_ms: 500, tokens_per_minute: 100_000, free_tokens_per_day: 100_000, ..Options::default() }
}

/// Four accounts in one community group created by the first.
async fn group_of_four(planes: &Planes) -> (Vec<Member>, ConversationId) {
    group_of(planes, &["alice", "bob", "carol", "dave"]).await
}

/// Accounts in one community group created by the first.
async fn group_of(planes: &Planes, logins: &[&str]) -> (Vec<Member>, ConversationId) {
    group_of_with_reserve(planes, logins, None).await
}

async fn group_of_with_reserve(planes: &Planes, logins: &[&str], reserve: Option<u32>) -> (Vec<Member>, ConversationId) {
    let mut config = planes.client_config();
    config.token_reserve = reserve;
    let mut clients = Vec::new();
    for login in logins {
        let mut c = Client::new(config.clone(), NativePlatform::boxed(), None).unwrap();
        c.register(login, "a long enough password", login).await.unwrap();
        clients.push(c);
    }
    let group = clients[0].create_group("Standup", GroupKind::Community).unwrap();
    let group_id = clients[0].group_id(group).unwrap();
    let kps: Vec<Vec<u8>> = clients[1..].iter_mut().map(|c| c.group_key_package(&group_id, "member").unwrap()).collect();
    let mut owner_feed = clients[0].connect_feed().await.unwrap();
    let mut joined = 0;
    for chunk in kps.chunks(2) {
        clients[0].add_group_members(group, chunk).await.unwrap();
        common::sync_until(&mut clients[0], &mut owner_feed, "the member batch is ordered", |c| c.group_members(group).is_ok_and(|m| m.len() == joined + chunk.len() + 1)).await;
        clients[0].maintenance().await.unwrap();
        let invitations = clients[0].group_invitations(group).unwrap();
        assert_eq!(invitations.len(), chunk.len());
        for (c, invitation) in clients[1 + joined..1 + joined + chunk.len()].iter_mut().zip(&invitations) {
            c.maintenance().await.unwrap();
            assert_eq!(c.join_group(invitation, "Standup").await.unwrap(), group);
        }
        joined += chunk.len();
    }
    drop(owner_feed);
    let mut members = Vec::new();
    for mut client in clients {
        let feed = client.connect_feed().await.unwrap();
        client.take_events();
        members.push(Member { client, feed, conn: None, events: Vec::new() });
    }
    let epoch = members[0].client.groups().into_iter().find(|g| g.conversation == group).unwrap().epoch;
    run_until(&mut members, "every member reaches the last group epoch", |m| {
        m.iter().all(|x| x.client.groups().into_iter().find(|g| g.conversation == group).is_some_and(|g| g.epoch == epoch))
    })
    .await;
    (members, group)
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
        for m in members.iter_mut() {
            // Errors of the background work are retried by the next round.
            let _ = m.client.maintenance().await;
            if let FeedStatus::Reconnect = m.client.sync_feed(&mut m.feed, 50).await.unwrap() {
                m.feed = m.client.connect_feed().await.unwrap();
            }
            if let Some(conn) = m.conn.as_mut() {
                if m.client.sync_call(conn, 50).await.unwrap() == CallStatus::Ended {
                    let conn = m.conn.take().unwrap();
                    m.client.close_call(conn).await;
                }
            }
        }
    }
}

fn state(m: &Member, call: &CallId) -> Option<CallState> {
    m.client.call_view(call).map(|v| v.state)
}

fn verified(m: &Member, call: &CallId) -> usize {
    m.client.call_view(call).map_or(0, |v| v.peers.iter().filter(|p| p.verified).count())
}

fn peer_of(m: &Member) -> CallPeer {
    m.conn.as_ref().unwrap().peer()
}

/// Alice rings the group; Bob declines and Carol and Dave still ring; Carol
/// and Dave join, everyone verifies everyone; media flags and a reaction
/// reach the others; Carol leaves and the call goes on for Alice and Dave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_call_rings_everyone_and_outlives_a_leave() {
    let planes = Planes::start(options()).await;
    let (mut m, group) = group_of_four(&planes).await;
    let call = m[0].client.start_call(&group.to_text(), AUDIO).await.unwrap();
    m[0].conn = Some(m[0].client.connect_call(&call).await.unwrap());
    let view = m[0].client.call_view(&call).unwrap();
    assert!(view.group && !view.room);

    run_until(&mut m, "the three others ring", |m| m[1..].iter().all(|x| state(x, &call) == Some(CallState::Ringing))).await;
    for x in &m[1..] {
        assert!(x.events.contains(&ClientEvent::CallIncoming { call, conversation: group, media: AUDIO }));
    }
    m[1].client.decline_call(&call).await.unwrap();
    m[2].client.accept_call(&call).await.unwrap();
    m[2].conn = Some(m[2].client.connect_call(&call).await.unwrap());
    // Bob's decline does not stop Dave's ring.
    run_until(&mut m, "carol is in", |m| verified(&m[0], &call) == 1 && verified(&m[2], &call) == 1).await;
    assert_eq!(state(&m[3], &call), Some(CallState::Ringing));
    assert_eq!(state(&m[0], &call), Some(CallState::Active));
    m[3].client.accept_call(&call).await.unwrap();
    m[3].conn = Some(m[3].client.connect_call(&call).await.unwrap());
    run_until(&mut m, "three members verify each other", |m| [0, 2, 3].iter().all(|i| verified(&m[*i], &call) == 2)).await;
    for i in [0, 2, 3] {
        assert_eq!(m[i].client.call_keys(&call), 2);
    }

    // Dave opens his microphone and reacts; the reaction carries the same flags.
    let media = MediaFlags { microphone: true, ..MediaFlags::default() };
    let mut conn = m[3].conn.take().unwrap();
    m[3].client.set_media_state(&mut conn, media).await.unwrap();
    m[3].client.send_reaction(&mut conn, CallReaction::Applause).await.unwrap();
    m[3].conn = Some(conn);
    let dave = peer_of(&m[3]);
    run_until(&mut m, "alice sees dave's microphone and applause", |m| {
        m[0].events.contains(&ClientEvent::CallReaction { call, peer: dave, reaction: CallReaction::Applause })
            && m[0].client.call_view(&call).unwrap().peers.iter().any(|p| p.peer == dave && p.media == Some(media))
    })
    .await;
    let carol = peer_of(&m[2]);
    let peers = m[0].client.call_view(&call).unwrap().peers;
    assert_eq!(peers.iter().find(|v| v.peer == dave).unwrap().media, Some(media));

    // Carol hangs up: the call goes on for Alice and Dave.
    let conn = m[2].conn.take();
    m[2].client.hang_up(&call, conn).await.unwrap();
    run_until(&mut m, "carol left", |m| {
        m[0].events.contains(&ClientEvent::CallPeer { call, peer: carol, change: PeerChange::Left })
            && m[3].events.contains(&ClientEvent::CallPeer { call, peer: carol, change: PeerChange::Left })
    })
    .await;
    assert_eq!(state(&m[0], &call), Some(CallState::Active));
    assert_eq!(state(&m[3], &call), Some(CallState::Active));
    assert!(m[2].events.contains(&ClientEvent::CallState { call, state: CallState::Ended { end: CallEnd::HungUp } }));
    assert!(m[1].events.contains(&ClientEvent::CallState { call, state: CallState::Ended { end: CallEnd::Declined } }));
    for x in &m {
        let counts = x.client.diagnostics().calls;
        assert_eq!((counts.forged, counts.announcements_refused, counts.messages_dropped, counts.wrong_party), (0, 0, 0, 0), "{counts:?}");
    }
    for x in m.iter_mut() {
        if let Some(conn) = x.conn.take() {
            x.client.hang_up(&call, Some(conn)).await.unwrap();
        }
    }
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voice_room_has_no_open_microphone_cap() {
    let planes = Planes::start(options()).await;
    let names = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"];
    let (mut m, group) = group_of_with_reserve(&planes, &names, Some(64)).await;
    let room = m[0].client.join_room(&group.to_text()).unwrap();
    for x in m.iter_mut() {
        assert_eq!(x.client.join_room(&group.to_text()).unwrap(), room);
        x.conn = Some(x.client.connect_call(&room).await.unwrap());
    }
    run_until(&mut m, "ten members verify each other", |m| m.iter().all(|x| verified(x, &room) == 9)).await;

    let on = MediaFlags { microphone: true, ..MediaFlags::default() };
    for x in m[..8].iter_mut() {
        let mut conn = x.conn.take().unwrap();
        x.client.set_media_state(&mut conn, on).await.unwrap();
        x.conn = Some(conn);
    }
    run_until(&mut m, "eight microphones are open", |m| {
        m.iter().enumerate().all(|(i, x)| {
            x.client.call_view(&room).unwrap().peers.iter().filter(|p| p.media.is_some_and(|f| f.microphone)).count() == if i < 8 { 7 } else { 8 }
        })
    })
    .await;
    for x in m[8..].iter_mut() {
        let mut conn = x.conn.take().unwrap();
        x.client.set_media_state(&mut conn, on).await.unwrap();
        x.conn = Some(conn);
    }
    run_until(&mut m, "all ten microphones are open", |m| {
        m.iter().all(|x| x.client.call_view(&room).unwrap().peers.iter().filter(|p| p.media.is_some_and(|f| f.microphone)).count() == 9)
    })
    .await;
    for x in m.iter_mut() {
        if let Some(conn) = x.conn.take() {
            x.client.hang_up(&room, Some(conn)).await.unwrap();
        }
    }
    planes.cleanup().await;
}

/// The voice room: nobody rings, members join at will under the same call
/// reference, and a new group epoch moves the room to a new reference
/// that the members join again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_voice_room_is_joined_at_will_and_moves_with_the_epoch() {
    let planes = Planes::start(options()).await;
    let (mut m, group) = group_of_four(&planes).await;
    let room = m[0].client.join_room(&group.to_text()).unwrap();
    assert_eq!(m[1].client.join_room(&group.to_text()).unwrap(), room, "one room per group, epoch and day");
    assert_eq!(m[0].client.join_room(&group.to_text()).unwrap(), room, "joining twice is the same call");
    for i in [0, 1] {
        m[i].conn = Some(m[i].client.connect_call(&room).await.unwrap());
        let view = m[i].client.call_view(&room).unwrap();
        assert!(view.room && view.group);
        assert_eq!(view.state, CallState::Active, "alone in a room is still in it");
    }
    run_until(&mut m, "alice and bob verify each other", |m| verified(&m[0], &room) == 1 && verified(&m[1], &room) == 1).await;
    // Nobody rang.
    for x in &m {
        assert!(!x.events.iter().any(|e| matches!(e, ClientEvent::CallIncoming { .. })));
    }

    // The owner makes Bob an admin: a commit, so a new epoch and a new room.
    let bob = m[1].client.group_members(group).unwrap().into_iter().find(|v| v.me).unwrap().member;
    m[0].client.set_group_role(group, bob, Some(GroupRole::Admin)).await.unwrap();
    run_until(&mut m, "both leave the old room", |m| m[0].conn.is_none() && m[1].conn.is_none()).await;
    for i in [0, 1] {
        assert!(m[i].events.contains(&ClientEvent::CallState { call: room, state: CallState::Ended { end: CallEnd::RoomChanged } }));
    }
    let moved = m[0].client.join_room(&group.to_text()).unwrap();
    assert_ne!(moved, room);
    assert_eq!(m[1].client.join_room(&group.to_text()).unwrap(), moved);
    for i in [0, 1] {
        m[i].conn = Some(m[i].client.connect_call(&moved).await.unwrap());
    }
    run_until(&mut m, "both verify each other in the new room", |m| verified(&m[0], &moved) == 1 && verified(&m[1], &moved) == 1).await;
    // A 1:1 room does not exist.
    assert!(m[2].client.join_room("not-a-conversation").is_err());
    for x in m.iter_mut() {
        if let Some(conn) = x.conn.take() {
            x.client.hang_up(&moved, Some(conn)).await.unwrap();
        }
    }
    planes.cleanup().await;
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// Go Live: Alice broadcasts to the group; Bob, Carol and Dave join as
/// viewers (receive only) and show her frames only once a manifest signed
/// by her broadcast key, bound to her leaf, verifies. Eve's copy of a
/// manifest was forged on the way: her viewer refuses it and shows nothing.
/// The data channel and media path between them are carried by the test
/// (the relay's side is tests/live.rs of qxp-pons).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn go_live_reaches_three_viewers_and_a_forged_manifest_is_refused() {
    use qxp_core::call::live::LiveTrack;
    const VIDEO: CallMedia = CallMedia { audio: true, video: true, screen: false };
    let planes = Planes::start(options()).await;
    let (mut m, group) = group_of(&planes, &["alice", "bob", "carol", "dave", "eve"]).await;
    let call = m[0].client.start_call(&group.to_text(), VIDEO).await.unwrap();
    let mut conn = m[0].client.connect_call(&call).await.unwrap();
    let tracks = [LiveTrack { track: 0, video: false, layers: 1 }, LiveTrack { track: 1, video: true, layers: 3 }];
    m[0].client.start_live(&mut conn, &tracks).await.unwrap();
    assert!(m[0].client.start_live(&mut conn, &tracks).await.is_err(), "one broadcast at a time");
    let alice = conn.peer();
    m[0].conn = Some(conn);

    run_until(&mut m, "the viewers ring", |m| m[1..].iter().all(|x| state(x, &call) == Some(CallState::Ringing))).await;
    for viewer in &mut m[1..] {
        viewer.client.accept_call(&call).await.unwrap();
        viewer.conn = Some(viewer.client.watch_call(&call).await.unwrap());
    }
    let sees_alice = |x: &Member| x.client.call_view(&call).is_some_and(|v| v.peers.iter().any(|p| p.peer == alice && p.verified));
    run_until(&mut m, "every viewer verified Alice's entry and broadcast key", |m| m[1..].iter().all(sees_alice)).await;

    let publisher = m[0].conn.as_ref().unwrap().frames();
    let viewers: Vec<_> = m[1..].iter().map(|x| x.conn.as_ref().unwrap().frames()).collect();
    let relayed = |msg: &[u8]| [&alice.0.to_be_bytes()[..], msg].concat();
    let t = now_ms();
    let early = publisher.encrypt(&[1; 300], 128, 1).unwrap();
    for v in &viewers {
        assert!(v.decrypt_from(&early, alice.0, t).is_err(), "nothing before a manifest");
    }
    let sent = publisher.take_statements(t).unwrap();
    assert_eq!(sent.len(), 2, "a statement and a manifest");
    for v in &viewers[..3] {
        for msg in &sent {
            v.on_statement(&relayed(msg), t).unwrap();
        }
    }
    let eve = &viewers[3];
    eve.on_statement(&relayed(&sent[0]), t).unwrap();
    let mut forged = sent[1].clone();
    forged[100] ^= 1;
    assert!(eve.on_statement(&relayed(&forged), t).is_err());

    let frame = publisher.encrypt(&[2; 300], 128, 1).unwrap();
    for v in &viewers[..3] {
        assert_eq!(v.decrypt_from(&frame, alice.0, t).unwrap(), vec![2; 300]);
    }
    assert!(eve.decrypt_from(&frame, alice.0, t).is_err(), "a forged manifest shows nothing");
    for v in &viewers[..3] {
        let c = v.counts().unwrap();
        assert_eq!((c.decrypted, c.live_unverified, c.manifests_refused, c.unverified), (1, 1, 0, 0), "{c:?}");
    }
    let c = eve.counts().unwrap();
    assert_eq!((c.decrypted, c.live_unverified, c.manifests_refused), (0, 2, 1), "{c:?}");
    assert_eq!(publisher.counts().unwrap().manifests, 1);
    let mut conn = m[0].conn.take().unwrap();
    m[0].client.stop_live(&mut conn).unwrap();
    assert!(publisher.take_statements(t + 10_000).unwrap().iter().all(|msg| msg[0] == sent[0][0]), "no manifest once stopped");
    planes.cleanup().await;
}

/// A group call message is a group deposit like any other: sealed under
/// the group's slot label of the slot it leaves in (the bucket of slot,
/// class and tag that every item of the group in that slot shares), with a
/// fresh fill and MAC of its own, so neither the server nor another
/// watcher of the bucket tells it from a text. A call invite and a text
/// from Alice in the same slot share the bucket and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_message_is_sealed_under_the_group_slot_label() {
    use qxp_core::label::{full_slot, label_slot, Class};
    use qxp_core::model::OutgoingContent;
    let planes = Planes::start(options()).await;
    let (mut m, group) = group_of_four(&planes).await;
    let first = common::next_seq(&planes).await;
    let before = m[0].client.slot_now();
    let text = OutgoingContent::Text { body: "call me".into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    m[0].client.send(group, text).await.unwrap();
    let call = m[0].client.start_call(&group.to_text(), AUDIO).await.unwrap();
    run_until(&mut m, "the others ring", |m| m[1..].iter().all(|x| state(x, &call) == Some(CallState::Ringing))).await;
    let after = m[0].client.slot_now();
    let labels = common::item_labels_since(&planes, first).await;
    assert!(labels.len() >= 2, "the text and the call invite: {}", labels.len());
    let distinct: std::collections::HashSet<[u8; 32]> = labels.iter().copied().collect();
    assert_eq!(distinct.len(), labels.len(), "every deposit has its own label");
    let bits = 17 + m[0].client.slot_params().tag_bits(before, Class::Small);
    let mut buckets: std::collections::HashMap<u64, std::collections::HashSet<qxp_wire::body::WatchEntry>> = std::collections::HashMap::new();
    for l in &labels {
        let slot = full_slot(label_slot(l), after);
        assert!((before..=after).contains(&slot), "sealed in slot {slot}, sent between {before} and {after}");
        buckets.entry(slot).or_default().insert(qxp_wire::body::WatchEntry::of_label(l, bits).unwrap());
    }
    for (slot, entries) in &buckets {
        assert_eq!(entries.len(), 1, "the group's deposits of slot {slot} share one bucket: {entries:?}");
    }
    for x in &m {
        let counts = x.client.diagnostics().calls;
        assert_eq!((counts.forged, counts.misdirected, counts.malformed), (0, 0, 0), "{counts:?}");
    }
    planes.cleanup().await;
}

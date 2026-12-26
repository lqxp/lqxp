//! Invite links, join requests and leaving with real clients through the
//! real Poste: a link with approval and one without, link previews that
//! use nothing, a revoked link, a forged request, and a leave committed by
//! a plain member while the owner is offline.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::{decode_group_link, Client};
use qxp_core::group::invite::{InviteCard, LinkKeys};
use qxp_core::model::{ConversationId, GroupKind, GroupPolicyChange, GroupView, Label, ObjectId, OutgoingContent, ReadCap};
use qxp_core::seams::{OutgoingDeposit, Poste};
use qxp_core::CoreError;

fn options() -> Options {
    Options { checkpoint_push_ms: 500, ..Options::default() }
}

async fn member(planes: &Planes, login: &str) -> (Client, FeedConn) {
    let mut config = planes.client_config();
    // Requests accepted within a second go in one commit.
    config.join_batch_ms = 1_000;
    let mut c = Client::new(config, NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    let feed = c.connect_feed().await.unwrap();
    (c, feed)
}

fn view(client: &Client, group: ConversationId) -> Option<GroupView> {
    client.groups().into_iter().find(|g| g.conversation == group)
}

fn has(client: &Client, group: ConversationId, text: &str) -> bool {
    client.message_page(group, None, 200).is_ok_and(|page| page.iter().any(|m| !m.from_me() && m.text() == Some(text)))
}

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

/// Reads the feed of every client in turn until `done` holds: a leave
/// is committed after a random 5 to 60 s, and a leave asked in a past
/// epoch is asked again by the leaver once it reads the newer one.
async fn sync_all(clients: &mut [(&mut Client, &mut FeedConn)], what: &str, done: impl Fn(&[(&mut Client, &mut FeedConn)]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(150);
    while !done(clients) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?}", clients.iter().map(|(c, _)| (c.groups(), c.diagnostics())).collect::<Vec<_>>());
        for (client, conn) in clients.iter_mut() {
            let _ = client.maintenance().await;
            if client.sync_feed(conn, 300).await.unwrap() == FeedStatus::Reconnect {
                **conn = client.connect_feed().await.unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invite_links_requests_and_a_leave_through_the_poste() {
    let planes = Planes::start(options()).await;
    let (mut alice, mut alice_feed) = member(&planes, "alice").await;
    let (mut bob, mut bob_feed) = member(&planes, "bob").await;
    let (mut carol, mut carol_feed) = member(&planes, "carol").await;
    let (mut dave, mut dave_feed) = member(&planes, "dave").await;
    let (mut eve, _eve_feed) = member(&planes, "eve").await;

    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    let link = alice.create_group_invite(group, 5, true, 2).await.unwrap();
    assert!(link.contains("group="));

    // A preview bot reads the card ten times: no use is spent.
    let keys = LinkKeys::derive(&decode_group_link(&link).unwrap()).unwrap();
    for _ in 0..10 {
        let (class, content) = Poste::object_get(&mut eve, ObjectId::from_bytes(keys.object.id), ReadCap::from_bytes(keys.object.read_cap)).await.unwrap();
        let card = InviteCard::open(&decode_group_link(&link).unwrap(), class, &content, qxp_planes::today()).unwrap();
        assert_eq!((card.title.as_str(), card.uses), ("Climbing", 5));
    }

    // Bob and Carol ask; Alice sees both requests and accepts them.
    assert_eq!(bob.join_group_by_link(&link, "Bob").await.unwrap(), "Climbing");
    assert_eq!(carol.join_group_by_link(&link, "Carol").await.unwrap(), "Climbing");
    sync_until(&mut alice, &mut alice_feed, "two requests", |c| c.group_join_requests(group).unwrap().len() == 2).await;
    let requests = alice.group_join_requests(group).unwrap();
    let names: Vec<&str> = requests.iter().map(|r| r.display_name.as_str()).collect();
    assert!(names.contains(&"Bob") && names.contains(&"Carol"), "{names:?}");
    // Both accepted within the batch window: one commit adds both.
    let epoch = view(&alice, group).unwrap().epoch.0;
    for r in &requests {
        alice.decide_join_request(group, &r.request, true).await.unwrap();
    }
    assert!(alice.group_join_requests(group).unwrap().is_empty());
    sync_until(&mut alice, &mut alice_feed, "one add for both", |c| view(c, group).unwrap().devices == 3).await;
    assert_eq!(view(&alice, group).unwrap().epoch.0, epoch + 1);
    // The replies go out in the maintenance run after the ordering.
    alice.maintenance().await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob in the group", |c| view(c, group).is_some()).await;
    sync_until(&mut carol, &mut carol_feed, "carol in the group", |c| view(c, group).is_some()).await;
    assert_eq!(view(&bob, group).unwrap().name, "Climbing");
    alice.send(group, say("welcome both")).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob reads", |c| has(c, group, "welcome both")).await;
    sync_until(&mut carol, &mut carol_feed, "carol reads", |c| has(c, group, "welcome both")).await;

    // An invite without approval: Dave is added once the batch window
    // after the last add is over, at once if it already is.
    let open = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    dave.join_group_by_link(&open, "Dave").await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "dave added", |c| view(c, group).unwrap().devices == 4).await;
    // The reply goes out in the maintenance run after the ordering.
    alice.maintenance().await.unwrap();
    sync_until(&mut dave, &mut dave_feed, "dave in the group", |c| view(c, group).is_some()).await;

    // A forged request under the open link's label is refused and counted.
    let request = LinkKeys::derive(&decode_group_link(&open).unwrap()).unwrap().request;
    let params = planes.client_config().slot_params().unwrap();
    let slot = qxp_core::label::slot_index(qxp_planes::now_ms(), params.slot_ms());
    let label = request.make_label(slot, params.tag_bits(slot, request.class)).unwrap();
    let before = alice.diagnostics().drops.group_refused;
    let forged = OutgoingDeposit { label: Label::from_bytes(label), envelope: vec![0x5a; qxp_wire::body::ENVELOPE_LEN] };
    eve.deposit_group(&forged).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "forged request counted", |c| c.diagnostics().drops.group_refused == before + 1).await;

    // Revoked: the card is gone, Eve's attempt fails before any request.
    let invite = requests[0].invite;
    alice.revoke_group_invite(group, invite).await.unwrap();
    assert_eq!(eve.join_group_by_link(&link, "Eve").await.err().map(|e| matches!(e, CoreError::Remote(_) | CoreError::NotFound)), Some(true));

    // Carol leaves while Alice (owner) is offline and before Carol has
    // read the epoch of Dave's add: her first ask is void, she asks again,
    // and Bob or Dave, plain members, commit it.
    carol.leave_group(group).await.unwrap();
    {
        let mut clients = [(&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed), (&mut dave, &mut dave_feed)];
        sync_all(&mut clients, "leave committed", |c| {
            view(&*c[0].0, group).unwrap().devices == 3 && view(&*c[1].0, group).unwrap().removed && view(&*c[2].0, group).unwrap().devices == 3
        })
        .await;
    }
    // Removed: Carol cannot send, and keeps no state of the group but its
    // name (its MLS state and leaf key are erased).
    assert!(carol.send(group, say("still here?")).await.is_err());
    assert!(carol.group_members(group).is_err());
    bob.send(group, say("bye carol")).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice back", |c| has(c, group, "bye carol")).await;
    assert!(!has(&carol, group, "bye carol"));
    // Refused and counted, never applied: Carol's first ask, from the
    // epoch before Dave's add (read by Bob after the add), and the commit
    // of the same leave by whichever of Bob and Dave the feed ordered
    // second. Nothing broke the policy.
    for (name, c, most) in [("bob", &bob, 2), ("carol", &carol, 0), ("dave", &dave, 1)] {
        let drops = c.diagnostics().drops;
        assert!(drops.group_refused <= most && drops.group_policy_rejected == 0, "{name}: {:?}", c.diagnostics());
    }
    planes.cleanup().await;
}

/// Two people ask through an open link at the same time, at the
/// production cadence (checkpoints signed every 2 s, pushed to a
/// connection that receives nothing only every 15 min), to a group the
/// admin no longer holds alone: both are added in one commit and both hold
/// the group within seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_joins_at_the_same_time_get_the_group_within_seconds() {
    let planes = Planes::start(Options { checkpoint_interval_ms: 2_000, ..Options::default() }).await;
    let (mut alice, mut alice_feed) = member(&planes, "alice").await;
    let (mut bob, mut bob_feed) = member(&planes, "bob").await;
    let (mut carol, mut carol_feed) = member(&planes, "carol").await;
    let (mut dave, mut dave_feed) = member(&planes, "dave").await;

    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    let open = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    // Alone, Alice's add takes effect at once.
    bob.join_group_by_link(&open, "Bob").await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)];
        sync_all(&mut clients, "bob in the group", |c| view(&*c[1].0, group).is_some()).await;
    }

    let started = Instant::now();
    carol.join_group_by_link(&open, "Carol").await.unwrap();
    dave.join_group_by_link(&open, "Dave").await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed), (&mut dave, &mut dave_feed)];
        sync_all(&mut clients, "carol and dave in the group", |c| view(&*c[2].0, group).is_some() && view(&*c[3].0, group).is_some()).await;
    }
    let took = started.elapsed();
    eprintln!("both joiners in the group after {took:?}");
    // The bound leaves room for a loaded machine (31 s seen at load 45);
    // without the request-channel proof it is the 15 min push.
    assert!(took < Duration::from_secs(60), "joiners in the group after {took:?}");

    alice.send(group, say("welcome all")).await.unwrap();
    for (c, f) in [(&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed), (&mut dave, &mut dave_feed)] {
        sync_until(c, f, "welcome read", |c| has(c, group, "welcome all")).await;
    }
    // Every member reads the names chosen at join (the creator's from its
    // profile) from the tree.
    for c in [&alice, &bob, &carol, &dave] {
        let mut names: Vec<String> = c.group_members(group).unwrap().into_iter().filter_map(|m| m.display_name).collect();
        names.sort();
        assert_eq!(names, ["Bob", "Carol", "Dave", "alice"]);
    }
    planes.cleanup().await;
}

/// At the production cadence (checkpoints signed every 2 s, pushed to an
/// idle connection only every 15 min), an own commit takes effect from the
/// feed alone: its pointer comes back in our own bucket, and the Poste
/// pushes the checkpoint covering it at once. Only Alice's feed is read
/// here, no maintenance, so no request-channel proof helps.
/// With the production batch window (30 s), a request that finds no
/// batch open is committed at once: a lone joiner holds the group within
/// seconds instead of after the window. Requests that come while the
/// window after a commit runs still wait for it and share one commit, so
/// a group sees at most one join commit per window as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lone_join_is_not_held_for_the_batch_window() {
    let planes = Planes::start(Options { checkpoint_interval_ms: 2_000, ..Options::default() }).await;
    let mut clients = Vec::new();
    for login in ["alice", "bob", "carol", "dave"] {
        let mut config = planes.client_config();
        config.join_batch_ms = 30_000;
        let mut c = Client::new(config, NativePlatform::boxed(), None).unwrap();
        c.register(login, "a long enough password", login).await.unwrap();
        let feed = c.connect_feed().await.unwrap();
        clients.push((c, feed));
    }
    let [(mut alice, mut alice_feed), (mut bob, mut bob_feed), (mut carol, mut carol_feed), (mut dave, mut dave_feed)]: [(Client, FeedConn); 4] =
        clients.try_into().unwrap_or_else(|_| unreachable!());
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    let open = alice.create_group_invite(group, 0, false, 1).await.unwrap();

    let started = Instant::now();
    bob.join_group_by_link(&open, "Bob").await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)];
        sync_all(&mut clients, "bob in the group", |c| view(&*c[1].0, group).is_some()).await;
    }
    let lone = started.elapsed();
    let epoch = view(&alice, group).unwrap().epoch.0;

    carol.join_group_by_link(&open, "Carol").await.unwrap();
    dave.join_group_by_link(&open, "Dave").await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed), (&mut dave, &mut dave_feed)];
        sync_all(&mut clients, "carol and dave in the group", |c| view(&*c[2].0, group).is_some() && view(&*c[3].0, group).is_some()).await;
    }
    // Alice's first commit came after `started`.
    let batched = started.elapsed();
    eprintln!("lone joiner in the group after {lone:?}; the next two after {batched:?}");
    assert_eq!(view(&alice, group).unwrap().epoch.0, epoch + 1, "carol and dave were not added in one commit");
    assert!(batched >= Duration::from_secs(30), "the next two were in the group {batched:?} after the first request, inside the window");
    // Before, a lone request waited the whole window (30 s and more).
    assert!(lone < Duration::from_secs(20), "lone joiner in the group after {lone:?}");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_commit_takes_effect_one_feed_round_trip_after_its_checkpoint() {
    let planes = Planes::start(Options { checkpoint_interval_ms: 2_000, ..Options::default() }).await;
    let (mut alice, mut alice_feed) = member(&planes, "alice").await;
    let (mut bob, mut bob_feed) = member(&planes, "bob").await;
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    let open = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    bob.join_group_by_link(&open, "Bob").await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)];
        sync_all(&mut clients, "bob in the group", |c| view(&*c[1].0, group).is_some()).await;
    }
    let start = view(&alice, group).unwrap().epoch;
    let started = Instant::now();
    alice.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    while view(&alice, group).unwrap().epoch == start {
        assert!(started.elapsed() < Duration::from_secs(60), "own commit not confirmed: {:?}", alice.diagnostics());
        assert_eq!(alice.sync_feed(&mut alice_feed, 100).await.unwrap(), FeedStatus::Continue);
    }
    let took = started.elapsed();
    eprintln!("own commit confirmed after {took:?}");
    // One signing interval and one round trip on the feed; the bound
    // leaves room for a loaded machine, the anchor push would take 15 min.
    assert!(took < Duration::from_secs(12), "own commit confirmed after {took:?}");
    assert!(view(&alice, group).unwrap().locked);
    planes.cleanup().await;
}

/// The web client's flow: a classic group, an open link valid seven days,
/// the owner's first and only join, both clients only running their feed
/// and maintenance in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_link_brings_a_joiner_into_a_classic_group() {
    let planes = Planes::start(options()).await;
    let (mut alice, mut alice_feed) = member(&planes, "alice").await;
    let (mut bob, mut bob_feed) = member(&planes, "bob").await;
    let group = alice.create_group("Standup", GroupKind::Classic).unwrap();
    let link = alice.create_group_invite(group, 0, false, 7).await.unwrap();
    assert_eq!(bob.join_group_by_link(&link, "Bob").await.unwrap(), "Standup");
    sync_all(&mut [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)], "bob in the group", |c| view(c[1].0, group).is_some()).await;
    planes.cleanup().await;
}

/// Files Bob downloaded right before must leave him the token reserve that
/// a join by link spends without contacting the Guichet: a dozen received
/// files once made the join fail with `Unavailable` until the background
/// refill, minutes later. Bob has the production wallet and refill delays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_by_link_right_after_a_dozen_received_files() {
    use qxp_core::model::{FileKind, MediaPart, MediaState, OutgoingAttachment};
    let planes = Planes::start(options()).await;
    let mut config = planes.client_config();
    config.token_batch = 32;
    config.refill_delay_ms = (5 * 60_000, 60 * 60_000);
    let (mut a, mut b) = common::pair_with_config(&planes, config).await;
    let to_bob = ConversationId::from_text(&a.contact).unwrap();
    let mut ids = Vec::new();
    for i in 0..12u8 {
        // About eleven 61 440-byte chunks each, read one token at a time.
        let data: Vec<u8> = (0..600_000u32).map(|n| (n.wrapping_mul(2_654_435_761) >> 24) as u8 ^ i).collect();
        let file = OutgoingAttachment { kind: FileKind::File, mime: "application/octet-stream".into(), name: None, waveform: None };
        ids.push(a.client.send_attachment(to_bob, file, data, None).unwrap());
        while a.client.transfer_step().await.unwrap() {}
        a.client.maintenance().await.unwrap();
    }
    let from_alice = ConversationId::from_text(&b.contact).unwrap();
    let deadline = Instant::now() + Duration::from_secs(150);
    let received = |c: &Client| ids.iter().all(|id| c.message_page(from_alice, None, 200).is_ok_and(|p| p.iter().any(|m| m.id == *id)));
    while !received(&b.client) {
        assert!(Instant::now() < deadline, "timed out waiting for the files");
        a.client.maintenance().await.ok();
        if b.client.sync_feed(&mut b.feed, 300).await.unwrap() == FeedStatus::Reconnect {
            b.feed = b.client.connect_feed().await.unwrap();
        }
    }
    for id in &ids {
        b.client.fetch_attachment(*id, MediaPart::Full).unwrap();
    }
    let ready = |c: &Client| ids.iter().all(|id| matches!(c.attachment_state(*id).unwrap().full, MediaState::Ready { .. }));
    while !ready(&b.client) {
        assert!(Instant::now() < deadline, "timed out downloading: {:?}", b.client.diagnostics());
        while matches!(b.client.transfer_step().await, Ok(true)) {}
        b.client.maintenance().await.ok();
    }

    let group = a.client.create_group("Photos", GroupKind::Community).unwrap();
    let link = a.client.create_group_invite(group, 0, false, 1).await.unwrap();
    let joined = b.client.join_group_by_link(&link, "Bob").await;
    assert_eq!(joined.map_err(|e| (e, b.client.diagnostics().tokens)).unwrap(), "Photos");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

//! Direct invitations, mutes, bans and withheld items in a group, with real
//! clients through the real Poste.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::hostile::FeedRelay;
use std::time::{Duration, Instant};

use common::{pair_of, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::{Client, ClientConfig};
use qxp_core::model::{AdminAction, Alarm, ClientEvent, ConversationId, GroupKind, GroupView, MemberRef, OutgoingContent};
use qxp_core::CoreError;

fn options() -> Options {
    Options { checkpoint_push_ms: 500, ..Options::default() }
}

fn config(planes: &Planes) -> ClientConfig {
    let mut config = planes.client_config();
    config.join_batch_ms = 500;
    config
}

async fn member(config: ClientConfig, login: &str) -> (Client, FeedConn) {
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

fn me(client: &Client, group: ConversationId) -> MemberRef {
    client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member
}

/// Reads the feed of every client in turn, with their maintenance, until
/// `done` holds.
async fn sync_all(clients: &mut [(&mut Client, &mut FeedConn)], what: &str, done: impl Fn(&[(&mut Client, &mut FeedConn)]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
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

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

/// Carol joins `group` by an open link of Alice's.
async fn join_by_link(alice: &mut Client, alice_feed: &mut FeedConn, carol: &mut Client, carol_feed: &mut FeedConn, group: ConversationId) {
    let link = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    let devices = view(alice, group).unwrap().devices;
    carol.join_group_by_link(&link, "Carol").await.unwrap();
    sync_until(alice, alice_feed, "carol added", |c| view(c, group).unwrap().devices == devices + 1).await;
    alice.maintenance().await.unwrap();
    sync_until(carol, carol_feed, "carol in the group", |c| view(c, group).is_some_and(|v| !v.removed)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_invitation_a_mute_and_a_ban_through_the_poste() {
    let planes = Planes::start(options()).await;
    let (alice, bob) = pair_of(config(&planes), NativePlatform::boxed(), config(&planes), NativePlatform::boxed()).await;
    let (mut alice, mut alice_feed, bob_contact) = (alice.client, alice.feed, alice.contact);
    let (mut bob, mut bob_feed) = (bob.client, bob.feed);
    let (mut carol, mut carol_feed) = member(config(&planes), "carol").await;

    // Alice adds her contact Bob: the invitation travels in their
    // one-to-one conversation and Bob's client joins with it.
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    alice.invite_contacts_to_group(group, std::slice::from_ref(&bob_contact)).await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)];
        sync_all(&mut clients, "bob in the group", |c| view(&*c[1].0, group).is_some()).await;
    }
    assert_eq!(view(&bob, group).unwrap().name, "Climbing");
    join_by_link(&mut alice, &mut alice_feed, &mut carol, &mut carol_feed, group).await;
    alice.send(group, say("welcome")).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob reads", |c| has(c, group, "welcome")).await;
    sync_until(&mut carol, &mut carol_feed, "carol reads", |c| has(c, group, "welcome")).await;

    // Alice mutes Carol for a minute: Carol's client refuses to write and
    // Bob sees she is muted.
    let carol_member = me(&carol, group);
    let until = qxp_planes::now_ms() + 60_000;
    alice.mute_group_member(group, carol_member, Some(until)).await.unwrap();
    let muted = |c: &Client| c.group_members(group).unwrap().iter().any(|m| m.me && m.muted_until_ms.is_some());
    sync_until(&mut carol, &mut carol_feed, "carol muted", muted).await;
    assert!(matches!(carol.send(group, say("hello?")).await, Err(CoreError::Conflict(_))));
    sync_until(&mut bob, &mut bob_feed, "bob sees the mute", |c| {
        c.group_members(group).unwrap().iter().any(|m| m.member == carol_member && m.muted_until_ms == Some(until))
    })
    .await;
    alice.mute_group_member(group, carol_member, None).await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "carol unmuted", |c| !muted(c)).await;
    carol.send(group, say("back")).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob reads carol", |c| has(c, group, "back")).await;

    // Alice bans Carol: Carol is removed and keeps only the group's name.
    // (Asking again under a fresh per-group key is a new member: the ban
    // names a key, not a person.)
    alice.ban_group_members(group, &[carol_member]).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "ban ordered", |c| view(c, group).unwrap().devices == 2).await;
    sync_until(&mut carol, &mut carol_feed, "carol removed", |c| view(c, group).is_some_and(|v| v.removed)).await;
    assert!(carol.group_members(group).is_err(), "no group state is kept");
    assert!(carol.send(group, say("still here?")).await.is_err());
    sync_until(&mut bob, &mut bob_feed, "bob sees the ban", |c| c.group_bans(group).unwrap() == vec![carol_member]).await;
    assert!(bob.group_admin_log(group).unwrap().iter().any(|l| l.action == AdminAction::Banned { member: carol_member }));
    planes.cleanup().await;
}

/// The Poste withholds one group message from Carol: she reads the next
/// one, and the skipped counter, still missing after the delay, raises
/// `message-withheld` for the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_message_withheld_by_the_poste_raises_an_alarm() {
    let planes = Planes::start(options()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let (mut alice, mut alice_feed) = member(config(&planes), "alice").await;
    let mut carol_config = config(&planes);
    carol_config.poste_feed_url = relay.url.clone();
    carol_config.gap_alarm_ms = 1_500;
    let (mut carol, mut carol_feed) = member(carol_config, "carol").await;
    let group = alice.create_group("Climbing", GroupKind::Classic).unwrap();
    join_by_link(&mut alice, &mut alice_feed, &mut carol, &mut carol_feed, group).await;
    alice.send(group, say("first")).await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "carol reads", |c| has(c, group, "first")).await;
    carol.take_events();

    relay.withhold_next_item();
    alice.send(group, say("withheld")).await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "item withheld", |_| relay.tampered() > 0).await;
    alice.send(group, say("after")).await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "next message", |c| has(c, group, "after")).await;
    assert!(!has(&carol, group, "withheld"));
    tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;
    let mut alarms = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let withheld = ClientEvent::Alarm { alarm: Alarm::MessageWithheld, conversation: Some(group) };
    while !alarms.contains(&withheld) {
        assert!(std::time::Instant::now() < deadline, "no alarm: {alarms:?}");
        let _ = carol.maintenance().await;
        alarms.extend(carol.take_events());
    }
    // Raised once.
    let _ = carol.maintenance().await;
    assert!(!carol.take_events().contains(&withheld));
    planes.cleanup().await;
}

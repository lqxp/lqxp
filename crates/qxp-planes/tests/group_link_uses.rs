//! A link's uses running out inside one batch of join requests: the
//! requests it still admits join, only the excess is refused.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{NativePlatform, Options, Planes};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::Client;
use qxp_core::model::{AppContent, ConversationId, GroupEvent, GroupKind, GroupView, OutgoingContent};

async fn member(planes: &Planes, login: &str) -> (Client, FeedConn) {
    let mut config = planes.client_config();
    // Requests within 3 s of a join commit go in one commit.
    config.join_batch_ms = 3_000;
    let mut c = Client::new(config, NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    let feed = c.connect_feed().await.unwrap();
    (c, feed)
}

fn view(client: &Client, group: ConversationId) -> Option<GroupView> {
    client.groups().into_iter().find(|g| g.conversation == group && !g.removed)
}

async fn sync_all(clients: &mut [(&mut Client, &mut FeedConn)], what: &str, done: impl Fn(&[(&mut Client, &mut FeedConn)]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done(clients) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?}", clients.iter().map(|(c, _)| (c.groups(), c.diagnostics().last_error)).collect::<Vec<_>>());
        for (client, conn) in clients.iter_mut() {
            let _ = client.maintenance().await;
            if client.sync_feed(conn, 300).await.unwrap() == FeedStatus::Reconnect {
                **conn = client.connect_feed().await.unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_beyond_the_links_uses_refuses_only_the_excess() {
    let planes = Planes::start(Options { checkpoint_push_ms: 500, ..Options::default() }).await;
    let (mut alice, mut alice_feed) = member(&planes, "alice").await;
    let (mut bob, mut bob_feed) = member(&planes, "bob").await;
    let (mut carol, mut carol_feed) = member(&planes, "carol").await;
    let (mut dave, mut dave_feed) = member(&planes, "dave").await;

    // A link for two people. Bob, alone, is added at once; Carol and Dave
    // ask while the batch window after that commit runs: one commit for
    // both, with one use left.
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    let link = alice.create_group_invite(group, 2, false, 1).await.unwrap();
    bob.join_group_by_link(&link, "Bob").await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)];
        sync_all(&mut clients, "bob in the group", |c| view(&*c[1].0, group).is_some()).await;
    }
    carol.join_group_by_link(&link, "Carol").await.unwrap();
    dave.join_group_by_link(&link, "Dave").await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut carol, &mut carol_feed), (&mut dave, &mut dave_feed)];
        sync_all(&mut clients, "one of them in the group", |c| view(&*c[1].0, group).is_some() || view(&*c[2].0, group).is_some()).await;
        // A few more rounds: the refused one stays out.
        for _ in 0..5 {
            for (client, conn) in clients.iter_mut() {
                let _ = client.maintenance().await;
                let _ = client.sync_feed(conn, 300).await;
            }
        }
    }
    assert_eq!(view(&alice, group).unwrap().devices, 3, "two uses, two joiners");
    assert!(view(&carol, group).is_some() != view(&dave, group).is_some(), "exactly one of the batch joined");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_open_links_are_listed_and_only_an_admin_revokes_one() {
    let planes = Planes::start(Options { checkpoint_push_ms: 500, ..Options::default() }).await;
    let (mut alice, mut alice_feed) = member(&planes, "alice").await;
    let (mut bob, mut bob_feed) = member(&planes, "bob").await;
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    let first = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    alice.create_group_invite(group, 5, true, 7).await.unwrap();
    let links = alice.group_invite_links(group).unwrap();
    assert_eq!(links.iter().map(|l| (l.uses, l.used, l.approval)).collect::<Vec<_>>(), [(0, 0, false), (5, 0, true)]);
    assert_eq!(links[1].expires_day.0, links[0].expires_day.0 + 6);
    bob.join_group_by_link(&first, "Bob").await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)];
        sync_all(&mut clients, "bob in the group", |c| view(&*c[1].0, group).is_some()).await;
    }
    assert_eq!(alice.group_invite_links(group).unwrap()[0].used, 1);

    // Bob, a plain member of a community, holds no link and revokes none.
    assert!(bob.group_invite_links(group).unwrap().is_empty());
    let target = links[1].invite;
    assert!(bob.revoke_group_invite(group, target).await.is_err());
    // A modified client sends the revocation anyway: Alice keeps the link.
    bob.ignore_group_checks(group).unwrap();
    bob.send_group_raw(group, &AppContent::GroupEvent(GroupEvent::InviteRevoked { invite_id: target })).await.unwrap();
    bob.send(group, OutgoingContent::Text { body: "after".into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }).await.unwrap();
    {
        let mut clients = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)];
        sync_all(&mut clients, "alice reads past the forgery", |c| c[0].0.message_page(group, None, 50).unwrap().iter().any(|m| m.text() == Some("after"))).await;
    }
    assert_eq!(alice.group_invite_links(group).unwrap().len(), 2, "the forged revocation changed nothing");
    assert!(alice.diagnostics().drops.group_policy_rejected >= 1);

    // Alice revokes it: it leaves the list.
    alice.revoke_group_invite(group, target).await.unwrap();
    assert_eq!(alice.group_invite_links(group).unwrap().iter().map(|l| l.invite).collect::<Vec<_>>(), [links[0].invite]);
    planes.cleanup().await;
}

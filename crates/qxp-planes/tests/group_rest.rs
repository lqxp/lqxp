//! The last group rows with real clients through the real Poste:
//! group calls turned off by an admin (a modified client's ring is hidden
//! by every member), the preview of an invite link before joining, and
//! the badges a member shows reaching those who join later.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::{Client, ClientConfig};
use qxp_core::model::{CallMedia, ClientEvent, ConversationId, GroupKind, GroupPolicyChange, GroupView, MemberRef};
use qxp_core::CoreError;

const AUDIO: CallMedia = CallMedia { audio: true, video: false, screen: false };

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

fn calls_on(client: &Client, group: ConversationId) -> bool {
    client.group_policy(group).is_ok_and(|p| p.calls_enabled)
}

fn me(c: &Client, group: ConversationId) -> MemberRef {
    c.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member
}

async fn join_by_link(alice: &mut Client, alice_feed: &mut FeedConn, joiner: &mut Client, joiner_feed: &mut FeedConn, group: ConversationId, name: &str) {
    let link = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    let devices = view(alice, group).unwrap().devices;
    joiner.join_group_by_link(&link, name).await.unwrap();
    sync_until(alice, alice_feed, "joiner added", |c| view(c, group).unwrap().devices == devices + 1).await;
    alice.maintenance().await.unwrap();
    sync_until(joiner, joiner_feed, "joiner in the group", |c| view(c, group).is_some_and(|v| !v.removed)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_turned_off_ring_nobody_even_from_a_modified_client() {
    let planes = Planes::start(options()).await;
    let (mut alice, mut alice_feed) = member(config(&planes), "alice").await;
    let (mut bob, mut bob_feed) = member(config(&planes), "bob").await;
    let (mut mallory, mut mallory_feed) = member(config(&planes), "mallory").await;
    let group = alice.create_group("Quiet", GroupKind::Community).unwrap();
    join_by_link(&mut alice, &mut alice_feed, &mut bob, &mut bob_feed, group, "Bob").await;
    join_by_link(&mut alice, &mut alice_feed, &mut mallory, &mut mallory_feed, group, "Mallory").await;
    sync_until(&mut bob, &mut bob_feed, "bob sees mallory", |c| view(c, group).unwrap().devices == 3).await;
    assert!(calls_on(&bob, group), "calls are on by default");

    // A plain member may not turn them off: every member refuses it.
    let off = GroupPolicyChange { calls_enabled: Some(false), ..GroupPolicyChange::default() };
    assert!(matches!(bob.set_group_policy(group, off).await, Err(CoreError::Conflict(_))));
    assert!(calls_on(&bob, group));

    // The owner does.
    alice.set_group_policy(group, off).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "off ordered", |c| !calls_on(c, group)).await;
    sync_until(&mut bob, &mut bob_feed, "bob sees calls off", |c| !calls_on(c, group)).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory sees calls off", |c| !calls_on(c, group)).await;
    assert!(matches!(bob.start_call(&group.to_text(), AUDIO).await, Err(CoreError::Conflict(_))));
    assert!(matches!(alice.start_call(&group.to_text(), AUDIO).await, Err(CoreError::Conflict(_))));
    assert!(matches!(bob.join_room(&group.to_text()), Err(CoreError::Conflict(_))));

    // Mallory's modified client rings anyway: Bob never rings and counts it.
    mallory.ignore_group_checks(group).unwrap();
    let hidden = bob.diagnostics().drops.group_hidden;
    bob.take_events();
    mallory.start_call(&group.to_text(), AUDIO).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob hides the ring", |c| c.diagnostics().drops.group_hidden == hidden + 1).await;
    assert!(!bob.take_events().iter().any(|e| matches!(e, ClientEvent::CallIncoming { .. })));

    // On again: Bob's ring reaches Alice.
    alice.set_group_policy(group, GroupPolicyChange { calls_enabled: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "on ordered", |c| calls_on(c, group)).await;
    sync_until(&mut bob, &mut bob_feed, "bob sees calls on", |c| calls_on(c, group)).await;
    alice.take_events();
    let call = bob.start_call(&group.to_text(), AUDIO).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice rings", |c| c.call_view(&call).is_some()).await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_link_shows_the_group_before_joining() {
    let planes = Planes::start(options()).await;
    let (mut alice, mut alice_feed) = member(config(&planes), "alice").await;
    let (mut carol, mut carol_feed) = member(config(&planes), "carol").await;
    let group = alice.create_group("Book club", GroupKind::Classic).unwrap();
    let link = alice.create_group_invite(group, 5, true, 3).await.unwrap();

    // A link changed by one character opens nothing; neither does junk.
    let mut tampered = link.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(carol.preview_group_link(&tampered).await.is_err());
    assert_eq!(carol.preview_group_link("not a link").await, Err(CoreError::Invalid));

    let preview = carol.preview_group_link(&link).await.unwrap();
    assert_eq!(preview.title, "Book club");
    assert_eq!(preview.kind, GroupKind::Classic);
    assert!(preview.approval);
    assert_eq!(preview.uses, 5);
    // Previewing joins nothing.
    assert!(view(&carol, group).is_none());
    assert!(alice.group_join_requests(group).unwrap().is_empty());

    // The preview did not spend the link: Carol still asks to join with it.
    carol.join_group_by_link(&link, "Carol").await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "carol's request", |c| c.group_join_requests(group).is_ok_and(|r| r.len() == 1)).await;
    let _ = &mut carol_feed;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_joins_later_sees_the_badges_already_shown() {
    let planes = Planes::start(options()).await;
    let (mut alice, mut alice_feed) = member(config(&planes), "alice").await;
    let (mut bob, mut bob_feed) = member(config(&planes), "bob").await;
    let group = alice.create_group("Crag", GroupKind::Community).unwrap();
    {
        let mut g = planes.guichet_db().await;
        let key = planes.guichet.login_key("alice");
        sqlx::query("INSERT INTO badge_catalog (badge, kind) VALUES ('early', 2) ON CONFLICT DO NOTHING").execute(&mut g).await.unwrap();
        sqlx::query("INSERT INTO account_badges (account_id, badge) SELECT id, 'early' FROM accounts WHERE login_key = $1")
            .bind(&key[..])
            .execute(&mut g)
            .await
            .unwrap();
        planes.guichet.ensure_issuer_keys().await.unwrap();
    }
    alice.login("alice", "a long enough password").await.unwrap();
    alice.show_group_badge(group, "early").await.unwrap();

    // Bob joins after: he sees the badge without Alice showing it again.
    join_by_link(&mut alice, &mut alice_feed, &mut bob, &mut bob_feed, group, "Bob").await;
    let a = me(&alice, group);
    let shown = |c: &Client| c.group_member_badges(group).unwrap().iter().any(|(m, b)| *m == a && b == &["early".to_owned()]);
    for _ in 0..200 {
        if shown(&bob) {
            break;
        }
        alice.maintenance().await.unwrap();
        let _ = alice.sync_feed(&mut alice_feed, 100).await;
        let _ = bob.maintenance().await;
        let _ = bob.sync_feed(&mut bob_feed, 200).await;
    }
    assert!(shown(&bob), "{:?}", bob.diagnostics());
    assert_eq!(bob.diagnostics().drops.badge_proofs_refused, 0);
    planes.cleanup().await;
}

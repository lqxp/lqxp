//! The group policy against a modified client, with real clients through
//! the real Poste: Mallory's client skips its own checks and writes while
//! the chat is locked, past the slow mode and while muted, then lets
//! someone in by a link that needs no approval. Every honest member hides
//! or refuses each of these and counts it.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::{Client, ClientConfig};
use qxp_core::model::{ConversationId, GroupKind, GroupPolicyChange, GroupView, JoinRule, OutgoingContent};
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

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

async fn join_by_link(alice: &mut Client, alice_feed: &mut FeedConn, joiner: &mut Client, joiner_feed: &mut FeedConn, group: ConversationId, name: &str) {
    let link = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    let devices = view(alice, group).unwrap().devices;
    joiner.join_group_by_link(&link, name).await.unwrap();
    sync_until(alice, alice_feed, "joiner added", |c| view(c, group).unwrap().devices == devices + 1).await;
    alice.maintenance().await.unwrap();
    sync_until(joiner, joiner_feed, "joiner in the group", |c| view(c, group).is_some_and(|v| !v.removed)).await;
}

/// Alice writes `marker`; once Bob reads it he has read everything Mallory
/// deposited before.
async fn bob_reads_past(alice: &mut Client, bob: &mut Client, bob_feed: &mut FeedConn, group: ConversationId, marker: &str) {
    alice.send(group, say(marker)).await.unwrap();
    sync_until(bob, bob_feed, marker, |c| has(c, group, marker)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_modified_client_cannot_pass_the_lock_the_slow_mode_a_mute_or_the_approval_rule() {
    let planes = Planes::start(options()).await;
    let (mut alice, mut alice_feed) = member(config(&planes), "alice").await;
    let (mut bob, mut bob_feed) = member(config(&planes), "bob").await;
    let (mut mallory, mut mallory_feed) = member(config(&planes), "mallory").await;
    let (mut carol, mut carol_feed) = member(config(&planes), "carol").await;

    // A classic group, where every member may invite; Alice owns it.
    let group = alice.create_group("Rope", GroupKind::Classic).unwrap();
    join_by_link(&mut alice, &mut alice_feed, &mut bob, &mut bob_feed, group, "Bob").await;
    join_by_link(&mut alice, &mut alice_feed, &mut mallory, &mut mallory_feed, group, "Mallory").await;
    sync_until(&mut bob, &mut bob_feed, "bob sees mallory", |c| view(c, group).unwrap().devices == 3).await;
    mallory.ignore_group_checks(group).unwrap();

    // Locked: Bob's client refuses to write; Mallory's writes anyway and
    // Bob does not show it.
    alice.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "lock ordered", |c| view(c, group).unwrap().locked).await;
    sync_until(&mut bob, &mut bob_feed, "bob locked", |c| view(c, group).unwrap().locked).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory locked", |c| view(c, group).unwrap().locked).await;
    assert!(matches!(bob.send(group, say("may I?")).await, Err(CoreError::Conflict(_))));
    mallory.send(group, say("locked out")).await.unwrap();
    bob_reads_past(&mut alice, &mut bob, &mut bob_feed, group, "lock marker").await;
    assert!(!has(&bob, group, "locked out"));
    assert_eq!(bob.diagnostics().drops.group_hidden, 1);

    // A minute of slow mode: Bob's second message is refused at home,
    // Mallory's second one is hidden.
    let slow = GroupPolicyChange { locked: Some(false), slow_mode_seconds: Some(60), ..GroupPolicyChange::default() };
    alice.set_group_policy(group, slow).await.unwrap();
    let slowed = |c: &Client| view(c, group).is_some_and(|v| !v.locked && v.slow_mode_s == 60);
    sync_until(&mut alice, &mut alice_feed, "slow mode ordered", slowed).await;
    sync_until(&mut bob, &mut bob_feed, "bob slowed", slowed).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory slowed", slowed).await;
    bob.send(group, say("bob once")).await.unwrap();
    assert!(matches!(bob.send(group, say("bob twice")).await, Err(CoreError::Conflict(_))));
    mallory.send(group, say("slow one")).await.unwrap();
    mallory.send(group, say("slow two")).await.unwrap();
    bob_reads_past(&mut alice, &mut bob, &mut bob_feed, group, "slow marker").await;
    assert!(has(&bob, group, "slow one") && !has(&bob, group, "slow two"));
    assert_eq!(bob.diagnostics().drops.group_hidden, 2);

    // Muted for ten minutes: hidden.
    let mallory_member = mallory.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member;
    alice.mute_group_member(group, mallory_member, Some(qxp_planes::now_ms() + 600_000)).await.unwrap();
    let muted = |c: &Client| c.group_members(group).unwrap().iter().any(|m| m.member == mallory_member && m.muted_until_ms.is_some());
    sync_until(&mut bob, &mut bob_feed, "bob sees the mute", muted).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory muted", muted).await;
    mallory.send(group, say("muted")).await.unwrap();
    bob_reads_past(&mut alice, &mut bob, &mut bob_feed, group, "mute marker").await;
    assert!(!has(&bob, group, "muted"));
    assert_eq!(bob.diagnostics().drops.group_hidden, 3);

    // Joining now needs Alice's approval. Bob's client makes only links
    // that ask for it; Mallory makes one that does not, Alice refuses to
    // hold it, and the add Mallory commits for Carol is refused by both.
    alice.set_group_policy(group, GroupPolicyChange { join: Some(JoinRule::Approval), ..GroupPolicyChange::default() }).await.unwrap();
    let approval = |c: &Client| c.group_policy(group).is_ok_and(|p| p.join == JoinRule::Approval);
    sync_until(&mut alice, &mut alice_feed, "approval ordered", approval).await;
    sync_until(&mut bob, &mut bob_feed, "bob under approval", approval).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory under approval", approval).await;
    assert!(matches!(bob.create_group_invite(group, 0, false, 1).await, Err(CoreError::Conflict(_))));
    let alice_before = alice.diagnostics().drops.group_policy_rejected;
    let bob_before = bob.diagnostics().drops.group_policy_rejected;
    let link = mallory.create_group_invite(group, 0, false, 1).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice refuses the link", |c| c.diagnostics().drops.group_policy_rejected == alice_before + 1).await;
    carol.join_group_by_link(&link, "Carol").await.unwrap();
    sync_until(&mut mallory, &mut mallory_feed, "mallory adds carol", |c| view(c, group).unwrap().devices == 4).await;
    sync_until(&mut bob, &mut bob_feed, "bob refuses the add", |c| c.diagnostics().drops.group_policy_rejected > bob_before).await;
    sync_until(&mut alice, &mut alice_feed, "alice refuses the add", |c| c.diagnostics().drops.group_policy_rejected > alice_before + 1).await;
    bob_reads_past(&mut alice, &mut bob, &mut bob_feed, group, "approval marker").await;
    assert_eq!((view(&alice, group).unwrap().devices, view(&bob, group).unwrap().devices), (3, 3));
    // Carol joined Mallory's fork only: the honest members read nothing
    // of hers.
    mallory.maintenance().await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "carol in mallory's fork", |c| view(c, group).is_some_and(|v| !v.removed)).await;
    carol.send(group, say("am I in?")).await.unwrap();
    bob_reads_past(&mut alice, &mut bob, &mut bob_feed, group, "last marker").await;
    assert!(!has(&bob, group, "am I in?"));
    planes.cleanup().await;
}

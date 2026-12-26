//! Group members beyond the roster (`client::group_trust`): names the
//! admin log keeps after a member left, per-group verification and
//! badges shown to a group, with real clients through the real
//! Poste. Refusals first: a copied or forged proof, a badge the account
//! does not hold, verifying someone who is not a member.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{pair_of, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::{Client, ClientConfig};
use qxp_core::model::{AppContent, ConversationId, GroupKind, GroupMemberView, MemberRef, ProfileContent};
use qxp_core::CoreError;

fn config(planes: &Planes) -> ClientConfig {
    let mut config = planes.client_config();
    config.join_batch_ms = 500;
    config
}

async fn grant(planes: &Planes, login: &str, name: &str) {
    let mut g = planes.guichet_db().await;
    let key = planes.guichet.login_key(login);
    sqlx::query("INSERT INTO badge_catalog (badge, kind) VALUES ($1, 2) ON CONFLICT DO NOTHING").bind(name).execute(&mut g).await.unwrap();
    sqlx::query("INSERT INTO account_badges (account_id, badge) SELECT id, $2 FROM accounts WHERE login_key = $1")
        .bind(&key[..])
        .bind(name)
        .execute(&mut g)
        .await
        .unwrap();
    planes.guichet.ensure_issuer_keys().await.unwrap();
}

fn members(c: &Client, group: ConversationId) -> Vec<GroupMemberView> {
    c.group_members(group).unwrap_or_default()
}

fn me(c: &Client, group: ConversationId) -> MemberRef {
    members(c, group).into_iter().find(|m| m.me).unwrap().member
}

fn of(c: &Client, group: ConversationId, who: MemberRef) -> Option<GroupMemberView> {
    members(c, group).into_iter().find(|m| m.member == who)
}

fn badges(c: &Client, group: ConversationId, who: MemberRef) -> Vec<String> {
    c.group_member_badges(group).unwrap().into_iter().find(|(m, _)| *m == who).map(|(_, b)| b).unwrap_or_default()
}

async fn sync_all(clients: &mut [(&mut Client, &mut FeedConn)], what: &str, done: impl Fn(&[(&mut Client, &mut FeedConn)]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done(clients) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        for (client, conn) in clients.iter_mut() {
            let _ = client.maintenance().await;
            if client.sync_feed(conn, 300).await.unwrap() == FeedStatus::Reconnect {
                **conn = client.connect_feed().await.unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_names_verification_and_badges_hold_and_forgeries_are_refused() {
    let planes = Planes::start(Options { checkpoint_push_ms: 500, ..Options::default() }).await;
    let (alice, bob) = pair_of(config(&planes), NativePlatform::boxed(), config(&planes), NativePlatform::boxed()).await;
    let (mut alice, mut alice_feed, bob_contact) = (alice.client, alice.feed, alice.contact);
    let (mut bob, mut bob_feed) = (bob.client, bob.feed);
    let mut carol = Client::new(config(&planes), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "a long enough password", "carol").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();

    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    alice.invite_contacts_to_group(group, std::slice::from_ref(&bob_contact)).await.unwrap();
    sync_all(&mut [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)], "bob in the group", |c| members(&*c[1].0, group).len() == 2).await;
    let link = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    carol.join_group_by_link(&link, "Carol").await.unwrap();
    sync_all(&mut [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)], "carol in", |c| {
        c.iter().all(|(cl, _)| members(cl, group).len() == 3)
    })
    .await;
    let (a, b, c) = (me(&alice, group), me(&bob, group), me(&carol, group));

    // Verification: refused for ourselves and for a stranger; both ends
    // see the same words; the mark is this device's only.
    assert_eq!(bob.set_group_member_verified(group, b, true), Err(CoreError::Invalid));
    let stranger = MemberRef(qxp_core::model::ContactKeyId::from_bytes([7; 32]));
    assert_eq!(bob.set_group_member_verified(group, stranger, true), Err(CoreError::NotFound));
    assert_eq!(bob.group_member_safety_words(group, stranger), Err(CoreError::NotFound));
    let words = bob.group_member_safety_words(group, a).unwrap();
    assert_eq!(words.len(), 8);
    assert_eq!(words, alice.group_member_safety_words(group, b).unwrap());
    assert_eq!(bob.group_member_safety_number(group, a).unwrap(), alice.group_member_safety_number(group, b).unwrap());
    assert_ne!(words, bob.group_member_safety_words(group, c).unwrap());
    assert!(!of(&bob, group, a).unwrap().verified);
    bob.set_group_member_verified(group, a, true).unwrap();
    assert!(of(&bob, group, a).unwrap().verified);
    assert!(!of(&alice, group, b).unwrap().verified);

    // Badges: none held is refused; Alice holds "early" and shows it.
    assert_eq!(bob.show_group_badge(group, "early").await, Err(CoreError::NotFound));
    grant(&planes, "alice", "early").await;
    alice.login("alice", "alice long password").await.unwrap();
    alice.show_group_badge(group, "early").await.unwrap();
    assert_eq!(alice.shown_group_badges(group).unwrap(), ["early"]);
    sync_until(&mut bob, &mut bob_feed, "bob sees alice's badge", |cl| badges(cl, group, a) == ["early"]).await;
    assert_eq!(bob.diagnostics().drops.badge_proofs_refused, 0);

    // Carol copies Alice's proof into her own group profile: bound to
    // Alice's member, so Bob refuses and counts it; so is a forged one.
    let copied = alice.state().ext.group_trust.shown[0].3.clone();
    let mut forged = copied.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    for proof in [copied, forged] {
        let content = AppContent::Profile(ProfileContent { display_name: "Carol".into(), badges: vec![proof], ..ProfileContent::default() });
        carol.send_app_content(group, &content).await.unwrap();
    }
    sync_until(&mut bob, &mut bob_feed, "bob refuses carol's proofs", |cl| cl.diagnostics().drops.badge_proofs_refused == 2).await;
    assert!(badges(&bob, group, c).is_empty());
    // Alice's proof of the one-to-one conversation does not verify here.
    alice.show_badge(&bob_contact, "early").await.unwrap();
    let direct = alice.state().ext.shown_badges[0].proof.clone();
    let content = AppContent::Profile(ProfileContent { display_name: "Alice".into(), badges: vec![direct], ..ProfileContent::default() });
    alice.send_app_content(group, &content).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob refuses the direct proof", |cl| cl.diagnostics().drops.badge_proofs_refused == 3).await;
    assert!(badges(&bob, group, a).is_empty(), "the refused profile replaced the shown badges");
    alice.show_group_badge(group, "early").await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "shown again", |cl| badges(cl, group, a) == ["early"]).await;
    alice.hide_group_badge(group, "early").await.unwrap();
    assert!(alice.shown_group_badges(group).unwrap().is_empty());
    sync_until(&mut bob, &mut bob_feed, "hidden", |cl| badges(cl, group, a).is_empty()).await;

    // Names: Alice bans Carol; the log still names her for Bob and Alice.
    alice.ban_group_members(group, &[c]).await.unwrap();
    sync_all(&mut [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)], "carol banned", |cl| {
        cl.iter().all(|(x, _)| members(x, group).len() == 2)
    })
    .await;
    for cl in [&alice, &bob] {
        let names = cl.group_log_names(group).unwrap();
        assert!(names.contains(&(c, "Carol".to_owned())), "{names:?}");
        assert!(cl.group_admin_log(group).unwrap().iter().any(|l| l.action == qxp_core::model::AdminAction::Banned { member: c }));
    }
    assert!(bob.group_member_safety_words(group, c).is_err(), "a former member is not verified");
    // The names survive a restart of Bob's state.
    let restored = Client::new(config(&planes), NativePlatform::boxed(), Some(&bob.export_state().unwrap())).unwrap();
    assert!(restored.group_log_names(group).unwrap().contains(&(c, "Carol".to_owned())));
    assert!(of(&restored, group, a).unwrap().verified);
    planes.cleanup().await;
}

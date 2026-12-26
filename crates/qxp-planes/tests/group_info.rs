//! The description and the image of a group, with real clients through
//! the real Poste: set by an admin, read by every member and by a later
//! joiner; refused from a plain member, honest client or modified.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::attachment::strip_metadata;
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::{Client, ClientConfig};
use qxp_core::model::{AppContent, ConversationId, GroupEvent, GroupKind, GroupRole, GroupView, MediaId, MemberRef, MessageRecord, OutgoingContent};
use qxp_core::CoreError;

const WEBP: &[u8] = include_bytes!("../../qxp-core/tests/data/media/meta.webp");
const PNG: &[u8] = include_bytes!("../../qxp-core/tests/data/media/meta.png");
const WIDE: &[u8] = include_bytes!("../../qxp-core/tests/data/media/banner-1024x512.webp");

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

fn find(client: &Client, group: ConversationId, text: &str) -> Option<MessageRecord> {
    client.message_page(group, None, 200).ok()?.into_iter().find(|m| m.text() == Some(text))
}

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

fn description(client: &Client, group: ConversationId) -> Option<String> {
    client.group_info(group).unwrap().description
}

/// The bytes of a cached image, as the platform's vault hands them back.
fn image(client: &mut Client, media: MediaId) -> Vec<u8> {
    let blob = client.export_media_blobs().into_iter().find(|b| b.media == media && b.piece == 0).and_then(|b| b.bytes);
    client.open_media_piece(media, 0, blob.as_deref()).unwrap().to_vec()
}

async fn join_by_link(alice: &mut Client, alice_feed: &mut FeedConn, who: &mut Client, who_feed: &mut FeedConn, group: ConversationId, name: &str) {
    let link = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    let devices = view(alice, group).unwrap().devices;
    who.join_group_by_link(&link, name).await.unwrap();
    sync_until(alice, alice_feed, "member added", |c| view(c, group).unwrap().devices == devices + 1).await;
    alice.maintenance().await.unwrap();
    sync_until(who, who_feed, "member in the group", |c| view(c, group).is_some_and(|v| !v.removed)).await;
}

async fn sync_all(clients: &mut [(&mut Client, &mut FeedConn)], what: &str, done: impl Fn(&[(&mut Client, &mut FeedConn)]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done(clients) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?}", clients.iter().map(|(c, _)| c.diagnostics()).collect::<Vec<_>>());
        for (client, conn) in clients.iter_mut() {
            let _ = client.maintenance().await;
            if client.sync_feed(conn, 300).await.unwrap() == FeedStatus::Reconnect {
                **conn = client.connect_feed().await.unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_sets_the_group_info_and_a_plain_member_cannot() {
    let planes = Planes::start(options()).await;
    let (mut alice, mut alice_feed) = member(config(&planes), "alice").await;
    let (mut bob, mut bob_feed) = member(config(&planes), "bob").await;
    let (mut carol, mut carol_feed) = member(config(&planes), "carol").await;
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    join_by_link(&mut alice, &mut alice_feed, &mut bob, &mut bob_feed, group, "Bob").await;
    join_by_link(&mut alice, &mut alice_feed, &mut carol, &mut carol_feed, group, "Carol").await;
    // Everyone in the same epoch before anything is sent.
    alice.send(group, say("hello")).await.unwrap();
    {
        let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
        sync_all(&mut all, "everyone reads hello", |c| c.iter().all(|(cl, _)| find(cl, group, "hello").is_some())).await;
    }
    assert!(alice.group_info(group).unwrap().may_edit);
    assert!(!bob.group_info(group).unwrap().may_edit);

    // Bob, a plain member: his own client refuses, and what a modified
    // client sends anyway changes nothing anywhere.
    assert!(matches!(bob.set_group_description(group, "taken over").await, Err(CoreError::Conflict(_))));
    assert!(matches!(bob.set_group_image(group, Some(WEBP.to_vec())).await, Err(CoreError::Conflict(_))));
    let forged = GroupEvent::Metadata { title: String::new(), description: "taken over".into(), icon: None };
    bob.send_group_raw(group, &AppContent::GroupEvent(forged)).await.unwrap();
    bob.send(group, say("after the forgery")).await.unwrap();
    {
        let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
        sync_all(&mut all, "everyone reads past the forgery", |c| c.iter().all(|(cl, _)| find(cl, group, "after the forgery").is_some())).await;
    }
    for client in [&alice, &bob, &carol] {
        assert_eq!(description(client, group), None);
    }
    assert_eq!((alice.diagnostics().drops.group_policy_rejected, carol.diagnostics().drops.group_policy_rejected), (1, 1));

    // Images the core refuses, before anything is sent.
    assert_eq!(alice.set_group_image(group, Some(PNG.to_vec())).await, Err(CoreError::Invalid));
    assert_eq!(alice.set_group_image(group, Some(WIDE.to_vec())).await, Err(CoreError::TooLarge));
    assert_eq!(alice.set_group_image(group, Some(b"not an image".to_vec())).await, Err(CoreError::Unsupported));
    assert_eq!(alice.set_group_description(group, &"d".repeat(513)).await, Err(CoreError::TooLarge));

    // Alice, the owner, sets both: every member reads them, the image
    // without its metadata.
    alice.set_group_description(group, "Saturday climbs, bring a rope.").await.unwrap();
    alice.set_group_image(group, Some(WEBP.to_vec())).await.unwrap();
    let clean = strip_metadata(WEBP).unwrap();
    let settled = |c: &Client| {
        let info = c.group_info(group).unwrap();
        info.description.as_deref() == Some("Saturday climbs, bring a rope.") && info.image.is_some()
    };
    {
        let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
        sync_all(&mut all, "everyone shows the info", |c| c.iter().all(|(cl, _)| settled(cl))).await;
    }
    for client in [&mut alice, &mut bob, &mut carol] {
        let media = client.group_info(group).unwrap().image.unwrap();
        assert_eq!(image(client, media), clean);
    }

    // Dave joins later: the snapshot gives him both.
    let (mut dave, mut dave_feed) = member(config(&planes), "dave").await;
    join_by_link(&mut alice, &mut alice_feed, &mut dave, &mut dave_feed, group, "Dave").await;
    sync_until(&mut dave, &mut dave_feed, "dave shows the info", settled).await;
    let media = dave.group_info(group).unwrap().image.unwrap();
    assert_eq!(image(&mut dave, media), clean);

    // Removing the image leaves the description.
    alice.set_group_image(group, None).await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "carol drops the image", |c| c.group_info(group).unwrap().image.is_none()).await;
    assert_eq!(description(&carol, group).as_deref(), Some("Saturday climbs, bring a rope."));
    planes.cleanup().await;
}

fn me(client: &Client, group: ConversationId) -> MemberRef {
    client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member
}

/// The image outlives its object (a week, or 48 hours past 16 devices):
/// an admin holding it puts it again at a random time before the object
/// expires and sends the new manifest. Members who have the image fetch
/// nothing again, a joiner after the renewal gets the new object, a
/// plain member holds no copy to renew, and an admin demoted since is
/// refused by its own client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_renews_the_group_image_before_it_expires() {
    let planes = Planes::start(options()).await;
    let (mut alice, mut alice_feed) = member(config(&planes), "alice").await;
    let (mut bob, mut bob_feed) = member(config(&planes), "bob").await;
    let (mut carol, mut carol_feed) = member(config(&planes), "carol").await;
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    join_by_link(&mut alice, &mut alice_feed, &mut bob, &mut bob_feed, group, "Bob").await;
    join_by_link(&mut alice, &mut alice_feed, &mut carol, &mut carol_feed, group, "Carol").await;
    alice.send(group, say("hello")).await.unwrap();
    {
        let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
        sync_all(&mut all, "everyone reads hello", |c| c.iter().all(|(cl, _)| find(cl, group, "hello").is_some())).await;
    }
    alice.set_group_role(group, me(&carol, group), Some(GroupRole::Admin)).await.unwrap();
    {
        let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
        sync_all(&mut all, "carol is an admin everywhere", |c| c.iter().all(|(cl, _)| cl.group_members(group).unwrap().iter().any(|m| m.role == Some(GroupRole::Admin)))).await;
    }
    assert!(carol.group_info(group).unwrap().may_edit);
    alice.set_group_image(group, Some(WEBP.to_vec())).await.unwrap();
    {
        let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
        sync_all(&mut all, "everyone shows the image", |c| c.iter().all(|(cl, _)| cl.group_info(group).unwrap().image.is_some())).await;
    }
    let first = alice.group_image_manifest(group).unwrap();
    let bob_media = bob.group_info(group).unwrap().image.unwrap();

    // Bob may not manage the policy: he keeps no copy, nothing to renew.
    assert!(!bob.renew_group_image_now(group));

    // Carol, an admin who only fetched the image, renews it.
    assert!(carol.renew_group_image_now(group));
    carol.maintenance().await.unwrap();
    let renewed = carol.group_image_manifest(group).unwrap();
    assert_ne!(renewed, first);
    {
        let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
        sync_all(&mut all, "everyone has the new manifest", |c| c.iter().all(|(cl, _)| cl.group_image_manifest(group).as_ref() == Some(&renewed))).await;
    }
    // Same image: Bob's cache entry stands, nothing was fetched again.
    assert_eq!(bob.group_info(group).unwrap().image, Some(bob_media));
    assert_eq!((alice.diagnostics().drops.group_policy_rejected, bob.diagnostics().drops.group_policy_rejected), (0, 0));

    // Dave joins after the renewal: his snapshot carries the new object.
    let (mut dave, mut dave_feed) = member(config(&planes), "dave").await;
    join_by_link(&mut alice, &mut alice_feed, &mut dave, &mut dave_feed, group, "Dave").await;
    sync_until(&mut dave, &mut dave_feed, "dave shows the image", |c| c.group_info(group).unwrap().image.is_some()).await;
    assert_eq!(dave.group_image_manifest(group), Some(renewed.clone()));
    let media = dave.group_info(group).unwrap().image.unwrap();
    assert_eq!(image(&mut dave, media), strip_metadata(WEBP).unwrap());

    // Back from offline with her copy overdue, Carol does not put it at
    // once: the put would follow her new feed connection.
    carol_feed.close().await;
    assert!(carol.renew_group_image_now(group));
    carol_feed = carol.connect_feed().await.unwrap();
    carol.maintenance().await.unwrap();
    assert_eq!(carol.group_image_manifest(group), Some(renewed.clone()));

    // Carol is a plain member again: her client renews nothing and drops
    // its copy; the manifest stays the same everywhere.
    alice.set_group_role(group, me(&carol, group), None).await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "carol demoted", |c| !c.group_info(group).unwrap().may_edit).await;
    assert!(carol.renew_group_image_now(group));
    carol.maintenance().await.unwrap();
    assert!(!carol.renew_group_image_now(group));
    assert_eq!(carol.group_image_manifest(group), Some(renewed.clone()));
    alice.send(group, say("after the demotion")).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob reads past the demotion", |c| find(c, group, "after the demotion").is_some()).await;
    assert_eq!(bob.group_image_manifest(group), Some(renewed));
    planes.cleanup().await;
}

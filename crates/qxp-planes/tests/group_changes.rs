//! Replies, edits, reactions and own deletes in a group, with real clients
//! through the real Poste; and the changes a member may not make there.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::{Client, ClientConfig};
use qxp_core::model::{
    AppContent, ConversationId, Delete, Edit, Emoji, GroupKind, GroupView, MemberRef, MessageId, MessageRecord, OutgoingContent,
    StoredContent,
};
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

/// The message of `client` in `group` whose original or edited text is `text`.
fn find(client: &Client, group: ConversationId, text: &str) -> Option<MessageRecord> {
    let page = client.message_page(group, None, 200).ok()?;
    page.into_iter().find(|m| m.text() == Some(text))
}

fn by_id(client: &Client, group: ConversationId, id: MessageId) -> Option<MessageRecord> {
    client.message_page(group, None, 200).ok()?.into_iter().find(|m| m.id == id)
}

fn me(client: &Client, group: ConversationId) -> MemberRef {
    client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member
}

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

fn thumbs() -> Emoji {
    Emoji::parse("\u{1f44d}").unwrap()
}

/// `who` joins `group` by an open link of Alice's.
async fn join_by_link(alice: &mut Client, alice_feed: &mut FeedConn, who: &mut Client, who_feed: &mut FeedConn, group: ConversationId, name: &str) {
    let link = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    let devices = view(alice, group).unwrap().devices;
    who.join_group_by_link(&link, name).await.unwrap();
    sync_until(alice, alice_feed, "member added", |c| view(c, group).unwrap().devices == devices + 1).await;
    alice.maintenance().await.unwrap();
    sync_until(who, who_feed, "member in the group", |c| view(c, group).is_some_and(|v| !v.removed)).await;
}

/// Reads the feed of every client in turn, with their maintenance, until
/// `done` holds.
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

/// Alice, Bob and Carol in one group, everyone having read "hello" from Alice.
async fn three(planes: &Planes) -> (ConversationId, [(Client, FeedConn); 3]) {
    let (mut alice, mut alice_feed) = member(config(planes), "alice").await;
    let (mut bob, mut bob_feed) = member(config(planes), "bob").await;
    let (mut carol, mut carol_feed) = member(config(planes), "carol").await;
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    join_by_link(&mut alice, &mut alice_feed, &mut bob, &mut bob_feed, group, "Bob").await;
    join_by_link(&mut alice, &mut alice_feed, &mut carol, &mut carol_feed, group, "Carol").await;
    alice.send(group, say("hello")).await.unwrap();
    {
        let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
        sync_all(&mut all, "everyone reads hello", |c| c.iter().all(|(cl, _)| find(cl, group, "hello").is_some())).await;
    }
    (group, [(alice, alice_feed), (bob, bob_feed), (carol, carol_feed)])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_reply_edit_react_and_delete_their_own_messages_in_a_group() {
    let planes = Planes::start(options()).await;
    let (group, [(mut alice, mut alice_feed), (mut bob, mut bob_feed), (mut carol, mut carol_feed)]) = three(&planes).await;
    let hello = find(&bob, group, "hello").unwrap().id;

    // Bob answers Alice: the reply names her message everywhere.
    let reply = OutgoingContent::Text { body: "hi Alice".into(), format: Default::default(), reply_to: Some(hello), mentions: Vec::new(), everyone: false };
    let reply_id = bob.send(group, reply).await.unwrap();
    // Carol reacts to it and Bob edits it.
    sync_until(&mut carol, &mut carol_feed, "carol reads the reply", |c| find(c, group, "hi Alice").is_some()).await;
    assert_eq!(find(&carol, group, "hi Alice").unwrap().reply_to(), Some(hello));
    let thread = carol.thread(group, hello).unwrap();
    assert_eq!(thread.iter().map(|m| m.text().unwrap()).collect::<Vec<_>>(), ["hello", "hi Alice"]);
    assert!(carol.toggle_reaction(group, reply_id, thumbs()).await.unwrap());
    bob.edit_message(group, reply_id, "hi Alice!").await.unwrap();
    // Alice deletes her own message for everyone.
    let alice_hello = find(&alice, group, "hello").unwrap().id;
    assert_eq!(alice_hello, hello);
    alice.send(group, OutgoingContent::Delete { targets: vec![hello] }).await.unwrap();

    let settled = |c: &Client| {
        by_id(c, group, reply_id).is_some_and(|m| m.text() == Some("hi Alice!") && m.reactions.len() == 1 && m.reply_to() == Some(hello))
            && by_id(c, group, hello).is_some_and(|m| m.content == StoredContent::Deleted)
    };
    let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
    sync_all(&mut all, "the reply, its edit, the reaction and the delete everywhere", |c| c.iter().all(|(cl, _)| settled(cl))).await;
    for (client, _) in &all {
        let drops = client.diagnostics().drops;
        assert_eq!((drops.rejected_not_author, drops.unknown_target), (0, 0));
    }
    // Carol takes her reaction back.
    assert!(!carol.toggle_reaction(group, reply_id, thumbs()).await.unwrap());
    let mut all = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)];
    sync_all(&mut all, "the reaction removed", |c| c.iter().all(|(cl, _)| by_id(cl, group, reply_id).is_some_and(|m| m.reactions.is_empty()))).await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_cannot_edit_or_delete_another_members_message_in_a_group() {
    let planes = Planes::start(options()).await;
    let (group, [(mut alice, mut alice_feed), (mut bob, bob_feed), (mut carol, mut carol_feed)]) = three(&planes).await;
    let hello = find(&bob, group, "hello").unwrap().id;

    // An honest client refuses before anything is sent.
    assert!(matches!(bob.edit_message(group, hello, "I never said that").await, Err(CoreError::NotEditable)));
    assert!(matches!(bob.delete_for_everyone(group, &[hello]).await, Err(CoreError::NotEditable)));

    // A modified client sends them anyway, valid MLS: every member refuses.
    bob.ignore_group_checks(group).unwrap();
    bob.send_group_raw(group, &AppContent::Edit(Edit { target: hello, body: "I never said that".into() })).await.unwrap();
    bob.send_group_raw(group, &AppContent::Delete(Delete { targets: vec![hello] })).await.unwrap();
    bob.send(group, say("after the forgeries")).await.unwrap();
    let mut all = [(&mut alice, &mut alice_feed), (&mut carol, &mut carol_feed)];
    sync_all(&mut all, "both read past the forgeries", |c| c.iter().all(|(cl, _)| find(cl, group, "after the forgeries").is_some())).await;
    for (client, _) in &all {
        let m = by_id(client, group, hello).unwrap();
        assert_eq!(m.text(), Some("hello"), "the message is untouched");
        assert!(m.edits.is_empty());
        assert_eq!(client.diagnostics().drops.rejected_not_author, 2);
    }
    drop(bob_feed);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_cannot_react_in_the_group() {
    let planes = Planes::start(options()).await;
    let (group, [(mut alice, mut alice_feed), (mut bob, mut bob_feed), (mut carol, mut carol_feed)]) = three(&planes).await;
    let hello = find(&carol, group, "hello").unwrap().id;
    let carol_member = me(&carol, group);

    // Alice removes Carol; Bob reads the commit, Carol has not yet: her
    // client still holds the old epoch and seals a reaction in it, as a
    // modified client keeping its keys would.
    alice.remove_group_member(group, carol_member).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "removal ordered", |c| view(c, group).unwrap().devices == 2).await;
    sync_until(&mut bob, &mut bob_feed, "bob reads the removal", |c| view(c, group).unwrap().devices == 2).await;
    carol.toggle_reaction(group, hello, thumbs()).await.unwrap();
    // MLS refuses it: an item of the old epoch ordered after the commit.
    sync_until(&mut bob, &mut bob_feed, "bob refuses carol's reaction", |c| c.diagnostics().drops.group_refused == 1).await;
    assert_eq!(bob.diagnostics().last_error.as_deref(), Some("group item refused: refused: OlderEpoch"));
    assert!(by_id(&bob, group, hello).unwrap().reactions.is_empty(), "a reaction after the removal is refused");

    // Once Carol reads her removal, her client refuses to react at all.
    sync_until(&mut carol, &mut carol_feed, "carol removed", |c| view(c, group).is_some_and(|v| v.removed)).await;
    assert!(carol.toggle_reaction(group, hello, thumbs()).await.is_err());
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_counts_its_unread_messages_until_read() {
    let planes = Planes::start(options()).await;
    let (group, [(mut alice, _alice_feed), (mut bob, mut bob_feed), _carol]) = three(&planes).await;
    // Never opened: "hello" counts from its arrival.
    assert_eq!(bob.unread_count(group).unwrap(), 1);
    alice.send(group, say("one")).await.unwrap();
    alice.send(group, say("two")).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob reads two", |c| find(c, group, "two").is_some()).await;
    assert_eq!(bob.unread_count(group).unwrap(), 3);
    assert!(bob.unread_counts().iter().any(|u| u.conversation == group && u.unread == 3), "{:?}", bob.unread_counts());
    // Our own messages never count.
    assert_eq!(alice.unread_count(group).unwrap(), 0);
    let two = find(&bob, group, "two").unwrap().id;
    bob.mark_read(group, two).unwrap();
    assert_eq!(bob.unread_count(group).unwrap(), 0);
    planes.cleanup().await;
}

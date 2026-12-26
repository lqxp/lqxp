//! Pinned messages with real clients through the real Poste. In a
//! one-to-one conversation both sides pin; in a group only a member whose
//! role may, and every honest member refuses the pin of a modified client
//! that may not. A pin naming a message the conversation does not have
//! changes nothing, pins made at the same time end the same on every
//! member, and pins survive a restart.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, pair_of, received, send, status_of, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::{Client, ClientConfig, ClientEvent, MessageStatus};
use qxp_core::model::{AppContent, ConversationId, GroupEvent, GroupKind, GroupRole, GroupView, MemberRef, MessageId, OutgoingContent, Pin};
use qxp_core::CoreError;

const MAX_PINS: usize = Client::MAX_PINS;

fn options() -> Options {
    Options { checkpoint_push_ms: 500, ..Options::default() }
}

fn config(planes: &Planes) -> ClientConfig {
    let mut config = planes.client_config();
    config.join_batch_ms = 500;
    config
}

fn conversation(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

/// Ids of the pinned messages, as the pinned bar lists them.
fn pins(client: &Client, conversation: ConversationId) -> Vec<MessageId> {
    client.pinned_messages(conversation).unwrap().into_iter().map(|m| m.id).collect()
}

/// Whether the bubble of `id` shows as pinned.
fn shown_pinned(client: &Client, conversation: ConversationId, id: MessageId) -> bool {
    let page = client.message_page(conversation, None, 200).unwrap();
    client.message_views(&page).into_iter().find(|m| m.id == id).unwrap().pinned
}

fn id_of(client: &Client, conversation: ConversationId, text: &str) -> MessageId {
    client.message_page(conversation, None, 200).unwrap().into_iter().find(|m| m.text() == Some(text)).unwrap_or_else(|| panic!("no {text:?}")).id
}

/// Each side writes `marker` and reads the other's, with its own ordered
/// by the feed: both have then applied everything deposited before.
async fn settle(a: &mut common::Peer, b: &mut common::Peer, marker: &str) {
    send(&mut a.client, &a.contact, marker).await;
    send(&mut b.client, &b.contact, marker).await;
    for p in [a, b] {
        let contact = p.contact.clone();
        sync_until(&mut p.client, &mut p.feed, marker, |c| received(c, &contact, marker) && status_of(c, &contact, marker) == Some(MessageStatus::Included)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_sides_pin_in_a_one_to_one_conversation() {
    let planes = Planes::start(options()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (ca, cb) = (conversation(&a.contact), conversation(&b.contact));
    send(&mut a.client, &a.contact, "the address").await;
    send(&mut a.client, &a.contact, "the door code").await;
    sync_until(&mut b.client, &mut b.feed, "b reads", |c| received(c, &b.contact, "the door code")).await;
    let address = id_of(&a.client, ca, "the address");
    let code = id_of(&a.client, ca, "the door code");
    assert!(pins(&a.client, ca).is_empty() && pins(&b.client, cb).is_empty());

    // Bob pins Alice's message: both show it, each told to draw it again.
    a.client.drain_events();
    b.client.pin_message(cb, address).await.unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "b's pin ordered", |c| pins(c, cb) == [address]).await;
    sync_until(&mut a.client, &mut a.feed, "a sees b's pin", |c| pins(c, ca) == [address]).await;
    assert!(shown_pinned(&a.client, ca, address) && shown_pinned(&b.client, cb, address));
    assert!(!shown_pinned(&a.client, ca, code));
    let changed = ClientEvent::MessageChanged { contact_id: a.contact.clone(), message_id: address.to_text() };
    assert!(a.client.drain_events().contains(&changed));

    // Alice pins another one: the newest pin comes first.
    a.client.pin_message(ca, code).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "a's pin ordered", |c| pins(c, ca) == [code, address]).await;
    sync_until(&mut b.client, &mut b.feed, "b sees a's pin", |c| pins(c, cb) == [code, address]).await;

    // Pins survive an export and reload of the state and the messages.
    let saved = b.client.export_state().unwrap();
    let store = b.client.export_message_store().unwrap();
    let mut b_again = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    b_again.import_message_store(&store).unwrap();
    assert_eq!(pins(&b_again, cb), [code, address]);
    assert!(shown_pinned(&b_again, cb, code));

    // Alice unpins what Bob pinned.
    a.client.unpin_message(ca, address).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "b sees the unpin", |c| pins(c, cb) == [code]).await;
    sync_until(&mut a.client, &mut a.feed, "a's unpin ordered", |c| pins(c, ca) == [code]).await;
    assert!(!shown_pinned(&b.client, cb, address));

    // A message nobody has, and a conversation we are not in: refused here.
    let unknown = MessageId::from_bytes([0x55; 16]);
    assert!(matches!(a.client.pin_message(ca, unknown).await, Err(CoreError::NotFound)));
    assert!(matches!(a.client.pin_message(ConversationId::from_bytes([9; 16]), code).await, Err(CoreError::NotFound)));
    assert!(matches!(a.client.pinned_messages(ConversationId::from_bytes([9; 16])), Err(CoreError::NotFound)));

    // A modified client pins an id the conversation does not have: nothing
    // changes and nothing fails.
    b.client.send_app_content(cb, &AppContent::Pin(Pin { target: unknown, pinned: true })).await.unwrap();
    let _ = b.client.maintenance().await;
    settle(&mut a, &mut b, "after the unknown pin").await;
    assert_eq!(pins(&a.client, ca), [code]);

    // Pin and unpin of one message at the same time: the feed orders
    // them and both sides end alike.
    a.client.unpin_message(ca, code).await.unwrap();
    b.client.pin_message(cb, code).await.unwrap();
    let _ = a.client.maintenance().await;
    let _ = b.client.maintenance().await;
    settle(&mut a, &mut b, "after the race").await;
    assert_eq!(pins(&a.client, ca), pins(&b.client, cb));
    assert_eq!(shown_pinned(&a.client, ca, code), shown_pinned(&b.client, cb, code));

    // The pin of a message deleted for everyone goes with it.
    b.client.pin_message(cb, code).await.unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "a sees the pin", |c| pins(c, ca) == [code]).await;
    sync_until(&mut b.client, &mut b.feed, "b's pin ordered", |c| pins(c, cb) == [code]).await;
    a.client.delete_for_everyone(ca, &[code]).await.unwrap();
    let _ = a.client.maintenance().await;
    assert!(pins(&a.client, ca).is_empty());
    sync_until(&mut b.client, &mut b.feed, "b sees the delete", |c| pins(c, cb).is_empty()).await;
    assert!(!shown_pinned(&b.client, cb, code));
    assert!(matches!(b.client.pin_message(cb, code).await, Err(CoreError::NotFound)));
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_shows_a_bounded_number_of_pins() {
    let planes = Planes::start(options()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (ca, cb) = (conversation(&a.contact), conversation(&b.contact));
    for i in 0..=MAX_PINS {
        send(&mut a.client, &a.contact, &format!("note {i}")).await;
    }
    let last = format!("note {MAX_PINS}");
    sync_until(&mut b.client, &mut b.feed, "b reads", |c| received(c, &b.contact, &last)).await;
    let ids: Vec<MessageId> = (0..=MAX_PINS).map(|i| id_of(&a.client, ca, &format!("note {i}"))).collect();
    for id in &ids[..MAX_PINS] {
        a.client.pin_message(ca, *id).await.unwrap();
        let _ = a.client.maintenance().await;
    }
    // One too many, counted before the feed ordered the others.
    assert!(matches!(a.client.pin_message(ca, ids[MAX_PINS]).await, Err(CoreError::TooLarge)));
    sync_until(&mut a.client, &mut a.feed, "a's pins ordered", |c| pins(c, ca).len() == MAX_PINS).await;
    sync_until(&mut b.client, &mut b.feed, "b sees them", |c| pins(c, cb).len() == MAX_PINS).await;
    assert!(matches!(b.client.pin_message(cb, ids[MAX_PINS]).await, Err(CoreError::TooLarge)));
    // Pinning one already pinned moves it first and is not one more.
    a.client.pin_message(ca, ids[0]).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "moved first", |c| pins(c, ca).first() == Some(&ids[0])).await;

    // A modified client pins one more: the newest pins show, never more.
    b.client.send_app_content(cb, &AppContent::Pin(Pin { target: ids[MAX_PINS], pinned: true })).await.unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "a reads the extra pin", |c| pins(c, ca).first() == Some(&ids[MAX_PINS])).await;
    let shown = pins(&a.client, ca);
    assert_eq!(shown.len(), MAX_PINS);
    assert!(!shown.contains(&ids[1]), "the oldest pin gave way");
    planes.cleanup().await;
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

async fn join_by_link(alice: &mut Client, alice_feed: &mut FeedConn, joiner: &mut Client, joiner_feed: &mut FeedConn, group: ConversationId, name: &str) {
    let link = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    let devices = view(alice, group).unwrap().devices;
    joiner.join_group_by_link(&link, name).await.unwrap();
    sync_until(alice, alice_feed, "joiner added", |c| view(c, group).unwrap().devices == devices + 1).await;
    alice.maintenance().await.unwrap();
    sync_until(joiner, joiner_feed, "joiner in the group", |c| view(c, group).is_some_and(|v| !v.removed)).await;
}

/// `writer` writes `marker`; the others have read everything deposited
/// before once they read it.
async fn read_past(writer: &mut Client, readers: &mut [(&mut Client, &mut FeedConn)], group: ConversationId, marker: &str) {
    writer.send(group, say(marker)).await.unwrap();
    let _ = writer.maintenance().await;
    for (client, feed) in readers.iter_mut() {
        sync_until(client, feed, marker, |c| has(c, group, marker)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_role_that_may_pins_in_a_group() {
    let planes = Planes::start(options()).await;
    let (alice, bob) = pair_of(config(&planes), NativePlatform::boxed(), config(&planes), NativePlatform::boxed()).await;
    let (mut alice, mut alice_feed, alice_contact) = (alice.client, alice.feed, alice.contact);
    let (mut bob, mut bob_feed, bob_contact) = (bob.client, bob.feed, bob.contact);
    let (mut mallory, mut mallory_feed) = member(config(&planes), "mallory").await;
    let (mut carol, _carol_feed) = member(config(&planes), "carol").await;

    // Alice owns the group; Bob and Mallory are plain members, Carol is
    // not in it.
    let group = alice.create_group("Rope", GroupKind::Classic).unwrap();
    join_by_link(&mut alice, &mut alice_feed, &mut bob, &mut bob_feed, group, "Bob").await;
    join_by_link(&mut alice, &mut alice_feed, &mut mallory, &mut mallory_feed, group, "Mallory").await;
    sync_until(&mut bob, &mut bob_feed, "bob sees mallory", |c| view(c, group).unwrap().devices == 3).await;
    alice.send(group, say("the rules")).await.unwrap();
    alice.send(group, say("the meeting point")).await.unwrap();
    let _ = alice.maintenance().await;
    sync_until(&mut bob, &mut bob_feed, "bob reads", |c| has(c, group, "the meeting point")).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory reads", |c| has(c, group, "the meeting point")).await;
    let rules = id_of(&alice, group, "the rules");
    let point = id_of(&alice, group, "the meeting point");
    assert!(alice.can_pin_messages(group) && !bob.can_pin_messages(group));

    // Bob's client refuses; nobody outside the group pins.
    assert!(matches!(bob.pin_message(group, rules).await, Err(CoreError::Conflict(_))));
    assert!(matches!(carol.pin_message(group, rules).await, Err(CoreError::NotFound)));
    assert!(!carol.can_pin_messages(group));

    // Mallory's modified client pins anyway: Alice and Bob refuse it and
    // count it.
    mallory.ignore_group_checks(group).unwrap();
    let refused = (alice.diagnostics().drops.group_policy_rejected, bob.diagnostics().drops.group_policy_rejected);
    mallory.pin_message(group, rules).await.unwrap();
    mallory.send_app_content(group, &AppContent::GroupEvent(GroupEvent::Pin { target: point })).await.unwrap();
    let _ = mallory.maintenance().await;
    sync_until(&mut alice, &mut alice_feed, "alice refuses both", |c| c.diagnostics().drops.group_policy_rejected == refused.0 + 2).await;
    sync_until(&mut bob, &mut bob_feed, "bob refuses both", |c| c.diagnostics().drops.group_policy_rejected == refused.1 + 2).await;
    assert!(pins(&alice, group).is_empty() && pins(&bob, group).is_empty());
    assert!(!shown_pinned(&bob, group, rules));

    // Alice, the owner, pins: every member shows it.
    bob.drain_events();
    alice.pin_message(group, rules).await.unwrap();
    assert_eq!(pins(&alice, group), [rules], "shown at once");
    sync_until(&mut bob, &mut bob_feed, "bob sees the pin", |c| pins(c, group) == [rules]).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory sees the pin", |c| pins(c, group) == [rules]).await;
    assert!(shown_pinned(&bob, group, rules));
    assert!(bob.drain_events().contains(&ClientEvent::MessageChanged { contact_id: group.to_text(), message_id: rules.to_text() }));

    // Mallory unpins it, and pins another message with the one-to-one
    // pin, which no role is asked for: neither changes anything for the
    // honest members.
    mallory.unpin_message(group, rules).await.unwrap();
    mallory.send_app_content(group, &AppContent::Pin(Pin { target: point, pinned: true })).await.unwrap();
    let _ = mallory.maintenance().await;
    {
        let mut readers = [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed)];
        read_past(&mut mallory, &mut readers, group, "after mallory's unpin").await;
    }
    assert_eq!(pins(&alice, group), [rules]);
    assert_eq!(pins(&bob, group), [rules]);

    // Alice's own client pins neither an unknown id nor a message of
    // another conversation; a modified one that sends them changes
    // nothing, in the group or in the conversation the message is in.
    send(&mut alice, &alice_contact, "between us").await;
    sync_until(&mut bob, &mut bob_feed, "bob reads the direct message", |c| received(c, &bob_contact, "between us")).await;
    let direct = id_of(&alice, conversation(&alice_contact), "between us");
    let unknown = MessageId::from_bytes([0x55; 16]);
    assert!(matches!(alice.pin_message(group, unknown).await, Err(CoreError::NotFound)));
    assert!(matches!(alice.pin_message(group, direct).await, Err(CoreError::NotFound)));
    for target in [unknown, direct] {
        alice.send_app_content(group, &AppContent::GroupEvent(GroupEvent::Pin { target })).await.unwrap();
    }
    alice.send_app_content(conversation(&alice_contact), &AppContent::Pin(Pin { target: rules, pinned: true })).await.unwrap();
    let _ = alice.maintenance().await;
    send(&mut alice, &alice_contact, "direct marker").await;
    {
        let mut readers = [(&mut bob, &mut bob_feed)];
        read_past(&mut alice, &mut readers, group, "after the stray pins").await;
    }
    sync_until(&mut bob, &mut bob_feed, "bob reads the direct marker", |c| received(c, &bob_contact, "direct marker")).await;
    assert_eq!(pins(&bob, group), [rules]);
    assert!(pins(&bob, conversation(&bob_contact)).is_empty());

    // Bob becomes an admin and may pin. He and Alice then change one
    // pin at the same time, each before reading the other: the later one
    // in the feed holds on every member, whoever applied it first.
    alice.set_group_role(group, me(&bob, group), Some(GroupRole::Admin)).await.unwrap();
    let admin = |c: &Client| c.group_members(group).unwrap().iter().any(|m| m.role == Some(GroupRole::Admin));
    sync_until(&mut alice, &mut alice_feed, "role ordered", admin).await;
    sync_until(&mut bob, &mut bob_feed, "bob is admin", admin).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory sees the role", admin).await;
    assert!(bob.can_pin_messages(group));
    alice.unpin_message(group, rules).await.unwrap();
    bob.pin_message(group, rules).await.unwrap();
    {
        let mut readers = [(&mut bob, &mut bob_feed), (&mut mallory, &mut mallory_feed)];
        read_past(&mut alice, &mut readers, group, "after the first race").await;
    }
    sync_until(&mut alice, &mut alice_feed, "alice reads bob's pin", |c| pins(c, group) == [rules]).await;
    assert_eq!(pins(&bob, group), [rules]);
    assert_eq!(pins(&mallory, group), [rules]);
    alice.pin_message(group, rules).await.unwrap();
    bob.unpin_message(group, rules).await.unwrap();
    {
        let mut readers = [(&mut bob, &mut bob_feed), (&mut mallory, &mut mallory_feed)];
        read_past(&mut alice, &mut readers, group, "after the second race").await;
    }
    sync_until(&mut alice, &mut alice_feed, "alice reads bob's unpin", |c| pins(c, group).is_empty()).await;
    assert!(pins(&bob, group).is_empty(), "bob keeps his later unpin over alice's earlier pin");
    assert!(pins(&mallory, group).is_empty());

    // A message a moderator deleted is no longer pinned.
    alice.pin_message(group, point).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob sees the pin", |c| pins(c, group) == [point]).await;
    alice.moderator_delete(group, vec![point]).await.unwrap();
    assert!(pins(&alice, group).is_empty());
    sync_until(&mut bob, &mut bob_feed, "bob sees the delete", |c| pins(c, group).is_empty()).await;

    // Removed from the group, Mallory pins nothing.
    alice.remove_group_member(group, me(&mallory, group)).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "removal ordered", |c| view(c, group).unwrap().devices == 2).await;
    sync_until(&mut mallory, &mut mallory_feed, "mallory removed", |c| view(c, group).is_some_and(|v| v.removed)).await;
    assert!(mallory.pin_message(group, rules).await.is_err());
    planes.cleanup().await;
}

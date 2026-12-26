//! Star / saved messages with real clients through the real Poste.
//! A star is local: the other side of a one-to-one conversation and the
//! other members of a group never learn it, no group role is needed, the
//! "Saved" list spans conversations and stars survive a restart of the
//! client (the state and the message pages the vault seals).
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, pair_of, received, send, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::{Client, ClientConfig, ClientEvent};
use qxp_core::model::{
    ConversationId, GroupKind, GroupView, MessageId, OutgoingContent, StoredContent,
};
use qxp_core::CoreError;

fn options() -> Options {
    Options {
        checkpoint_push_ms: 500,
        ..Options::default()
    }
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
    OutgoingContent::Text {
        body: body.into(),
        format: Default::default(),
        reply_to: None,
        mentions: Vec::new(),
        everyone: false,
    }
}

/// Ids of the "Saved" list, as the view lists them.
fn saved(client: &Client) -> Vec<MessageId> {
    client.saved_messages().into_iter().map(|m| m.id).collect()
}

async fn poste_rows(planes: &Planes) -> (i64, i64) {
    let mut db = planes.poste_db().await;
    let deposits = sqlx::query_scalar("SELECT count(*) FROM deposits")
        .fetch_one(&mut db)
        .await
        .unwrap();
    let feed_items = sqlx::query_scalar("SELECT count(*) FROM feed_items")
        .fetch_one(&mut db)
        .await
        .unwrap();
    (deposits, feed_items)
}

/// Whether the bubble of `id` shows as starred.
fn shown_saved(client: &Client, conversation: ConversationId, id: MessageId) -> bool {
    let page = client.message_page(conversation, None, 200).unwrap();
    client
        .message_views(&page)
        .into_iter()
        .find(|m| m.id == id)
        .unwrap()
        .saved
}

fn id_of(client: &Client, conversation: ConversationId, text: &str) -> MessageId {
    client
        .message_page(conversation, None, 200)
        .unwrap()
        .into_iter()
        .find(|m| m.text() == Some(text))
        .unwrap_or_else(|| panic!("no {text:?}"))
        .id
}

/// Each side writes `marker` and reads the other's: both have then applied
/// everything deposited before, so a star sent by mistake would show.
async fn settle(a: &mut common::Peer, b: &mut common::Peer, marker: &str) {
    send(&mut a.client, &a.contact, marker).await;
    send(&mut b.client, &b.contact, marker).await;
    for p in [a, b] {
        let contact = p.contact.clone();
        sync_until(&mut p.client, &mut p.feed, marker, |c| {
            received(c, &contact, marker)
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_star_is_local_and_survives_a_restart() {
    let planes = Planes::start(options()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (ca, cb) = (conversation(&a.contact), conversation(&b.contact));
    send(&mut a.client, &a.contact, "the address").await;
    send(&mut a.client, &a.contact, "the door code").await;
    sync_until(&mut b.client, &mut b.feed, "b reads", |c| {
        received(c, &b.contact, "the door code")
    })
    .await;
    let address = id_of(&a.client, ca, "the address");
    let code = id_of(&a.client, ca, "the door code");
    assert!(saved(&a.client).is_empty() && saved(&b.client).is_empty());

    // Bob stars Alice's two messages: only Bob's client shows them. Neither
    // the server nor the client's outgoing queue gains an entry.
    let server_before = poste_rows(&planes).await;
    let pending_before = b.client.pending_deposits();
    b.client.drain_events();
    b.client.set_saved(cb, address, true).unwrap();
    b.client.set_saved(cb, code, true).unwrap();
    assert_eq!(
        b.client.pending_deposits(),
        pending_before,
        "a star adds no outgoing deposit"
    );
    assert_eq!(
        poste_rows(&planes).await,
        server_before,
        "a star adds no Poste row"
    );
    let changed = ClientEvent::MessageChanged {
        contact_id: b.contact.clone(),
        message_id: address.to_text(),
    };
    assert!(b.client.drain_events().contains(&changed));
    assert_eq!(saved(&b.client).len(), 2);
    assert!(saved(&b.client).contains(&address) && saved(&b.client).contains(&code));
    assert!(shown_saved(&b.client, cb, address) && shown_saved(&b.client, cb, code));
    assert!(!shown_saved(&a.client, ca, address));

    // The newest first: the list is ordered by the message times.
    let times: Vec<u64> = b
        .client
        .saved_messages()
        .iter()
        .map(|m| m.sent_at_ms)
        .collect();
    assert!(times.windows(2).all(|w| w[0] >= w[1]), "{times:?}");

    // Bob stars his own message too; still nothing for Alice.
    send(&mut b.client, &b.contact, "my own note").await;
    sync_until(&mut a.client, &mut a.feed, "a reads bob", |c| {
        received(c, &a.contact, "my own note")
    })
    .await;
    let own = id_of(&b.client, cb, "my own note");
    b.client.set_saved(cb, own, true).unwrap();
    settle(&mut a, &mut b, "after the stars").await;
    assert!(saved(&a.client).is_empty(), "a star is never sent");
    assert!(!shown_saved(&a.client, ca, address) && !shown_saved(&a.client, ca, own));
    assert_eq!(saved(&b.client).len(), 3);

    // Stars survive an export and reload of the state and the messages.
    let state = b.client.export_state().unwrap();
    let store = b.client.export_message_store().unwrap();
    let mut b_again = Client::new(
        planes.client_config(),
        NativePlatform::boxed(),
        Some(&state),
    )
    .unwrap();
    b_again.import_message_store(&store).unwrap();
    assert_eq!(saved(&b_again), saved(&b.client));
    assert!(shown_saved(&b_again, cb, address));
    b_again.set_saved(cb, code, false).unwrap();
    assert_eq!(saved(&b_again).len(), 2);

    // A message nobody has, and a conversation we are not in: refused.
    let unknown = MessageId::from_bytes([0x55; 16]);
    assert_eq!(
        b.client.set_saved(cb, unknown, true),
        Err(CoreError::NotFound)
    );
    assert_eq!(
        b.client
            .set_saved(ConversationId::from_bytes([9; 16]), address, true),
        Err(CoreError::NotFound)
    );

    // Alice deletes one for everyone: it leaves Bob's list and cannot be
    // starred again.
    a.client.delete_for_everyone(ca, &[address]).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "b sees the deletion", |c| {
        c.message_page(cb, None, 200).is_ok_and(|page| {
            page.iter()
                .any(|m| m.id == address && m.content == StoredContent::Deleted)
        })
    })
    .await;
    assert!(!saved(&b.client).contains(&address));
    assert!(!shown_saved(&b.client, cb, address));
    assert_eq!(
        b.client.set_saved(cb, address, true),
        Err(CoreError::NotFound)
    );

    b.client.set_saved(cb, own, false).unwrap();
    assert_eq!(saved(&b.client), [code]);
    planes.cleanup().await;
}

async fn member(config: ClientConfig, login: &str) -> (Client, FeedConn) {
    let mut c = Client::new(config, NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login)
        .await
        .unwrap();
    let feed = c.connect_feed().await.unwrap();
    (c, feed)
}

fn view(client: &Client, group: ConversationId) -> Option<GroupView> {
    client
        .groups()
        .into_iter()
        .find(|g| g.conversation == group)
}

fn has(client: &Client, group: ConversationId, text: &str) -> bool {
    client
        .message_page(group, None, 200)
        .is_ok_and(|page| page.iter().any(|m| !m.from_me() && m.text() == Some(text)))
}

async fn join_by_link(
    alice: &mut Client,
    alice_feed: &mut FeedConn,
    joiner: &mut Client,
    joiner_feed: &mut FeedConn,
    group: ConversationId,
    name: &str,
) {
    let link = alice.create_group_invite(group, 0, false, 1).await.unwrap();
    let devices = view(alice, group).unwrap().devices;
    joiner.join_group_by_link(&link, name).await.unwrap();
    sync_until(alice, alice_feed, "joiner added", |c| {
        view(c, group).unwrap().devices == devices + 1
    })
    .await;
    alice.maintenance().await.unwrap();
    sync_until(joiner, joiner_feed, "joiner in the group", |c| {
        view(c, group).is_some_and(|v| !v.removed)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_group_member_stars_without_any_role() {
    let planes = Planes::start(options()).await;
    let (alice, bob) = pair_of(
        config(&planes),
        NativePlatform::boxed(),
        config(&planes),
        NativePlatform::boxed(),
    )
    .await;
    let (mut alice, mut alice_feed) = (alice.client, alice.feed);
    let (mut bob, mut bob_feed) = (bob.client, bob.feed);
    let (mut carol, _carol_feed) = member(config(&planes), "carol").await;

    // Alice owns the group; Bob is a plain member, Carol is not in it.
    let group = alice.create_group("Rope", GroupKind::Classic).unwrap();
    join_by_link(
        &mut alice,
        &mut alice_feed,
        &mut bob,
        &mut bob_feed,
        group,
        "Bob",
    )
    .await;
    alice.send(group, say("the rules")).await.unwrap();
    alice.send(group, say("the meeting point")).await.unwrap();
    let _ = alice.maintenance().await;
    sync_until(&mut bob, &mut bob_feed, "bob reads", |c| {
        has(c, group, "the meeting point")
    })
    .await;
    let rules = id_of(&alice, group, "the rules");
    let point = id_of(&alice, group, "the meeting point");

    // Bob may not pin (no role), but starring is his own business.
    assert!(!bob.can_pin_messages(group));
    bob.set_saved(group, rules, true).unwrap();
    bob.set_saved(group, point, true).unwrap();
    assert_eq!(saved(&bob).len(), 2);
    assert!(shown_saved(&bob, group, rules));
    assert_eq!(alice.set_saved(group, rules, true), Ok(()));
    assert!(shown_saved(&alice, group, rules));

    // Somebody outside the group has nothing to star.
    assert_eq!(
        carol.set_saved(group, rules, true),
        Err(CoreError::NotFound)
    );

    // Everything the group deposited is read: no star travelled.
    alice.send(group, say("after the stars")).await.unwrap();
    let _ = alice.maintenance().await;
    sync_until(&mut bob, &mut bob_feed, "bob reads on", |c| {
        has(c, group, "after the stars")
    })
    .await;
    assert_eq!(saved(&alice), [rules]);
    assert!(
        !shown_saved(&alice, group, point),
        "bob's stars are not alice's"
    );

    // Unstarring in the group leaves the other's stars alone.
    bob.set_saved(group, rules, false).unwrap();
    assert_eq!(saved(&bob), [point]);
    assert_eq!(saved(&alice), [rules]);
    planes.cleanup().await;
}

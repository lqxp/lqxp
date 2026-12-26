//! End-to-end: two native clients (the shared `qxp-core` client) against
//! the three planes on loopback, with real PostgreSQL databases.
//!
//! Run: `QXP_TEST_POSTGRES_URL=postgres://… cargo test -p qxp-planes --test e2e`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{epoch, received, status_of, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::{Client, ClientEvent, MessageStatus};
use sqlx::Row;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_clients_invite_chat_update_and_restore() {
    let planes = Planes::start(Options::default()).await;

    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "correct horse battery staple", "Alice").await.unwrap();
    bob.register("bob", "another long passphrase", "Bob").await.unwrap();
    // A second registration of the same login is refused.
    let mut eve = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    assert!(eve.register("ALICE", "whatever password", "Eve").await.is_err());

    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();

    // Invitation: Alice creates, Bob accepts, Alice joins on the reply.
    let link = alice.create_invite().await.unwrap();
    assert!(link.starts_with("https://qxp.test/#invite="));
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    assert_eq!(alice.contacts()[0].display_name, "Bob");
    // Bob learns Alice's name from her profile message.
    sync_until(&mut bob, &mut bob_feed, "bob gets profile", |c| {
        c.contacts().iter().any(|x| x.display_name == "Alice" && x.state == qxp_core::client::state::ContactState::Active)
    })
    .await;
    // Same safety number on both sides.
    assert_eq!(
        alice.safety_number(&alice_contact).unwrap(),
        bob.safety_number(&bob_contact).unwrap()
    );

    // Messages both ways; statuses reach Included only through the feed.
    alice.send_text(&alice_contact, "bonjour Bob").await.unwrap();
    assert_eq!(status_of(&alice, &alice_contact, "bonjour Bob"), Some(MessageStatus::Acked));
    sync_until(&mut bob, &mut bob_feed, "bob receives", |c| received(c, &bob_contact, "bonjour Bob")).await;
    bob.send_text(&bob_contact, "salut Alice").await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice receives + included", |c| {
        received(c, &alice_contact, "salut Alice")
            && status_of(c, &alice_contact, "bonjour Bob") == Some(MessageStatus::Included)
    })
    .await;

    // Self update (commit as an object, ordered by the feed).
    let e0 = epoch(&alice);
    assert_eq!(e0, epoch(&bob));
    alice.self_update(&alice_contact).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice commit merged", |c| c.pending_deposits() == 0).await;
    assert_eq!(epoch(&alice), e0 + 1);
    alice.send_text(&alice_contact, "after update").await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob after update", |c| received(c, &bob_contact, "after update")).await;
    assert_eq!(epoch(&bob), e0 + 1);

    // Concurrent commits: both update, the feed decides.
    alice.self_update(&alice_contact).await.unwrap();
    bob.self_update(&bob_contact).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice settles", |c| c.pending_deposits() == 0).await;
    sync_until(&mut bob, &mut bob_feed, "bob settles", |c| c.pending_deposits() == 0).await;
    // Exactly one of the two commits won, on both sides.
    sync_until(&mut alice, &mut alice_feed, "alice sees the winner", |c| epoch(c) == e0 + 2).await;
    assert_eq!(epoch(&bob), e0 + 2);
    assert!(alice.state().groups[0].pending_commit_label.is_none());
    assert!(bob.state().groups[0].pending_commit_label.is_none());
    bob.send_text(&bob_contact, "after race").await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice after race", |c| received(c, &alice_contact, "after race")).await;
    alice.send_text(&alice_contact, "still fine").await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob after race", |c| received(c, &bob_contact, "still fine")).await;

    // Restore Bob from exported state; reconnect the feed and keep chatting.
    let saved = bob.export_state().unwrap();
    let pages = bob.export_message_pages().unwrap();
    let history = bob.messages(&bob_contact);
    bob_feed.close().await;
    bob.close_connections().await;
    drop(bob);
    alice.send_text(&alice_contact, "while you were away").await.unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    for page in &pages {
        bob.import_message_store(page.bytes.as_ref().unwrap()).unwrap();
    }
    assert_eq!(bob.messages(&bob_contact), history, "history restored from its pages");
    let mut bob_feed = bob.connect_feed().await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "restored bob catches up", |c| {
        received(c, &bob_contact, "while you were away")
    })
    .await;
    bob.send_text(&bob_contact, "back").await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice gets back", |c| received(c, &alice_contact, "back")).await;

    // No alarm was raised on either side.
    for events in [alice.drain_events(), bob.drain_events()] {
        assert!(
            !events.iter().any(|e| matches!(e, ClientEvent::Alarm { .. })),
            "unexpected alarm: {events:?}"
        );
    }

    // What the Poste stored: fixed-size items, no login, no account.
    let mut poste = planes.poste_db().await;
    let rows = sqlx::query("SELECT length(envelope) AS l FROM feed_items").fetch_all(&mut poste).await.unwrap();
    assert!(rows.len() >= 10);
    assert!(rows.iter().all(|r| r.get::<i32, _>("l") == 4096));
    let columns: Vec<String> = sqlx::query("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema()")
        .fetch_all(&mut poste)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<String, _>("column_name"))
        .collect();
    assert!(columns.len() > 10, "the Poste schema was read: {columns:?}");
    for forbidden in ["login", "account_id", "session", "ip", "user_id", "group_id"] {
        assert!(!columns.iter().any(|c| c == forbidden), "poste column {forbidden}");
    }
    let spent: i64 = sqlx::query("SELECT count(*) AS n FROM spent_tokens").fetch_one(&mut poste).await.unwrap().get("n");
    assert!(spent > 10);
    // The Guichet never sees labels or envelopes.
    let mut guichet = planes.guichet_db().await;
    let gcols: Vec<String> = sqlx::query("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema()")
        .fetch_all(&mut guichet)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<String, _>("column_name"))
        .collect();
    assert!(gcols.len() > 10, "the Guichet schema was read: {gcols:?}");
    for forbidden in ["label", "envelope", "seq", "nonce"] {
        assert!(!gcols.iter().any(|c| c == forbidden), "guichet column {forbidden}");
    }
    drop(poste);
    drop(guichet);
    planes.cleanup().await;
}

//! Contacts on the real planes (CON): blocking is invisible to the
//! blocked person, survives restarts of the state and refuses invitations
//! carrying the blocked key; safety numbers verified by QR code; removal;
//! one contact key per conversation.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, received, send, status_of, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::contacts::QrCheck;
use qxp_core::client::{Client, MessageStatus};
use qxp_core::CoreError;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_drops_messages_silently_and_refuses_invitations() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    send(&mut a.client, &a.contact, "before the block").await;
    sync_until(&mut b.client, &mut b.feed, "first message", |c| received(c, &b.contact, "before the block")).await;

    let _ = b.client.drain_events();
    // B blocks A. A's next message is included in the feed like any
    // other (A sees no difference), and B never shows it.
    b.client.block(&b.contact).unwrap();
    assert!(b.client.is_blocked(&b.contact));
    b.client.block(&b.contact).unwrap();
    assert_eq!(b.client.state().ext.blocked.len(), 1, "idempotent");
    assert_eq!(b.client.send_text(&b.contact, "to a blocked contact").await.unwrap_err(), CoreError::Blocked);
    send(&mut a.client, &a.contact, "while blocked").await;
    sync_until(&mut a.client, &mut a.feed, "A's message included", |c| {
        status_of(c, &a.contact, "while blocked") == Some(MessageStatus::Included)
    })
    .await;
    // B follows the feed past A's message, its proof included (an item
    // still waiting for it would be handled again after the reload): still
    // nothing shown, no event.
    let target = a.client.feed_state().tree_size();
    sync_until(&mut b.client, &mut b.feed, "B past the blocked message", |c| {
        c.feed_state().tree_size() >= target && c.diagnostics().unverified_items == 0
    })
    .await;
    assert!(!received(&b.client, &b.contact, "while blocked"));
    assert!(!b.client.drain_events().iter().any(|e| matches!(e, qxp_core::client::ClientEvent::Message { .. })));

    // The block survives an export and reload of the state.
    let saved = b.client.export_state().unwrap();
    let store = b.client.export_message_store().unwrap();
    let mut b_again = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    b_again.import_message_store(&store).unwrap();
    assert!(b_again.is_blocked(&b.contact));
    assert_eq!(b_again.messages(&b.contact), b.client.messages(&b.contact));

    // Unblocked: later messages show again (the conversation kept up).
    b_again.unblock(&b.contact).unwrap();
    assert!(!b_again.is_blocked(&b.contact));
    b.feed.close().await;
    let mut feed = b_again.connect_feed().await.unwrap();
    send(&mut a.client, &a.contact, "after the unblock").await;
    sync_until(&mut b_again, &mut feed, "after unblock", |c| received(c, &b.contact, "after the unblock")).await;
    assert!(!received(&b_again, &b.contact, "while blocked"));

    // A block applies to the key of the conversation: accepting
    // again an invitation that carries a blocked key is refused, even
    // after the removal of the conversation.
    let link = a.client.create_invite().await.unwrap();
    let second = b_again.accept_invite(&link).await.unwrap();
    b_again.block(&second).unwrap();
    b_again.remove_contact(&second).unwrap();
    b_again.block(&b.contact).unwrap();
    assert!(!b_again.messages(&b.contact).is_empty());
    b_again.export_message_pages().unwrap();
    b_again.remove_contact(&b.contact).unwrap();
    assert!(b_again.contacts().is_empty());
    assert!(b_again.messages(&b.contact).is_empty());
    // The vault is told to delete the conversation's pages.
    let deleted = b_again.export_message_pages().unwrap();
    assert!(!deleted.is_empty() && deleted.iter().all(|p| p.bytes.is_none() && p.conversation.to_text() == b.contact));
    assert_eq!(b_again.accept_invite(&link).await.unwrap_err(), CoreError::Blocked);
    // A new invitation carries a new contact key: nothing links it to the
    // blocked conversations (the price of unlinkable contact keys).
    let fresh = a.client.create_invite().await.unwrap();
    assert!(b_again.accept_invite(&fresh).await.is_ok());
    feed.close().await;
    a.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safety_numbers_are_verified_by_qr_code() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let a_code = a.client.safety_qr(&a.contact).unwrap();
    let b_code = b.client.safety_qr(&b.contact).unwrap();
    assert!(a_code.starts_with("QXSN:"));
    assert_ne!(a_code, b_code);
    // Showing one's own code to oneself is not a match.
    assert_eq!(a.client.verify_qr(&a.contact, &a_code).unwrap(), QrCheck::Mismatch);
    assert!(!a.client.contacts()[0].verified);
    // B scans A's code and A scans B's: both verified.
    assert_eq!(b.client.verify_qr(&b.contact, &a_code).unwrap(), QrCheck::Match);
    assert_eq!(a.client.verify_qr(&a.contact, &b_code).unwrap(), QrCheck::Match);
    assert!(a.client.contacts()[0].verified && b.client.contacts()[0].verified);
    // A substituted key (one byte changed): mismatch, no longer verified.
    let decoded = qxp_core::qr::decode(&a_code).unwrap();
    let qxp_core::qr::QrPayload::SafetyNumber { shower, mut scanner, .. } = decoded else {
        panic!("not a safety code");
    };
    scanner[0] ^= 1;
    let forged = qxp_core::qr::encode_safety(&shower, &scanner);
    assert_eq!(b.client.verify_qr(&b.contact, &forged).unwrap(), QrCheck::Mismatch);
    assert!(!b.client.contacts()[0].verified);
    // An invitation code is not a safety code: no check took place.
    let link = b.client.create_invite().await.unwrap();
    assert_eq!(a.client.verify_qr(&a.contact, &link).unwrap_err(), CoreError::Invalid);
    assert!(a.client.contacts()[0].verified);
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A talks with B and with C. B and C
/// receive different contact keys from A, none of them is A's identity
/// key, the two safety numbers differ, and the household binding of each
/// contact key verifies. Everything survives a reload of A's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_conversation_has_its_own_contact_keys() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("carol", "carol long password", "Carol").await.unwrap();
    let mut c_feed = c.connect_feed().await.unwrap();
    // This time A accepts C's invitation (the other direction of the flow).
    let link = c.create_invite().await.unwrap();
    let a_with_c = a.client.accept_invite(&link).await.unwrap();
    sync_until(&mut c, &mut c_feed, "carol joins", |cl| !cl.contacts().is_empty()).await;
    let c_contact = c.contacts()[0].id.clone();

    let a_ik = a.client.identity_public().unwrap();
    let a_seen_by_b = b.client.state().contacts[0].peer_ik;
    let a_seen_by_c = c.state().contacts[0].peer_ik;
    assert_ne!(a_seen_by_b, a_seen_by_c, "B and C cannot link their conversations with A");
    assert_ne!(a_seen_by_b, a_ik, "the identity key never reaches a contact");
    assert_ne!(a_seen_by_c, a_ik, "the identity key never reaches a contact");
    // A's own keys in the two conversations are what B and C hold.
    let a_contacts = a.client.state().contacts.clone();
    assert_eq!(a_contacts.len(), 2);
    let sn_b = a.client.safety_number(&a.contact).unwrap();
    let sn_c = a.client.safety_number(&a_with_c).unwrap();
    assert_ne!(sn_b, sn_c);
    assert_eq!(sn_b, b.client.safety_number(&b.contact).unwrap());
    assert_eq!(sn_c, c.safety_number(&c_contact).unwrap());
    assert_eq!(a.client.check_personas().unwrap(), 2, "one bound contact key per conversation");

    // Messages flow both ways in both conversations, signed by the
    // conversation's contact key.
    send(&mut a.client, &a_with_c, "hello carol").await;
    sync_until(&mut c, &mut c_feed, "carol receives", |cl| received(cl, &c_contact, "hello carol")).await;
    send(&mut c, &c_contact, "hello a").await;
    sync_until(&mut a.client, &mut a.feed, "a receives", |cl| received(cl, &a_with_c, "hello a")).await;

    // Reload: same keys, same safety numbers, sending still works.
    let saved = a.client.export_state().unwrap();
    a.feed.close().await;
    let mut a2 = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    assert_eq!(a2.safety_number(&a.contact).unwrap(), sn_b);
    assert_eq!(a2.check_personas().unwrap(), 2);
    let a2_feed = a2.connect_feed().await.unwrap();
    send(&mut a2, &a.contact, "after reload").await;
    sync_until(&mut b.client, &mut b.feed, "bob receives after reload", |cl| received(cl, &b.contact, "after reload")).await;

    // An open invitation has its own persona; removing a conversation
    // forgets its contact key.
    let _ = a2.create_invite().await.unwrap();
    assert_eq!(a2.check_personas().unwrap(), 3);
    a2.remove_contact(&a_with_c).unwrap();
    assert_eq!(a2.check_personas().unwrap(), 2);

    a2_feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

/// A short invite code works like a link, once, for 10
/// minutes; the Poste stores neither the code nor the link secret (only
/// an Argon2id-derived object id, the hash of its read capability and the
/// encrypted secret), and erases the object at the read or the expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_invite_codes_are_single_use_and_expire_in_ten_minutes() {
    use sqlx::Row;
    let planes = Planes::start(Options::default()).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();

    let before = qxp_planes::now_ms();
    let (code, expires) = alice.create_invite_code().await.unwrap();
    assert_eq!(code.len(), 9);
    assert!(expires >= before + 10 * 60_000 && expires <= qxp_planes::now_ms() + 11 * 60_000);
    let mut poste = planes.poste_db().await;
    let short: Vec<(Vec<u8>, Option<i64>)> = sqlx::query("SELECT content, expires_minute FROM objects WHERE expires_minute IS NOT NULL")
        .fetch_all(&mut poste)
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get("content"), r.get("expires_minute")))
        .collect();
    assert_eq!(short.len(), 1, "one short object");
    let normalized = qxp_core::invitecode::normalize(&code).unwrap();
    assert!(!short[0].0.windows(normalized.len()).any(|w| w == normalized.as_bytes()), "no code in clear");
    assert_eq!(short[0].1, Some(i64::try_from(expires / 60_000).unwrap()));

    // Typed loosely (lower case, no dash) by Bob: a contact like a link.
    let typed = code.replace('-', " ").to_lowercase();
    let bob_contact = bob.accept_invite_code(&typed).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    sync_until(&mut bob, &mut bob_feed, "bob active", |c| {
        c.contacts()[0].state == qxp_core::client::state::ContactState::Active
    })
    .await;
    send(&mut bob, &bob_contact, "hello by code").await;
    sync_until(&mut alice, &mut alice_feed, "message", |c| received(c, &alice_contact, "hello by code")).await;
    // Read once: gone for Carol and from the database.
    assert_eq!(carol.accept_invite_code(&code).await.unwrap_err(), CoreError::NotFound);
    let left: i64 = sqlx::query("SELECT count(*) AS n FROM objects WHERE expires_minute IS NOT NULL")
        .fetch_one(&mut poste)
        .await
        .unwrap()
        .get("n");
    assert_eq!(left, 0);
    // A malformed code is refused before any network use.
    assert_eq!(carol.accept_invite_code("K7QM-2XA").await.unwrap_err(), CoreError::Invalid);

    // Expired after 10 minutes: refused, then purged.
    let (late, _) = alice.create_invite_code().await.unwrap();
    sqlx::query("UPDATE objects SET expires_minute = expires_minute - 11 WHERE expires_minute IS NOT NULL")
        .execute(&mut poste)
        .await
        .unwrap();
    assert_eq!(carol.accept_invite_code(&late).await.unwrap_err(), CoreError::NotFound);
    assert_eq!(planes.poste.hub.purge_short_objects(qxp_planes::now_ms()).await.unwrap(), 1);
    assert!(carol.contacts().is_empty());
    drop(poste);
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

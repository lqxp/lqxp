//! A contact that was verified and whose key changes: nothing leaves for
//! it until the user confirms that key or verifies again. The guard is in
//! the core, under every way of sending, queued deposits included.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{next_seq, pair_with_config, received, send, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::client::forward::ForwardSource;
use qxp_core::client::Client;
use qxp_core::model::{CallMedia, ConversationId, Emoji, ExpiryTimer, FileKind, MessageId, OutgoingAttachment, OutgoingContent, Reaction};
use qxp_core::CoreError;

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

/// `peer` changes its contact key (its `n`-th time); `bob` reads it.
async fn rotate(peer: &mut Peer, bob: &mut Peer, contact: &str, n: u64) {
    let key = |c: &Client| c.contacts().into_iter().find(|c| c.id == contact).unwrap().peer_ik;
    let before = key(&bob.client);
    peer.client.rotate_contact_key(&peer.contact).await.unwrap();
    sync_until(&mut peer.client, &mut peer.feed, "rotation merged", |c| c.diagnostics().kt.rotations == n).await;
    sync_until(&mut bob.client, &mut bob.feed, "rotation read", |c| key(c) != before).await;
}

/// Runs every background send of `bob` as if its time had come, and
/// returns how many items reached the feed.
async fn all_overdue(planes: &Planes, bob: &mut Client) -> i64 {
    let before = next_seq(planes).await;
    for _ in 0..3 {
        for what in ["receipts", "profile", "self_update", "send_at", "flush"] {
            bob.overdue_now(what);
        }
        let _ = bob.maintenance().await;
    }
    next_seq(planes).await - before
}

/// Every way to send to `contact` is refused, and says why.
async fn everything_is_refused(bob: &mut Client, contact: &str, other: &str, ours: MessageId, theirs: MessageId) {
    let to = ConversationId::from_text(contact).unwrap();
    let refused = CoreError::KeyUnconfirmed { contact: to, key: bob.unconfirmed_key(contact).unwrap() };
    let file = OutgoingAttachment { kind: FileKind::File, mime: "application/octet-stream".into(), name: None, waveform: None };
    let like = Reaction { target: theirs, emoji: Emoji::parse("👍").unwrap(), add: true };
    assert_eq!(bob.send_text(contact, "text").await.unwrap_err(), refused, "text");
    assert_eq!(bob.send_reply(contact, "reply", Some(theirs)).await.unwrap_err(), refused, "reply and thread");
    assert_eq!(bob.send(to, say("typed")).await.unwrap_err(), refused, "typed content");
    assert_eq!(bob.send_silently(to, say("silent")).await.unwrap_err(), refused, "silent");
    assert_eq!(bob.edit_message(to, ours, "edited").await.unwrap_err(), refused, "edit");
    assert_eq!(bob.delete_for_everyone(to, &[ours]).await.unwrap_err(), refused, "delete for everyone");
    assert_eq!(bob.react(to, like).await.unwrap_err(), refused, "reaction");
    assert_eq!(bob.pin_message(to, theirs).await.unwrap_err(), refused, "pin");
    assert_eq!(bob.set_expiry_timer(to, ExpiryTimer::Min1).await.unwrap_err(), refused, "timer");
    assert_eq!(bob.send_attachment(to, file, vec![7; 2_000], None).unwrap_err(), refused, "file");
    let forward = ForwardSource { message: theirs, data: None, thumbnail: None };
    let targets = [to, ConversationId::from_text(other).unwrap()];
    assert_eq!(bob.forward_message(forward, &targets).await.unwrap_err(), refused, "forward");
    let audio = CallMedia { audio: true, video: false, screen: false };
    assert_eq!(bob.start_call(contact, audio).await.unwrap_err(), refused, "call");
    assert_eq!(bob.typing(to).await, Ok(false), "typing");
}

fn id_of(client: &Client, contact: &str, text: &str) -> MessageId {
    client.messages(contact).iter().find(|m| m.text() == Some(text)).unwrap().id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_leaves_for_a_verified_contact_whose_key_changed_until_the_user_confirms_it() {
    let planes = Planes::start(Options::default()).await;
    // Bob's messages wait ten minutes before they leave: the ones queued
    // or scheduled before a change are still there after it.
    let mut config = planes.client_config();
    config.send_delay_ms = Some((600_000, 600_000));
    let (mut alice, mut bob) = pair_with_config(&planes, config.clone()).await;
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut feed = carol.connect_feed().await.unwrap();
    let link = carol.create_invite().await.unwrap();
    let to_carol = bob.client.accept_invite(&link).await.unwrap();
    sync_until(&mut carol, &mut feed, "carol joins", |c| !c.contacts().is_empty()).await;
    let contact = carol.contacts()[0].id.clone();
    let mut carol = Peer { client: carol, feed, contact };
    let to_alice = bob.contact.clone();

    // Never verified: the change is marked, and nothing is held back.
    rotate(&mut alice, &mut bob, &to_alice, 1).await;
    assert!(bob.client.key_changed(&to_alice));
    assert_eq!(bob.client.unconfirmed_key(&to_alice), None);
    bob.client.send_text(&to_alice, "never verified").await.unwrap();
    bob.client.overdue_now("send_at");
    let _ = bob.client.maintenance().await;
    sync_until(&mut alice.client, &mut alice.feed, "sent without a question", |c| received(c, &c.contacts()[0].id, "never verified")).await;
    send(&mut alice.client, &alice.contact, "from alice").await;
    sync_until(&mut bob.client, &mut bob.feed, "alice's text", |c| received(c, &to_alice, "from alice")).await;

    // Both verified, one text waiting for each, then both keys change.
    common::verify(&mut bob.client, &to_alice);
    common::verify(&mut bob.client, &to_carol);
    bob.client.send_text(&to_alice, "queued for alice").await.unwrap();
    bob.client.send_text(&to_carol, "queued for carol").await.unwrap();
    let ours = id_of(&bob.client, &to_alice, "never verified");
    let theirs = id_of(&bob.client, &to_alice, "from alice");
    rotate(&mut alice, &mut bob, &to_alice, 2).await;
    rotate(&mut carol, &mut bob, &to_carol, 1).await;
    // Taking the mark away is not a confirmation.
    bob.client.set_verified(&to_alice, None).unwrap();
    assert!(bob.client.unconfirmed_key(&to_alice).is_some() && bob.client.unconfirmed_key(&to_carol).is_some());
    everything_is_refused(&mut bob.client, &to_alice, &to_carol, ours, theirs).await;
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "queued texts, receipts and profiles stay");

    // Our own key change opens nothing either, nor does a restart.
    bob.client.rotate_contact_key(&to_alice).await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "our rotation", |c| c.diagnostics().kt.rotations == 1).await;
    let (saved, store) = (bob.client.export_state().unwrap(), bob.client.export_message_store().unwrap());
    bob.feed.close().await;
    bob.client = Client::new(config, NativePlatform::boxed(), Some(&saved)).unwrap();
    bob.client.import_message_store(&store).unwrap();
    bob.feed = bob.client.connect_feed().await.unwrap();
    everything_is_refused(&mut bob.client, &to_alice, &to_carol, ours, theirs).await;
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "after a restart");

    // The answer is for one contact and one key.
    let (alice_key, carol_key) = (bob.client.unconfirmed_key(&to_alice).unwrap(), bob.client.unconfirmed_key(&to_carol).unwrap());
    assert!(matches!(bob.client.confirm_key(&to_alice, &carol_key), Err(CoreError::Conflict(_))));
    assert!(bob.client.unconfirmed_key(&to_alice).is_some());
    bob.client.confirm_key(&to_alice, &alice_key).unwrap();
    assert_eq!(bob.client.unconfirmed_key(&to_alice), None);
    assert!(bob.client.key_changed(&to_alice), "still marked changed");
    assert!(!bob.client.contacts().iter().any(|c| c.verified), "still not verified");
    assert_eq!(bob.client.unconfirmed_key(&to_carol), Some(carol_key));
    let refused = CoreError::KeyUnconfirmed { contact: ConversationId::from_text(&to_carol).unwrap(), key: carol_key };
    assert_eq!(bob.client.send_text(&to_carol, "x").await.unwrap_err(), refused);
    // What waited for Alice leaves now, readable though two epochs passed.
    bob.client.send_text(&to_alice, "confirmed").await.unwrap();
    all_overdue(&planes, &mut bob.client).await;
    sync_until(&mut alice.client, &mut alice.feed, "what waited", |c| {
        let id = &c.contacts()[0].id;
        received(c, id, "queued for alice") && received(c, id, "confirmed")
    })
    .await;
    assert!(!received(&carol.client, &carol.contact, "queued for carol"));

    // The next key asks again; the answer to the previous one is void.
    rotate(&mut alice, &mut bob, &to_alice, 3).await;
    let next = bob.client.unconfirmed_key(&to_alice).unwrap();
    assert_ne!(next, alice_key);
    assert!(matches!(bob.client.confirm_key(&to_alice, &alice_key), Err(CoreError::Conflict(_))));
    assert!(matches!(bob.client.send_text(&to_alice, "x").await, Err(CoreError::KeyUnconfirmed { key, .. }) if key == next));
    // Even a sender that forgets the check leaves nothing: the queue holds.
    bob.client.send_content(&to_alice, 1, 1, vec![1]).await.unwrap();
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "a path without the check");

    // Verified again: open.
    common::verify(&mut bob.client, &to_carol);
    all_overdue(&planes, &mut bob.client).await;
    sync_until(&mut carol.client, &mut carol.feed, "verified again", |c| received(c, &c.contacts()[0].id, "queued for carol")).await;
    assert!(bob.client.unconfirmed_key(&to_alice).is_some(), "carol's check is not alice's");
    planes.cleanup().await;
}

/// "They match" is about the number that was on screen: when the key
/// changed since, nothing is approved and nothing leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_approves_only_the_key_it_was_made_on() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair_with_config(&planes, planes.client_config()).await;
    let to = bob.contact.clone();
    common::verify(&mut bob.client, &to);
    rotate(&mut alice, &mut bob, &to, 1).await;
    // One read: the number, the words and the code are of the key it names.
    let shown = bob.client.safety(&to).unwrap();
    assert_eq!(shown.digits, alice.client.safety(&alice.contact).unwrap().digits);
    assert_eq!(shown.words, bob.client.safety_words(&to).unwrap());
    assert_eq!(shown.qr, bob.client.safety_qr(&to).unwrap());
    assert_eq!(Some(shown.key), bob.client.unconfirmed_key(&to));
    let changed = bob.client.key_changed_ms(&to).expect("when it changed");

    // The key changes again while the user compares.
    rotate(&mut alice, &mut bob, &to, 2).await;
    assert!(matches!(bob.client.set_verified(&to, Some(&shown.key)), Err(CoreError::Conflict(_))));
    assert!(!bob.client.contacts()[0].verified, "not verified");
    assert!(bob.client.key_changed(&to) && bob.client.key_changed_ms(&to).unwrap() >= changed);
    let before = next_seq(&planes).await;
    assert!(bob.client.send_text(&to, "x").await.is_err());
    all_overdue(&planes, &mut bob.client).await;
    assert_eq!(next_seq(&planes).await, before, "nothing left");

    let again = bob.client.safety(&to).unwrap();
    assert_ne!((again.key, &again.digits), (shown.key, &shown.digits));
    bob.client.set_verified(&to, Some(&again.key)).unwrap();
    assert!(bob.client.contacts()[0].verified && !bob.client.key_changed(&to));
    assert_eq!(bob.client.key_changed_ms(&to), None);
    send(&mut bob.client, &to, "compared").await;
    sync_until(&mut alice.client, &mut alice.feed, "compared", |c| received(c, &c.contacts()[0].id, "compared")).await;
    planes.cleanup().await;
}

//! An answer that comes after the contact stopped reading the epoch the
//! queue was sealed in (24 hours): what this device still has is encrypted
//! again, and what it has not is said to be not sent.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use common::{pair_of, received, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::client::contacts::QrCheck;
use qxp_core::client::forward::ForwardSource;
use qxp_core::client::Client;
use qxp_core::model::{
    Alarm, AppContent, ClientEvent, ConversationId, Emoji, ExpiryTimer, FileKind, MessageId, MessageRecord, NotSent, OutgoingAttachment, Reaction, StoredContent,
};

const HOUR: u64 = 3_600_000;

async fn say(peer: &mut Peer, text: &str) {
    let to = peer.contact.clone();
    peer.client.send_text(&to, text).await.unwrap();
    all_due(&mut peer.client).await;
}

async fn all_due(client: &mut Client) {
    for _ in 0..4 {
        client.overdue_now("send_at");
        client.overdue_now("flush");
        let _ = client.maintenance().await;
    }
}

fn by_text(client: &Client, contact: &str, text: &str) -> MessageRecord {
    client.messages(contact).into_iter().find(|m| m.text() == Some(text)).unwrap_or_else(|| panic!("no {text:?}"))
}

fn not_sent(client: &Client, contact: &str, id: MessageId) -> Option<NotSent> {
    let records: Vec<_> = client.messages(contact).into_iter().filter(|m| m.id == id).collect();
    client.message_views(&records)[0].not_sent
}

fn files(client: &Client, contact: &str) -> Vec<MessageRecord> {
    client.messages(contact).into_iter().filter(|m| matches!(m.content, StoredContent::Attachment { .. })).collect()
}

fn withheld(client: &mut Client) -> bool {
    client.take_events().iter().any(|e| matches!(e, ClientEvent::Alarm { alarm: Alarm::MessageWithheld, .. }))
}

struct Held {
    planes: Planes,
    alice: Peer,
    bob: Peer,
    file: MessageId,
    kept: MessageId,
    unwanted: MessageId,
    theirs: MessageId,
}

const DATA: [u8; 2_000] = [7; 2_000];

/// Bob has one of everything queued when he reads that alice's key changed;
/// `hours` later he confirms it, and all of it leaves.
async fn confirmed_after(hours: u64) -> Held {
    let planes = Planes::start(Options::default()).await;
    let ahead = Arc::new(AtomicU64::new(0));
    let mut slow = planes.client_config();
    slow.send_delay_ms = Some((600_000, 600_000));
    let mut watchful = planes.client_config();
    watchful.gap_alarm_ms = 1;
    let (mut alice, mut bob) = Box::pin(pair_of(watchful, NativePlatform::shifted(ahead.clone()), slow, NativePlatform::shifted(ahead.clone()))).await;
    let (to, from) = (bob.contact.clone(), alice.contact.clone());
    let conversation = ConversationId::from_text(&to).unwrap();
    say(&mut bob, "kept").await;
    say(&mut bob, "unwanted").await;
    say(&mut alice, "from alice").await;
    sync_until(&mut alice.client, &mut alice.feed, "bob's texts", |c| received(c, &from, "kept") && received(c, &from, "unwanted")).await;
    sync_until(&mut bob.client, &mut bob.feed, "alice's text", |c| received(c, &to, "from alice")).await;
    let shown = alice.client.safety_qr(&from).unwrap();
    assert_eq!(bob.client.verify_qr(&to, &shown).unwrap(), QrCheck::Match);
    let kept = by_text(&bob.client, &to, "kept").id;
    let unwanted = by_text(&bob.client, &to, "unwanted").id;
    let theirs = by_text(&bob.client, &to, "from alice").id;

    let b = &mut bob.client;
    // A receipt for "from alice" may be there already.
    let before = b.diagnostics().pending_deposits;
    b.send_text(&to, "one").await.unwrap();
    let one = by_text(b, &to, "one").id;
    b.react(conversation, Reaction { target: theirs, emoji: Emoji::parse("👍").unwrap(), add: true }).await.unwrap();
    b.edit_message(conversation, one, "one, corrected").await.unwrap();
    let attachment = OutgoingAttachment { kind: FileKind::File, mime: "application/octet-stream".into(), name: None, waveform: None };
    let file = b.send_attachment(conversation, attachment, DATA.to_vec(), None).unwrap();
    while b.transfer_step().await.unwrap() {}
    b.pin_message(conversation, theirs).await.unwrap();
    b.set_expiry_timer(conversation, ExpiryTimer::Week4).await.unwrap();
    b.edit_message(conversation, kept, "kept, corrected").await.unwrap();
    b.delete_for_everyone(conversation, &[unwanted]).await.unwrap();
    b.send_text(&to, "last").await.unwrap();
    assert_eq!(b.diagnostics().pending_deposits, before + 9, "one deposit each");

    alice.client.rotate_contact_key(&from).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "rotation merged", |c| c.diagnostics().kt.rotations == 1).await;
    let old = bob.client.contacts()[0].peer_ik;
    while bob.client.contacts()[0].peer_ik == old {
        bob.client.sync_feed(&mut bob.feed, 500).await.unwrap();
    }
    ahead.fetch_add(hours * HOUR, Ordering::SeqCst);
    // Alice forgets the epochs whose day is over.
    let _ = alice.client.maintenance().await;
    alice.client.take_events();
    let key = bob.client.unconfirmed_key(&to).unwrap();
    bob.client.confirm_key(&to, &key).unwrap();
    // The planes stayed in the present: a later clock would call their log stale.
    ahead.store(0, Ordering::SeqCst);
    // Each connection measured its clock against the server's: opened again.
    alice.feed.close().await;
    alice.client.close_connections().await;
    alice.feed = alice.client.connect_feed().await.unwrap();
    bob.feed.close().await;
    bob.client.close_connections().await;
    bob.feed = bob.client.connect_feed().await.unwrap();
    all_due(&mut bob.client).await;
    sync_until(&mut alice.client, &mut alice.feed, "the last text", |c| received(c, &from, "last")).await;
    Held { planes, alice, bob, file, kept, unwanted, theirs }
}

/// What reached alice in both cases.
fn check_alice(h: &mut Held) {
    let from = h.alice.contact.clone();
    let conversation = ConversationId::from_text(&from).unwrap();
    let alice = &mut h.alice.client;
    assert!(received(alice, &from, "one, corrected"), "text and its edit");
    let theirs = by_text(alice, &from, "from alice");
    assert_eq!(theirs.id, h.theirs);
    assert_eq!(theirs.reactions.len(), 1, "reaction");
    assert!(theirs.extras.pinned, "pin");
    assert_eq!(alice.expiry_timer(conversation).unwrap(), ExpiryTimer::Week4, "timer");
    let order: Vec<_> = alice.messages(&from).iter().filter_map(|m| m.text().map(str::to_owned)).collect();
    assert!(order.iter().position(|t| t == "one, corrected") < order.iter().position(|t| t == "last"), "{order:?}");
    assert!(!withheld(alice), "a hole in the counters");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waited_too_long_is_sealed_again_or_said_to_be_not_sent() {
    let mut h = Box::pin(confirmed_after(25)).await;
    let (to, from) = (h.bob.contact.clone(), h.alice.contact.clone());
    let conversation = ConversationId::from_text(&to).unwrap();
    check_alice(&mut h);
    assert!(files(&h.alice.client, &from).is_empty());
    assert!(received(&h.alice.client, &from, "kept") && received(&h.alice.client, &from, "unwanted"), "too late to change");

    let bob = &mut h.bob;
    assert_eq!(not_sent(&bob.client, &to, h.file), Some(NotSent::Message));
    assert_eq!(not_sent(&bob.client, &to, h.kept), Some(NotSent::Edit));
    assert_eq!(not_sent(&bob.client, &to, h.unwanted), Some(NotSent::Delete));
    assert_eq!(not_sent(&bob.client, &to, by_text(&bob.client, &to, "one, corrected").id), None);
    // Each one leaves the queue once bob sees it in the feed: nothing old is left behind.
    sync_until(&mut bob.client, &mut bob.feed, "all of it is ordered", |c| c.diagnostics().pending_deposits == 0).await;

    // Marked after a restart too, and the file goes again in its place.
    let state = bob.client.export_state().unwrap();
    let store = bob.client.export_message_store().unwrap();
    let mut again = Client::new(h.planes.client_config(), NativePlatform::boxed(), Some(&state)).unwrap();
    again.import_message_store(&store).unwrap();
    assert_eq!(not_sent(&again, &to, h.file), Some(NotSent::Message));
    let source = ForwardSource { message: h.file, data: Some(DATA.to_vec()), thumbnail: None };
    let sent = bob.client.forward_message(source, &[conversation]).await.unwrap()[0].message;
    while bob.client.transfer_step().await.unwrap() {}
    all_due(&mut bob.client).await;
    assert_eq!(files(&bob.client, &to).iter().map(|m| m.id).collect::<Vec<_>>(), [sent], "in place of the first");
    sync_until(&mut h.alice.client, &mut h.alice.feed, "the file", |c| !files(c, &from).is_empty()).await;
    let file = &files(&h.alice.client, &from)[0];
    assert_eq!(file.id, sent);
    assert!(!file.extras.flags.forwarded, "tried again, not forwarded");
    let view = h.alice.client.message_views(std::slice::from_ref(file)).remove(0);
    assert!(matches!(view.content, AppContent::Attachment(_)));
    h.planes.cleanup().await;
}

/// Within the day the contact still reads the old epoch: all of it leaves
/// as it was, files, edits and deletes included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waited_less_than_a_day_leaves_as_it_was_sealed() {
    let mut h = Box::pin(confirmed_after(1)).await;
    let (to, from) = (h.bob.contact.clone(), h.alice.contact.clone());
    check_alice(&mut h);
    assert_eq!(files(&h.alice.client, &from).len(), 1);
    assert!(received(&h.alice.client, &from, "kept, corrected") && !received(&h.alice.client, &from, "unwanted"));
    for id in [h.file, h.kept, h.unwanted] {
        assert_eq!(not_sent(&h.bob.client, &to, id), None);
    }
    h.planes.cleanup().await;
}

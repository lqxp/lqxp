//! Who wrote a message of a one-to-one conversation, and which devices a
//! commit may change, with real clients through the real Poste. A device
//! keeps the keys of the epochs it was in, and a device linked later takes
//! the leaf a removed one left: the author is the device that held the
//! leaf in the message's own epoch, and only while it is still in the
//! conversation. A commit changes the devices of its author's side alone.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, received, send, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::call::CallNonce;
use qxp_core::client::{Client, ClientEvent as StateEvent};
use qxp_core::content::{CallControl, CallInvite};
use qxp_core::household::enrol::Payload;
use qxp_core::model::{
    AppContent, CallMedia, CallState, ClientEvent, ContentType, ConversationId, Delete, Edit, MessageId, MessageRecord, StoredContent,
};

const AUDIO: CallMedia = CallMedia { audio: true, video: false, screen: false };

fn epoch(p: &Peer) -> u64 {
    p.client.conversation_epoch(&p.contact).unwrap()
}

/// Leaves of the conversation as `p` holds it.
fn leaves(p: &Peer) -> Vec<u32> {
    p.client.direct_group(&p.contact).unwrap().leaves()
}

fn own_leaf(p: &Peer) -> u32 {
    p.client.direct_group(&p.contact).unwrap().own_leaf()
}

/// Key of the device `p` sees at `leaf`.
fn key_at(p: &Peer, leaf: u32) -> Option<Vec<u8>> {
    p.client.direct_group(&p.contact).unwrap().leaf_signature_key(leaf)
}

fn own_key(p: &Peer) -> Option<Vec<u8>> {
    key_at(p, own_leaf(p))
}

/// Whether `p` still reads what is written in `epoch`.
fn watches(p: &Peer, epoch: u64) -> bool {
    p.client.state().groups[0].epochs.iter().any(|r| r.keys.epoch == epoch)
}

fn with_text(p: &Peer, text: &str) -> Option<MessageRecord> {
    p.client.messages(&p.contact).into_iter().find(|m| m.text() == Some(text))
}

fn by_id(p: &Peer, id: MessageId) -> MessageRecord {
    p.client.messages(&p.contact).into_iter().find(|m| m.id == id).unwrap()
}

fn foreign_member_alarms(p: &mut Peer) -> usize {
    p.client.drain_events().iter().filter(|e| matches!(e, StateEvent::Alarm { kind } if kind == "conversation-foreign-member")).count()
}

async fn reaches(p: &mut Peer, epoch: u64) {
    let contact = p.contact.clone();
    sync_until(&mut p.client, &mut p.feed, "the commit", |c| c.conversation_epoch(&contact).unwrap() >= epoch).await;
}

/// `phone` links a device named `name` to its conversation: the device,
/// joined in the epoch of its add, and its KeyPackage.
async fn link(planes: &Planes, phone: &mut Peer, name: &str) -> (Peer, Vec<u8>) {
    let mut client = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    client.register(name, "a long device password", name).await.unwrap();
    let feed = client.connect_feed().await.unwrap();
    let requests = client.household_enrol(&phone.client.household_offer().unwrap()).unwrap();
    let granted = phone.client.household_certify(name.as_bytes(), &requests[0]).await.unwrap();
    let Payload::KeyPackages(mut kps) = Payload::decode(&client.household_enrolled(&granted).unwrap()[0]).unwrap() else {
        panic!("key packages expected")
    };
    let kp = kps.remove(0).key_package;
    let next = epoch(phone) + 1;
    let welcome = phone.client.household_add_device(&phone.contact, &kp).await.unwrap();
    reaches(phone, next).await;
    let contact = client.household_join(&welcome, &phone.client.household_transparency(&phone.contact).unwrap()).unwrap();
    (Peer { client, feed, contact }, kp)
}

async fn send_raw(p: &mut Peer, content: &AppContent) {
    p.client.send_app_content(ConversationId::from_text(&p.contact).unwrap(), content).await.unwrap();
}

/// Rings the other side, in the epoch `p` is in.
async fn ring(p: &mut Peer) {
    let invite = CallInvite { nonce: CallNonce([7; 32]), epoch: epoch(p), media: AUDIO, ring_ms: 60_000, waiting_room: false };
    p.client.send_content(&p.contact, ContentType::CallEvent.code(), 1, CallControl::Invite(invite).encode()).await.unwrap();
}

/// Whether `p` was told of any call since its events were last read.
fn told_of_a_call(p: &mut Peer) -> bool {
    !p.client.calls().is_empty()
        || p.client.take_events().iter().any(|e| matches!(e, ClientEvent::CallIncoming { .. } | ClientEvent::CallMissed { .. }))
}

/// Mallory removes her laptop and keeps its keys; Alice links one that
/// takes its leaf. What the old laptop then writes in its old epoch is
/// not Alice's: nothing shows as hers, and her messages stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_never_writes_as_the_one_that_took_its_leaf() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut old, _) = link(&planes, &mut mallory, "mallory-laptop").await;
    let n = epoch(&old);
    reaches(&mut alice, n).await;
    let leaf = own_leaf(&old);
    for text in ["alice keeps this", "and this"] {
        send(&mut alice.client, &alice.contact, text).await;
    }
    let (kept, too) = (with_text(&alice, "alice keeps this").unwrap().id, with_text(&alice, "and this").unwrap().id);

    mallory.client.remove_direct_leaf(&mallory.contact, leaf).await.unwrap();
    reaches(&mut alice, n + 1).await;
    let (mut laptop, _) = link(&planes, &mut alice, "alice-laptop").await;
    // The conditions of the attack: the same leaf, two epochs later, the
    // old epoch still read.
    assert_eq!((own_leaf(&laptop), epoch(&alice), epoch(&old)), (leaf, n + 2, n));
    assert!(watches(&alice, n) && key_at(&alice, leaf) == own_key(&laptop));

    send(&mut old.client, &old.contact, "from the old laptop").await;
    send_raw(&mut old, &AppContent::Edit(Edit { target: kept, body: "forged".into() })).await;
    send_raw(&mut old, &AppContent::Delete(Delete { targets: vec![too] })).await;
    ring(&mut old).await;
    send(&mut laptop.client, &laptop.contact, "done").await;
    sync_until(&mut alice.client, &mut alice.feed, "alice reads past them", |c| {
        c.messages(&c.contacts()[0].id).iter().any(|m| m.text() == Some("done"))
    })
    .await;
    let shown = with_text(&alice, "from the old laptop").map(|m| m.from_me());
    let (edited, deleted) = (by_id(&alice, kept).text() != Some("alice keeps this"), by_id(&alice, too).content == StoredContent::Deleted);
    assert_eq!((shown, edited, deleted), (None, false, false), "(shown, as Alice's own?), Alice's message edited, deleted");
    assert!(!told_of_a_call(&mut alice));
    assert_eq!(alice.client.diagnostics().drops.mls_refused, 4, "each refusal is counted");
    assert!(with_text(&alice, "done").unwrap().from_me(), "Alice's own laptop still writes as her");
    planes.cleanup().await;
}

/// The opposite: Alice removes her laptop and Mallory links one that takes
/// its leaf. Neither a message nor a call of Alice's old laptop counts as
/// Mallory's own on Mallory's phone. Alice's phone, which read Mallory's
/// commit in the next epoch, no longer reads the old one at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_never_writes_or_rings_as_the_contact() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut old, _) = link(&planes, &mut alice, "alice-laptop").await;
    let n = epoch(&old);
    reaches(&mut mallory, n).await;
    let leaf = own_leaf(&old);
    alice.client.remove_direct_leaf(&alice.contact, leaf).await.unwrap();
    reaches(&mut mallory, n + 1).await;
    let (mut laptop, _) = link(&planes, &mut mallory, "mallory-laptop").await;
    reaches(&mut alice, n + 2).await;
    assert_eq!((own_leaf(&laptop), epoch(&old)), (leaf, n));
    assert!(!watches(&alice, n) && watches(&mallory, n));

    ring(&mut old).await;
    send(&mut old.client, &old.contact, "from the old laptop").await;
    send(&mut laptop.client, &laptop.contact, "done").await;
    for (p, name) in [(&mut alice, "alice"), (&mut mallory, "mallory")] {
        sync_until(&mut p.client, &mut p.feed, "past them", |c| c.messages(&c.contacts()[0].id).iter().any(|m| m.text() == Some("done"))).await;
        assert!(!told_of_a_call(p), "{name}");
        assert_eq!(with_text(p, "from the old laptop").map(|m| m.from_me()), None, "{name}: shown, as their own?");
    }
    assert_eq!(mallory.client.diagnostics().drops.mls_refused, 2, "each refusal is counted");
    assert!(received(&alice.client, &alice.contact, "done"));
    planes.cleanup().await;
}

/// A device that stays is read in an epoch the others left: Mallory's
/// phone rotates the contact key and Alice updates her leaf while
/// Mallory's laptop, which read neither, writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_message_of_a_device_that_stays_arrives() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut laptop, _) = link(&planes, &mut mallory, "mallory-laptop").await;
    let n = epoch(&laptop);
    reaches(&mut alice, n).await;
    mallory.client.rotate_contact_key(&mallory.contact).await.unwrap();
    reaches(&mut alice, n + 1).await;
    alice.client.self_update(&alice.contact).await.unwrap();
    reaches(&mut alice, n + 2).await;
    assert_eq!((epoch(&alice), epoch(&laptop)), (n + 2, n));
    assert!(watches(&alice, n));
    send(&mut laptop.client, &laptop.contact, "written before I read the rotation").await;
    sync_until(&mut alice.client, &mut alice.feed, "the late message", |c| {
        received(c, &c.contacts()[0].id, "written before I read the rotation")
    })
    .await;
    assert_eq!(alice.client.diagnostics().drops.mls_refused, 0);
    planes.cleanup().await;
}

/// Mallory's modified client removes Alice's laptop from the
/// conversation: neither device of Alice follows, both say so, and they
/// keep talking to each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_never_removes_our_devices() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut laptop, _) = link(&planes, &mut alice, "alice-laptop").await;
    let n = epoch(&alice);
    reaches(&mut mallory, n).await;
    mallory.client.remove_direct_leaf(&mallory.contact, own_leaf(&laptop)).await.unwrap();
    for p in [&mut alice, &mut laptop] {
        p.client.drain_events();
        sync_until(&mut p.client, &mut p.feed, "mallory's commit", |c| {
            c.conversation_epoch(&c.contacts()[0].id).unwrap_or(0) != n || c.diagnostics().drops.mls_refused > 0
        })
        .await;
        assert_eq!((epoch(p), leaves(p).len()), (n, 3), "the laptop is still in");
        assert_eq!(foreign_member_alarms(p), 1);
    }
    send(&mut alice.client, &alice.contact, "still there?").await;
    sync_until(&mut laptop.client, &mut laptop.feed, "the phone on the laptop", |c| {
        c.messages(&c.contacts()[0].id).iter().any(|m| m.from_me() && m.text() == Some("still there?"))
    })
    .await;
    planes.cleanup().await;
}

/// Alice revokes a stolen laptop; Mallory, who kept the KeyPackage of its
/// add, puts it back. Alice's phone refuses: it would write as Alice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_never_brings_our_revoked_device_back() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (stolen, key_package) = link(&planes, &mut alice, "alice-laptop").await;
    let n = epoch(&alice);
    alice.client.remove_direct_leaf(&alice.contact, own_leaf(&stolen)).await.unwrap();
    reaches(&mut alice, n + 1).await;
    reaches(&mut mallory, n + 1).await;
    mallory.client.add_direct_device(&mallory.contact, &key_package).await.unwrap();
    alice.client.drain_events();
    sync_until(&mut alice.client, &mut alice.feed, "mallory's commit", |c| {
        c.conversation_epoch(&c.contacts()[0].id).unwrap() != n + 1 || c.diagnostics().drops.mls_refused > 0
    })
    .await;
    assert_eq!((epoch(&alice), leaves(&alice).len()), (n + 1, 2), "the stolen laptop stays out");
    assert_eq!(foreign_member_alarms(&mut alice), 1);
    planes.cleanup().await;
}

/// A linked device, certified for the conversation alone, calls and is
/// called like the first one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_device_rings_and_is_rung() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut laptop, _) = link(&planes, &mut mallory, "mallory-laptop").await;
    reaches(&mut alice, epoch(&laptop)).await;
    laptop.client.start_call(&laptop.contact, AUDIO).await.unwrap();
    let ringing = |c: &Client| c.calls().iter().any(|v| v.state == CallState::Ringing) || c.diagnostics().calls.messages_dropped > 0;
    sync_until(&mut alice.client, &mut alice.feed, "alice rings", ringing).await;
    assert_eq!(alice.client.diagnostics().calls.messages_dropped, 0);
    let call = alice.client.calls()[0].call;
    alice.client.decline_call(&call).await.unwrap();
    sync_until(&mut laptop.client, &mut laptop.feed, "the decline", |c| c.calls().is_empty() || c.diagnostics().calls.messages_dropped > 0).await;
    alice.client.start_call(&alice.contact, AUDIO).await.unwrap();
    sync_until(&mut laptop.client, &mut laptop.feed, "the laptop rings", ringing).await;
    assert_eq!(laptop.client.diagnostics().calls.messages_dropped, 0);
    assert!(laptop.client.calls().iter().any(|v| v.state == CallState::Ringing));
    planes.cleanup().await;
}

/// Mallory's items name an epoch that is not the one of their label: far
/// ahead, just ahead, in the past, again and again. Each is refused, and
/// Alice goes on writing and following the epochs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_naming_a_false_epoch_stops_nobody() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    // A commit, so that there is a past epoch both still read.
    let n = epoch(&mallory) + 1;
    mallory.client.self_update(&mallory.contact).await.unwrap();
    reaches(&mut mallory, n).await;
    reaches(&mut alice, n).await;

    let conversation = ConversationId::from_text(&mallory.contact).unwrap();
    let content = AppContent::Delete(Delete { targets: Vec::new() });
    let refused = |c: &Client| c.diagnostics().drops.mls_refused;
    assert_eq!(refused(&alice.client), 0);
    for (i, named) in (1..).zip([u64::MAX, n + 1, n + 2, n - 1, 0, u64::MAX, u64::MAX, n + 1, n + 1]) {
        mallory.client.send_in_false_epoch(conversation, &content, named).await.unwrap();
        sync_until(&mut alice.client, &mut alice.feed, "alice refuses it", |c| refused(c) == i).await;
        let body = format!("honest {i}");
        alice.client.send_text(&alice.contact, &body).await.unwrap_or_else(|e| panic!("alice is stopped by epoch {named}: {e:?}"));
        let contact = mallory.contact.clone();
        sync_until(&mut mallory.client, &mut mallory.feed, "mallory reads alice", |c| received(c, &contact, &body)).await;
    }
    assert_eq!(epoch(&alice), n);

    // Really behind, Alice follows as soon as she reads her feed.
    mallory.client.self_update(&mallory.contact).await.unwrap();
    reaches(&mut mallory, n + 1).await;
    send(&mut mallory.client, &mallory.contact, "in the new epoch").await;
    assert_eq!(epoch(&alice), n);
    let contact = alice.contact.clone();
    sync_until(&mut alice.client, &mut alice.feed, "alice catches up", |c| received(c, &contact, "in the new epoch")).await;
    assert_eq!(epoch(&alice), n + 1);
    send(&mut alice.client, &alice.contact, "caught up").await;
    let contact = mallory.contact.clone();
    sync_until(&mut mallory.client, &mut mallory.feed, "mallory reads alice again", |c| received(c, &contact, "caught up")).await;
    planes.cleanup().await;
}

/// A refused commit of the contact, ordered just before ours,
/// must not make us throw ours away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_a_refused_commit_does_not_cancel_ours() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut tablet, _) = link(&planes, &mut alice, "alice-tablet").await;
    let (stolen, _) = link(&planes, &mut alice, "alice-laptop").await;
    let n = epoch(&alice);
    reaches(&mut mallory, n).await;
    reaches(&mut tablet, n).await;
    // Mallory's commit is ordered first; Alice has not read it yet.
    mallory.client.remove_direct_leaf(&mallory.contact, own_leaf(&tablet)).await.unwrap();
    alice.client.remove_direct_leaf(&alice.contact, own_leaf(&stolen)).await.unwrap();
    reaches(&mut tablet, n + 1).await;
    assert_eq!(leaves(&tablet).len(), 3, "the tablet followed the phone's removal");
    for _ in 0..20 {
        alice.client.sync_feed(&mut alice.feed, 200).await.unwrap();
    }
    assert_eq!(alice.client.diagnostics().drops.mls_refused, 1, "mallory's commit was read and refused");
    assert_eq!(epoch(&alice), epoch(&tablet), "the phone is in the epoch of its own commit");
    planes.cleanup().await;
}

/// A pointer of the contact to bytes that are no commit, ordered just
/// before our rotation: the rotation and its new key stand.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pointer_to_garbage_does_not_cancel_our_rotation() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let n = epoch(&alice);
    let before = mallory.client.contacts()[0].peer_ik;
    mallory.client.post_direct_commit(&mallory.contact, &[0x5a; 400]).await.unwrap();
    send(&mut mallory.client, &mallory.contact, "after the garbage").await;
    alice.client.rotate_contact_key(&alice.contact).await.unwrap();
    let contact = alice.contact.clone();
    sync_until(&mut alice.client, &mut alice.feed, "mallory's items", |c| received(c, &contact, "after the garbage")).await;
    for _ in 0..20 {
        alice.client.sync_feed(&mut alice.feed, 200).await.unwrap();
    }
    assert_eq!(epoch(&alice), n + 1, "the rotation took effect");
    assert_eq!((alice.client.diagnostics().kt.rotations, alice.client.diagnostics().kt.rotations_lost), (1, 0));
    reaches(&mut mallory, n + 1).await;
    assert_ne!(mallory.client.contacts()[0].peer_ik, before);
    send(&mut alice.client, &alice.contact, "with the new key").await;
    let contact = mallory.contact.clone();
    sync_until(&mut mallory.client, &mut mallory.feed, "alice's message", |c| received(c, &contact, "with the new key")).await;
    planes.cleanup().await;
}

/// A stolen linked laptop removes the phone that holds the
/// contact key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_a_linked_device_never_removes_the_key_holder() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut laptop, _) = link(&planes, &mut alice, "alice-laptop").await;
    let n = epoch(&alice);
    reaches(&mut mallory, n).await;
    laptop.client.remove_direct_leaf(&laptop.contact, own_leaf(&alice)).await.unwrap();
    sync_until(&mut mallory.client, &mut mallory.feed, "the laptop's commit", |c| {
        c.conversation_epoch(&c.contacts()[0].id).unwrap() != n || c.diagnostics().drops.mls_refused > 0
    })
    .await;
    assert_eq!((epoch(&mallory), leaves(&mallory).len()), (n, 3), "the phone is still in");
    planes.cleanup().await;
}

/// Alice revokes her tablet; her laptop, stolen, kept the KeyPackage of
/// its add and puts it back: neither the contact nor the phone follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_device_never_brings_a_revoked_sibling_back() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut laptop, _) = link(&planes, &mut alice, "alice-laptop").await;
    let (tablet, key_package) = link(&planes, &mut alice, "alice-tablet").await;
    let n = epoch(&alice);
    alice.client.remove_direct_leaf(&alice.contact, own_leaf(&tablet)).await.unwrap();
    for p in [&mut alice, &mut laptop, &mut mallory] {
        reaches(p, n + 1).await;
    }
    laptop.client.add_direct_device(&laptop.contact, &key_package).await.unwrap();
    for p in [&mut mallory, &mut alice] {
        sync_until(&mut p.client, &mut p.feed, "the laptop's commit", |c| {
            c.conversation_epoch(&c.contacts()[0].id).unwrap() != n + 1 || c.diagnostics().drops.mls_refused > 0
        })
        .await;
        assert_eq!((epoch(p), leaves(p).len()), (n + 1, 3), "the tablet stays out");
    }
    planes.cleanup().await;
}

/// `to` receives a text of `from`.
async fn hears(from: &mut Peer, to: &mut Peer, text: &str) {
    send(&mut from.client, &from.contact, text).await;
    sync_until(&mut to.client, &mut to.feed, text, |c| received(c, &to.contact, text)).await;
}

/// A removed device still has the keys of its last epoch, which the
/// contact reads for late messages: it does not show as typing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_never_shows_as_typing() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut old, _) = link(&planes, &mut mallory, "mallory-laptop").await;
    let n = epoch(&old);
    reaches(&mut alice, n).await;
    // A device types only to someone whose device said it wants that.
    hears(&mut alice, &mut old, "hello").await;
    let _ = old.client.maintenance().await;
    mallory.client.remove_direct_leaf(&mallory.contact, own_leaf(&old)).await.unwrap();
    reaches(&mut alice, n + 1).await;
    assert!(watches(&alice, n), "the old epoch is still read");
    alice.client.set_open_conversation(Some(ConversationId::from_text(&alice.contact).unwrap()));
    alice.client.take_events();
    assert!(old.client.typing(ConversationId::from_text(&old.contact).unwrap()).await.unwrap());
    let mut typing = false;
    for _ in 0..50 {
        alice.client.sync_feed(&mut alice.feed, 100).await.unwrap();
        typing |= alice.client.take_events().iter().any(|e| matches!(e, ClientEvent::TypingChanged { typing: true, .. }));
        if typing || alice.client.diagnostics().drops.signals_refused > 0 {
            break;
        }
    }
    assert_eq!((typing, alice.client.diagnostics().drops.signals_refused), (false, 1));
    planes.cleanup().await;
}

/// Reads `p`'s feed for up to `ms` or until its contact shows as typing.
async fn sees_typing(p: &mut Peer, ms: u64) -> bool {
    let until = std::time::Instant::now() + std::time::Duration::from_millis(ms);
    while std::time::Instant::now() < until {
        p.client.sync_feed(&mut p.feed, 100).await.unwrap();
        if p.client.take_events().iter().any(|e| matches!(e, ClientEvent::TypingChanged { typing: true, .. })) {
            return true;
        }
    }
    false
}

/// Alice types on her tablet: Mallory sees it, Alice's phone does not take
/// it for Mallory. Then Mallory types, and the phone shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn our_linked_device_never_shows_as_the_contact_typing() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut mallory) = pair(&planes).await;
    let (mut tablet, _) = link(&planes, &mut alice, "alice-tablet").await;
    reaches(&mut mallory, epoch(&tablet)).await;
    // Each side types only once it heard that the other wants it.
    hears(&mut mallory, &mut tablet, "hello").await;
    hears(&mut alice, &mut mallory, "good evening").await;
    for p in [&mut alice, &mut mallory, &mut tablet] {
        p.client.set_open_conversation(Some(ConversationId::from_text(&p.contact).unwrap()));
        let _ = p.client.maintenance().await;
        // The feed connection watches the current epoch from here.
        sees_typing(p, 500).await;
    }
    assert!(tablet.client.typing(ConversationId::from_text(&tablet.contact).unwrap()).await.unwrap());
    assert!(sees_typing(&mut mallory, 10_000).await, "the contact sees the tablet type");
    assert!(!sees_typing(&mut alice, 3_000).await, "the tablet shows as the contact");
    assert!(mallory.client.typing(ConversationId::from_text(&mallory.contact).unwrap()).await.unwrap());
    assert!(sees_typing(&mut alice, 10_000).await, "the contact types");
    assert_eq!(alice.client.diagnostics().drops.signals_refused, 0);
    planes.cleanup().await;
}

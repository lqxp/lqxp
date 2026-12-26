//! Receipts on the real planes. Delivered receipts are always on and one
//! answers a whole burst; read receipts are on by default, and on for
//! both sides the sender sees "read" within 10 s; a side that keeps them
//! off neither sends nor sees them; forged receipts (valid MLS) change
//! nothing. In a small group each member's own messages show who has
//! read them, to members only.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::hostile::{FeedRelay, RpcRelay};
use common::{next_seq, pair, pair_with_config, received, send, sync_until, NativePlatform, Peer, Planes};
use qxp_core::client::contacts::QrCheck;
use qxp_core::client::feedconn::FeedStatus;
use qxp_core::client::state::DepositKind;
use qxp_core::client::{Client, ClientConfig};
use qxp_core::content;
use qxp_core::model::{Alarm, ClientEvent, ContentType, ConversationId, GroupKind, MessageId, MessageState, OutgoingContent, Receipt};
use qxp_core::proto;
use qxp_planes::keys::PosteKeys;

fn conversation(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

fn id_of(client: &Client, contact: &str, text: &str) -> MessageId {
    client.messages(contact).into_iter().find(|m| m.text() == Some(text)).unwrap_or_else(|| panic!("no {text:?}")).id
}

/// Our texts shown in `state`, in order.
fn texts_in(client: &Client, contact: &str, state: MessageState) -> Vec<String> {
    let records = client.messages(contact);
    client
        .message_views(&records)
        .into_iter()
        .zip(&records)
        .filter(|(v, _)| v.status == state)
        .map(|(_, r)| r.text().unwrap().to_owned())
        .collect()
}

/// Our texts shown as read, in order.
fn read_texts(client: &Client, contact: &str) -> Vec<String> {
    texts_in(client, contact, MessageState::Read)
}

fn receipts_on(client: &mut Client, on: bool) {
    let mut s = client.settings();
    s.read_receipts = on;
    client.set_settings(s);
}

/// Runs both sides' background work and feeds once.
async fn step(a: &mut Peer, b: &mut Peer) {
    for p in [&mut *a, &mut *b] {
        // Errors of the background work are retried by the next step.
        let _ = p.client.maintenance().await;
        if p.client.sync_feed(&mut p.feed, 100).await.unwrap() == FeedStatus::Reconnect {
            p.feed = p.client.connect_feed().await.unwrap();
        }
    }
}

async fn idle(a: &mut Peer, b: &mut Peer, how_long: Duration) {
    let until = Instant::now() + how_long;
    while Instant::now() < until {
        step(a, b).await;
    }
}

async fn idle_until(a: &mut Peer, b: &mut Peer, what: &str, done: impl Fn(&Peer) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done(a) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?}", a.client.diagnostics());
        step(a, b).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivered_receipts_are_always_on_and_one_answers_a_burst() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    receipts_on(&mut a.client, false);
    receipts_on(&mut b.client, false);
    for i in 0..20 {
        send(&mut a.client, &a.contact, &format!("m{i:02}")).await;
    }
    let all: Vec<String> = (0..20).map(|i| format!("m{i:02}")).collect();
    sync_until(&mut a.client, &mut a.feed, "a's texts are in the feed", |c| c.pending_deposits() == 0).await;
    assert_eq!(texts_in(&a.client, &a.contact, MessageState::Sent), all, "sent, nobody has them yet");
    sync_until(&mut b.client, &mut b.feed, "b has the 20", |c| received(c, &b.contact, "m19")).await;
    idle_until(&mut a, &mut b, "a sees the 20 delivered", |a| texts_in(&a.client, &a.contact, MessageState::Delivered).len() == 20).await;
    let receipts = b.client.diagnostics().receipts_sent;
    assert!((1..=2).contains(&receipts), "{receipts} receipts for one burst of 20");
    assert_eq!(a.client.diagnostics().receipts_sent, 0, "a received nothing");

    // Read receipts off on both sides: reading sends nothing.
    let before = next_seq(&planes).await;
    for i in 0..20 {
        let id = id_of(&b.client, &b.contact, &format!("m{i:02}"));
        b.client.mark_read(conversation(&b.contact), id).unwrap();
    }
    idle(&mut a, &mut b, Duration::from_secs(8)).await;
    assert_eq!(next_seq(&planes).await, before, "no deposit at all");
    assert_eq!(b.client.diagnostics().receipts_sent, receipts);
    assert!(read_texts(&a.client, &a.contact).is_empty());
    let drops = a.client.diagnostics().drops;
    assert_eq!((drops.receipts_refused, drops.receipts_ignored, drops.duplicates), (0, 0, 0));

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipts_on_both_sides_show_read_within_ten_seconds() {
    let planes = Planes::start(common::Options::default()).await;
    // Bob shapes his sends as in production (0.5 to 3 s): the 10 s
    // include that delay.
    let mut bob_config = planes.client_config();
    bob_config.send_delay_ms = None;
    let (mut a, mut b) = pair_with_config(&planes, bob_config).await;
    assert!(a.client.settings().read_receipts && b.client.settings().read_receipts, "on for a new account");
    for text in ["one", "two", "three"] {
        send(&mut a.client, &a.contact, text).await;
    }
    sync_until(&mut b.client, &mut b.feed, "b has three", |c| received(c, &b.contact, "three")).await;
    sync_until(&mut a.client, &mut a.feed, "a's texts are ordered", |c| c.pending_deposits() == 0).await;
    let before = next_seq(&planes).await;

    let start = Instant::now();
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "two")).unwrap();
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "three")).unwrap();
    while read_texts(&a.client, &a.contact).len() < 3 {
        assert!(start.elapsed() < Duration::from_secs(10), "not read after {:?}: {:?}", start.elapsed(), a.client.diagnostics());
        idle(&mut a, &mut b, Duration::from_millis(100)).await;
    }
    let elapsed = start.elapsed();
    println!("read shown after {elapsed:?}");
    assert_eq!(read_texts(&a.client, &a.contact), ["one", "two", "three"]);
    assert_eq!(next_seq(&planes).await - before, 1, "two reads and the delivery, one receipt");
    // B's own texts are never "read" on B's side from its own receipt.
    assert!(read_texts(&b.client, &b.contact).is_empty());

    // Read again: nothing new to say. A newer text is not read yet.
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "three")).unwrap();
    send(&mut a.client, &a.contact, "four").await;
    sync_until(&mut b.client, &mut b.feed, "b has four", |c| received(c, &b.contact, "four")).await;
    // Delivered after the receipt interval, the wait and the shaping.
    idle_until(&mut a, &mut b, "four delivered", |a| texts_in(&a.client, &a.contact, MessageState::Delivered) == ["four"]).await;
    assert_eq!(read_texts(&a.client, &a.contact), ["one", "two", "three"]);
    assert_eq!(a.client.diagnostics().drops.duplicates, 0);

    // A turns receipts off: A sends none and sees none, B's are counted;
    // delivery stays.
    receipts_on(&mut a.client, false);
    assert!(read_texts(&a.client, &a.contact).is_empty(), "hidden while ours are off");
    assert_eq!(texts_in(&a.client, &a.contact, MessageState::Delivered), ["one", "two", "three", "four"]);
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "four")).unwrap();
    send(&mut b.client, &b.contact, "seen it").await;
    idle_until(&mut a, &mut b, "b's receipt reaches a", |a| a.client.diagnostics().drops.receipts_ignored == 1).await;
    idle_until(&mut a, &mut b, "a hears b", |a| received(&a.client, &a.contact, "seen it")).await;
    idle_until(&mut a, &mut b, "a's delivered receipt", |a| a.client.diagnostics().receipts_sent == 1).await;
    idle(&mut a, &mut b, Duration::from_secs(2)).await;
    let before = next_seq(&planes).await;
    a.client.mark_read(conversation(&a.contact), id_of(&a.client, &a.contact, "seen it")).unwrap();
    idle(&mut a, &mut b, Duration::from_secs(8)).await;
    assert_eq!(next_seq(&planes).await, before, "a sends no read receipt");
    receipts_on(&mut a.client, true);
    assert_eq!(read_texts(&a.client, &a.contact), ["one", "two", "three"], "an ignored receipt stays ignored");

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Alice has read receipts off. Bob's device sends her none, also one that
/// waited when it learned it; she still learns the delivery. On again, it
/// tells her what he reads next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_read_receipt_leaves_for_someone_who_has_them_off() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = read_and_unsent(&planes).await;
    let waits = |p: &Peer| p.client.state().ext.receipts.iter().any(|r| r.due.is_some());
    assert!(waits(&b), "his receipt waits");
    receipts_on(&mut a.client, false);
    send(&mut a.client, &a.contact, "dinner?").await;
    sync_until(&mut b.client, &mut b.feed, "b has the second", |c| received(c, &b.contact, "dinner?")).await;
    assert!(!waits(&b), "it still waits");
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "dinner?")).unwrap();
    assert!(!waits(&b), "a new one waits");
    send(&mut b.client, &b.contact, "yes").await;
    idle_until(&mut a, &mut b, "a has the reply", |a| received(&a.client, &a.contact, "yes")).await;
    idle(&mut a, &mut b, Duration::from_secs(8)).await;
    assert_eq!(a.client.diagnostics().drops.receipts_ignored, 0, "a read receipt reached her");
    assert_eq!(texts_in(&a.client, &a.contact, MessageState::Delivered), ["lunch?", "dinner?"]);

    receipts_on(&mut a.client, true);
    send(&mut a.client, &a.contact, "at eight?").await;
    sync_until(&mut b.client, &mut b.feed, "b has the third", |c| received(c, &b.contact, "at eight?")).await;
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "at eight?")).unwrap();
    idle_until(&mut a, &mut b, "a sees it read", |a| read_texts(&a.client, &a.contact).contains(&"at eight?".to_owned())).await;
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// "Seen" in a group works between those who have it on. Carol has
/// it off: she tells nobody what she reads and is shown nothing, and Alice
/// and Bob still see each other's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_member_without_read_receipts_does_not_stop_those_of_the_others() {
    let Hostile { planes, mut a, mut b, at, .. } = Box::pin(hostile(true)).await;
    let group = at[0];
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let feed = carol.connect_feed().await.unwrap();
    let mut c = Peer { client: carol, feed, contact: String::new() };
    let kps = vec![c.client.group_key_package(&a.client.group_id(group).unwrap(), "").unwrap()];
    a.client.add_group_members(group, &kps).await.unwrap();
    group_until(&mut [&mut a, &mut b], "carol is added", |ps| ps[0].client.group_members(group).unwrap().len() == 3).await;
    let invitations = a.client.group_invitations(group).unwrap();
    c.client.join_group(&invitations[0], "Lunch").await.unwrap();
    receipts_on(&mut c.client, false);
    let (bob, carol) = (own_member(&b.client, group), own_member(&c.client, group));

    // Her message says that she has them off, before anyone reads.
    group_until(&mut [&mut a, &mut b, &mut c], "all on the same epoch", |ps| ps.iter().all(|p| p.client.group_members(group).unwrap().len() == 3)).await;
    c.client.send(group, say("I am in")).await.unwrap();
    group_until(&mut [&mut a, &mut b, &mut c], "both have hers", |ps| has(ps[0], group, "I am in") && has(ps[1], group, "I am in")).await;

    a.client.send(group, say("dinner?")).await.unwrap();
    group_until(&mut [&mut a, &mut b, &mut c], "both have it", |ps| has(ps[1], group, "dinner?") && has(ps[2], group, "dinner?")).await;
    let id = |p: &Peer, text: &str| p.client.message_page(group, None, 200).unwrap().iter().find(|m| m.text() == Some(text)).unwrap().id;
    for p in [&mut b, &mut c] {
        let dinner = id(p, "dinner?");
        p.client.mark_read(group, dinner).unwrap();
    }
    group_until(&mut [&mut a, &mut b, &mut c], "alice sees that bob has read it", |ps| {
        group_view_of(&ps[0].client, group, "dinner?").seen_by.is_some_and(|s| s.members == [bob])
    })
    .await;
    group_until(&mut [&mut a, &mut b, &mut c], "delivered to both", |ps| {
        group_view_of(&ps[0].client, group, "dinner?").status == MessageState::Delivered
    })
    .await;
    // Bob reads Carol's message; she is shown the delivery only.
    c.client.send(group, say("at eight")).await.unwrap();
    group_until(&mut [&mut a, &mut b, &mut c], "both have her second", |ps| has(ps[0], group, "at eight") && has(ps[1], group, "at eight")).await;
    for p in [&mut a, &mut b] {
        let eight = id(p, "at eight");
        p.client.mark_read(group, eight).unwrap();
    }
    group_until(&mut [&mut a, &mut b, &mut c], "hers is delivered", |ps| {
        group_view_of(&ps[2].client, group, "at eight").status == MessageState::Delivered && ps[2].client.diagnostics().drops.receipts_ignored > 0
    })
    .await;
    assert_eq!(group_view_of(&c.client, group, "at eight").seen_by, None);
    let eight = id(&c, "at eight");
    let info = c.client.message_info(group, eight).unwrap();
    assert!(info.recipients.iter().all(|r| r.delivered && !r.read && r.read_at_ms.is_none()), "{info:?}");
    // On again later, she is not shown what came while it was off.
    receipts_on(&mut c.client, true);
    assert!(group_view_of(&c.client, group, "at eight").seen_by.unwrap().members.is_empty());
    // Alice: Carol has it, and nothing says that she has read it or why not.
    let dinner = id(&a, "dinner?");
    let info = a.client.message_info(group, dinner).unwrap();
    let hers = info.recipients.iter().find(|r| r.member == Some(carol)).unwrap();
    assert!(hers.delivered && !hers.read && hers.read_at_ms.is_none());
    assert_eq!(group_view_of(&a.client, group, "dinner?").status, MessageState::Delivered);
    for p in [a, b, c] {
        p.feed.close().await;
    }
    planes.cleanup().await;
}

/// Where every other member who has written has them off, none is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_group_read_receipt_leaves_when_all_others_have_them_off() {
    let Hostile { planes, mut a, mut b, at, .. } = Box::pin(hostile(true)).await;
    receipts_on(&mut a.client, false);
    a.client.send(at[0], say("dinner?")).await.unwrap();
    idle_until(&mut b, &mut a, "bob has it", |b| has(b, at[1], "dinner?")).await;
    let id = b.client.message_page(at[1], None, 200).unwrap().iter().find(|m| m.text() == Some("dinner?")).unwrap().id;
    b.client.mark_read(at[1], id).unwrap();
    idle_until(&mut a, &mut b, "delivered", |a| group_view_of(&a.client, at[0], "dinner?").status == MessageState::Delivered).await;
    b.client.send(at[1], say("yes")).await.unwrap();
    idle_until(&mut a, &mut b, "alice has the reply", |a| has(a, at[0], "yes")).await;
    assert_eq!(a.client.diagnostics().drops.receipts_ignored, 0, "a read receipt reached her");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Bob's read receipt waits for a message (Tor off). Carol, the only one who
/// wanted it, leaves the group meanwhile: his next message does not carry it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_read_receipt_is_dropped_when_the_last_who_wanted_it_leaves() {
    let Hostile { planes, mut a, mut b, at, .. } = Box::pin(hostile(true)).await;
    let group = at[0];
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let feed = carol.connect_feed().await.unwrap();
    let mut c = Peer { client: carol, feed, contact: String::new() };
    let kps = vec![c.client.group_key_package(&a.client.group_id(group).unwrap(), "").unwrap()];
    a.client.add_group_members(group, &kps).await.unwrap();
    group_until(&mut [&mut a, &mut b], "carol is added", |ps| ps.iter().all(|p| p.client.group_members(group).unwrap().len() == 3)).await;
    let invitations = a.client.group_invitations(group).unwrap();
    c.client.join_group(&invitations[0], "Lunch").await.unwrap();
    let carol = own_member(&c.client, group);
    receipts_on(&mut a.client, false);
    b.client.set_deposits_linked(true);
    a.client.send(group, say("no receipts for me")).await.unwrap();
    c.client.send(group, say("dinner?")).await.unwrap();
    group_until(&mut [&mut a, &mut b, &mut c], "bob has both", |ps| has(ps[1], group, "no receipts for me") && has(ps[1], group, "dinner?")).await;
    let dinner = b.client.message_page(group, None, 200).unwrap().iter().find(|m| m.text() == Some("dinner?")).unwrap().id;
    b.client.mark_read(group, dinner).unwrap();
    assert!(b.client.state().ext.receipts.iter().any(|r| r.due.is_some()), "it waits for a message");

    a.client.remove_group_member(group, carol).await.unwrap();
    group_until(&mut [&mut a, &mut b], "carol is out", |ps| ps.iter().all(|p| p.client.group_members(group).unwrap().len() == 2)).await;
    b.client.send(group, say("yes")).await.unwrap();
    group_until(&mut [&mut a, &mut b], "alice has the reply", |ps| has(ps[0], group, "yes")).await;
    assert_eq!(a.client.diagnostics().drops.receipts_ignored, 0, "a read receipt left for a group where nobody wants it");
    for p in [a, b, c] {
        p.feed.close().await;
    }
    planes.cleanup().await;
}

/// Where the Poste can tie deposits to connections (a browser, the app
/// with Tor off) a receipt never leaves alone: only a reply carries it,
/// and one no reply carried within a week is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_linked_transport_only_a_reply_carries_the_receipt() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let planes = Planes::start(common::Options::default()).await;
    let mut bob_config = planes.client_config();
    bob_config.deposits_linked = true;
    let offset = std::sync::Arc::new(AtomicU64::new(0));
    let (mut a, mut b) = common::pair_of(planes.client_config(), NativePlatform::boxed(), bob_config, NativePlatform::shifted(offset.clone())).await;
    receipts_on(&mut a.client, true);
    receipts_on(&mut b.client, true);
    send(&mut a.client, &a.contact, "lunch?").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "lunch?")).await;
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "lunch?")).unwrap();
    sync_until(&mut a.client, &mut a.feed, "a's text ordered", |c| c.pending_deposits() == 0).await;
    let before = next_seq(&planes).await;
    // Far past every wait a lone receipt has elsewhere (4 s in tests).
    idle(&mut a, &mut b, Duration::from_secs(15)).await;
    assert_eq!(next_seq(&planes).await, before, "no lone receipt");
    assert_eq!(texts_in(&a.client, &a.contact, MessageState::Sent), ["lunch?"]);

    send(&mut b.client, &b.contact, "yes").await;
    idle_until(&mut a, &mut b, "a sees the reply and the read", |a| {
        received(&a.client, &a.contact, "yes") && read_texts(&a.client, &a.contact) == ["lunch?"]
    })
    .await;
    let diagnostics = b.client.diagnostics();
    assert_eq!((diagnostics.receipts_sent, diagnostics.receipts_carried), (0, 1));
    assert_eq!(a.client.diagnostics().drops.receipts_refused, 0);

    // A receipt no reply carries is dropped after a week, still unsent.
    send(&mut a.client, &a.contact, "and dinner?").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "and dinner?")).await;
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "and dinner?")).unwrap();
    let pending = |c: &Client| c.state().ext.receipts.iter().any(|r| r.due.is_some() || r.delivered_due.is_some());
    assert!(pending(&b.client));
    offset.store(6 * 24 * 3_600_000, Ordering::SeqCst);
    let _ = b.client.maintenance().await;
    assert!(pending(&b.client), "kept for a week");
    offset.store(7 * 24 * 3_600_000 + 60_000, Ordering::SeqCst);
    let _ = b.client.maintenance().await;
    assert!(!pending(&b.client), "dropped after a week");
    let diagnostics = b.client.diagnostics();
    assert_eq!((diagnostics.receipts_sent, diagnostics.receipts_carried, diagnostics.drops.receipts_expired), (0, 1, 1));

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// The user turns Tor on in the app: the receipt that waited for a reply
/// now leaves alone, after the usual wait and not after a week. Turned off
/// again, the next one waits for a reply and is not dropped at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_follows_the_transport_when_it_changes() {
    let planes = Planes::start(common::Options::default()).await;
    let mut bob_config = planes.client_config();
    bob_config.deposits_linked = true;
    let (mut a, mut b) = pair_with_config(&planes, bob_config).await;
    send(&mut a.client, &a.contact, "lunch?").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "lunch?")).await;
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "lunch?")).unwrap();
    idle(&mut a, &mut b, Duration::from_secs(6)).await;
    assert_eq!(b.client.diagnostics().receipts_sent, 0, "no lone receipt while linked");

    b.client.set_deposits_linked(false);
    idle_until(&mut a, &mut b, "a sees it read without a reply", |a| read_texts(&a.client, &a.contact) == ["lunch?"]).await;
    assert_eq!(b.client.diagnostics().receipts_sent, 1);

    send(&mut a.client, &a.contact, "and dinner?").await;
    sync_until(&mut b.client, &mut b.feed, "b has the second", |c| received(c, &b.contact, "and dinner?")).await;
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "and dinner?")).unwrap();
    b.client.set_deposits_linked(true);
    // Past the time drawn for it alone.
    idle(&mut a, &mut b, Duration::from_secs(10)).await;
    let diagnostics = b.client.diagnostics();
    assert_eq!((diagnostics.receipts_sent, diagnostics.drops.receipts_expired), (1, 0), "kept, not sent alone");
    send(&mut b.client, &b.contact, "yes").await;
    idle_until(&mut a, &mut b, "the reply carries it", |a| read_texts(&a.client, &a.contact) == ["lunch?", "and dinner?"]).await;
    assert_eq!(b.client.diagnostics().receipts_sent, 1);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Cuts the network and runs `p`'s background work past the time of its
/// waiting receipt (4 s at most in tests).
async fn receipt_due_offline(planes: &Planes, p: &mut Peer) {
    planes.proxy.refuse(true);
    planes.proxy.kill("/v2/");
    let until = Instant::now() + Duration::from_secs(6);
    while Instant::now() < until {
        let _ = p.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn back_online(planes: &Planes, a: &mut Peer, b: &mut Peer) {
    planes.proxy.refuse(false);
    b.feed = b.client.connect_feed().await.unwrap();
    a.feed = a.client.connect_feed().await.unwrap();
}

/// Bob has read "lunch?", his receipt has not left, nothing else waits.
async fn read_and_unsent(planes: &Planes) -> (Peer, Peer) {
    let (mut a, mut b) = pair(planes).await;
    send(&mut a.client, &a.contact, "lunch?").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "lunch?")).await;
    sync_until(&mut a.client, &mut a.feed, "a's text ordered", |c| c.pending_deposits() == 0).await;
    sync_until(&mut b.client, &mut b.feed, "b's own deposits ordered", |c| c.pending_deposits() == 0).await;
    b.client.mark_read(conversation(&b.contact), id_of(&b.client, &b.contact, "lunch?")).unwrap();
    (a, b)
}

/// A receipt came due over Tor while the network was down. The app starts
/// again with Tor off: the receipt does not leave alone on the direct
/// connection, nor is it dropped; the next message of its chat carries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_due_over_tor_waits_for_a_message_once_tor_is_off() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = read_and_unsent(&planes).await;
    receipt_due_offline(&planes, &mut b).await;

    let (state, pages) = (b.client.export_state().unwrap(), b.client.export_message_store().unwrap());
    let mut direct = planes.client_config();
    direct.deposits_linked = true;
    b.client = Client::new(direct, NativePlatform::boxed(), Some(&state)).unwrap();
    b.client.import_message_store(&pages).unwrap();
    back_online(&planes, &mut a, &mut b).await;
    let before = next_seq(&planes).await;
    idle(&mut a, &mut b, Duration::from_secs(12)).await;
    assert_eq!(next_seq(&planes).await, before, "the receipt left alone");

    send(&mut b.client, &b.contact, "yes").await;
    idle_until(&mut a, &mut b, "a sees the reply and the read", |a| {
        received(&a.client, &a.contact, "yes") && read_texts(&a.client, &a.contact) == ["lunch?"]
    })
    .await;
    assert_eq!(next_seq(&planes).await - before, 1, "the reply carries it");
    assert!(a.client.state().ext.counter_gaps.is_empty());

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A receipt came due while the network was down, then the user turned
/// read receipts off: back online, the sender learns the delivery only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turning_receipts_off_drops_one_that_came_due_offline() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = read_and_unsent(&planes).await;
    receipt_due_offline(&planes, &mut b).await;
    receipts_on(&mut b.client, false);
    back_online(&planes, &mut a, &mut b).await;
    idle(&mut a, &mut b, Duration::from_secs(8)).await;
    send(&mut b.client, &b.contact, "yes").await;
    idle_until(&mut a, &mut b, "a has the reply", |a| received(&a.client, &a.contact, "yes")).await;
    assert!(read_texts(&a.client, &a.contact).is_empty(), "read, after the user refused");
    assert_eq!(texts_in(&a.client, &a.contact, MessageState::Delivered), ["lunch?"]);
    assert!(a.client.state().ext.counter_gaps.is_empty());
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// The same, the user blocking the contact: nothing at all leaves,
/// even once unblocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_drops_a_receipt_that_came_due_offline() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = read_and_unsent(&planes).await;
    receipt_due_offline(&planes, &mut b).await;
    b.client.block(&b.contact).unwrap();
    let before = next_seq(&planes).await;
    back_online(&planes, &mut a, &mut b).await;
    idle(&mut a, &mut b, Duration::from_secs(8)).await;
    assert_eq!(next_seq(&planes).await, before, "something left for the blocked contact");
    b.client.unblock(&b.contact).unwrap();
    idle(&mut a, &mut b, Duration::from_secs(8)).await;
    assert_eq!(texts_in(&a.client, &a.contact, MessageState::Sent), ["lunch?"]);
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Bob, whose first receipt left alone, has a second one sealed in his
/// queue, its sending cut, and his app started again since. It says that he
/// read "dinner?". Offline until [`back_online`].
async fn sealed_and_cut(planes: &Planes, linked: bool) -> (Peer, Peer) {
    let (mut a, mut b) = Box::pin(read_and_unsent(planes)).await;
    Box::pin(idle_until(&mut a, &mut b, "a sees it read", |a| read_texts(&a.client, &a.contact) == ["lunch?"])).await;
    send(&mut a.client, &a.contact, "dinner?").await;
    sync_until(&mut b.client, &mut b.feed, "b has the second", |c| received(c, &b.contact, "dinner?")).await;
    sync_until(&mut a.client, &mut a.feed, "a's text ordered", |c| c.pending_deposits() == 0).await;
    sync_until(&mut b.client, &mut b.feed, "b's receipt ordered", |c| c.pending_deposits() == 0).await;
    planes.proxy.refuse(true);
    planes.proxy.kill("/v2/");
    let receipt = Receipt { delivered: None, read: Some(id_of(&b.client, &b.contact, "dinner?")) };
    Box::pin(b.client.send_content(&b.contact, ContentType::ReadReceipt.code(), 1, content::receipt_body(&receipt))).await.unwrap();
    assert_eq!(b.client.pending_deposits(), 1);
    restart(planes, &mut b, linked);
    assert!(matches!(b.client.state().pending[0].kind, DepositKind::Receipt { .. }));
    (a, b)
}

/// Starts `p` again from its saved state.
fn restart(planes: &Planes, p: &mut Peer, linked: bool) {
    let (state, pages) = (p.client.export_state().unwrap(), p.client.export_message_store().unwrap());
    let mut config = planes.client_config();
    config.deposits_linked = linked;
    // A changed switch is told with the profile, which would carry a held
    // receipt: not during the test.
    config.profile_delay_ms = (600_000, 600_000);
    p.client = Client::new(config, NativePlatform::boxed(), Some(&state)).unwrap();
    p.client.import_message_store(&pages).unwrap();
}

/// A receipt that may have left (its sending was cut, or the app closed
/// since) is sent again as it is after the user refused receipts: the Poste
/// may hold it, and its counter is taken. It leaves no gap behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_that_may_have_left_is_sent_again_when_receipts_are_off() {
    for linked in [true, false] {
        let planes = Planes::start(common::Options::default()).await;
        let (mut a, mut b) = Box::pin(sealed_and_cut(&planes, linked)).await;
        receipts_on(&mut b.client, false);
        let before = next_seq(&planes).await;
        back_online(&planes, &mut a, &mut b).await;
        idle(&mut a, &mut b, Duration::from_secs(6)).await;
        // Bob's delivered receipt for "dinner?" may leave too: it is another one.
        let others = i64::try_from(b.client.diagnostics().receipts_sent).unwrap();
        assert_eq!(next_seq(&planes).await - before - others, i64::from(!linked), "never alone while linked: {linked}");
        assert!(!linked || others == 0);
        send(&mut b.client, &b.contact, "yes").await;
        idle_until(&mut a, &mut b, "a has the reply", |a| received(&a.client, &a.contact, "yes")).await;
        assert_eq!(read_texts(&a.client, &a.contact), ["lunch?", "dinner?"], "linked: {linked}");
        assert!(a.client.state().ext.counter_gaps.is_empty(), "linked: {linked}");
        a.feed.close().await;
        b.feed.close().await;
        planes.cleanup().await;
    }
}

/// A sealed receipt is held (Tor off) and the contact has a new key that the
/// user has not confirmed. Our own commit, which passes that hold, does not
/// take the receipt along: refused, it would be lost with its counter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn our_commit_does_not_lose_a_receipt_that_waits_for_a_new_key() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = Box::pin(sealed_and_cut(&planes, true)).await;
    let shown = a.client.safety_qr(&a.contact).unwrap();
    assert_eq!(b.client.verify_qr(&b.contact, &shown).unwrap(), QrCheck::Match);
    back_online(&planes, &mut a, &mut b).await;
    a.client.rotate_contact_key(&a.contact).await.unwrap();
    sync_until(&mut a.client, &mut a.feed, "her new key", |c| c.diagnostics().kt.rotations == 1).await;
    let deadline = Instant::now() + Duration::from_secs(45);
    while b.client.unconfirmed_key(&b.contact).is_none() {
        assert!(Instant::now() < deadline, "bob never saw the new key");
        b.client.sync_feed(&mut b.feed, 500).await.unwrap();
    }
    let receipts = |b: &Peer| b.client.state().pending.iter().filter(|p| matches!(p.kind, DepositKind::Receipt { .. })).count();
    assert_eq!(receipts(&b), 1, "held");
    b.client.rotate_contact_key(&b.contact).await.unwrap();
    idle_until(&mut b, &mut a, "bob's commit is ordered", |b| b.client.diagnostics().kt.rotations == 1).await;
    assert_eq!(b.client.diagnostics().drops.receipts_unsent, 0, "the commit took it along and it was refused");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// The same after a block, which is lifted later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_that_may_have_left_is_sent_again_after_a_block() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = Box::pin(sealed_and_cut(&planes, false)).await;
    b.client.block(&b.contact).unwrap();
    back_online(&planes, &mut a, &mut b).await;
    idle_until(&mut a, &mut b, "a has it", |a| read_texts(&a.client, &a.contact) == ["lunch?", "dinner?"]).await;
    b.client.unblock(&b.contact).unwrap();
    send(&mut b.client, &b.contact, "yes").await;
    idle_until(&mut a, &mut b, "a has the reply", |a| received(&a.client, &a.contact, "yes")).await;
    assert!(a.client.state().ext.counter_gaps.is_empty());
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Bob behind a Poste that can cut or refuse his deposits, Alice behind one
/// that can withhold an item from her. She wrote "lunch?" and he has it, in
/// their chat or in a group.
struct Hostile {
    planes: Planes,
    a: Peer,
    b: Peer,
    /// The conversation, as Alice and as Bob name it.
    at: [ConversationId; 2],
    feed: FeedRelay,
    rpc: RpcRelay,
    bob_config: ClientConfig,
}

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

fn has(p: &Peer, conversation: ConversationId, text: &str) -> bool {
    p.client.message_page(conversation, None, 200).unwrap().iter().any(|m| m.text() == Some(text))
}

fn withheld_alarms(p: &mut Peer) -> usize {
    p.client.take_events().iter().filter(|e| matches!(e, ClientEvent::Alarm { alarm: Alarm::MessageWithheld, .. })).count()
}

async fn hostile(in_group: bool) -> Hostile {
    let planes = Planes::start(common::Options::default()).await;
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    let rpc = RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await;
    let feed = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let (mut alice_config, mut bob_config) = (planes.client_config(), planes.client_config());
    alice_config.poste_feed_url = feed.url.clone();
    alice_config.gap_alarm_ms = 1_500;
    bob_config.poste_rpc_url = rpc.url.clone();
    let (mut a, mut b) = common::pair_of_configs(alice_config, bob_config.clone()).await;
    let at = if in_group {
        let group = a.client.create_group("Lunch", GroupKind::Classic).unwrap();
        let group_id = a.client.group_id(group).unwrap();
        let kps = vec![b.client.group_key_package(&group_id, "").unwrap()];
        a.client.add_group_members(group, &kps).await.unwrap();
        let invitations = a.client.group_invitations(group).unwrap();
        b.client.join_group(&invitations[0], "Lunch").await.unwrap();
        [group, group]
    } else {
        [conversation(&a.contact), conversation(&b.contact)]
    };
    a.client.send(at[0], say("lunch?")).await.unwrap();
    // Only what came before: the receipt for it takes a second at least.
    sync_until(&mut a.client, &mut a.feed, "alice's deposits are ordered", |c| c.pending_deposits() == 0).await;
    sync_until(&mut b.client, &mut b.feed, "bob has it", |c| c.pending_deposits() == 0 && c.message_page(at[1], None, 200).unwrap().iter().any(|m| m.text() == Some("lunch?"))).await;
    a.client.take_events();
    Hostile { planes, a, b, at, feed, rpc, bob_config }
}

/// The Poste stores Bob's receipt and closes the connection instead of
/// answering, `cuts` times. Then it withholds his next message from Alice:
/// the receipt she got does not hide that, its counter was used once.
async fn a_cut_receipt_hides_no_withheld_message(in_group: bool, cuts: u32, restart: bool) {
    let Hostile { planes, mut a, mut b, at, feed, rpc, bob_config } = Box::pin(hostile(in_group)).await;
    let before = next_seq(&planes).await;
    rpc.cut_next_deposits(cuts);
    let deadline = Instant::now() + Duration::from_secs(30);
    while rpc.cuts_left() > 0 {
        assert!(Instant::now() < deadline, "the receipt never left");
        let _ = b.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if restart {
        let (state, pages) = (b.client.export_state().unwrap(), b.client.export_message_store().unwrap());
        b.client = Client::new(bob_config, NativePlatform::boxed(), Some(&state)).unwrap();
        b.client.import_message_store(&pages).unwrap();
        b.feed = b.client.connect_feed().await.unwrap();
    }
    sync_until(&mut a.client, &mut a.feed, "alice has the receipt", |c| {
        let page = c.message_page(at[0], None, 200).unwrap();
        c.message_views(&page).iter().any(|v| v.status == MessageState::Delivered)
    })
    .await;

    feed.withhold_next_item();
    b.client.send(at[1], say("withheld")).await.unwrap();
    sync_until(&mut a.client, &mut a.feed, "the item withheld", |_| feed.tampered() > 0).await;
    b.client.send(at[1], say("after")).await.unwrap();
    assert_eq!(next_seq(&planes).await - before, 3, "the receipt is stored once, then the messages");
    idle_until(&mut a, &mut b, "alice has the next message", |a| has(a, at[0], "after")).await;
    assert!(!has(&a, at[0], "withheld"));
    let mut alarms = 0;
    let until = Instant::now() + Duration::from_secs(5);
    while alarms == 0 && Instant::now() < until {
        step(&mut a, &mut b).await;
        alarms += withheld_alarms(&mut a);
    }
    assert_eq!(alarms, 1, "the withheld message raised no alarm");
    idle_until(&mut b, &mut a, "nothing is left", |b| b.client.pending_deposits() == 0).await;

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Cut once, the client asks again at once; cut twice, the receipt stays
/// queued; four times, the maintenance failed too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_cut_once_hides_no_withheld_message() {
    Box::pin(a_cut_receipt_hides_no_withheld_message(false, 1, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_cut_twice_hides_no_withheld_message() {
    Box::pin(a_cut_receipt_hides_no_withheld_message(false, 2, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_cut_four_times_hides_no_withheld_message() {
    Box::pin(a_cut_receipt_hides_no_withheld_message(false, 4, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_cut_before_a_restart_hides_no_withheld_message() {
    Box::pin(a_cut_receipt_hides_no_withheld_message(false, 2, true)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_receipt_cut_twice_hides_no_withheld_message() {
    Box::pin(a_cut_receipt_hides_no_withheld_message(true, 2, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_receipt_cut_before_a_restart_hides_no_withheld_message() {
    Box::pin(a_cut_receipt_hides_no_withheld_message(true, 2, true)).await;
}

/// A sealed receipt held in a group once Tor is off, after a restart: it
/// leaves with the next message there, neither alone nor lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_group_receipt_waits_for_a_message_once_tor_is_off() {
    let Hostile { planes, mut a, mut b, at, rpc, mut bob_config, .. } = Box::pin(hostile(true)).await;
    // The Poste never gets it: the connection ends before.
    rpc.lose_next_deposits(2);
    let before = next_seq(&planes).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.client.pending_deposits() == 0 {
        assert!(Instant::now() < deadline, "the receipt never left");
        let _ = b.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (state, pages) = (b.client.export_state().unwrap(), b.client.export_message_store().unwrap());
    bob_config.deposits_linked = true;
    b.client = Client::new(bob_config, NativePlatform::boxed(), Some(&state)).unwrap();
    b.client.import_message_store(&pages).unwrap();
    b.feed = b.client.connect_feed().await.unwrap();
    idle(&mut a, &mut b, Duration::from_secs(8)).await;
    assert_eq!((next_seq(&planes).await, b.client.pending_deposits()), (before, 1), "it waits");
    b.client.send(at[1], say("yes")).await.unwrap();
    assert_eq!(next_seq(&planes).await - before, 2, "the receipt, then the message");
    idle_until(&mut a, &mut b, "alice has both", |a| {
        has(a, at[0], "yes") && group_view_of(&a.client, at[0], "lunch?").status == MessageState::Delivered
    })
    .await;
    assert_eq!(a.client.pending_group_gaps(at[0]).unwrap(), 0);
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// The receipts of several chats waited together for the network: each
/// draws its own time again, so they do not leave together once it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipts_that_waited_for_the_network_do_not_leave_together() {
    let Hostile { planes, mut a, mut b, at, .. } = Box::pin(hostile(true)).await;
    a.client.send(at[0], say("and here")).await.unwrap();
    send(&mut a.client, &a.contact, "between us").await;
    // Read without the maintenance: only it lets a receipt leave alone, and
    // on a slow machine the first came due before the second message.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(has(&b, at[1], "and here") && received(&b.client, &b.contact, "between us")) {
        assert!(Instant::now() < deadline, "bob has not both: {:?}", b.client.diagnostics());
        if b.client.sync_feed(&mut b.feed, 100).await.unwrap() == FeedStatus::Reconnect {
            b.feed = b.client.connect_feed().await.unwrap();
        }
    }
    planes.proxy.refuse(true);
    planes.proxy.kill("/v2/");
    // The end of the connection goes through two relays. Before it reaches
    // Bob, his first receipt is written to it, may have left, and rightly
    // stays queued instead of waiting for another time.
    b.client.close_connections().await;
    // Both came due together and could not leave. Three draws: two equal
    // milliseconds happen by chance.
    let mut together = 0;
    for _ in 0..3 {
        assert!(b.client.overdue_now("receipts"));
        let _ = b.client.maintenance().await;
        let times: Vec<u64> = b.client.state().ext.receipts.iter().filter_map(|r| r.delivered_due).map(|d| d.at_ms).collect();
        assert!(times.len() == 2 && times.iter().all(|t| *t > 1), "{times:?}");
        together += u32::from(times[0] == times[1]);
    }
    assert!(together < 3, "one time for both");
    b.feed.close().await;
    a.feed.close().await;
    planes.cleanup().await;
}

/// The end of the retry, first way: the Poste kept the receipt, but no
/// longer its deposit id (past its retention). It stores the same bytes
/// again, and Alice notices nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_the_poste_no_longer_knows_changes_nothing() {
    for in_group in [false, true] {
        let Hostile { planes, mut a, mut b, at, rpc, .. } = Box::pin(hostile(in_group)).await;
        let before = next_seq(&planes).await;
        rpc.cut_next_deposits(2);
        while rpc.cuts_left() > 0 {
            let _ = b.client.maintenance().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut db = planes.poste_db().await;
        for table in ["deposits", "spent_tokens", "generation_ids"] {
            sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}"))).execute(&mut db).await.unwrap();
        }
        b.client.send(at[1], say("yes")).await.unwrap();
        assert_eq!(next_seq(&planes).await - before, 3, "the receipt twice, then the message");
        idle_until(&mut a, &mut b, "alice has the message", |a| has(a, at[0], "yes")).await;
        idle(&mut a, &mut b, Duration::from_secs(3)).await;
        let alarms: Vec<ClientEvent> = a.client.take_events().into_iter().filter(|e| matches!(e, ClientEvent::Alarm { .. })).collect();
        assert!(alarms.is_empty(), "{alarms:?}");
        a.feed.close().await;
        b.feed.close().await;
        planes.cleanup().await;
    }
}

/// The end of the retry, second way: the Poste refuses the receipt for
/// good. It is dropped and does not count as sent, the messages after it
/// leave, and its counter stays used: Alice is warned, once, of an item she
/// did not get. Only a Poste that refuses a valid deposit does this.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_refused_for_good_is_not_sent_and_its_counter_stays_used() {
    for in_group in [false, true] {
        let Hostile { planes, mut a, mut b, at, rpc, .. } = Box::pin(hostile(in_group)).await;
        rpc.refuse_next_deposit();
        let waits = |c: &Client| c.state().ext.receipts.iter().any(|r| r.due.is_some() || r.delivered_due.is_some());
        assert!(waits(&b.client));
        let deadline = Instant::now() + Duration::from_secs(30);
        while waits(&b.client) {
            assert!(Instant::now() < deadline, "the receipt never left");
            let _ = b.client.maintenance().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let diagnostics = b.client.diagnostics();
        assert_eq!((diagnostics.receipts_sent, diagnostics.drops.receipts_unsent), (0, 1));
        assert!(b.client.state().ext.receipts.iter().all(|r| r.delivered_sent.is_none()), "noted as sent");
        assert_eq!(b.client.pending_deposits(), 0);
        b.client.send(at[1], say("yes")).await.unwrap();
        idle_until(&mut a, &mut b, "alice has the message", |a| has(a, at[0], "yes")).await;
        idle(&mut a, &mut b, Duration::from_secs(4)).await;
        assert_eq!(withheld_alarms(&mut a), 1);
        a.feed.close().await;
        b.feed.close().await;
        planes.cleanup().await;
    }
}

/// The contact renewed its keys three times while a sealed receipt waited
/// with Tor off: its keys are gone and nobody could read it. It is dropped;
/// the messages after it leave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_receipt_whose_keys_are_gone_does_not_block_the_messages() {
    const SLOT_MS: u64 = 3_000;
    let planes = Planes::start(common::Options { slot_ms: SLOT_MS, rotation_window_ms: 750, ..common::Options::default() }).await;
    let (mut a, mut b) = Box::pin(sealed_and_cut(&planes, true)).await;
    back_online(&planes, &mut a, &mut b).await;
    let epoch = b.client.conversation_epoch(&b.contact).unwrap();
    for n in 1..=3 {
        Box::pin(a.client.self_update(&a.contact)).await.unwrap();
        idle_until(&mut b, &mut a, "bob takes the new keys", |b| b.client.conversation_epoch(&b.contact).unwrap() == epoch + n).await;
    }
    // Past the slot the receipt was sealed in.
    idle(&mut a, &mut b, Duration::from_millis(2 * SLOT_MS)).await;
    send(&mut b.client, &b.contact, "yes").await;
    send(&mut b.client, &b.contact, "at eight").await;
    idle_until(&mut a, &mut b, "a has both", |a| received(&a.client, &a.contact, "yes") && received(&a.client, &a.contact, "at eight")).await;
    idle_until(&mut b, &mut a, "nothing is left", |b| b.client.pending_deposits() == 0).await;
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A group's receipt came due over Tor, then Tor was turned off while the
/// app runs: it does not leave alone, and a message
/// to another chat neither waits for the receipt nor carries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_receipt_due_over_tor_waits_for_a_message_to_that_group() {
    use qxp_core::model::{GroupKind, OutgoingContent};
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let say = |body: &str| OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    let has = |p: &Peer, group: ConversationId, text: &str| p.client.message_page(group, None, 200).unwrap().iter().any(|m| m.text() == Some(text));
    let group = a.client.create_group("Lunch", GroupKind::Classic).unwrap();
    let group_id = a.client.group_id(group).unwrap();
    let kps = vec![b.client.group_key_package(&group_id, "").unwrap()];
    a.client.add_group_members(group, &kps).await.unwrap();
    let invitations = a.client.group_invitations(group).unwrap();
    b.client.join_group(&invitations[0], "Lunch").await.unwrap();
    a.client.send(group, say("lunch?")).await.unwrap();
    idle_until(&mut b, &mut a, "bob has it", |b| has(b, group, "lunch?")).await;
    idle_until(&mut a, &mut b, "alice's deposits are ordered", |a| a.client.pending_deposits() == 0).await;
    idle_until(&mut b, &mut a, "bob's deposits are ordered", |b| b.client.pending_deposits() == 0).await;
    receipt_due_offline(&planes, &mut b).await;

    b.client.set_deposits_linked(true);
    back_online(&planes, &mut a, &mut b).await;
    let before = next_seq(&planes).await;
    idle(&mut a, &mut b, Duration::from_secs(12)).await;
    assert_eq!(next_seq(&planes).await, before, "the receipt left alone");
    send(&mut b.client, &b.contact, "between us").await;
    idle_until(&mut a, &mut b, "alice reads the other chat", |a| received(&a.client, &a.contact, "between us")).await;
    assert_eq!(next_seq(&planes).await - before, 1, "that message only");

    b.client.send(group, say("on my way")).await.unwrap();
    idle_until(&mut a, &mut b, "delivered with the answer", |a| {
        has(a, group, "on my way") && group_view_of(&a.client, group, "lunch?").status == MessageState::Delivered
    })
    .await;
    assert_eq!(next_seq(&planes).await - before, 2, "the answer carries it");
    assert_eq!(a.client.pending_group_gaps(group).unwrap(), 0);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_receipts_change_nothing() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    receipts_on(&mut a.client, true);
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("carol", "carol long password", "Carol").await.unwrap();
    let mut c_feed = c.connect_feed().await.unwrap();
    let link = c.create_invite().await.unwrap();
    let a_with_c = a.client.accept_invite(&link).await.unwrap();
    sync_until(&mut c, &mut c_feed, "carol joins", |cl| !cl.contacts().is_empty()).await;

    for text in ["first", "second"] {
        send(&mut a.client, &a.contact, text).await;
    }
    send(&mut a.client, &a_with_c, "for carol").await;
    send(&mut b.client, &b.contact, "bob's own").await;
    sync_until(&mut b.client, &mut b.feed, "bob has a's", |cl| received(cl, &b.contact, "second")).await;
    sync_until(&mut a.client, &mut a.feed, "a has bob's", |cl| received(cl, &a.contact, "bob's own") && cl.pending_deposits() == 0).await;
    // Bob's own delivered receipt first, so that what follows is counted
    // against it.
    idle_until(&mut a, &mut b, "bob's delivered receipt", |a| texts_in(&a.client, &a.contact, MessageState::Delivered).len() == 2).await;
    let (first, second) = (id_of(&a.client, &a.contact, "first"), id_of(&a.client, &a.contact, "second"));
    let bobs = id_of(&a.client, &a.contact, "bob's own");
    let carols = id_of(&a.client, &a_with_c, "for carol");

    let code = ContentType::ReadReceipt.code();
    let read = |up_to: MessageId| content::receipt_body(&Receipt { delivered: None, read: Some(up_to) });
    let delivered = |up_to: MessageId| content::receipt_body(&Receipt { delivered: Some(up_to), read: None });
    // Valid MLS from Bob, refused by A: receipts for Bob's own message
    // (read, then delivered), for A's message to Carol (as if its id
    // leaked), for a message never sent, and one whose id is 15 bytes.
    b.client.send_content(&b.contact, code, 1, read(bobs)).await.unwrap();
    b.client.send_content(&b.contact, code, 1, delivered(bobs)).await.unwrap();
    b.client.send_content(&b.contact, code, 1, read(carols)).await.unwrap();
    b.client.send_content(&b.contact, code, 1, delivered(MessageId::from_bytes([0x55; 16]))).await.unwrap();
    let short = proto::encode(&proto::ReceiptBody { delivered_up_to: Vec::new(), read_up_to: vec![0x55; 15] });
    b.client.send_content(&b.contact, code, 1, short).await.unwrap();
    // The newest first, then an older one and the newest again: the read
    // position never goes back, and repeats are counted.
    b.client.send_content(&b.contact, code, 1, read(second)).await.unwrap();
    b.client.send_content(&b.contact, code, 1, read(first)).await.unwrap();
    b.client.send_content(&b.contact, code, 1, read(second)).await.unwrap();
    send(&mut b.client, &b.contact, "after the forgeries").await;
    sync_until(&mut a.client, &mut a.feed, "a hears bob", |cl| received(cl, &a.contact, "after the forgeries")).await;

    let drops = a.client.diagnostics().drops;
    assert_eq!(drops.receipts_refused, 2);
    assert_eq!(drops.unknown_target, 2, "another conversation's message is unknown here");
    assert_eq!(drops.malformed, 1);
    assert_eq!(drops.duplicates, 2);
    assert_eq!((drops.receipts_ignored, drops.mls_refused), (0, 0));
    assert_eq!(read_texts(&a.client, &a.contact), ["first", "second"]);
    assert!(read_texts(&a.client, &a_with_c).is_empty());

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

/// Runs every peer's background work and feed until `done` holds.
async fn group_until(peers: &mut [&mut Peer], what: &str, done: impl Fn(&[&mut Peer]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(45);
    while !done(peers) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        for p in peers.iter_mut() {
            let _ = p.client.maintenance().await;
            if p.client.sync_feed(&mut p.feed, 100).await.unwrap() == FeedStatus::Reconnect {
                p.feed = p.client.connect_feed().await.unwrap();
            }
        }
    }
}

fn group_view_of(client: &Client, group: ConversationId, text: &str) -> qxp_core::model::MessageView {
    let page = client.message_page(group, None, 200).unwrap();
    let record = page.iter().find(|m| m.text() == Some(text)).unwrap_or_else(|| panic!("no {text:?}"));
    client.message_views(std::slice::from_ref(record)).pop().unwrap()
}

fn own_member(client: &Client, group: ConversationId) -> qxp_core::model::MemberRef {
    client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_members_see_delivered_and_who_has_read() {
    use qxp_core::model::{GroupKind, OutgoingContent, SeenBy};
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    // Carol's receipts would wait ten minutes alone: hers ride on her
    // messages.
    let mut carol_config = planes.client_config();
    carol_config.receipt_delay_ms = Some((600_000, 600_000));
    let mut carol = Client::new(carol_config, NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let carol_feed = carol.connect_feed().await.unwrap();
    let mut c = Peer { client: carol, feed: carol_feed, contact: String::new() };
    let say = |body: &str| OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };

    let group = a.client.create_group("Lunch", GroupKind::Classic).unwrap();
    let group_id = a.client.group_id(group).unwrap();
    let kps = vec![b.client.group_key_package(&group_id, "").unwrap(), c.client.group_key_package(&group_id, "").unwrap()];
    a.client.add_group_members(group, &kps).await.unwrap();
    let invitations = a.client.group_invitations(group).unwrap();
    b.client.join_group(&invitations[0], "Lunch").await.unwrap();
    c.client.join_group(&invitations[1], "Lunch").await.unwrap();
    for p in [&mut a, &mut b, &mut c] {
        receipts_on(&mut p.client, true);
    }
    let (bob, carol) = (own_member(&b.client, group), own_member(&c.client, group));

    a.client.send(group, say("lunch?")).await.unwrap();
    let has = |p: &Peer| p.client.message_page(group, None, 200).unwrap().iter().any(|m| m.text() == Some("lunch?"));
    group_until(&mut [&mut a, &mut b, &mut c], "everyone has it", |ps| ps.iter().all(|p| has(p))).await;
    c.client.send(group, say("on my way")).await.unwrap();
    group_until(&mut [&mut a, &mut b, &mut c], "delivered to both", |ps| {
        group_view_of(&ps[0].client, group, "lunch?").status == MessageState::Delivered
    })
    .await;
    assert_eq!(group_view_of(&a.client, group, "lunch?").seen_by, Some(SeenBy::default()));

    let id = |p: &Peer| p.client.message_page(group, None, 200).unwrap().iter().find(|m| m.text() == Some("lunch?")).unwrap().id;
    let (bob_id, carol_id) = (id(&b), id(&c));
    b.client.mark_read(group, bob_id).unwrap();
    group_until(&mut [&mut a, &mut b, &mut c], "seen by bob", |ps| {
        group_view_of(&ps[0].client, group, "lunch?").seen_by.is_some_and(|s| s.count == 1)
    })
    .await;
    let view = group_view_of(&a.client, group, "lunch?");
    assert_eq!((view.status, view.seen_by.unwrap().members), (MessageState::Delivered, vec![bob]));
    c.client.mark_read(group, carol_id).unwrap();
    c.client.send(group, say("see you")).await.unwrap();
    group_until(&mut [&mut a, &mut b, &mut c], "seen by both", |ps| {
        group_view_of(&ps[0].client, group, "lunch?").status == MessageState::Read
    })
    .await;
    let mut both = vec![bob, carol];
    both.sort_unstable();
    assert_eq!(group_view_of(&a.client, group, "lunch?").seen_by, Some(SeenBy { count: 2, members: both }));

    // Others' messages carry no list; one receipt per member said both
    // delivered and read at most once each.
    let on_bob = group_view_of(&b.client, group, "lunch?");
    assert_eq!((on_bob.status, on_bob.seen_by), (MessageState::Received, None));
    let receipts = b.client.diagnostics().receipts_sent;
    assert!((1..=2).contains(&receipts), "{receipts}");
    let carol_counts = c.client.diagnostics();
    assert_eq!((carol_counts.receipts_sent, carol_counts.receipts_carried), (0, 2), "both carried");
    let drops = a.client.diagnostics().drops;
    assert_eq!((drops.receipts_refused, drops.receipts_ignored, drops.group_refused), (0, 0, 0), "{drops:?}");

    // Alice turns read receipts off: she sees delivery, not who read.
    receipts_on(&mut a.client, false);
    let view = group_view_of(&a.client, group, "lunch?");
    assert_eq!((view.status, view.seen_by), (MessageState::Delivered, None));

    for p in [a, b, c] {
        p.feed.close().await;
    }
    planes.cleanup().await;
}

//! Every message arrives, the last one included (an old bug: the
//! receiver dropped the last message of a burst, and the first message
//! after an unblock). Two real clients on the real planes.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::HashSet;

use common::{pair, pair_of_configs, pair_with, pair_with_config, received, send, sync_until, FeedMeter, NativePlatform, Options, Planes, Proxy};
use common::linkability::{entry_slots, subscription};
use qxp_core::client::{Client, ClientEvent};
use qxp_core::model::{AppContent, Author, ContactKeyId, ContentType, MessageId};

fn all_received(c: &Client, contact: &str, prefix: &str, n: usize) -> bool {
    (1..=n).all(|i| received(c, contact, &format!("{prefix}-{i:03}")))
}

/// One step of a live client: background work, then the feed.
async fn step(c: &mut Client, feed: &mut qxp_core::client::feedconn::FeedConn, idle_ms: u64) {
    let _ = c.maintenance().await;
    if c.sync_feed(feed, idle_ms).await.unwrap() == qxp_core::client::feedconn::FeedStatus::Reconnect {
        *feed = c.connect_feed().await.unwrap();
    }
}

fn missing(c: &Client, contact: &str, prefix: &str, n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("{prefix}-{i:03}")).filter(|m| !received(c, contact, m)).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_directions_at_once_every_message_arrives() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    const N: usize = 100;
    for i in 1..=N {
        a.client.send_text(&a.contact, &format!("a2b-{i:03}")).await.unwrap();
        b.client.send_text(&b.contact, &format!("b2a-{i:03}")).await.unwrap();
        if i % 10 == 0 {
            // Both follow the feed now and then, as live clients do.
            step(&mut a.client, &mut a.feed, 50).await;
            step(&mut b.client, &mut b.feed, 50).await;
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while !(all_received(&b.client, &b.contact, "a2b", N) && all_received(&a.client, &a.contact, "b2a", N)) {
        if std::time::Instant::now() >= deadline {
            for m in a.client.messages(&a.contact).iter().filter(|m| m.from_me()).take(12) {
                eprintln!("A sent {} status {:?} seq {:?}", m.text().unwrap_or_default(), m.status, m.seq);
            }
            for m in b.client.messages(&b.contact).iter().filter(|m| !m.from_me()).take(12) {
                eprintln!("B got {} seq {:?}", m.text().unwrap_or_default(), m.seq);
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "missing at B: {:?}; missing at A: {:?}; A diag {:?}; B diag {:?}",
            missing(&b.client, &b.contact, "a2b", N),
            missing(&a.client, &a.contact, "b2a", N),
            a.client.diagnostics(),
            b.client.diagnostics()
        );
        step(&mut a.client, &mut a.feed, 200).await;
        step(&mut b.client, &mut b.feed, 200).await;
    }
    for events in [a.client.drain_events(), b.client.drain_events()] {
        assert!(!events.iter().any(|e| matches!(e, ClientEvent::Alarm { .. })), "{events:?}");
    }
    // Nothing addressed to either client was dropped (the counters make a
    // drop visible).
    for c in [&a.client, &b.client] {
        let d = c.diagnostics();
        assert_eq!((d.drops.mls_refused, d.drops.wrong_slot, d.drops.wrong_key), (0, 0, 0), "{d:?}");
    }
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_message_after_an_unblock_arrives() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    for i in 1..=10 {
        send(&mut a.client, &a.contact, &format!("before-{i:03}")).await;
    }
    sync_until(&mut b.client, &mut b.feed, "before", |c| all_received(c, &b.contact, "before", 10)).await;
    b.client.block(&b.contact).unwrap();
    for i in 1..=5 {
        send(&mut a.client, &a.contact, &format!("blocked-{i:03}")).await;
    }
    let target = {
        let _ = a.client.sync_feed(&mut a.feed, 500).await.unwrap();
        a.client.feed_state().tree_size()
    };
    sync_until(&mut b.client, &mut b.feed, "past the blocked ones", |c| c.feed_state().tree_size() >= target).await;
    b.client.unblock(&b.contact).unwrap();
    send(&mut a.client, &a.contact, "after-001").await;
    sync_until(&mut b.client, &mut b.feed, "after unblock", |c| received(c, &b.contact, "after-001")).await;
    // And the other way.
    send(&mut b.client, &b.contact, "reply-001").await;
    sync_until(&mut a.client, &mut a.feed, "reply", |c| received(c, &a.contact, "reply-001")).await;
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A connection receives only the items of the buckets it watches (one
/// entry per conversation epoch and slot). A third client online receives
/// none of a conversation that is not its own; the recipient receives one
/// item per message. Counted on the wire, from what each connection asked
/// to watch and what it was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_receives_only_the_items_of_its_entries() {
    let planes = Planes::start(Options::default()).await;
    let (a_meter, b_meter, carol_meter) = (FeedMeter::default(), FeedMeter::default(), FeedMeter::default());
    let (mut a, mut b) = pair_with(
        &planes,
        NativePlatform::metered(a_meter.clone(), None),
        NativePlatform::metered(b_meter.clone(), None),
    )
    .await;
    let mut carol = Client::new(planes.client_config(), NativePlatform::metered(carol_meter.clone(), None), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    // B is idle before the burst (nothing of the pairing still on its way).
    for _ in 0..3 {
        let _ = b.client.sync_feed(&mut b.feed, 300).await.unwrap();
    }
    let carol_before = carol.diagnostics().feed_counts.items;
    let b_before = b.client.diagnostics().feed_counts.items;
    let b_items_before = b_meter.lock().unwrap().item_labels.len();
    let from_seq = common::next_seq(&planes).await;
    const N: usize = 20;
    for i in 1..=N {
        send(&mut a.client, &a.contact, &format!("only-{i:03}")).await;
    }
    sync_until(&mut b.client, &mut b.feed, "all", |c| all_received(c, &b.contact, "only", N)).await;
    // Carol follows the feed meanwhile: checkpoints, never these items.
    for _ in 0..10 {
        let _ = carol.sync_feed(&mut carol_feed, 100).await.unwrap();
    }
    assert!(carol.diagnostics().feed_counts.checkpoints > 0);
    assert_eq!(carol.diagnostics().feed_counts.items, carol_before, "{:?}", carol.diagnostics());
    let got = b.client.diagnostics().feed_counts.items - b_before;
    // The messages, and at most a self update and its pointer besides.
    assert!((N as u64..=N as u64 + 4).contains(&got), "B received {got} items for {N} messages");
    for c in [&a.client, &b.client] {
        assert_eq!(c.diagnostics().drops.proof_missing, 0);
    }

    // On the wire: every item received was under an entry its connection
    // watched; Carol, in no conversation, watched none.
    for (name, client, meter) in [("A", &a.client, &a_meter), ("B", &b.client, &b_meter), ("Carol", &carol, &carol_meter)] {
        let m = meter.lock().unwrap();
        let foreign = m.item_labels.iter().filter(|l| !m.watches(l)).count();
        assert_eq!(foreign, 0, "{name} received {foreign} items of entries it never watched");
        assert_eq!(client.diagnostics().watch_left_out, 0, "{name}");
    }
    assert!(carol_meter.lock().unwrap().watched.is_empty());
    assert!(a_meter.lock().unwrap().watched.iter().all(|e| e.bits() == 17 + 14), "slot entries of b = 14 bits");
    // Carol, a stranger to the conversation, received no item at all.
    let carol_items = carol_meter.lock().unwrap().item_labels.len();
    assert_eq!(carol_items, 0, "Carol received {carol_items} items");
    // B received exactly the conversation's items of the burst: each one
    // once, and only for labels it watched (items deposited at the end,
    // e.g. a self update, may still be on their way: bounded wait).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let (b_burst, owed) = loop {
        let burst = common::item_labels_since(&planes, from_seq).await;
        let m = b_meter.lock().unwrap().clone();
        let b_burst: Vec<[u8; 32]> = m.item_labels[b_items_before..].to_vec();
        let owed = burst.iter().filter(|l| m.watches(l)).count();
        if b_burst.len() >= owed || std::time::Instant::now() >= deadline {
            break (b_burst, owed);
        }
        let _ = b.client.sync_feed(&mut b.feed, 200).await.unwrap();
    };
    assert!(owed >= N, "{owed} items of B's labels for {N} messages");
    assert_eq!(b_burst.len(), owed, "B received {} items, owed {owed}", b_burst.len());
    assert_eq!(b_burst.iter().collect::<HashSet<_>>().len(), b_burst.len(), "an item received twice");
    carol_feed.close().await;
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// The client configuration as shipped: every delay and the token reserve
/// at their defaults (send shaping on), only the endpoints and keys of
/// these planes.
fn production_config(planes: &Planes) -> qxp_core::client::ClientConfig {
    let mut json = serde_json::to_value(planes.client_config()).unwrap();
    let fields = json.as_object_mut().unwrap();
    for test_value in [
        "tokenBatch",
        "tokenReserve",
        "depositBurst",
        "refillDelayMs",
        "flushDelayMs",
        "proofDelayMs",
        "reactionDelayMs",
        "sendDelayMs",
    ] {
        assert!(fields.remove(test_value).is_some(), "{test_value}");
    }
    serde_json::from_value(json).unwrap()
}

fn percentile(sorted: &[std::time::Duration], p: usize) -> std::time::Duration {
    sorted[(sorted.len() * p).div_ceil(100).saturating_sub(1)]
}

/// With send shaping on and the shipped
/// token settings, a 200-message burst never waits for a token refill and
/// every deposit is acknowledged within p95 5 s, p99 10 s of "send".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_200_message_burst_is_acknowledged_within_seconds_with_shaping_on() {
    use qxp_core::client::MessageStatus;
    use qxp_core::tokens::Context;
    use std::time::{Duration, Instant};

    let planes = Planes::start(Options::default()).await;
    let (a, b) = pair(&planes).await;
    let config = production_config(&planes);
    assert!(config.send_delay().1 > 0, "shaping on");
    let common::Peer { client: mut old, feed: old_feed, contact } = a;
    old_feed.close().await;
    let saved = old.export_state().unwrap();
    let mut alice = Client::new(config.clone(), NativePlatform::boxed(), Some(&saved)).unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    // The reserve a login fills.
    let held = alice.token_count(Context::Deposit);
    alice
        .refill_tokens(Context::Deposit, qxp_planes::today(), u32::try_from(config.refill_count(Context::Deposit, held)).unwrap())
        .await
        .unwrap();
    assert!(alice.token_count(Context::Deposit) >= 200, "{}", alice.token_count(Context::Deposit));
    let guichet = planes.proxy.opened("/v2/guichet/rpc");

    const N: usize = 200;
    let mut sent: Vec<Instant> = Vec::with_capacity(N);
    let mut acked: Vec<Option<Duration>> = vec![None; N];
    let text = |i: usize| format!("burst-{i:03}");
    let note_acks = |alice: &Client, sent: &[Instant], acked: &mut [Option<Duration>]| {
        for (i, at) in sent.iter().enumerate() {
            if acked[i].is_none()
                && matches!(
                    common::status_of(alice, &contact, &text(i)),
                    Some(MessageStatus::Acked | MessageStatus::Included)
                )
            {
                acked[i] = Some(at.elapsed());
            }
        }
    };
    for i in 0..N {
        sent.push(Instant::now());
        alice.send_text(&contact, &text(i)).await.unwrap();
        // The worker runs the maintenance on a timer between user actions.
        if i % 10 == 9 {
            alice.maintenance().await.unwrap();
            note_acks(&alice, &sent, &mut acked);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    while acked.iter().any(Option::is_none) {
        assert!(
            Instant::now() < deadline,
            "{} of {N} never acknowledged; {:?}",
            acked.iter().filter(|a| a.is_none()).count(),
            alice.diagnostics()
        );
        step(&mut alice, &mut alice_feed, 50).await;
        note_acks(&alice, &sent, &mut acked);
    }
    assert_eq!(planes.proxy.opened("/v2/guichet/rpc"), guichet, "no refill during the burst");
    let mut latencies: Vec<Duration> = acked.into_iter().flatten().collect();
    latencies.sort();
    let (p50, p95, p99) = (percentile(&latencies, 50), percentile(&latencies, 95), percentile(&latencies, 99));
    eprintln!(
        "deposit acknowledgement of {N}: p50 {p50:?} p95 {p95:?} p99 {p99:?} max {:?}; deposits shed {}; {:?}",
        latencies[N - 1],
        planes.poste.hub.deposits_shed(),
        alice.diagnostics()
    );
    assert!(p95 <= Duration::from_secs(5), "p95 {p95:?}");
    assert!(p99 <= Duration::from_secs(10), "p99 {p99:?}");
    alice_feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Content from a newer client (type 99, and a known type with a newer
/// body schema) is shown as "update to read", counted, never dropped
/// unseen, and the conversation goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_content_type_is_shown_as_unsupported() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let future = b.client.send_content(&b.contact, 99, 1, vec![7; 40]).await.unwrap();
    let newer_text = b.client.send_content(&b.contact, ContentType::Text.code(), 3, vec![1, 2, 3]).await.unwrap();
    // Authentic but malformed: a text body that does not decode, an empty one.
    b.client.send_content(&b.contact, ContentType::Text.code(), 1, vec![0xc3, 0x28]).await.unwrap();
    b.client.send_content(&b.contact, ContentType::Text.code(), 1, Vec::new()).await.unwrap();
    send(&mut b.client, &b.contact, "after the unknown one").await;
    sync_until(&mut a.client, &mut a.feed, "next message", |c| received(c, &a.contact, "after the unknown one")).await;
    let drops = a.client.diagnostics().drops;
    assert_eq!((drops.unsupported, drops.malformed, drops.mls_refused), (2, 2, 0));
    let shown: Vec<(MessageId, AppContent)> =
        a.client.messages(&a.contact).iter().map(|m| (m.id, m.content.to_app(m.id))).collect();
    assert_eq!(shown.len(), 3, "the malformed ones are not shown");
    assert_eq!(shown[0], (MessageId::from_bytes(future), AppContent::Unsupported { content_type: 99, schema: 1 }));
    assert_eq!(shown[1], (MessageId::from_bytes(newer_text), AppContent::Unsupported { content_type: 1, schema: 3 }));
    // Every message carries the authenticated sender: one leaf, and the
    // hash of the contact key the conversation was opened with.
    let peer_ik = a.client.contacts()[0].peer_ik;
    let contact_key = ContactKeyId::from_bytes(qxp_core::kdf::sha256(&[peer_ik.as_slice()]));
    let authors: HashSet<Author> = a.client.messages(&a.contact).iter().map(|m| m.author).collect();
    assert_eq!(authors.len(), 1);
    assert!(matches!(authors.iter().next(), Some(Author::Peer { leaf: 0 | 1, contact_key: k }) if *k == contact_key));
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A receiver connected but not reading while its contact sends a burst of
/// 200, and a sender that does not follow its feed meanwhile: the sender's
/// self update after 50 messages stays unconfirmed, so it keeps writing in
/// its old epoch. Every message reaches the receiver once it reads, the
/// last one included, and nothing is dropped on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_200_message_burst_to_a_receiver_not_reading_arrives_whole() {
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        ..Options::default()
    })
    .await;
    let (mut a, mut b) = pair(&planes).await;
    let epoch_before = common::epoch(&b.client);
    const N: usize = 200;
    for i in 1..=N {
        a.client.send_text(&a.contact, &format!("burst-{i:03}")).await.unwrap();
        let _ = a.client.maintenance().await;
    }
    // A's self update went out with the burst and is not confirmed yet:
    // everything after it was written in the old epoch, which B keeps
    // watching after it applies the commit.
    assert!(a.client.state().groups[0].pending_commit_label.is_some(), "no self update during the burst");
    assert_eq!(common::epoch(&a.client), epoch_before);
    // Then A follows its feed: its self update is confirmed.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while a.client.state().pending.iter().any(|p| p.acked_seq.is_none()) || common::epoch(&a.client) == epoch_before {
        assert!(std::time::Instant::now() < deadline, "A never settled: {:?}", a.client.diagnostics());
        step(&mut a.client, &mut a.feed, 100).await;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while !all_received(&b.client, &b.contact, "burst", N) {
        if std::time::Instant::now() >= deadline {
            panic!(
                "missing at B: {:?}; B epoch {} -> {}; A epoch {}; B diag {:?}",
                missing(&b.client, &b.contact, "burst", N),
                epoch_before,
                common::epoch(&b.client),
                common::epoch(&a.client),
                b.client.diagnostics()
            );
        }
        step(&mut b.client, &mut b.feed, 200).await;
    }
    for i in 1..=N {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("burst-{i:03}")), 1, "burst-{i:03}");
    }
    let alarms: Vec<ClientEvent> = b.client.drain_events().into_iter().filter(|e| matches!(e, ClientEvent::Alarm { .. })).collect();
    assert!(alarms.is_empty(), "{alarms:?}; {:?}", b.client.diagnostics());
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Entries added on a live connection (here the new epoch's, after A's
/// self update) get their stored items from the start of the connection.
/// B's connection ends before that catch-up arrives, after a checkpoint
/// covering A's whole burst in the new epoch was verified. The next
/// connection must still get the burst, and nothing handled before twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_lost_before_the_catch_up_of_new_entries_loses_nothing() {
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        checkpoint_push_ms: 500,
        ..Options::default()
    })
    .await;
    let relay = common::hostile::FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut a, mut b) = pair_with_config(&planes, bob_config).await;
    for i in 1..=5 {
        send(&mut a.client, &a.contact, &format!("before-{i:03}")).await;
    }
    sync_until(&mut b.client, &mut b.feed, "before", |c| all_received(c, &b.contact, "before", 5)).await;

    let epoch_before = common::epoch(&b.client);
    relay.hold_watch_adds(true);
    a.client.self_update(&a.contact).await.unwrap();
    sync_until(&mut a.client, &mut a.feed, "A merges its commit", |c| common::epoch(c) != epoch_before).await;
    sync_until(&mut b.client, &mut b.feed, "B applies it", |c| common::epoch(c) != epoch_before).await;
    const N: usize = 40;
    for i in 1..=N {
        a.client.send_text(&a.contact, &format!("tail-{i:03}")).await.unwrap();
        let _ = a.client.maintenance().await;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while a.client.state().pending.iter().any(|p| p.acked_seq.is_none()) {
        assert!(std::time::Instant::now() < deadline, "A never settled: {:?}", a.client.diagnostics());
        step(&mut a.client, &mut a.feed, 100).await;
    }
    let end = u64::try_from(common::next_seq(&planes).await).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        b.client.export_state().unwrap();
        let handled = b.client.state().ext.feed_progress.handled_until;
        if relay.watch_adds_held() > 0 && handled >= end {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "burst not covered: handled_until {handled}, end {end}");
        step(&mut b.client, &mut b.feed, 200).await;
    }
    assert!(!received(&b.client, &b.contact, "tail-001"), "a new-epoch entry reached the Poste");
    // The app closes; it comes back on a connection that passes WATCH_ADD.
    b.feed.close().await;
    relay.hold_watch_adds(false);
    b.feed = b.client.connect_feed().await.unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !all_received(&b.client, &b.contact, "tail", N) {
        assert!(
            std::time::Instant::now() < deadline,
            "missing at B: {:?}; B diag {:?}",
            missing(&b.client, &b.contact, "tail", N),
            b.client.diagnostics()
        );
        step(&mut b.client, &mut b.feed, 200).await;
    }
    for i in 1..=N {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("tail-{i:03}")), 1, "tail-{i:03}");
    }
    for i in 1..=5 {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("before-{i:03}")), 1, "before-{i:03}");
    }
    let alarms: Vec<ClientEvent> = b.client.drain_events().into_iter().filter(|e| matches!(e, ClientEvent::Alarm { .. })).collect();
    assert!(alarms.is_empty(), "{alarms:?}; {:?}", b.client.diagnostics());
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// B's self update is ordered and merged by B, then A, not reading its
/// feed, writes a burst of `n` in the old epoch; returns once the Guichet
/// acknowledged every deposit of A.
async fn burst_after_own_merge(planes: &Planes, n: usize) -> (common::Peer, common::Peer) {
    let (mut a, mut b) = pair(planes).await;
    let epoch_before = common::epoch(&b.client);
    b.client.self_update(&b.contact).await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "B merges its own commit", |c| common::epoch(c) != epoch_before).await;
    for i in 1..=n {
        send(&mut a.client, &a.contact, &format!("old-{i:03}")).await;
    }
    assert_eq!(common::epoch(&a.client), epoch_before, "A saw the commit before its burst");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while a.client.state().pending.iter().any(|p| p.acked_seq.is_none()) {
        assert!(std::time::Instant::now() < deadline, "A's burst never acknowledged: {:?}", a.client.diagnostics());
        let _ = a.client.maintenance().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    (a, b)
}

/// B keeps watching the old epoch after it merged its own commit, until A
/// writes in the new one: a burst of 140 that A wrote in the old epoch
/// meanwhile arrives whole, the last included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_in_the_old_epoch_after_our_self_update_arrives_whole() {
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        ..Options::default()
    })
    .await;
    const N: usize = 140;
    let (a, mut b) = burst_after_own_merge(&planes, N).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !all_received(&b.client, &b.contact, "old", N) {
        assert!(
            std::time::Instant::now() < deadline,
            "missing at B: {:?}; B diag {:?}",
            missing(&b.client, &b.contact, "old", N),
            b.client.diagnostics()
        );
        step(&mut b.client, &mut b.feed, 200).await;
    }
    for i in 1..=N {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("old-{i:03}")), 1, "old-{i:03}");
    }
    let alarms: Vec<ClientEvent> = b.client.drain_events().into_iter().filter(|e| matches!(e, ClientEvent::Alarm { .. })).collect();
    assert!(alarms.is_empty(), "{alarms:?}; {:?}", b.client.diagnostics());
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Slots of 2 s: messages sent while the receiver reads, then while it is
/// offline for several slots, cross slot boundaries. A new connection opens
/// for each slot; after the offline period a catch-up connection fetches
/// every slot missed since the last one was known complete. Each message
/// arrives once and nothing is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_across_slot_boundaries_arrive_once() {
    use std::time::{Duration, Instant};
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        slot_ms: 2_000,
        rotation_window_ms: 500,
        ..Options::default()
    })
    .await;
    let (mut a, mut b) = pair(&planes).await;
    let first_slot = b.client.slot_now();
    const LIVE: usize = 24;
    for i in 1..=LIVE {
        send(&mut a.client, &a.contact, &format!("live-{i:03}")).await;
        let until = Instant::now() + Duration::from_millis(300);
        while Instant::now() < until {
            step(&mut b.client, &mut b.feed, 50).await;
        }
    }
    sync_until(&mut b.client, &mut b.feed, "live", |c| all_received(c, &b.contact, "live", LIVE)).await;
    assert!(b.client.slot_now() >= first_slot + 3, "the sends crossed fewer than three boundaries");

    b.feed.close().await;
    let offline_slot = b.client.slot_now();
    const OFFLINE: usize = 10;
    for i in 1..=OFFLINE {
        send(&mut a.client, &a.contact, &format!("offline-{i:03}")).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while a.client.state().pending.iter().any(|p| p.acked_seq.is_none()) {
        assert!(Instant::now() < deadline, "A never settled: {:?}", a.client.diagnostics());
        let _ = a.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    while b.client.slot_now() < offline_slot + 3 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    b.feed = b.client.connect_feed().await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "offline", |c| all_received(c, &b.contact, "offline", OFFLINE)).await;
    for (prefix, n) in [("live", LIVE), ("offline", OFFLINE)] {
        for i in 1..=n {
            assert_eq!(common::copies(&b.client, &b.contact, &format!("{prefix}-{i:03}")), 1, "{prefix}-{i:03}");
        }
    }
    let alarms: Vec<ClientEvent> = b.client.drain_events().into_iter().filter(|e| matches!(e, ClientEvent::Alarm { .. })).collect();
    assert!(alarms.is_empty(), "{alarms:?}; {:?}", b.client.diagnostics());
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    assert_eq!((d.watch_left_out, d.counter_gaps), (0, 0), "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Slots of 3 s with a 0.75 s rotation window: both clients write while
/// their feeds rotate through ten boundaries, two connections open in each
/// window. Every message arrives once, nothing is dropped, no alarm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_across_boundaries_loses_and_shows_nothing_twice() {
    use std::time::{Duration, Instant};
    const BOUNDARIES: u64 = 10;
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        slot_ms: 3_000,
        rotation_window_ms: 750,
        ..Options::default()
    })
    .await;
    let (mut a, mut b) = pair(&planes).await;
    let first = b.client.slot_now();
    let mut slots_a = HashSet::new();
    let mut slots_b = HashSet::new();
    let mut overlaps = 0u32;
    let mut sent = 0usize;
    while b.client.slot_now() < first + BOUNDARIES {
        sent += 1;
        send(&mut a.client, &a.contact, &format!("a-{sent:03}")).await;
        send(&mut b.client, &b.contact, &format!("b-{sent:03}")).await;
        let until = Instant::now() + Duration::from_millis(250);
        while Instant::now() < until {
            step(&mut a.client, &mut a.feed, 20).await;
            step(&mut b.client, &mut b.feed, 20).await;
            slots_a.insert(a.feed.slot());
            slots_b.insert(b.feed.slot());
            if b.feed.connections() == 2 {
                overlaps += 1;
            }
        }
    }
    sync_until(&mut b.client, &mut b.feed, "a's messages", |c| all_received(c, &b.contact, "a", sent)).await;
    sync_until(&mut a.client, &mut a.feed, "b's messages", |c| all_received(c, &a.contact, "b", sent)).await;
    // A client may rotate past the first slot before the loop first looks.
    assert!(
        slots_a.len() as u64 >= BOUNDARIES && slots_b.len() as u64 >= BOUNDARIES,
        "{slots_a:?} {slots_b:?}; a {:?}; b {:?}",
        a.client.diagnostics(),
        b.client.diagnostics()
    );
    // A slot left incomplete when its connection closed (an unanswered
    // proof under load) is fetched again on a catch-up connection.
    eprintln!(
        "catch-up connections: a {}, b {}",
        a.client.diagnostics().feed_counts.catch_ups,
        b.client.diagnostics().feed_counts.catch_ups
    );
    assert!(overlaps > 0, "the old and new connections never overlapped");
    for i in 1..=sent {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("a-{i:03}")), 1, "a-{i:03}");
        assert_eq!(common::copies(&a.client, &a.contact, &format!("b-{i:03}")), 1, "b-{i:03}");
    }
    for peer in [&mut a, &mut b] {
        let alarms: Vec<ClientEvent> = peer.client.drain_events().into_iter().filter(|e| matches!(e, ClientEvent::Alarm { .. })).collect();
        assert!(alarms.is_empty(), "{alarms:?}; {:?}", peer.client.diagnostics());
        let d = peer.client.diagnostics();
        assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
        assert_eq!((d.watch_left_out, d.counter_gaps), (0, 0), "{d:?}");
    }
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Slots of 2 s and a send-time shaping of 4.5 s: a message leaves at
/// least two slots after it was written, when the receiver no longer
/// watches the slot it was first sealed in. It is sealed again under the
/// current slot before its first send and arrives once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_held_past_its_slot_is_sealed_again() {
    use std::time::{Duration, Instant};
    use sqlx::Row;
    let planes = Planes::start(Options {
        slot_ms: 2_000,
        rotation_window_ms: 500,
        ..Options::default()
    })
    .await;
    let mut alice_config = planes.client_config();
    alice_config.send_delay_ms = Some((4_500, 4_500));
    let (mut a, mut b) = pair_of_configs(alice_config, planes.client_config()).await;
    let written = a.client.slot_now();
    send(&mut a.client, &a.contact, "held").await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while !received(&b.client, &b.contact, "held") {
        assert!(Instant::now() < deadline, "never arrived: {:?}", b.client.diagnostics());
        step(&mut a.client, &mut a.feed, 50).await;
        step(&mut b.client, &mut b.feed, 50).await;
    }
    let mut db = planes.poste_db().await;
    let row = sqlx::query("SELECT label FROM feed_items ORDER BY seq DESC LIMIT 1").fetch_one(&mut db).await.unwrap();
    let label: [u8; 32] = row.get::<Vec<u8>, _>("label").try_into().unwrap();
    let sealed = qxp_core::label::full_slot(qxp_core::label::label_slot(&label), a.client.slot_now());
    assert!(sealed >= written + 2, "sealed in slot {sealed}, written in {written}");
    assert_eq!(common::copies(&b.client, &b.contact, "held"), 1);
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// An open invitation is watched as one entry per slot, not one fixed
/// label for its whole lifetime (a stable pseudonym of the inviter): the
/// reply written two slots after the invitation carries a label of the
/// slot it was written in, under the invitation's keys, and the inviter
/// still finds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invitation_replies_use_slot_labels() {
    use std::time::{Duration, Instant};
    use sqlx::Row;
    let planes = Planes::start(Options {
        slot_ms: 2_000,
        rotation_window_ms: 500,
        ..Options::default()
    })
    .await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let created = alice.slot_now();
    let secret = alice.state().invites[0].secret;
    let deadline = Instant::now() + Duration::from_secs(30);
    while alice.slot_now() < created + 2 {
        assert!(Instant::now() < deadline, "slots do not advance");
        step(&mut alice, &mut alice_feed, 100).await;
    }
    let bob_feed = bob.connect_feed().await.unwrap();
    let answered = bob.slot_now();
    bob.accept_invite(&link).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;

    let keys = qxp_core::envelope::invite_keys(&secret).unwrap().reply;
    let mut db = planes.poste_db().await;
    let labels: Vec<[u8; 32]> = sqlx::query("SELECT label FROM feed_items")
        .fetch_all(&mut db)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<Vec<u8>, _>("label").try_into().unwrap())
        .filter(|l| keys.matches(l))
        .collect();
    assert_eq!(labels.len(), 1, "one reply under the invitation's keys");
    // Sealed when Bob deposited it, between his answer and now.
    let slot = qxp_core::label::full_slot(qxp_core::label::label_slot(&labels[0]), bob.slot_now());
    assert!(slot >= answered && answered >= created + 2, "reply sealed in slot {slot}, invitation of slot {created}");
    // The tag the inviter watches changes from slot to slot.
    let tags: HashSet<u32> = (created..created + 4).map(|s| keys.tag(s, 24).unwrap()).collect();
    assert_eq!(tags.len(), 4);
    let d = alice.diagnostics();
    assert_eq!((d.drops.wrong_slot, d.drops.wrong_key, d.feed_counts.rejected), (0, 0, 0), "{d:?}");
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// Waits, off line, until the server is past the rotation window of the
/// slot after `slot` + `slots` - 1 and the client's half-window margin
/// after it (the live connection then serves its slot alone).
async fn away_for(slot: u64, slots: u64, window_ms: u64, slot_ms: u64) {
    loop {
        let now = qxp_planes::now_ms();
        if now / slot_ms >= slot + slots && now % slot_ms > window_ms * 3 / 2 + 200 && now % slot_ms < slot_ms - window_ms - 200 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// A client back after three
/// slots fetches them on a catch-up connection of its own, which asks only
/// the missed slots and closes once every request ended; the live
/// connection never asks for a missed slot. Every message shows once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_back_after_three_slots_catches_up_on_a_separate_connection() {
    use common::hostile::{FeedLog, FeedRelay};
    use std::time::{Duration, Instant};
    const SLOT_MS: u64 = 2_000;
    const WINDOW_MS: u64 = 500;
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        slot_ms: SLOT_MS,
        rotation_window_ms: WINDOW_MS,
        ..Options::default()
    })
    .await;
    let log = FeedLog::new();
    let relay = FeedRelay::start_logged(format!("{}/v2/poste/feed", planes.ws_base), None, log.clone(), 1).await;
    let mut config = planes.client_config();
    config.poste_feed_url = relay.url.clone();
    let (mut a, mut b) = pair_with_config(&planes, config).await;
    send(&mut a.client, &a.contact, "before-001").await;
    sync_until(&mut b.client, &mut b.feed, "before", |c| received(c, &b.contact, "before-001")).await;
    // Known complete up to the slot it reads now.
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.client.state().ext.watch_from_slot < Some(b.feed.slot()) {
        assert!(Instant::now() < deadline, "watch floor never reached the live slot");
        step(&mut b.client, &mut b.feed, 50).await;
    }
    b.feed.close().await;
    let offline = b.client.slot_now();
    const AWAY: usize = 6;
    for i in 1..=AWAY {
        send(&mut a.client, &a.contact, &format!("away-{i:03}")).await;
        tokio::time::sleep(Duration::from_millis(1_000)).await;
    }
    while a.client.state().pending.iter().any(|p| p.acked_seq.is_none()) {
        assert!(Instant::now() < deadline + Duration::from_secs(30), "A never settled");
        let _ = a.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    away_for(offline, 3, WINDOW_MS, SLOT_MS).await;

    let back = log.now_ms();
    b.feed = b.client.connect_feed().await.unwrap();
    let live_slot = b.feed.slot();
    let missed = b.client.catch_up_slots(&b.feed).expect("slots were missed");
    assert!(*missed.start() <= offline && *missed.end() == live_slot - 1, "{missed:?}, live {live_slot}");
    sync_until(&mut b.client, &mut b.feed, "caught up", |c| all_received(c, &b.contact, "away", AWAY)).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.feed.catching_up() {
        assert!(Instant::now() < deadline, "the catch-up connection never ended: {:?}", b.client.diagnostics());
        step(&mut b.client, &mut b.feed, 50).await;
    }
    for i in 1..=AWAY {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("away-{i:03}")), 1, "away-{i:03}");
    }
    assert!(b.client.state().ext.watch_from_slot >= Some(live_slot), "{:?}", b.client.state().ext.watch_from_slot);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let missed_fields: std::collections::BTreeSet<u16> = missed.clone().map(|s| u16::try_from(s & 0xffff).unwrap()).collect();
    let after: Vec<_> = log.connections().into_iter().filter(|c| c.opened_ms >= back).collect();
    let (catch_ups, lives): (Vec<_>, Vec<_>) = after.iter().partition(|c| subscription(c).map(|s| s.0) == Some(qxp_wire::body::SUBSCRIBE_CATCH_UP));
    assert_eq!(catch_ups.len(), 1, "one catch-up connection: {after:?}");
    let catch_up = catch_ups[0];
    assert!(catch_up.closed_ms.is_some(), "closed after its last END");
    let asked = entry_slots(catch_up);
    assert!(!asked.is_empty() && asked.is_subset(&missed_fields), "catch-up asked {asked:?}, missed {missed_fields:?}");
    assert!(!catch_up.records.iter().any(|r| r.op == qxp_wire::op::WATCH_DEL || r.op == qxp_wire::op::WATCH_SET));
    for live in lives {
        let asked = entry_slots(live);
        assert!(asked.is_disjoint(&missed_fields), "a live connection asked a missed slot: {asked:?}");
    }
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    let events = b.client.drain_events();
    assert!(!events.iter().any(|e| matches!(e, ClientEvent::Alarm { .. } | ClientEvent::Lost { .. })), "{events:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A client whose connection dropped before the end of a slot and that
/// comes back right after the boundary, while the Poste still admits
/// deposits for the slot before: its new live connection watches its own
/// slot only (an entry of the slot before would link it to the connection
/// that watched it), and the slot before comes on a catch-up connection
/// once the Poste closed it. The message sent meanwhile shows once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnect_right_after_a_boundary_fetches_the_slot_before_apart() {
    use common::hostile::{FeedLog, FeedRelay};
    use common::linkability::live_entries_of_other_slots;
    use std::time::{Duration, Instant};
    const SLOT_MS: u64 = 2_000;
    const WINDOW_MS: u64 = 500;
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        slot_ms: SLOT_MS,
        rotation_window_ms: WINDOW_MS,
        ..Options::default()
    })
    .await;
    let log = FeedLog::new();
    let relay = FeedRelay::start_logged(format!("{}/v2/poste/feed", planes.ws_base), None, log.clone(), 1).await;
    let mut config = planes.client_config();
    config.poste_feed_url = relay.url.clone();
    let (mut a, mut b) = pair_with_config(&planes, config).await;
    // Known complete up to the live slot (1.5 windows after its start
    // once the slot before closed), early enough that the message is
    // sealed in it.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(Instant::now() < deadline, "watch floor never reached the live slot");
        step(&mut b.client, &mut b.feed, 50).await;
        let now = qxp_planes::now_ms();
        if b.client.state().ext.watch_from_slot >= Some(now / SLOT_MS) && now % SLOT_MS < 1_700 {
            break;
        }
    }
    b.feed.close().await;
    let offline = qxp_planes::now_ms() / SLOT_MS;
    send(&mut a.client, &a.contact, "late-001").await;
    while a.client.state().pending.iter().any(|p| p.acked_seq.is_none()) {
        assert!(Instant::now() < deadline + Duration::from_secs(30), "A never settled");
        let _ = a.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Back in the next slot, before the Poste closes the slot before.
    loop {
        let now = qxp_planes::now_ms();
        assert!(now / SLOT_MS <= offline + 1, "missed the start of the next slot");
        if now / SLOT_MS == offline + 1 && now % SLOT_MS >= 100 {
            assert!(now % SLOT_MS < WINDOW_MS, "came back too late: {} ms into the slot", now % SLOT_MS);
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let back = log.now_ms();
    b.feed = b.client.connect_feed().await.unwrap();
    assert_eq!(b.feed.slot(), offline + 1);
    sync_until(&mut b.client, &mut b.feed, "the message of the slot before", |c| received(c, &b.contact, "late-001")).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.feed.catching_up() {
        assert!(Instant::now() < deadline, "the catch-up connection never ended: {:?}", b.client.diagnostics());
        step(&mut b.client, &mut b.feed, 50).await;
    }
    assert_eq!(common::copies(&b.client, &b.contact, "late-001"), 1);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let after: Vec<_> = log.connections().into_iter().filter(|c| c.opened_ms >= back).collect();
    let carried = live_entries_of_other_slots(&after);
    assert!(carried.is_empty(), "live connections carrying another slot: {carried:?}");
    let field = u16::try_from(offline & 0xffff).unwrap();
    let catch_ups: Vec<_> = after.iter().filter(|c| subscription(c).map(|s| s.0) == Some(qxp_wire::body::SUBSCRIBE_CATCH_UP)).collect();
    let shown: Vec<_> = catch_ups.iter().map(|c| (c.id, c.opened_ms - back, entry_slots(c))).collect();
    assert_eq!(catch_ups.len(), 1, "one catch-up connection for slot field {field} (id, opened after the return, entry slots): {shown:?}");
    assert_eq!(entry_slots(catch_ups[0]), std::collections::BTreeSet::from([field]));
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    let events = b.client.drain_events();
    assert!(!events.iter().any(|e| matches!(e, ClientEvent::Alarm { .. } | ClientEvent::Lost { .. })), "{events:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Missed slots the Poste no longer has (`NOT_FOUND` on the catch-up
/// connection) are reported lost once, the catch-up ends and the floor
/// moves past them; later messages arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missed_slots_beyond_retention_are_reported_lost() {
    use common::hostile::FeedRelay;
    use std::time::{Duration, Instant};
    const SLOT_MS: u64 = 2_000;
    const WINDOW_MS: u64 = 500;
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        slot_ms: SLOT_MS,
        rotation_window_ms: WINDOW_MS,
        ..Options::default()
    })
    .await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut config = planes.client_config();
    config.poste_feed_url = relay.url.clone();
    let (mut a, mut b) = pair_with_config(&planes, config).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.client.state().ext.watch_from_slot < Some(b.feed.slot()) {
        assert!(Instant::now() < deadline, "watch floor never reached the live slot");
        step(&mut b.client, &mut b.feed, 50).await;
    }
    b.feed.close().await;
    let offline = b.client.slot_now();
    send(&mut a.client, &a.contact, "purged-001").await;
    away_for(offline, 2, WINDOW_MS, SLOT_MS).await;
    relay.purge_catch_up(true);
    b.feed = b.client.connect_feed().await.unwrap();
    let missed = b.client.catch_up_slots(&b.feed).expect("slots were missed");
    while b.client.catch_up_slots(&b.feed).is_some() || b.feed.catching_up() {
        assert!(Instant::now() < deadline + Duration::from_secs(30), "catch-up never ended: {:?}", b.client.diagnostics());
        step(&mut b.client, &mut b.feed, 50).await;
    }
    assert!(relay.catch_up_purged() > 0);
    let lost: Vec<(u64, u64)> = b
        .client
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::Lost { from_slot, to_slot } => Some((from_slot, to_slot)),
            _ => None,
        })
        .collect();
    assert!(!lost.is_empty(), "no loss reported");
    assert!(lost.iter().all(|(f, t)| missed.contains(f) && missed.contains(t) && f <= t), "{lost:?} outside {missed:?}");
    assert!(!received(&b.client, &b.contact, "purged-001"));
    relay.purge_catch_up(false);
    send(&mut a.client, &a.contact, "after-001").await;
    sync_until(&mut b.client, &mut b.feed, "after", |c| received(c, &b.contact, "after-001")).await;
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A deposit that reaches the Poste after its slot's rotation window
/// (held 3 s on the way, slots of 2 s) is refused `WRONG_SLOT` and counted,
/// sealed again under the current slot with the same id and token, and
/// arrives once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_outside_the_slot_window_is_relabelled_and_delivered() {
    use common::hostile::RpcRelay;
    use std::sync::atomic::Ordering;
    let planes = Planes::start(Options {
        slot_ms: 2_000,
        rotation_window_ms: 500,
        ..Options::default()
    })
    .await;
    let keys = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap();
    let relay = RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await;
    let mut alice_config = planes.client_config();
    alice_config.poste_rpc_url = relay.url.clone();
    let (mut a, mut b) = pair_of_configs(alice_config, planes.client_config()).await;
    let before = planes.poste.deposit_slot_refusals.load(Ordering::Relaxed);
    relay.hold_next_deposit(3_000);
    send(&mut a.client, &a.contact, "held-001").await;
    sync_until(&mut b.client, &mut b.feed, "the held message", |c| received(c, &b.contact, "held-001")).await;
    assert!(planes.poste.deposit_slot_refusals.load(Ordering::Relaxed) > before, "the late deposit was not refused");
    assert_eq!(common::copies(&b.client, &b.contact, "held-001"), 1);
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A deposit sealed just before a slot boundary reaches the Poste inside
/// the rotation window and is pushed on Bob's connection opened after the
/// boundary, which watches both slots during the window. Bob reads it only
/// after the window ended (his link holds the Poste's messages). It came
/// under an entry the connection watched when it was pushed: kept, never
/// dropped as `wrong_slot`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_of_the_previous_slot_read_after_the_window_is_kept() {
    use common::hostile::{FeedRelay, RpcRelay};
    use std::time::{Duration, Instant};
    const SLOT_MS: u64 = 6_000;
    const WINDOW_MS: u64 = 1_500;
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        slot_ms: SLOT_MS,
        rotation_window_ms: WINDOW_MS,
        ..Options::default()
    })
    .await;
    let keys = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap();
    let rpc = RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut alice_config = planes.client_config();
    alice_config.poste_rpc_url = rpc.url.clone();
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut a, mut b) = pair_of_configs(alice_config, bob_config).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.client.state().ext.watch_from_slot < Some(b.feed.slot()) {
        assert!(Instant::now() < deadline, "watch floor never reached the live slot");
        step(&mut b.client, &mut b.feed, 50).await;
    }
    // Bob offline before his next connection opens (inside the window
    // before the boundary), so the one after it watches both slots.
    b.feed.close().await;
    let deadline = Instant::now() + Duration::from_secs(3 * SLOT_MS / 1_000);
    let boundary = loop {
        let now = b.client.server_now_ms();
        let end = (now / SLOT_MS + 1) * SLOT_MS;
        if (700..=900).contains(&(end - now)) {
            break end;
        }
        assert!(Instant::now() < deadline, "no time 700-900 ms before a boundary");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    // Sealed before the boundary, at the Poste 300-500 ms after it.
    rpc.hold_next_deposit(1_200);
    let alice = async {
        send(&mut a.client, &a.contact, "late-001").await;
    };
    let bob = async {
        while b.client.server_now_ms() < boundary + 100 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let feed = b.client.connect_feed().await.unwrap();
        relay.delay_server_messages(true);
        assert!(b.client.server_now_ms() < boundary + 300, "Bob connected after the deposit landed");
        feed
    };
    let ((), feed) = tokio::join!(alice, bob);
    b.feed = feed;
    while b.client.server_now_ms() < boundary + WINDOW_MS + 300 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    relay.delay_server_messages(false);
    sync_until(&mut b.client, &mut b.feed, "the late message", |c| received(c, &b.contact, "late-001")).await;
    assert_eq!(common::copies(&b.client, &b.contact, "late-001"), 1);
    let d = b.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Holds the commit of the next deposit for `ms` (a slow fsync), with a
/// deferred trigger: the deposit is admitted, its slot checked, and only
/// then waits.
async fn stall_next_commit(planes: &Planes, ms: u32) {
    let mut admin = planes.database.admin().await;
    for ddl in [
        "CREATE TABLE IF NOT EXISTS poste.commit_stall (ms integer NOT NULL)",
        "CREATE TABLE IF NOT EXISTS poste.commit_stalled (seq bigint NOT NULL)",
        "CREATE OR REPLACE FUNCTION poste.stall_commit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ \
         DECLARE d integer; BEGIN DELETE FROM poste.commit_stall RETURNING ms INTO d; \
         IF d IS NOT NULL THEN INSERT INTO poste.commit_stalled VALUES (NEW.seq); PERFORM pg_sleep(d / 1000.0); END IF; \
         RETURN NULL; END $$",
        "DROP TRIGGER IF EXISTS stall_commit ON poste.feed_items",
        "CREATE CONSTRAINT TRIGGER stall_commit AFTER INSERT ON poste.feed_items DEFERRABLE INITIALLY DEFERRED \
         FOR EACH ROW EXECUTE FUNCTION poste.stall_commit()",
    ] {
        sqlx::query(ddl).execute(&mut admin).await.unwrap();
    }
    sqlx::query("INSERT INTO poste.commit_stall (ms) VALUES ($1)").bind(i32::try_from(ms).unwrap()).execute(&mut admin).await.unwrap();
}

/// A deposit admitted just before its slot ends whose commit outlasts
/// the slot's connections (closed at the end of the rotation window) is
/// routed after they closed. The receiver, whose old connection ended at
/// its time with everything it had, must still get it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_committed_after_its_slot_closed_still_arrives() {
    use sqlx::Row;
    use std::time::{Duration, Instant};
    const SLOT_MS: u64 = 3_000;
    const WINDOW_MS: u64 = 750;
    let planes = Planes::start(Options { slot_ms: SLOT_MS, rotation_window_ms: WINDOW_MS, ..Options::default() }).await;
    let (mut a, mut b) = pair(&planes).await;
    // Nothing else is deposited while the stall waits.
    let quiet = Instant::now() + Duration::from_secs(6);
    while Instant::now() < quiet {
        step(&mut a.client, &mut a.feed, 20).await;
        step(&mut b.client, &mut b.feed, 20).await;
    }
    // A second before the end of a slot (sealing takes time under load):
    // the commit ends 2.5 s later, after the slot's connections closed
    // (750 ms after its end).
    while (qxp_planes::now_ms() % SLOT_MS) < SLOT_MS - 1_100 || (qxp_planes::now_ms() % SLOT_MS) >= SLOT_MS - 1_000 {
        step(&mut b.client, &mut b.feed, 10).await;
    }
    let sealed_in = qxp_planes::now_ms() / SLOT_MS;
    stall_next_commit(&planes, 2_500).await;
    let reading = async {
        let until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < until {
            step(&mut b.client, &mut b.feed, 20).await;
        }
    };
    let sending = async {
        send(&mut a.client, &a.contact, "late").await;
        qxp_planes::now_ms() - sealed_in * SLOT_MS
    };
    let (sent_ms, ()) = tokio::join!(sending, reading);
    let mut admin = planes.database.admin().await;
    let stalled: Vec<i64> = sqlx::query("SELECT seq FROM poste.commit_stalled").fetch_all(&mut admin).await.unwrap().iter().map(|r| r.get(0)).collect();
    assert_eq!(stalled.len(), 1, "no deposit was stalled");
    let mut db = planes.poste_db().await;
    let row = sqlx::query("SELECT label FROM feed_items WHERE seq = $1").bind(stalled[0]).fetch_one(&mut db).await.unwrap();
    let label: [u8; 32] = row.get::<Vec<u8>, _>("label").try_into().unwrap();
    let slot = qxp_core::label::full_slot(qxp_core::label::label_slot(&label), qxp_planes::now_ms() / SLOT_MS);
    assert_eq!(slot, sealed_in, "the stalled item was not sealed in the slot that ended (send returned {sent_ms} ms after its start)");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !received(&b.client, &b.contact, "late") {
        assert!(Instant::now() < deadline, "never arrived: {:?}", b.client.diagnostics());
        step(&mut a.client, &mut a.feed, 50).await;
        step(&mut b.client, &mut b.feed, 50).await;
    }
    assert_eq!(common::copies(&b.client, &b.contact, "late"), 1);
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A client that did not read its feed across a slot boundary that is
/// also a witness anchor (production: anchors every two hours, slots of an
/// hour) gets the next message at once, as one that read across it. The
/// anchor's cosignatures go to the new slot's connections only; opened
/// late, the new connection starts after them, and the client held every
/// later checkpoint until the next anchor (two hours in production). Found
/// by the 128-device group tests at 08:00 UTC: "checkpoint without enough
/// witness cosignatures".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_idle_across_an_anchor_boundary_gets_the_next_message_at_once() {
    const SLOT_MS: u64 = 15_000;
    const ANCHOR_MS: u64 = 2 * SLOT_MS;
    for reading in [true, false] {
        let planes = Planes::start(Options {
            slot_ms: SLOT_MS,
            rotation_window_ms: 3_000,
            checkpoint_push_ms: 500,
            witness_anchor_ms: Some(ANCHOR_MS),
            ..Options::default()
        })
        .await;
        let (mut a, mut b) = pair(&planes).await;
        send(&mut a.client, &a.contact, "before").await;
        sync_until(&mut b.client, &mut b.feed, "before", |c| received(c, &b.contact, "before")).await;
        // Past the next anchor, which is a slot boundary too.
        let phase = qxp_planes::now_ms() % ANCHOR_MS;
        let past = std::time::Instant::now() + std::time::Duration::from_millis(ANCHOR_MS - phase + 2_000);
        if reading {
            sync_until(&mut b.client, &mut b.feed, "the anchor", |_| std::time::Instant::now() >= past).await;
        } else {
            tokio::time::sleep_until(past.into()).await;
        }
        send(&mut a.client, &a.contact, "after").await;
        let sent = std::time::Instant::now();
        sync_until(&mut b.client, &mut b.feed, "after", |c| received(c, &b.contact, "after")).await;
        let took = sent.elapsed();
        // The next anchor is 28 s away.
        assert!(took < std::time::Duration::from_secs(10), "reading {reading}: {took:?}; {:?}", b.client.diagnostics());
        a.feed.close().await;
        b.feed.close().await;
        planes.cleanup().await;
    }
}

/// A message written when the network has been down for longer than the
/// token keys are trusted waits and leaves by itself. It used to be
/// refused (`Network`) and its text came back into the field.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_written_minutes_into_a_cut_waits_and_arrives() {
    let mut planes = Planes::start(Options::default()).await;
    // The log is read over plain HTTP, beside the planes' proxy: the cut
    // must reach it too.
    let log = Proxy::start_on(planes.ports.vitrine, None).await;
    planes.vitrine_base = format!("http://{}", log.addr);
    let ahead = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (mut a, mut b) = pair_with(&planes, NativePlatform::driven_clock(ahead.clone()), NativePlatform::boxed()).await;
    for proxy in [&planes.proxy, &log] {
        proxy.refuse(true);
        proxy.kill("/v2/");
    }
    ahead.store(qxp_core::client::account::TOKEN_KEY_FRESH_MS + 1_000, std::sync::atomic::Ordering::SeqCst);
    a.client.send_text(&a.contact, "written in the cut").await.expect("kept, not refused");
    assert_eq!(a.client.pending_deposits(), 1);
    planes.proxy.refuse(false);
    log.refuse(false);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !received(&b.client, &b.contact, "written in the cut") {
        assert!(std::time::Instant::now() < deadline, "never arrived");
        for side in [&mut a, &mut b] {
            let _ = side.client.maintenance().await;
            if side.client.sync_feed(&mut side.feed, 50).await.unwrap() == qxp_core::client::feedconn::FeedStatus::Reconnect {
                if let Ok(feed) = side.client.connect_feed().await {
                    side.feed = feed;
                }
            }
        }
    }
    planes.cleanup().await;
}

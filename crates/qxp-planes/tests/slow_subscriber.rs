//! Slow clients catch up (load test findings): with
//! 1 000 clients on one feed, clients behind the live queue were dropped
//! and replayed from their last verified checkpoint, again and again
//! (347 GB in 10 minutes). Now the Poste continues a late subscriber from
//! the database, and a client reconnecting inside a slot gets that slot's
//! items again, never the feed. Measured at the WebSocket level: a client
//! receives at most about 1.2 times the bytes it is owed (the items of its
//! entries, their proofs and the checkpoints).
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{pair_with, received, FeedMeter, MeterData, NativePlatform, Options, Planes};
use qxp_wire::op;
use qxp_core::client::feedconn::FeedStatus;
use qxp_core::client::Client;

fn items_received(c: &Client) -> u64 {
    c.diagnostics().feed_counts.items
}

fn feed_position(c: &Client) -> u64 {
    let d = c.diagnostics();
    d.feed_size + d.unverified_items as u64
}

/// Checkpoints signed so far (each a `CHECKPOINT` a client may need).
async fn checkpoints_signed(planes: &Planes) -> u64 {
    use sqlx::Row;
    let mut db = planes.poste_db().await;
    let n: i64 = sqlx::query("SELECT count(*) AS n FROM checkpoints").fetch_one(&mut db).await.unwrap().get("n");
    u64::try_from(n).unwrap()
}

/// Mean size of the messages of one kind received (0 when none).
fn mean(m: &MeterData, code: u8) -> u64 {
    let (n, bytes) = m.op(code);
    bytes.checked_div(n).unwrap_or(0)
}

/// Lets a client take in everything already on its way, so a snapshot of
/// its meter is not followed by items deposited before it.
async fn settle(peer: &mut common::Peer) {
    for _ in 0..3 {
        if peer.client.sync_feed(&mut peer.feed, 300).await.unwrap() == FeedStatus::Reconnect {
            peer.feed = peer.client.connect_feed().await.unwrap();
        }
    }
}

/// What B was sent between `before` and `after` against what it is owed:
/// every item of its labels deposited from `from_seq` on, one inclusion
/// proof for each, every checkpoint signed meanwhile and the head a new
/// connection starts from. Fails above 1.2 times that, or when an item
/// came more than about once.
async fn assert_received_about_what_is_owed(planes: &Planes, before: &MeterData, after: &MeterData, from_seq: i64, checkpoints: u64) {
    let owed_items = common::item_labels_since(planes, from_seq)
        .await
        .iter()
        .filter(|l| after.watches(l))
        .count() as u64;
    let items = (after.item_labels.len() - before.item_labels.len()) as u64;
    let received = after.received_bytes - before.received_bytes;
    let connections = after.op(op::SUBSCRIBED).0 - before.op(op::SUBSCRIBED).0;
    let owed = owed_items * (mean(after, op::ITEM) + mean(after, op::PROOF))
        + (checkpoints + connections) * mean(after, op::CHECKPOINT);
    let kinds: Vec<(u8, (u64, u64))> = after
        .by_op
        .iter()
        .map(|(k, (n, b))| {
            let (n0, b0) = before.op(*k);
            (*k, (n - n0, b - b0))
        })
        .collect();
    eprintln!("received {received} bytes, owed {owed} ({owed_items} items, {checkpoints} checkpoints, {connections} connections); per op (messages, bytes): {kinds:?}");
    assert!(owed_items > 0);
    assert!(items * 10 <= owed_items * 12, "received {items} items for {owed_items} owed: a replay");
    assert!(received * 10 <= owed * 12, "received {received} bytes for {owed} owed: {kinds:?}");
}

/// Follows the feed until every `prefix-<i>` up to `n` arrived; returns
/// how many times the connection had to be reopened.
async fn catch_up(peer: &mut common::Peer, prefix: &str, n: usize) -> usize {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut reconnects = 0;
    while !(1..=n).all(|i| received(&peer.client, &peer.contact, &format!("{prefix}-{i:03}"))) {
        if Instant::now() >= deadline {
            let missing: Vec<usize> = (1..=n).filter(|i| !received(&peer.client, &peer.contact, &format!("{prefix}-{i:03}"))).collect();
            panic!("slow client never caught up: missing {missing:?}; {:?}", peer.client.diagnostics());
        }
        let _ = peer.client.maintenance().await;
        let status = peer
            .client
            .sync_feed(&mut peer.feed, 200)
            .await
            .unwrap_or_else(|e| panic!("feed failed: {e:?}; {:?}", peer.client.diagnostics()));
        if status == FeedStatus::Reconnect {
            reconnects += 1;
            peer.feed = peer.client.connect_feed().await.unwrap();
        }
    }
    reconnects
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_gets_a_whole_burst_across_a_self_update() {
    // B is a slow reader (8 KB TCP receive buffer) that reads nothing
    // during a burst of 200 messages, with a live queue of one record.
    // A does not follow its feed during the burst, so its self update
    // (after 50 messages) stays unconfirmed and the 150 messages after it
    // are written in the old epoch. With per-message labels B watched only
    // a window of that epoch's counters: messages past it were lost with
    // no counter on either side.
    let planes = Planes::start(Options {
        live_queue_items: 1,
        tokens_per_minute: 10_000,
        ..Options::default()
    })
    .await;
    let meter = FeedMeter::default();
    let (mut a, mut b) = pair_with(&planes, NativePlatform::boxed(), NativePlatform::metered(meter.clone(), Some(8 * 1024))).await;
    settle(&mut b).await;
    let items_before = items_received(&b.client);
    let position_before = feed_position(&b.client);
    let from_seq = common::next_seq(&planes).await;
    let checkpoints_before = checkpoints_signed(&planes).await;
    let bytes_before = meter.lock().unwrap().clone();

    const N: usize = 200;
    let started = Instant::now();
    for i in 1..=N {
        a.client.send_text(&a.contact, &format!("burst-{i:03}")).await.unwrap();
        let _ = a.client.maintenance().await;
    }
    assert!(a.client.state().groups[0].pending_commit_label.is_some(), "A's self update confirmed during the burst");
    // Well within the Poste's send timeout (10 s) after the buffers filled.
    eprintln!("burst of {N} in {:?}", started.elapsed());
    let reconnects = catch_up(&mut b, "burst", N).await;

    // The last message of the burst arrived, once.
    let last = format!("burst-{N:03}");
    assert!(received(&b.client, &b.contact, &last), "the last message never arrived");
    for i in 1..=N {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("burst-{i:03}")), 1, "burst-{i:03}");
    }

    // B was never dropped. (Whether the Poste fell behind its live queue
    // here depends on the kernel buffers: `late_subscribers` counts it.)
    assert_eq!(reconnects, 0, "B was dropped: {:?}", b.client.diagnostics());

    // Each item reached B about once: no replay loop.
    let fed = feed_position(&b.client) - position_before;
    let got = items_received(&b.client) - items_before;
    assert!(fed >= N as u64, "feed grew by {fed}");
    assert!(got * 10 <= fed * 12, "received {got} items for {fed} new feed positions");
    let checkpoints = checkpoints_signed(&planes).await - checkpoints_before;
    let bytes_after = meter.lock().unwrap().clone();
    assert_received_about_what_is_owed(&planes, &bytes_before, &bytes_after, from_seq, checkpoints).await;

    // Nothing was dropped on the way.
    let d = b.client.diagnostics();
    let drops = &d.drops;
    assert_eq!(
        (drops.wrong_key, drops.mls_refused, drops.duplicates, drops.blocked, drops.wrong_slot, drops.proof_missing),
        (0, 0, 0, 0, 0, 0),
        "{d:?}"
    );
    assert_eq!(d.feed_counts.rejected, 0, "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnection_inside_a_slot_shows_nothing_twice() {
    let planes = Planes::start(Options::default()).await;
    let meter = FeedMeter::default();
    let (mut a, mut b) = pair_with(&planes, NativePlatform::boxed(), NativePlatform::metered(meter.clone(), None)).await;
    settle(&mut b).await;
    let repeated_before = b.client.diagnostics().feed_counts.repeated;
    let checkpoints_before = checkpoints_signed(&planes).await;
    let bytes_before = meter.lock().unwrap().clone();

    // Catch B holding items not yet covered by a checkpoint, then cut its
    // connection there.
    let mut sent = 0;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        assert!(Instant::now() < deadline, "never held unverified items");
        sent += 1;
        a.client.send_text(&a.contact, &format!("cut-{sent:03}")).await.unwrap();
        let _ = a.client.maintenance().await;
        let mut held = false;
        for _ in 0..20 {
            let _ = b.client.sync_feed(&mut b.feed, 5).await.unwrap();
            if b.client.diagnostics().unverified_items > 0 {
                held = true;
                break;
            }
        }
        if held {
            break;
        }
    }
    let held = b.client.diagnostics().unverified_items;
    let old = std::mem::replace(&mut b.feed, b.client.connect_feed().await.unwrap());
    old.close().await;
    // The unverified items survived the reconnection.
    assert!(b.client.diagnostics().unverified_items >= held);

    for i in sent + 1..=sent + 10 {
        a.client.send_text(&a.contact, &format!("cut-{i:03}")).await.unwrap();
        let _ = a.client.maintenance().await;
    }
    let _ = catch_up(&mut b, "cut", sent + 10).await;
    // The new connection of the slot sent its items again from the start:
    // taken once each, and counted.
    let repeated = b.client.diagnostics().feed_counts.repeated - repeated_before;
    assert!(repeated > 0, "the slot was not sent again");
    // Across the reconnection, B was sent about what it is owed: every
    // item of its entries in the slot (the whole test runs in one slot).
    let checkpoints = checkpoints_signed(&planes).await - checkpoints_before;
    let bytes_after = meter.lock().unwrap().clone();
    assert_received_about_what_is_owed(&planes, &bytes_before, &bytes_after, 0, checkpoints).await;
    for i in 1..=sent + 10 {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("cut-{i:03}")), 1, "cut-{i:03}");
    }
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_broken_while_the_client_writes_loses_nothing() {
    // The Poste closed B's connection; B finds out when its next request
    // (a proof, an entry) fails to go out. That is a reconnection to the
    // same slot, never an error of the feed.
    let planes = Planes::start(Options::default()).await;
    let meter = FeedMeter::default();
    let (mut a, mut b) = pair_with(&planes, NativePlatform::boxed(), NativePlatform::metered(meter.clone(), None)).await;
    settle(&mut b).await;
    for i in 1..=10 {
        a.client.send_text(&a.contact, &format!("broken-{i:03}")).await.unwrap();
        let _ = a.client.maintenance().await;
    }
    meter.lock().unwrap().break_next_send = true;
    let reconnects = catch_up(&mut b, "broken", 10).await;
    assert!(reconnects >= 1, "the broken connection was never replaced");
    assert!(!meter.lock().unwrap().break_next_send, "no send was tried");
    for i in 1..=10 {
        assert_eq!(common::copies(&b.client, &b.contact, &format!("broken-{i:03}")), 1, "broken-{i:03}");
    }
    let d = b.client.diagnostics();
    assert_eq!((d.drops.proof_missing, d.drops.pending_overflow, d.feed_counts.rejected), (0, 0, 0), "{d:?}");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

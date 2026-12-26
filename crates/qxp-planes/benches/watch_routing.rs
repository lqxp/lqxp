//! Cost of routing feed items to the connections watching them.
//!
//! `broadcast`: the routing before the watch index, every connection task
//! woken by a tokio broadcast for every item and testing its own label set
//! (a `HashSet` of 32-byte labels). `index`: the hub's `WatchIndex`, one
//! lookup per prefix length in use and a queue push per watching
//! connection. Each mode runs in its own process, so its resident memory
//! is measured alone.
//!
//!   cargo bench -p qxp-planes --bench watch_routing
//!
//! Prints CPU time per item (all threads of the process, from schedstat)
//! and resident memory per watch entry.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use qxp_planes::poste::watch::{Queued, WatchIndex};
use qxp_wire::body::WatchEntry;
use tokio::sync::{broadcast, Notify};

const CONNECTIONS: [usize; 2] = [1_000, 10_000];
const ENTRIES_PER_CONNECTION: usize = 100;
const ITEMS: u64 = 20_000;
/// Items sent before waiting for every connection to handle them (below
/// the broadcast capacity, so no connection lags).
const BATCH: u64 = 500;
/// Live queue of a connection (default `live_queue_items`).
const QUEUE: usize = 4_096;

fn label(n: u64) -> [u8; 32] {
    let mut l = [0x5a; 32];
    l[..8].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
    l
}

/// Label of entry `e` of connection `c`.
fn watched(c: usize, e: usize) -> [u8; 32] {
    label((c * ENTRIES_PER_CONNECTION + e) as u64)
}

/// Every other item goes to one connection, the others to nobody.
fn item_label(i: u64, connections: usize) -> [u8; 32] {
    if i.is_multiple_of(2) {
        let c = (i / 2) as usize % connections;
        watched(c, (i as usize / 2) % ENTRIES_PER_CONNECTION)
    } else {
        label(u64::MAX - i)
    }
}

/// CPU time of every thread of the process, in nanoseconds (first field
/// of each `/proc/self/task/*/schedstat`).
fn cpu_ns() -> u64 {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|t| std::fs::read_to_string(t.unwrap().path().join("schedstat")).ok())
        .map(|s| s.split(' ').next().unwrap().parse::<u64>().unwrap())
        .sum()
}

fn rss_bytes() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: u64 = statm.split(' ').nth(1).unwrap().parse().unwrap();
    pages * 4_096
}

#[derive(Clone)]
enum OldMsg {
    Item { seq: u64, label: [u8; 32], msg: Arc<Vec<u8>> },
}

/// Waits until `handled` reaches `target`.
async fn wait_for(handled: &AtomicU64, notify: &Notify, target: u64) {
    loop {
        let notified = notify.notified();
        if handled.load(Ordering::Acquire) >= target {
            return;
        }
        notified.await;
    }
}

async fn broadcast_mode(connections: usize) -> (u64, u64, u64) {
    let rss0 = rss_bytes();
    let sets: Vec<HashSet<[u8; 32]>> =
        (0..connections).map(|c| (0..ENTRIES_PER_CONNECTION).map(|e| watched(c, e)).collect()).collect();
    let rss1 = rss_bytes();
    let (tx, _) = broadcast::channel::<OldMsg>(4_096);
    let woken = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(AtomicU64::new(0));
    let notify = Arc::new(Notify::new());
    let mut tasks = Vec::new();
    for set in sets {
        let mut rx = tx.subscribe();
        let (woken, sent, notify) = (woken.clone(), sent.clone(), notify.clone());
        tasks.push(tokio::spawn(async move {
            while let Ok(OldMsg::Item { seq, label, msg }) = rx.recv().await {
                if set.contains(&label) {
                    assert!(seq < ITEMS);
                    sent.fetch_add(msg.len() as u64, Ordering::Relaxed);
                }
                if woken.fetch_add(1, Ordering::AcqRel) % 1_024 == 1_023 {
                    notify.notify_waiters();
                }
            }
        }));
    }
    let msg = Arc::new(vec![0u8; 4_608]);
    let cpu0 = cpu_ns();
    for start in (0..ITEMS).step_by(BATCH as usize) {
        for seq in start..start + BATCH {
            tx.send(OldMsg::Item { seq, label: item_label(seq, connections), msg: msg.clone() }).ok();
        }
        let target = (start + BATCH) * connections as u64;
        while woken.load(Ordering::Acquire) < target {
            tokio::time::timeout(std::time::Duration::from_millis(1), wait_for(&woken, &notify, target)).await.ok();
        }
    }
    let cpu = cpu_ns() - cpu0;
    drop(tx);
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(sent.load(Ordering::Relaxed), ITEMS / 2 * 4_608);
    (cpu, rss1.saturating_sub(rss0), woken.load(Ordering::Relaxed))
}

async fn index_mode(connections: usize) -> (u64, u64, u64) {
    let index: &'static WatchIndex = Box::leak(Box::new(WatchIndex::new(QUEUE)));
    let rss0 = rss_bytes();
    let mut conns = Vec::with_capacity(connections);
    for c in 0..connections {
        let mut w = index.connect();
        let entries: Vec<WatchEntry> = (0..ENTRIES_PER_CONNECTION).map(|e| WatchEntry::full(&watched(c, e))).collect();
        w.add(&entries);
        conns.push(w);
    }
    let rss1 = rss_bytes();
    let woken = Arc::new(AtomicU64::new(0));
    let notify = Arc::new(Notify::new());
    let mut tasks = Vec::new();
    for mut w in conns {
        let (woken, notify) = (woken.clone(), notify.clone());
        tasks.push(tokio::spawn(async move {
            while let Some(queued) = w.recv().await {
                let Queued::Item(routed) = queued else { panic!("no signal is routed here") };
                assert!(routed.seq < ITEMS && routed.msg.bytes().len() == 4_608);
                woken.fetch_add(1, Ordering::AcqRel);
                notify.notify_waiters();
            }
        }));
    }
    let msg = bytes::Bytes::from(vec![0u8; 4_608]);
    let cpu0 = cpu_ns();
    for start in (0..ITEMS).step_by(BATCH as usize) {
        for seq in start..start + BATCH {
            index.route(seq, &item_label(seq, connections), &msg);
        }
        let target = (start + BATCH) / 2;
        while woken.load(Ordering::Acquire) < target {
            tokio::time::timeout(std::time::Duration::from_millis(1), wait_for(&woken, &notify, target)).await.ok();
        }
    }
    let cpu = cpu_ns() - cpu0;
    let woke = woken.load(Ordering::Relaxed);
    assert_eq!(index.routed(), ITEMS / 2);
    for t in &tasks {
        t.abort();
    }
    (cpu, rss1.saturating_sub(rss0), woke)
}

fn run(mode: &str, connections: usize) {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    let started = Instant::now();
    let (cpu, rss, woken) = rt.block_on(async {
        match mode {
            "broadcast" => broadcast_mode(connections).await,
            "index" => index_mode(connections).await,
            other => panic!("unknown mode {other}"),
        }
    });
    let entries = (connections * ENTRIES_PER_CONNECTION) as f64;
    println!(
        "{mode:9} connections {connections:6}: {:8.2} us CPU/item, {:6.2} wake-ups/item, {:6.1} B RSS/entry ({} entries), {:.2} s wall",
        cpu as f64 / 1e3 / ITEMS as f64,
        woken as f64 / ITEMS as f64,
        rss as f64 / entries,
        entries,
        started.elapsed().as_secs_f64(),
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let value = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1));
    if let (Some(mode), Some(n)) = (value("--mode"), value("--connections")) {
        run(mode, n.parse().unwrap());
        return;
    }
    let exe = std::env::current_exe().unwrap();
    for connections in CONNECTIONS {
        for mode in ["broadcast", "index"] {
            let status = Command::new(&exe).args(["--mode", mode, "--connections", &connections.to_string()]).status().unwrap();
            assert!(status.success(), "{mode} {connections} failed");
        }
    }
}

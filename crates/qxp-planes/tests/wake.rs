//! A client that sleeps until the core has work (`wait_feed`,
//! `next_maintenance_tick`) instead of reading the feed every 250 ms and
//! running `maintenance` every 3 s must send the same frames at the same
//! times, except shaped messages, which leave at the time their shaping
//! drew instead of at the next tick: send shaping, refills and retries are
//! what the Poste and the Guichet can time.
//!
//! The client runs on a virtual clock that moves only when the client
//! waits for the feed (a read that times out) or sleeps, so every time
//! below is exact. Requests to the planes take no virtual time.
//! The old schedule is driven tick by tick; at each tick the new schedule
//! would skip, the old one must send nothing and change nothing. Both
//! schedules are then the same frames at the same times.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::{pair, received, sync_until, NativePlatform, Options, Peer, Planes};
use futures::future::LocalBoxFuture;
use qxp_core::client::feedconn::{FeedStatus, FeedWake};
use qxp_core::client::{Client, Platform, Socket};
use qxp_core::{CoreError, Result};

/// The worker's grid.
const PERIOD_MS: u64 = 3_000;
/// The worker's quiet period.
const QUIET_MS: u64 = 250;
/// Real time a read waits before it counts as a timeout of the virtual clock.
const REAL_READ_MS: u64 = 40;

/// One frame sent by the client.
#[derive(Debug, Clone)]
struct Sent {
    at: u64,
    url: String,
    len: usize,
}

#[derive(Clone)]
struct Clock {
    base: u64,
    offset: Arc<AtomicU64>,
    /// The test is reading the feed: a feed read that times out moves the clock.
    reading: Arc<AtomicBool>,
}

impl Clock {
    fn now(&self) -> u64 {
        self.base + self.offset.load(Ordering::SeqCst)
    }

    fn advance(&self, ms: u64) {
        self.offset.fetch_add(ms, Ordering::SeqCst);
    }
}

struct Virtual {
    inner: Box<dyn Platform>,
    clock: Clock,
    sent: Arc<Mutex<Vec<Sent>>>,
}

struct Recorded {
    inner: Box<dyn Socket>,
    url: String,
    clock: Clock,
    sent: Arc<Mutex<Vec<Sent>>>,
}

#[async_trait(?Send)]
impl Socket for Recorded {
    async fn send(&mut self, frame: Vec<u8>) -> Result<()> {
        self.sent.lock().unwrap().push(Sent {
            at: self.clock.now(),
            url: self.url.clone(),
            len: frame.len(),
        });
        self.inner.send(frame).await
    }

    async fn recv(&mut self, timeout_ms: u64) -> Result<Option<Vec<u8>>> {
        if !self.url.ends_with("/feed") || !self.clock.reading.load(Ordering::SeqCst) {
            return self.inner.recv(timeout_ms).await;
        }
        match self.inner.recv(timeout_ms.min(REAL_READ_MS)).await {
            Err(CoreError::Timeout) => {
                self.clock.advance(timeout_ms);
                Err(CoreError::Timeout)
            }
            other => other,
        }
    }

    async fn close(&mut self) {
        self.inner.close().await;
    }
}

#[async_trait(?Send)]
impl Platform for Virtual {
    async fn connect(&self, url: &str) -> Result<Box<dyn Socket>> {
        Ok(Box::new(Recorded {
            inner: self.inner.connect(url).await?,
            url: url.to_owned(),
            clock: self.clock.clone(),
            sent: self.sent.clone(),
        }))
    }

    async fn http_get(&self, url: &str) -> Result<Vec<u8>> {
        self.inner.http_get(url).await
    }

    fn now_ms(&self) -> u64 {
        self.clock.now()
    }

    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()> {
        self.clock.advance(ms);
        Box::pin(tokio::task::yield_now())
    }
}

fn digest_of(client: &mut Client) -> [u8; 32] {
    qxp_core::kdf::sha256(&[&client.export_state().unwrap(), format!("{:?}", client.diagnostics()).as_bytes()])
}

/// Alice of a fresh pair, restarted on the virtual clock with `config`.
async fn alice_on_virtual_clock(planes: &Planes, config: qxp_core::client::ClientConfig) -> (Client, Peer, Clock, Arc<Mutex<Vec<Sent>>>) {
    let (alice, bob) = pair(planes).await;
    let saved = {
        let mut a = alice;
        a.feed.close().await;
        a.client.export_state().unwrap()
    };
    let clock = Clock {
        base: qxp_planes::now_ms(),
        offset: Arc::default(),
        reading: Arc::default(),
    };
    let sent = Arc::new(Mutex::new(Vec::new()));
    let platform = Virtual {
        inner: NativePlatform::boxed(),
        clock: clock.clone(),
        sent: sent.clone(),
    };
    (Client::new(config, Box::new(platform), Some(&saved)).unwrap(), bob, clock, sent)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sleeping_until_the_core_has_work_keeps_the_send_schedule() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    // Inside one slot: the virtual clock moves only on read timeouts, so a
    // rotation (the last two minutes of an hour with the default slots)
    // whose new connection sends frames after the clock moved within one
    // read carries that read past its tick.
    let planes = Planes::start(Options::one_slot()).await;
    let mut config = planes.client_config();
    // Production-like randomness: every deadline below is drawn by the core.
    config.send_delay_ms = Some((500, 9_000));
    config.refill_delay_ms = (2_000, 15_000);
    config.flush_delay_ms = (500, 4_000);
    let (mut a, mut bob, clock, sent) = alice_on_virtual_clock(&planes, config).await;
    let contact = a.contacts()[0].id.clone();
    let mut feed = a.connect_feed().await.unwrap();
    assert_eq!(digest_of(&mut a), digest_of(&mut a), "the state digest is stable");

    // Messages typed at these ticks.
    let typed: [(u64, usize); 3] = [(1, 2), (5, 1), (9, 3)];
    let ticks = 40;
    let start = clock.now();
    let mut last_run = start;
    let mut ran = Vec::new();
    let mut skipped = Vec::new();
    let mut shaped = Vec::new();
    let mut n = 0;
    for k in 1..=ticks {
        let tick = start + k * PERIOD_MS;
        // Between two ticks the old worker read the feed 250 ms at a time.
        while clock.now() < tick {
            let idle = (tick - clock.now()).min(QUIET_MS);
            clock.reading.store(true, Ordering::SeqCst);
            let status = a.sync_feed(&mut feed, idle).await.unwrap();
            clock.reading.store(false, Ordering::SeqCst);
            if status == FeedStatus::Reconnect {
                feed = a.connect_feed().await.unwrap();
            }
        }
        assert_eq!(clock.now(), tick, "the virtual clock lands on the tick");
        for _ in 0..typed.iter().find(|(at, _)| *at == k).map_or(0, |(_, count)| *count) {
            a.send_text(&contact, &format!("wake {n}")).await.unwrap();
            n += 1;
        }
        for entry in &a.state().ext.send_at {
            if !shaped.contains(entry) {
                shaped.push(*entry);
            }
        }
        // What the new worker decides at this tick, from its own grid.
        let wakes = a.next_maintenance_tick(last_run, PERIOD_MS).is_some_and(|t| t <= tick);
        let frames = sent.lock().unwrap().len();
        let before = digest_of(&mut a);
        let _ = a.maintenance().await;
        if wakes {
            last_run = tick;
            ran.push(tick);
        } else {
            let after = sent.lock().unwrap()[frames..].to_vec();
            assert!(after.is_empty(), "tick {k}: skipped by the new schedule, but sent {after:?}");
            assert_eq!(digest_of(&mut a), before, "tick {k}: skipped by the new schedule, but the state changed");
            skipped.push(tick);
        }
    }
    let schedule: Vec<Sent> = sent.lock().unwrap().clone();
    let rpc: Vec<(u64, usize)> = schedule.iter().filter(|s| s.url.contains("/rpc")).map(|s| (s.at - start, s.len)).collect();
    println!(
        "{ticks} ticks: {} with maintenance, {} skipped; {} frames sent; request-plane frames (ms, bytes) {rpc:?}; shaped send times (ms) {:?}",
        ran.len(),
        skipped.len(),
        schedule.len(),
        shaped.iter().map(|(_, at)| at - start).collect::<Vec<_>>()
    );
    assert_eq!(shaped.len(), 6, "every message was shaped");
    assert!(a.state().pending.iter().all(|p| p.acked_seq.is_some()), "every message left");
    // Each shaped deposit left at the first tick at or after its time.
    for (_, at) in &shaped {
        let tick = start + (at - start).div_ceil(PERIOD_MS) * PERIOD_MS;
        assert!(ran.contains(&tick), "shaped send at {at}: no maintenance at its tick {tick}");
    }
    assert!(skipped.len() >= ticks as usize / 4, "the test skips ticks: {} of {ticks}", skipped.len());
    for i in 0..n {
        let text = format!("wake {i}");
        sync_until(&mut bob.client, &mut bob.feed, "bob receives", |c| received(c, &bob.contact, &text)).await;
    }

    // The new loop itself: it sleeps exactly until the tick with work.
    a.send_text(&contact, "last").await.unwrap();
    let deadlines: Vec<u64> = a.state().ext.send_at.iter().map(|(_, at)| *at).collect();
    let mut wakes = 0;
    let until = clock.now() + 60_000;
    while !a.state().pending.is_empty() {
        assert!(clock.now() < until, "the last message never left or was never proven");
        clock.reading.store(true, Ordering::SeqCst);
        let woke = a.wait_feed(&mut feed, QUIET_MS, (last_run, PERIOD_MS), futures::future::pending()).await.unwrap();
        clock.reading.store(false, Ordering::SeqCst);
        match woke {
            FeedWake::Maintenance => {
                assert!(a.next_maintenance_at().unwrap() <= clock.now(), "woken with nothing due");
                let now = clock.now();
                assert!((now - last_run) % PERIOD_MS == 0 || deadlines.contains(&now), "woken at {now}, neither on the grid nor at a shaped send");
                last_run = clock.now();
                let _ = a.maintenance().await;
                wakes += 1;
            }
            FeedWake::Quiet | FeedWake::Woken => {}
            FeedWake::Silent | FeedWake::Reconnect => feed = a.connect_feed().await.unwrap(),
            FeedWake::ChannelReconnect => panic!("no channel is open"),
        }
    }
    sync_until(&mut bob.client, &mut bob.feed, "bob receives the last one", |c| received(c, &bob.contact, "last")).await;

    // A request queued for the client ends the wait at once.
    let now = clock.now();
    assert_eq!(
        a.wait_feed(&mut feed, QUIET_MS, (last_run, PERIOD_MS), futures::future::ready(())).await.unwrap(),
        FeedWake::Woken
    );
    assert_eq!(clock.now(), now, "no time passed");

    // Idle: only scheduled work is left (a refill, tomorrow's tokens, a
    // self update), nothing checked at every tick.
    // One more call clears what the last frames left (labels rotated away).
    let _ = a.maintenance().await;
    let next = a.next_maintenance_at().unwrap();
    println!("after the last message: {wakes} maintenance wake-ups; next work in {} ms", next.saturating_sub(clock.now()));
    let ext = &a.state().ext;
    assert!(
        next > clock.now(),
        "an idle client still has work due at every tick: refill {:?}, advance {} {}, gossip {}, gaps {}, held {}, retry {}, pending {}",
        ext.refill_at,
        ext.advance_day,
        ext.advance_at,
        ext.gossip_at,
        ext.counter_gaps.len(),
        ext.held.len(),
        a.state().retry.len(),
        a.state().pending.len()
    );
    feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// A shaped message leaves at the time its shaping drew, not at the next
/// tick of the 3 s grid after it: the grid added 0 to 3 s on top of the
/// drawn delay, and gave every deposit of a client the phase of its other
/// maintenance requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shaped_send_leaves_at_its_drawn_time() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    const MESSAGES: u64 = 24;
    let planes = Planes::start(Options::default()).await;
    let mut config = planes.client_config();
    // The Standard profile's shaping.
    config.send_delay_ms = None;
    assert_eq!(config.send_delay(), (500, 3_000));
    let (mut a, mut bob, clock, _) = alice_on_virtual_clock(&planes, config).await;
    let contact = a.contacts()[0].id.clone();
    let mut feed = a.connect_feed().await.unwrap();
    let mut last_run = clock.now();
    // (typed, drawn deadline, deposited), virtual ms.
    let mut times = Vec::new();
    for i in 0..MESSAGES {
        // Typed at a point of the grid that moves from one message to the next.
        clock.advance(1_000 + i * 137);
        let typed = clock.now();
        a.send_text(&contact, &format!("shaped {i}")).await.unwrap();
        let (id, at) = *a.state().ext.send_at.last().expect("the message is shaped");
        let until = typed + 30_000;
        let deposited = loop {
            assert!(clock.now() < until, "shaped {i} never left");
            clock.reading.store(true, Ordering::SeqCst);
            let woke = a.wait_feed(&mut feed, QUIET_MS, (last_run, PERIOD_MS), futures::future::pending()).await.unwrap();
            clock.reading.store(false, Ordering::SeqCst);
            match woke {
                FeedWake::Maintenance => {
                    last_run = clock.now();
                    let _ = a.maintenance().await;
                    if a.state().pending.iter().any(|p| p.id == id && p.acked_seq.is_some()) {
                        break last_run;
                    }
                }
                FeedWake::Quiet | FeedWake::Woken => {}
                FeedWake::Silent | FeedWake::Reconnect => feed = a.connect_feed().await.unwrap(),
                FeedWake::ChannelReconnect => panic!("no channel is open"),
            }
        };
        times.push((typed, at, deposited));
    }
    let mut latency: Vec<u64> = times.iter().map(|(t, _, d)| d - t).collect();
    let mut late: Vec<u64> = times.iter().map(|(_, at, d)| d.saturating_sub(*at)).collect();
    latency.sort_unstable();
    late.sort_unstable();
    let pct = |v: &[u64], p: usize| v[(v.len() - 1) * p / 100];
    println!(
        "{MESSAGES} shaped sends, typed to deposited (virtual ms): mean {} p50 {} p95 {} max {}; after the drawn time: mean {} max {}",
        latency.iter().sum::<u64>() / MESSAGES,
        pct(&latency, 50),
        pct(&latency, 95),
        pct(&latency, 100),
        late.iter().sum::<u64>() / MESSAGES,
        pct(&late, 100)
    );
    for (typed, at, deposited) in &times {
        assert!(*deposited >= *at, "deposited at {deposited}, before its drawn time {at}");
        assert!(*deposited <= at + 50, "drawn {at} (typed {typed}), deposited {deposited}");
    }
    for i in 0..MESSAGES {
        let text = format!("shaped {i}");
        sync_until(&mut bob.client, &mut bob.feed, "bob receives", |c| received(c, &bob.contact, &text)).await;
    }
    feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

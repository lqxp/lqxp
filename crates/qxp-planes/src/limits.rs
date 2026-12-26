//! Rate limits. The Poste has no identity to limit by (and must not use
//! network prefixes): it limits per connection and globally;
//! tokens bound the volume per account upstream at the Guichet.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(all(test, qxp_loom))]
use loom::sync::Mutex;
#[cfg(not(all(test, qxp_loom)))]
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// A token bucket.
pub struct Bucket {
    state: Mutex<(f64, Instant)>,
    rate: f64,
    burst: f64,
}

impl Bucket {
    #[must_use]
    pub fn new(per_second: u32, burst: u32) -> Self {
        let burst = f64::from(burst.max(1));
        Self {
            state: Mutex::new((burst, Instant::now())),
            rate: f64::from(per_second.max(1)),
            burst,
        }
    }

    /// Takes one unit; on refusal returns the delay before one is available.
    pub fn take(&self) -> Result<(), u32> {
        self.take_n(1)
    }

    /// Takes `n` units at once (never more than the burst), or none; on
    /// refusal returns the delay before they are available, at most 1 s.
    pub fn take_n(&self, n: u32) -> Result<(), u32> {
        self.charge(n, true)
    }

    /// Whether a unit is available now, without taking it.
    pub fn peek(&self) -> Result<(), u32> {
        self.charge(1, false)
    }

    fn charge(&self, n: u32, take: bool) -> Result<(), u32> {
        let Ok(mut guard) = self.state.lock() else {
            return Err(1_000);
        };
        let now = Instant::now();
        let (tokens, last) = *guard;
        let tokens = (tokens + now.duration_since(last).as_secs_f64() * self.rate).min(self.burst);
        let n = f64::from(n);
        if tokens >= n {
            *guard = (if take { tokens - n } else { tokens }, now);
            Ok(())
        } else {
            *guard = (tokens, now);
            let wait = ((n - tokens) / self.rate * 1_000.0).ceil();
            Err(wait.clamp(1.0, 1_000.0) as u32)
        }
    }
}

/// The global deposit rate, shared so that a few busy request connections
/// cannot take all of it. A slice of the rate (the floor) is kept for
/// connections that have made fewer than `small_lane` deposits; the rest
/// is open to every connection. The lane is the request connection, which
/// lives a few minutes and is never stored: nothing here knows an account,
/// an address or a token beyond the one being spent.
pub struct FairRate {
    shared: Bucket,
    floor: Option<Bucket>,
    small_lane: u32,
}

impl FairRate {
    /// `floor_percent` of `per_second` (rounded down) goes to the floor;
    /// each part bursts up to four seconds of its rate.
    #[must_use]
    pub fn new(per_second: u32, floor_percent: u8, small_lane: u32) -> Self {
        let floor = u32::try_from(u64::from(per_second) * u64::from(floor_percent.min(100)) / 100).unwrap_or(0);
        let shared = per_second.saturating_sub(floor);
        Self {
            shared: Bucket::new(shared, shared.saturating_mul(4)),
            floor: (floor > 0).then(|| Bucket::new(floor, floor.saturating_mul(4))),
            small_lane,
        }
    }

    /// Takes one unit for a connection that already made `lane_deposits`
    /// deposits. A small lane draws on the shared part first and on the
    /// floor only when the shared part is empty, so the floor is left for
    /// the connections that need it.
    pub fn take(&self, lane_deposits: u32) -> Result<(), u32> {
        let shared = self.shared.take();
        match (&self.floor, shared) {
            (Some(floor), Err(wait)) if lane_deposits < self.small_lane => floor.take().map_err(|w| w.min(wait)),
            (_, shared) => shared,
        }
    }
}

/// Deposits per second and burst into one bucket of a small conversation
/// class, and of a large one: a flood into one bucket
/// costs its watchers at most this many items. The bursts let an honest
/// burst of 200 messages through at once; over an hour
/// they add 300 items to the 3 600 the rate allows.
pub const SMALL_BUCKET_RATE: (u32, u32) = (1, 300);
pub const LARGE_BUCKET_RATE: (u32, u32) = (10, 3_000);
/// Buckets held at most. Under the global deposit rate one slot and its
/// window hold far fewer (50/s for 3 720 s plus the burst: 186 200).
pub const MAX_SLOT_BUCKETS: usize = 1 << 18;

/// A token bucket per label bucket (slot, class and tag), kept for the
/// current slot and the one before.
#[derive(Default)]
pub struct SlotBuckets {
    /// The latest slot seen, and the buckets by entry.
    inner: Mutex<(u64, BucketMap)>,
}

type BucketMap = HashMap<(u8, u64), Bucket>;

impl SlotBuckets {
    /// Admits one deposit into the bucket `key` of `slot` (`large`: its
    /// class): the bucket is checked first, then `global` is charged, then
    /// the bucket. `Err(wait)` when either refuses.
    pub fn admit(&self, slot: u64, key: (u8, u64), large: bool, global: impl FnOnce() -> Result<(), u32>) -> Result<(), u32> {
        let Ok(mut guard) = self.inner.lock() else {
            return Err(1_000);
        };
        let (current, map) = &mut *guard;
        if slot > *current {
            *current = slot;
            map.retain(|(bits, prefix), _| bits_slot(*bits, *prefix).is_none_or(|s| u64::from(s) == slot & 0xffff || u64::from(s) == slot.saturating_sub(1) & 0xffff));
        }
        if !map.contains_key(&key) && map.len() >= MAX_SLOT_BUCKETS {
            return Err(1_000);
        }
        let (rate, burst) = if large { LARGE_BUCKET_RATE } else { SMALL_BUCKET_RATE };
        let bucket = map.entry(key).or_insert_with(|| Bucket::new(rate, burst));
        bucket.peek()?;
        global()?;
        bucket.take()
    }

    /// Buckets held now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.1.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The 16-bit slot field at the top of a bucket key.
fn bits_slot(bits: u8, prefix: u64) -> Option<u16> {
    (bits >= 16).then(|| u16::try_from(prefix >> 48).unwrap_or(u16::MAX))
}

/// Limits of one request connection.
#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    /// Operations before the server closes the connection.
    pub max_ops: u32,
    /// Silence between two requests before closing.
    pub idle_ms: u64,
    /// Total lifetime.
    pub lifetime_ms: u64,
    /// Operations per second.
    pub ops_per_second: u32,
}

/// Time and operation budget of one request connection, from the end of
/// its handshake. The lifetime is an absolute deadline: nothing the client
/// sends moves it.
pub struct ConnBudget {
    limits: ConnLimits,
    started: tokio::time::Instant,
    ops: u32,
}

impl ConnBudget {
    #[must_use]
    pub fn new(limits: ConnLimits) -> Self {
        Self {
            limits,
            started: tokio::time::Instant::now(),
            ops: 0,
        }
    }

    /// End of the lifetime, extended by `extra_ms`.
    fn end(&self, extra_ms: u64) -> tokio::time::Instant {
        self.started + Duration::from_millis(self.limits.lifetime_ms.saturating_add(extra_ms))
    }

    /// When the next message must have arrived: after `idle_ms` of silence,
    /// or at the end of the lifetime if that comes first.
    #[must_use]
    pub fn next_deadline(&self, idle_ms: u64, extra_ms: u64) -> tokio::time::Instant {
        (tokio::time::Instant::now() + Duration::from_millis(idle_ms)).min(self.end(extra_ms))
    }

    /// Charges a received message of `records` records before any of them
    /// is handled; false when the connection must be closed. A message
    /// without records (padding only, or records the server skips) costs
    /// one operation: otherwise it would keep the connection open for free.
    pub fn charge(&mut self, records: usize, extra_ms: u64) -> bool {
        let cost = u32::try_from(records.max(1)).unwrap_or(u32::MAX);
        self.ops = self.ops.saturating_add(cost);
        self.ops <= self.limits.max_ops && tokio::time::Instant::now() < self.end(extra_ms)
    }
}

/// Bound on the open connections of one endpoint, all clients together.
/// Clients are never told apart (no address is looked at): beyond the
/// bound every new connection is refused until one ends.
pub struct ConnSlots {
    slots: Arc<Semaphore>,
    max: usize,
    refused: AtomicU64,
}

impl ConnSlots {
    #[must_use]
    pub fn new(max: usize) -> Self {
        let max = max.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            slots: Arc::new(Semaphore::new(max)),
            max,
            refused: AtomicU64::new(0),
        }
    }

    /// A slot held for the life of a connection, or `None` (counted) when
    /// all are taken.
    pub fn take(&self) -> Option<OwnedSemaphorePermit> {
        let slot = self.slots.clone().try_acquire_owned().ok();
        if slot.is_none() {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        slot
    }

    /// Connections refused since start.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Connections open now.
    #[must_use]
    pub fn open(&self) -> usize {
        self.max - self.slots.available_permits()
    }
}

/// Maintenance mode: while on, new connections are refused with this
/// `Retry-After` (seconds) and open feed connections are told to go away.
/// In memory only: a restart ends it.
pub struct Maintenance {
    state: tokio::sync::watch::Sender<Option<u32>>,
}

impl Default for Maintenance {
    fn default() -> Self {
        Self {
            state: tokio::sync::watch::Sender::new(None),
        }
    }
}

impl Maintenance {
    pub fn set(&self, retry_after_s: Option<u32>) {
        self.state.send_replace(retry_after_s);
    }

    /// The retry delay while maintenance is on.
    #[must_use]
    pub fn retry_after(&self) -> Option<u32> {
        *self.state.borrow()
    }

    #[must_use]
    pub fn watch(&self) -> tokio::sync::watch::Receiver<Option<u32>> {
        self.state.subscribe()
    }

    /// Resolves with the retry delay once maintenance is on (never if the
    /// sender is gone).
    pub async fn started(watch: &mut tokio::sync::watch::Receiver<Option<u32>>) -> u32 {
        loop {
            // The borrow ends before the next await: the guard is not `Send`.
            if let Some(retry) = *watch.borrow_and_update() {
                return retry;
            }
            if watch.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// The answer to a new connection while maintenance is on.
    #[must_use]
    pub fn refusal(&self) -> Option<axum::response::Response> {
        use axum::response::IntoResponse as _;
        let retry = self.retry_after()?;
        Some(
            (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                [(axum::http::header::RETRY_AFTER, retry.to_string())],
            )
                .into_response(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: ConnLimits = ConnLimits {
        max_ops: 4,
        idle_ms: 1_000,
        lifetime_ms: 10_000,
        ops_per_second: 10,
    };

    #[tokio::test(start_paused = true)]
    async fn budget_counts_empty_messages_and_ends_at_the_lifetime() {
        let mut budget = ConnBudget::new(LIMITS);
        assert!(budget.charge(0, 0));
        assert!(budget.charge(2, 0));
        assert!(budget.charge(0, 0));
        assert!(!budget.charge(0, 0), "a fifth operation passed");

        let mut budget = ConnBudget::new(LIMITS);
        let start = tokio::time::Instant::now();
        assert_eq!(budget.next_deadline(1_000, 0), start + Duration::from_millis(1_000));
        tokio::time::advance(Duration::from_millis(9_500)).await;
        // The idle wait never reaches past the lifetime.
        assert_eq!(budget.next_deadline(1_000, 0), start + Duration::from_millis(10_000));
        assert!(budget.charge(1, 0));
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(!budget.charge(1, 0), "a message past the lifetime was served");
        assert!(budget.charge(1, 1_000), "the extension was ignored");
    }

    #[test]
    fn slots_refuse_beyond_the_bound_and_come_back() {
        let slots = ConnSlots::new(2);
        let a = slots.take().unwrap();
        let _b = slots.take().unwrap();
        assert!(slots.take().is_none());
        assert_eq!((slots.open(), slots.refused()), (2, 1));
        drop(a);
        assert_eq!(slots.open(), 1);
        assert!(slots.take().is_some());
    }

    #[test]
    fn slot_buckets_cap_one_bucket_and_drop_old_slots() {
        let caps = SlotBuckets::default();
        let key = |slot: u64, tag: u64| (33, (slot << 48) | (tag << 32));
        let free = || Ok(());
        for _ in 0..SMALL_BUCKET_RATE.1 {
            assert!(caps.admit(5, key(5, 1), false, free).is_ok());
        }
        assert!(caps.admit(5, key(5, 1), false, free).is_err());
        // Another bucket is not affected, and a refused global rate takes
        // nothing from the bucket.
        assert_eq!(caps.admit(5, key(5, 2), false, || Err(7)), Err(7));
        assert!(caps.admit(5, key(5, 2), false, free).is_ok());
        assert!(caps.admit(5, key(4, 3), true, free).is_ok());
        assert_eq!(caps.len(), 3);
        // Slot 7: buckets of slot 5 and older go.
        assert!(caps.admit(7, key(6, 1), false, free).is_ok());
        assert_eq!(caps.len(), 1);
    }

    #[test]
    fn bucket_refuses_beyond_burst_then_refills() {
        let b = Bucket::new(1_000, 3);
        assert!(b.take().is_ok());
        assert!(b.take().is_ok());
        assert!(b.take().is_ok());
        assert!(b.take().is_err());
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(b.take().is_ok());
        let big = Bucket::new(1, 10);
        assert!(big.take_n(11).is_err());
        assert!(big.take_n(7).is_ok());
        assert!(big.take_n(4).is_err());
        assert!(big.take_n(3).is_ok());
    }

    /// Takes until refused; returns how many were granted.
    fn drain(rate: &FairRate, lane: u32) -> u32 {
        let mut n = 0;
        while rate.take(lane).is_ok() {
            n += 1;
            assert!(n < 10_000);
        }
        n
    }

    #[test]
    fn a_flooding_connection_cannot_take_the_floor() {
        // 4/s: floor 1/s (burst 4), shared 3/s (burst 12); small lanes
        // below 8 deposits.
        let rate = FairRate::new(4, 25, 8);
        assert_eq!(drain(&rate, 8), 12);
        assert!(rate.take(31).is_err());
        // A connection with few deposits still gets through, from the floor.
        assert_eq!(drain(&rate, 0), 4);
    }

    #[test]
    fn a_small_lane_uses_the_shared_part_first() {
        let rate = FairRate::new(4, 25, 8);
        // Twelve small deposits come from the shared part and leave the
        // floor whole for the next small lane.
        for _ in 0..12 {
            assert!(rate.take(0).is_ok());
        }
        assert!(rate.take(8).is_err());
        assert_eq!(drain(&rate, 7), 4);
    }

    #[test]
    fn busy_connections_are_slowed_not_starved() {
        let rate = FairRate::new(1_000, 25, 8);
        // Small lanes keep the floor busy; the busy connection still gets
        // the shared part as it refills.
        while rate.take(0).is_ok() {}
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(rate.take(30).is_ok());
        // And the refusal tells the busy connection when to come back.
        while rate.take(30).is_ok() {}
        let wait = rate.take(30).unwrap_err();
        assert!((1..=1_000).contains(&wait));
    }

    #[test]
    fn no_floor_is_one_global_rate() {
        let rate = FairRate::new(4, 0, 8);
        assert_eq!(drain(&rate, 0), 16);
        assert!(rate.take(0).is_err());
        assert!(rate.take(30).is_err());
    }
}

/// Run with `RUSTFLAGS="--cfg qxp_loom" cargo test -p qxp-planes --lib loom`
/// (only the `loom` tests: the others build primitives outside a model).
#[cfg(all(test, qxp_loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;

    #[test]
    fn concurrent_takes_never_pass_the_burst() {
        loom::model(|| {
            // 1/s: no refill within one schedule.
            let bucket = Arc::new(Bucket::new(1, 2));
            let others: Vec<_> = (0..2)
                .map(|_| {
                    let bucket = bucket.clone();
                    loom::thread::spawn(move || u32::from(bucket.take().is_ok()))
                })
                .collect();
            let mut admitted = u32::from(bucket.take().is_ok());
            for t in others {
                admitted += t.join().unwrap();
            }
            assert_eq!(admitted, 2);
        });
    }
}

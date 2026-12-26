//! Live routing of feed items: one index from watch entry to the feed
//! connections watching it, changed by the connections and read by the
//! deposit path. An item costs one lookup per prefix length in use and a
//! queue push per watching connection; connections that watch nothing
//! else never wake. Typing signals take the same route and are lost, not
//! caught up, when a queue is full. Memory only: never written, never
//! logged.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use qxp_wire::body::{WatchEntry, LABEL_LEN};
use tokio::sync::mpsc;

/// A feed connection, as the index knows it: a process counter.
pub type ConnId = u64;

/// Bytes of routed messages the queues of all connections may hold at
/// once, each message counted once however many queues share it: a
/// sixty-fourth of the 16 GB target server. Without it, readers that stay
/// just fast enough not to be dropped would each keep a full queue of
/// distinct items (4 096 x 4.6 KB) alive.
pub const LIVE_QUEUE_BYTES: usize = 256 << 20;

/// A message waiting in at least one queue, counted against the budget
/// until the last queue lets go of it.
#[derive(Debug)]
pub struct Pinned {
    msg: Bytes,
    held: Arc<AtomicUsize>,
}

impl Pinned {
    fn new(msg: &Bytes, held: &Arc<AtomicUsize>) -> Self {
        held.fetch_add(msg.len(), Ordering::Relaxed);
        Self {
            msg: msg.clone(),
            held: held.clone(),
        }
    }

    #[must_use]
    pub fn bytes(&self) -> Bytes {
        self.msg.clone()
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        self.held.fetch_sub(self.msg.len(), Ordering::Relaxed);
    }
}

/// An item routed to a connection.
#[derive(Debug)]
pub struct Routed {
    pub seq: u64,
    pub label: [u8; LABEL_LEN],
    pub msg: Arc<Pinned>,
}

/// What a connection's queue holds.
#[derive(Debug)]
pub enum Queued {
    Item(Routed),
    /// A framed `SIGNAL` relay (512-byte tier): no sequence number, never
    /// stored, so nothing to catch up.
    Signal(Arc<Pinned>),
}

struct Live {
    tx: mpsc::Sender<Queued>,
    /// An item did not fit the queue: nothing more is queued until the
    /// connection has read the rest from the database.
    lagging: bool,
}

/// The connections of one entry: nearly always one, kept inline.
enum Watchers {
    One(ConnId),
    Many(Vec<ConnId>),
}

impl Watchers {
    fn as_slice(&self) -> &[ConnId] {
        match self {
            Self::One(id) => std::slice::from_ref(id),
            Self::Many(ids) => ids,
        }
    }
}

struct Index {
    entries: HashMap<WatchEntry, Watchers>,
    /// Entries per prefix length (index = bits).
    per_length: [u32; 65],
    /// Bit `bits - 1` set while an entry of that length exists.
    lengths: u64,
    conns: HashMap<ConnId, Live>,
    next_id: ConnId,
    /// Connections hit by the item being routed (kept to avoid an
    /// allocation per item).
    hits: Vec<ConnId>,
}

impl Default for Index {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            per_length: [0; 65],
            lengths: 0,
            conns: HashMap::new(),
            next_id: 0,
            hits: Vec::new(),
        }
    }
}

impl Index {
    fn insert(&mut self, id: ConnId, entry: WatchEntry) {
        match self.entries.entry(entry) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(Watchers::One(id));
            }
            std::collections::hash_map::Entry::Occupied(mut o) => {
                let watchers = o.get_mut();
                if watchers.as_slice().contains(&id) {
                    return;
                }
                match watchers {
                    Watchers::One(first) => *watchers = Watchers::Many(vec![*first, id]),
                    Watchers::Many(ids) => ids.push(id),
                }
            }
        }
        let bits = usize::from(entry.bits());
        self.per_length[bits] += 1;
        self.lengths |= 1 << (bits - 1);
    }

    fn remove(&mut self, id: ConnId, entry: &WatchEntry) {
        let Some(watchers) = self.entries.get_mut(entry) else {
            return;
        };
        let Some(i) = watchers.as_slice().iter().position(|c| *c == id) else {
            return;
        };
        match watchers {
            Watchers::One(_) => {
                self.entries.remove(entry);
            }
            Watchers::Many(ids) => {
                ids.swap_remove(i);
                if let [last] = ids[..] {
                    *watchers = Watchers::One(last);
                }
            }
        }
        let bits = usize::from(entry.bits());
        self.per_length[bits] -= 1;
        if self.per_length[bits] == 0 {
            self.lengths &= !(1 << (bits - 1));
        }
    }

    /// Fills `hits` with the connections having an entry matching `label`,
    /// each once.
    fn collect_hits(&mut self, label: &[u8; LABEL_LEN]) {
        self.hits.clear();
        let mut lengths = self.lengths;
        let mut matched = 0u32;
        while lengths != 0 {
            let bits = lengths.trailing_zeros() as u8 + 1;
            lengths &= lengths - 1;
            let Ok(entry) = WatchEntry::of_label(label, bits) else {
                continue;
            };
            if let Some(watchers) = self.entries.get(&entry) {
                self.hits.extend_from_slice(watchers.as_slice());
                matched += 1;
            }
        }
        if matched > 1 {
            self.hits.sort_unstable();
            self.hits.dedup();
        }
    }
}

/// The index of every live feed connection's entries.
pub struct WatchIndex {
    inner: Mutex<Index>,
    queue: usize,
    routed: AtomicU64,
    /// Bytes of messages held by the queues now, and the most allowed.
    held: Arc<AtomicUsize>,
    max_held: usize,
    /// Times a connection started lagging: its queue was full, or the
    /// queues together held `max_held` bytes.
    lagged: AtomicU64,
    /// Of those, the times the byte budget was the cause.
    over_budget: AtomicU64,
}

impl WatchIndex {
    /// `queue`: items a connection may have waiting before it lags.
    #[must_use]
    pub fn new(queue: usize) -> Self {
        Self::with_budget(queue, LIVE_QUEUE_BYTES)
    }

    /// As [`Self::new`], the queues together holding at most `max_bytes`.
    #[must_use]
    pub fn with_budget(queue: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Index::default()),
            queue: queue.max(1),
            routed: AtomicU64::new(0),
            held: Arc::new(AtomicUsize::new(0)),
            max_held: max_bytes,
            lagged: AtomicU64::new(0),
            over_budget: AtomicU64::new(0),
        }
    }

    /// Whether one more message of `len` bytes would pass the budget.
    fn over(&self, len: usize) -> bool {
        self.held.load(Ordering::Relaxed).saturating_add(len) > self.max_held
    }

    fn lock(&self) -> MutexGuard<'_, Index> {
        // Nothing panics while the lock is held; a poisoned index is still
        // consistent.
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A new connection with no entry, and the queue it reads.
    pub fn connect(&self) -> Watching<'_> {
        let (tx, rx) = mpsc::channel(self.queue);
        let mut index = self.lock();
        let id = index.next_id;
        index.next_id += 1;
        index.conns.insert(id, Live { tx, lagging: false });
        Watching {
            index: self,
            id,
            rx,
            entries: std::collections::HashSet::new(),
            per_length: [0; 65],
            lengths: 0,
        }
    }

    /// Queues the item for every connection with an entry matching `label`,
    /// once per connection. Called under the hub lock, in sequence order.
    /// A connection whose queue is full, or every one when the queues hold
    /// their byte budget, lags instead: it reads the item from the
    /// database later.
    pub fn route(&self, seq: u64, label: &[u8; LABEL_LEN], msg: &Bytes) {
        let mut guard = self.lock();
        let index = &mut *guard;
        index.collect_hits(label);
        if index.hits.is_empty() {
            return;
        }
        let over = self.over(msg.len());
        let pinned = Arc::new(Pinned::new(msg, &self.held));
        let (mut routed, mut lagged) = (0, 0);
        for id in &index.hits {
            let Some(live) = index.conns.get_mut(id) else {
                continue;
            };
            if live.lagging {
                continue;
            }
            if over {
                live.lagging = true;
                lagged += 1;
                continue;
            }
            let item = Queued::Item(Routed {
                seq,
                label: *label,
                msg: pinned.clone(),
            });
            match live.tx.try_send(item) {
                Ok(()) => routed += 1,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    live.lagging = true;
                    lagged += 1;
                }
                // The connection is ending; its `Watching` removes it.
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        self.routed.fetch_add(routed, Ordering::Relaxed);
        self.lagged.fetch_add(lagged, Ordering::Relaxed);
        if over {
            self.over_budget.fetch_add(lagged, Ordering::Relaxed);
        }
    }

    /// Queues a typing signal for every connection with an entry matching
    /// `label`. A full queue drops the signal without marking the
    /// connection: a late typing flag is useless and the items behind it
    /// are not affected. Returns the connections reached and those that
    /// missed it.
    pub fn route_signal(&self, label: &[u8; LABEL_LEN], msg: &Bytes) -> (u64, u64) {
        let mut guard = self.lock();
        let index = &mut *guard;
        index.collect_hits(label);
        let over = self.over(msg.len());
        let pinned = Arc::new(Pinned::new(msg, &self.held));
        let (mut queued, mut missed) = (0, 0);
        for id in &index.hits {
            let Some(live) = index.conns.get(id) else {
                continue;
            };
            // A lagging connection reads the database next: its queue has
            // no room to spare.
            if live.lagging || over {
                missed += 1;
                continue;
            }
            match live.tx.try_send(Queued::Signal(pinned.clone())) {
                Ok(()) => queued += 1,
                Err(mpsc::error::TrySendError::Full(_)) => missed += 1,
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        (queued, missed)
    }

    /// Items queued for a connection since start (all connections).
    #[must_use]
    pub fn routed(&self) -> u64 {
        self.routed.load(Ordering::Relaxed)
    }

    /// Times a connection fell behind its queue since start (all
    /// connections), and of those the times the byte budget was the cause.
    #[must_use]
    pub fn lagged(&self) -> (u64, u64) {
        (self.lagged.load(Ordering::Relaxed), self.over_budget.load(Ordering::Relaxed))
    }

    /// Bytes of messages the queues hold now.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    /// Distinct entries held now (a count, nothing about which).
    #[must_use]
    pub fn distinct_entries(&self) -> usize {
        self.lock().entries.len()
    }

    /// Live connections now.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.lock().conns.len()
    }
}

/// One connection's entries in the index, removed with it however the
/// connection ends.
pub struct Watching<'a> {
    index: &'a WatchIndex,
    id: ConnId,
    rx: mpsc::Receiver<Queued>,
    entries: std::collections::HashSet<WatchEntry>,
    per_length: [u32; 65],
    lengths: u64,
}

impl Watching<'_> {
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn contains(&self, entry: &WatchEntry) -> bool {
        self.entries.contains(entry)
    }

    pub fn iter(&self) -> impl Iterator<Item = &WatchEntry> {
        self.entries.iter()
    }

    /// Starts routing `entries` here; those already watched are skipped.
    pub fn add(&mut self, entries: &[WatchEntry]) {
        let mut index = self.index.lock();
        for e in entries {
            if self.entries.insert(*e) {
                index.insert(self.id, *e);
                let bits = usize::from(e.bits());
                self.per_length[bits] += 1;
                self.lengths |= 1 << (bits - 1);
            }
        }
    }

    pub fn remove(&mut self, entry: &WatchEntry) {
        if !self.entries.remove(entry) {
            return;
        }
        self.index.lock().remove(self.id, entry);
        let bits = usize::from(entry.bits());
        self.per_length[bits] -= 1;
        if self.per_length[bits] == 0 {
            self.lengths &= !(1 << (bits - 1));
        }
    }

    /// This connection's entries matching `label`.
    pub fn matching<'b>(&'b self, label: &'b [u8; LABEL_LEN]) -> impl Iterator<Item = WatchEntry> + 'b {
        let mut lengths = self.lengths;
        std::iter::from_fn(move || {
            while lengths != 0 {
                let bits = lengths.trailing_zeros() as u8 + 1;
                lengths &= lengths - 1;
                if let Ok(e) = WatchEntry::of_label(label, bits) {
                    if self.entries.contains(&e) {
                        return Some(e);
                    }
                }
            }
            None
        })
    }

    /// The next routed item or signal; `None` only once the index dropped
    /// this connection.
    pub async fn recv(&mut self) -> Option<Queued> {
        self.rx.recv().await
    }

    /// A routed item or signal already waiting.
    pub fn try_recv(&mut self) -> Option<Queued> {
        self.rx.try_recv().ok()
    }

    /// Whether items were dropped because the queue was full, clearing the
    /// mark: items routed from now on are queued again. Only meaningful
    /// once the queue is empty (every item before the drop was read).
    pub fn take_lagging(&mut self) -> bool {
        if !self.rx.is_empty() {
            return false;
        }
        let mut index = self.index.lock();
        index.conns.get_mut(&self.id).is_some_and(|live| std::mem::take(&mut live.lagging))
    }
}

impl Drop for Watching<'_> {
    fn drop(&mut self) {
        let mut index = self.index.lock();
        for e in &self.entries {
            index.remove(self.id, e);
        }
        index.conns.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn label(head: u64, tail: u8) -> [u8; LABEL_LEN] {
        let mut l = [tail; LABEL_LEN];
        l[..8].copy_from_slice(&head.to_be_bytes());
        l
    }

    fn seq(q: Queued) -> u64 {
        match q {
            Queued::Item(r) => r.seq,
            Queued::Signal(_) => panic!("signal where an item was expected"),
        }
    }

    fn drain(w: &mut Watching<'_>) -> Vec<u64> {
        std::iter::from_fn(|| w.try_recv()).map(seq).collect()
    }

    #[test]
    fn every_prefix_length_matches_exactly_its_labels() {
        let index = WatchIndex::new(1_024);
        let base = 0xa5c3_0f96_1234_5678u64;
        let mut conns: Vec<Watching<'_>> = (1..=64u8).map(|_| index.connect()).collect();
        for (i, w) in conns.iter_mut().enumerate() {
            let bits = u8::try_from(i + 1).unwrap();
            w.add(&[WatchEntry::of_label(&label(base, 0), bits).unwrap()]);
        }
        let msg = Bytes::from(vec![0u8; 4]);
        // Flipping bit k (from the top) leaves only the entries of k bits
        // or fewer matching.
        for k in 0..64u64 {
            index.route(k, &label(base ^ (1 << (63 - k)), 7), &msg);
        }
        index.route(64, &label(base, 9), &msg);
        for (i, w) in conns.iter_mut().enumerate() {
            let bits = i as u64 + 1;
            let expected: Vec<u64> = (bits..=64).collect();
            assert_eq!(drain(w), expected, "entry of {bits} bits");
        }
        assert_eq!(index.routed(), (1..=64u64).map(|b| 65 - b).sum::<u64>());
    }

    #[test]
    fn overlapping_entries_deliver_once_and_unwatching_stops_delivery() {
        let index = WatchIndex::new(16);
        let mut a = index.connect();
        let mut b = index.connect();
        let l = label(0xffff_0000_0000_0001, 0);
        let short = WatchEntry::of_label(&l, 8).unwrap();
        let mid = WatchEntry::of_label(&l, 33).unwrap();
        let full = WatchEntry::full(&l);
        a.add(&[short, mid, full]);
        b.add(&[mid]);
        let msg = Bytes::new();
        index.route(1, &l, &msg);
        assert_eq!(drain(&mut a), vec![1]);
        assert_eq!(drain(&mut b), vec![1]);
        assert_eq!(a.matching(&l).count(), 3);
        // A label sharing only the first 8 bits reaches only `a`.
        index.route(2, &label(0xff00_0000_0000_0000, 0), &msg);
        assert_eq!(drain(&mut a), vec![2]);
        assert_eq!(drain(&mut b), Vec::<u64>::new());
        a.remove(&short);
        a.remove(&mid);
        index.route(3, &label(0xff00_0000_0000_0000, 0), &msg);
        index.route(4, &l, &msg);
        assert_eq!(drain(&mut a), vec![4]);
        assert_eq!(drain(&mut b), vec![4]);
        assert_eq!(index.distinct_entries(), 2);
        drop(a);
        assert_eq!(index.distinct_entries(), 1);
        drop(b);
        assert_eq!(index.distinct_entries(), 0);
        assert_eq!(index.connections(), 0);
        let empty = index.lock();
        assert_eq!(empty.lengths, 0);
        assert!(empty.per_length.iter().all(|n| *n == 0));
    }

    #[test]
    fn a_connection_may_watch_the_most_entries_of_one_length() {
        let index = WatchIndex::new(16);
        let mut w = index.connect();
        // `max_watch_labels` allows up to 65 536 entries per connection.
        let entries: Vec<WatchEntry> = (0..65_536u64).map(|i| WatchEntry::full(&label(i, 0))).collect();
        w.add(&entries);
        w.remove(&entries[0]);
        assert_eq!(w.len(), 65_535);
        assert_eq!(w.matching(&label(1, 0)).collect::<Vec<_>>(), vec![entries[1]]);
    }

    #[test]
    fn many_connections_get_only_their_items() {
        let index = WatchIndex::new(64);
        let mut conns: Vec<Watching<'_>> = (0..500).map(|_| index.connect()).collect();
        for (i, w) in conns.iter_mut().enumerate() {
            let own: Vec<WatchEntry> = (0..4u64).map(|k| WatchEntry::full(&label((i as u64) << 8 | k, 0))).collect();
            w.add(&own);
        }
        let msg = Bytes::new();
        let mut seq = 0;
        for i in (0..500u64).step_by(7) {
            index.route(seq, &label(i << 8 | 3, 1), &msg);
            seq += 1;
        }
        // Unwatched labels: same head as nobody's.
        index.route(seq, &label(500 << 8, 0), &msg);
        for (i, w) in conns.iter_mut().enumerate() {
            let got = drain(w);
            if i % 7 == 0 {
                assert_eq!(got, vec![(i / 7) as u64], "connection {i}");
            } else {
                assert!(got.is_empty(), "connection {i} got {got:?}");
            }
        }
        assert_eq!(index.routed(), 72);
    }

    #[test]
    fn a_full_queue_marks_the_connection_until_it_has_read_everything() {
        let index = WatchIndex::new(2);
        let mut w = index.connect();
        let l = label(42, 0);
        w.add(&[WatchEntry::full(&l)]);
        let msg = Bytes::new();
        for seq in 0..5 {
            index.route(seq, &l, &msg);
        }
        assert!(!w.take_lagging(), "not before the queue is read");
        assert_eq!(w.try_recv().map(seq), Some(0));
        // A free place does not resume queuing while lagging.
        index.route(5, &l, &msg);
        assert_eq!(w.try_recv().map(seq), Some(1));
        assert!(w.try_recv().is_none());
        assert!(w.take_lagging());
        assert!(!w.take_lagging());
        index.route(6, &l, &msg);
        assert_eq!(drain(&mut w), vec![6]);
    }

    #[test]
    fn queues_together_hold_at_most_the_byte_budget() {
        // Room for three 100-byte items, shared or not.
        let index = WatchIndex::with_budget(1_024, 300);
        let l = label(9, 0);
        let mut slow: Vec<Watching<'_>> = (0..50).map(|_| index.connect()).collect();
        for w in &mut slow {
            w.add(&[WatchEntry::full(&l)]);
        }
        let msg = Bytes::from(vec![3u8; 100]);
        // One item queued for 50 readers counts once.
        for seq in 0..3 {
            index.route(seq, &l, &msg);
        }
        assert_eq!(index.held_bytes(), 300);
        assert_eq!(index.lagged(), (0, 0));
        // A flood beyond the budget pins nothing more: every reader lags,
        // once, and is counted.
        for seq in 3..1_000 {
            index.route(seq, &l, &msg);
        }
        assert_eq!(index.held_bytes(), 300);
        assert_eq!(index.lagged(), (50, 50));
        assert_eq!(index.route_signal(&l, &msg), (0, 50));
        for w in &mut slow[..49] {
            assert_eq!(drain(w), vec![0, 1, 2]);
            assert!(w.take_lagging(), "the lagging reader must catch up from the database");
        }
        // The last reader still holds the three items.
        assert_eq!(index.held_bytes(), 300);
        drop(slow);
        assert_eq!(index.held_bytes(), 0);
        let mut w = index.connect();
        w.add(&[WatchEntry::full(&l)]);
        index.route(1_000, &l, &msg);
        assert_eq!(drain(&mut w), vec![1_000]);
        assert_eq!(index.held_bytes(), 0);
    }

    #[test]
    fn a_full_queue_is_counted_once_per_lag() {
        let index = WatchIndex::new(2);
        let mut w = index.connect();
        let l = label(5, 0);
        w.add(&[WatchEntry::full(&l)]);
        let msg = Bytes::from(vec![0u8; 8]);
        for seq in 0..10 {
            index.route(seq, &l, &msg);
        }
        assert_eq!(index.lagged(), (1, 0));
        assert_eq!(drain(&mut w), vec![0, 1]);
        assert!(w.take_lagging());
        for seq in 10..20 {
            index.route(seq, &l, &msg);
        }
        assert_eq!(index.lagged(), (2, 0));
    }

    #[test]
    fn signals_reach_watchers_only_and_a_full_queue_drops_them_without_lagging() {
        let index = WatchIndex::new(2);
        let mut a = index.connect();
        let mut b = index.connect();
        let l = label(7, 0);
        a.add(&[WatchEntry::of_label(&l, 12).unwrap()]);
        b.add(&[WatchEntry::full(&label(8, 0))]);
        let msg = Bytes::from(vec![1u8; 4]);
        assert_eq!(index.route_signal(&l, &msg), (1, 0));
        assert!(matches!(a.try_recv(), Some(Queued::Signal(m)) if m.bytes() == msg));
        assert!(b.try_recv().is_none());
        // Two fill the queue, the third is lost; items still queue after.
        assert_eq!(index.route_signal(&l, &msg), (1, 0));
        assert_eq!(index.route_signal(&l, &msg), (1, 0));
        assert_eq!(index.route_signal(&l, &msg), (0, 1));
        assert!(matches!(a.try_recv(), Some(Queued::Signal(_))));
        assert!(matches!(a.try_recv(), Some(Queued::Signal(_))));
        assert!(!a.take_lagging());
        index.route(1, &l, &msg);
        assert_eq!(drain(&mut a), vec![1]);
        assert_eq!(index.routed(), 1);
    }
}

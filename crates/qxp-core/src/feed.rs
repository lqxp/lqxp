//! Client-side verification of the Poste feed.
//!
//! The Poste sends a client only the items of the buckets it watches, and
//! the signed checkpoints. **Nothing is released to the application before
//! its inclusion in a verified checkpoint is proven** (RFC 9162 inclusion
//! path, pushed by the Poste right after the checkpoint covering the item:
//! the client asks nothing per item), and every checkpoint of an epoch must
//! be an extension of one verified before (consistency proof): the
//! operator signs one append-only tree per epoch, and a client never
//! accepts two views of it. A different item shown to one client fails its
//! path; a split view needs two roots for one `(epoch, tree_size)`, which
//! gossip between contacts exposes. An item withheld from a client
//! shows as a gap in the counters of its conversation (`client::inbox`).
//!
//! Epochs: each epoch is a fresh tree. The server rotates by signing the
//! final checkpoint of the old epoch, then an empty (size 0) checkpoint of
//! the new epoch whose `first_seq` continues the global sequence.
//!
//! Sans IO: the verifier says which proofs it needs ([`Need`]); the feed
//! connection asks for them and hands the answers and the pushed paths
//! back.

use std::collections::{BTreeMap, HashMap, VecDeque};

use qxp_wire::body::{Item, ENVELOPE_LEN, LABEL_LEN};
use serde::{Deserialize, Serialize};

use crate::checkpoint::{SignedCheckpoint, VerifiedCheckpoint};
use crate::merkle::{leaf_data, verify_consistency, verify_inclusion, CompactRange};
use crate::sig::MlDsa65Public;
use crate::{CoreError, Result};

/// Items received but not yet proven.
pub const MAX_PENDING: usize = 4096;
/// Recent verified heads kept for gossip comparison.
pub const MAX_RECENT_HEADS: usize = 512;
/// Past epochs whose last verified checkpoint is kept (items of a rotated
/// epoch can still be proven against it).
pub const MAX_PAST_EPOCHS: usize = 8;
/// Past epochs kept at most on a rotation when none of the oldest can be
/// dropped yet (a final checkpoint awaits its proof, or items in its range
/// are not handled).
pub const MAX_PAST_EPOCHS_HELD: usize = 2 * MAX_PAST_EPOCHS;

/// A feed item released after verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedItem {
    pub seq: u64,
    pub label: [u8; LABEL_LEN],
    pub envelope: Box<[u8; ENVELOPE_LEN]>,
    /// Time of the signed checkpoint the item was proven under: the only
    /// server-attested time of an item, an upper bound of its deposit.
    pub checkpoint_ms: u64,
}

/// Result of feeding a record to the verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedEvent {
    /// A checkpoint was verified; `items` (possibly empty) are now
    /// committed, in sequence order.
    Verified {
        checkpoint: SignedCheckpoint,
        items: Vec<VerifiedItem>,
    },
}

/// What became of an `ITEM` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemOutcome {
    /// Kept until its inclusion is proven.
    Kept,
    /// Already waiting for its proof.
    Duplicate,
    /// Older than every checkpoint we can still prove against: dropped.
    TooOld,
    /// [`MAX_PENDING`] items already wait, all before it: dropped, the
    /// caller has it fetched again ([`FeedVerifier::take_dropped`]).
    Overflow,
}

/// Head of a verified tree, for gossip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub epoch: u64,
    pub tree_size: u64,
    pub root: [u8; 32],
}

/// Persisted part of the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedState {
    pub feed_id: u32,
    pub initialized: bool,
    pub epoch: u64,
    pub first_seq: u64,
    /// Before this change the client rebuilt the whole tree; kept empty so older
    /// states keep decoding.
    pub verified: CompactRange,
    /// Latest verified checkpoint of the current epoch.
    pub last: Option<SignedCheckpoint>,
    pub recent: VecDeque<Head>,
}

/// Persisted progress of the label feed, kept apart from
/// [`FeedState`] whose binary layout older states use.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeedProgress {
    /// Latest verified checkpoint of recent past epochs.
    pub past: VecDeque<SignedCheckpoint>,
    /// Every item before this sequence number was handled or covered by a
    /// verified checkpoint with nothing of ours waiting below it.
    pub handled_until: u64,
    /// The trust anchor was dropped (split view acknowledged): the next
    /// checkpoint anchors again.
    pub reanchoring: bool,
    /// Latest items handled, by sequence number (at most
    /// [`HANDLED_KEPT`]): every new connection of a slot gets the slot's
    /// items again from its start, and they are not handled twice.
    pub handled_recent: VecDeque<u64>,
    /// Latest verified anchors (at most [`ANCHORS_KEPT`]): checkpoints
    /// every feed connection receives, so a new connection proves its
    /// checkpoints from one of them without naming one only an earlier
    /// connection saw.
    pub anchors: VecDeque<Head>,
    /// Heads verified on a feed connection that closed before an anchor
    /// was proven from them (at most [`UNANCHORED_KEPT`]): no later
    /// connection may name them, so each is proven on the request channel
    /// against the latest checkpoint (`client::inclusion`).
    pub unanchored: VecDeque<Head>,
    /// Highest epoch dropped from `past`: a checkpoint of it, or of an
    /// older epoch, is not trusted again on its signature alone.
    pub past_floor: Option<u64>,
}

/// Anchors kept.
pub const ANCHORS_KEPT: usize = 16;
/// Unanchored heads kept for their check; beyond, the oldest is dropped.
pub const UNANCHORED_KEPT: usize = 8;
/// Default period of the anchors (the Poste's `checkpoint_push_ms`).
pub const DEFAULT_ANCHOR_MS: u64 = 900_000;

/// Sequence numbers of handled items remembered for deduplication.
pub const HANDLED_KEPT: usize = 2_048;

impl FeedState {
    #[must_use]
    pub fn new(feed_id: u32) -> Self {
        Self {
            feed_id,
            initialized: false,
            epoch: 0,
            first_seq: 0,
            verified: CompactRange::new(),
            last: None,
            recent: VecDeque::new(),
        }
    }

    /// Size of the latest verified tree of the current epoch.
    #[must_use]
    pub fn tree_size(&self) -> u64 {
        self.last.as_ref().map_or(0, |cp| cp.tree_size)
    }

    /// Our verified root at `(epoch, tree_size)`, if remembered.
    #[must_use]
    pub fn head_at(&self, epoch: u64, tree_size: u64) -> Option<Head> {
        self.recent
            .iter()
            .copied()
            .find(|h| h.epoch == epoch && h.tree_size == tree_size)
    }
}

struct Pending {
    label: [u8; LABEL_LEN],
    envelope: Box<[u8; ENVELOPE_LEN]>,
    /// Feed connection it came on last: its path comes there.
    conn: u64,
    /// End of the checkpoints that connection had delivered when the item
    /// came: only a checkpoint delivered after it is followed by its path.
    after_end: u64,
}

/// A pushed inclusion path of a pending item, waiting for the checkpoint
/// at its size to be verified.
struct HeldPath {
    epoch: u64,
    tree_size: u64,
    hashes: Vec<[u8; 32]>,
}

/// What pushed paths settled since the caller last asked.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settled {
    /// Items proven by their path, released in sequence order.
    pub items: Vec<VerifiedItem>,
    /// Items the signed tree does not hold at their position (altered, or
    /// shown to this client only): never released.
    pub refused: u64,
    /// Items covered by a verified checkpoint whose path did not come with
    /// it: never released, fetched again on the next connection.
    pub missing: u64,
}

/// A consistency proof the verifier needs from the Poste: is `checkpoint`
/// an extension of the verified tree of its epoch at `from_size`?
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Need {
    Consistency { checkpoint: SignedCheckpoint, from_size: u64 },
}

/// Checkpoints kept for a proof on the request channel, at most.
pub const UNBASED_KEPT: usize = 8;

/// Checkpoint sizes remembered per feed connection.
const CONN_SEEN_KEPT: usize = 64;

/// A checkpoint a feed connection delivered.
#[derive(Clone, Copy)]
struct Seen {
    epoch: u64,
    tree_size: u64,
    anchor: bool,
}

/// What one feed connection showed (memory only).
#[derive(Default)]
struct ConnView {
    /// End of the latest checkpoint it delivered: its items before that
    /// came with their paths.
    end: u64,
    /// The checkpoints it delivered, latest last.
    seen: VecDeque<Seen>,
}

/// Sans-IO feed verifier.
pub struct FeedVerifier {
    key: MlDsa65Public,
    /// Checkpoints signed at a multiple of this time are anchors.
    anchor_ms: u64,
    state: FeedState,
    progress: FeedProgress,
    pending: BTreeMap<u64, Pending>,
    /// Pushed paths of pending items, by sequence number (one each, the
    /// latest), so at most one per pending item.
    held: BTreeMap<u64, HeldPath>,
    settled: Settled,
    /// Items proven, held back while an earlier item of ours still waits
    /// for its proof: a checkpoint verified on another channel (the
    /// request channel, gossip) can prove later items before the earlier
    /// ones, and MLS refuses a sender's message far behind one it already
    /// opened.
    ready: BTreeMap<u64, VerifiedItem>,
    /// Checkpoints waiting for their consistency proof.
    waiting: Vec<SignedCheckpoint>,
    /// Checkpoints a feed connection showed with nothing it may name to
    /// prove them from (no anchor of their epoch below them, none of its
    /// own): proven from our head on the request channel, nothing they
    /// cover is released before.
    unbased: Vec<SignedCheckpoint>,
    /// Feed connections open, by the id the caller gives them.
    conns: HashMap<u64, ConnView>,
    /// First item dropped unproven (a refused or missing path, a
    /// connection closed under it) of each connection: nothing from there
    /// is marked handled, so the next connection of the same slots fetches
    /// it again.
    refetch_from: BTreeMap<u64, u64>,
    /// First item the caller could not keep and has fetched again
    /// ([`Self::keep_from`]): the checkpoints that prove it stay.
    keep_from: Option<u64>,
    /// Items dropped for lack of room ([`MAX_PENDING`]), not taken yet by
    /// [`Self::take_dropped`]: the latest go first.
    dropped: Vec<(u64, [u8; LABEL_LEN])>,
    /// End of the latest checkpoint any feed connection delivered. A
    /// checkpoint from the request channel can be ahead while ours are
    /// still on their way.
    feed_end: u64,
    /// Signing time of the latest verified checkpoint a feed connection
    /// delivered. Other channels never advance it.
    feed_checkpoint_ms: u64,
    /// Signing time of the latest verified checkpoints, by epoch and size
    /// (at most [`MAX_RECENT_HEADS`], memory only): the time an item
    /// released under one of them carries.
    times: VecDeque<(u64, u64, u64)>,
}

impl FeedVerifier {
    /// Creates a verifier pinned to the checkpoint key of the feed.
    #[must_use]
    pub fn new(key: MlDsa65Public, state: FeedState, progress: FeedProgress) -> Self {
        Self {
            key,
            anchor_ms: DEFAULT_ANCHOR_MS,
            state,
            progress,
            pending: BTreeMap::new(),
            held: BTreeMap::new(),
            settled: Settled::default(),
            ready: BTreeMap::new(),
            waiting: Vec::new(),
            unbased: Vec::new(),
            conns: HashMap::new(),
            refetch_from: BTreeMap::new(),
            keep_from: None,
            dropped: Vec::new(),
            feed_end: 0,
            feed_checkpoint_ms: 0,
            times: VecDeque::new(),
        }
    }

    /// Sets the period of the anchors (the Poste's `checkpoint_push_ms`).
    #[must_use]
    pub fn with_anchor_ms(mut self, anchor_ms: u64) -> Self {
        self.anchor_ms = anchor_ms.max(1);
        self
    }

    /// An anchor: the first checkpoint of an epoch, or one signed at a
    /// multiple of the anchor period. Every connection receives them.
    fn is_anchor(&self, cp: &SignedCheckpoint) -> bool {
        cp.tree_size == 0 || cp.time_ms.is_multiple_of(self.anchor_ms)
    }

    #[must_use]
    pub fn state(&self) -> &FeedState {
        &self.state
    }

    #[must_use]
    pub fn progress(&self) -> &FeedProgress {
        &self.progress
    }

    /// Signing time of the newest verified checkpoint delivered by a feed.
    #[must_use]
    pub(crate) fn feed_checkpoint_ms(&self) -> u64 {
        self.feed_checkpoint_ms
    }

    fn note_feed_at(&mut self, epoch: u64, tree_size: u64, time_ms: u64) {
        if self.state.head_at(epoch, tree_size).is_some() {
            self.feed_checkpoint_ms = self.feed_checkpoint_ms.max(time_ms);
        }
    }

    /// Marks a checkpoint proven after its consistency answer on this feed.
    pub(crate) fn note_feed_checkpoint(&mut self, cp: &SignedCheckpoint) {
        self.note_feed_at(cp.epoch, cp.tree_size, cp.time_ms);
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Items of feed connection `conn` wait for their path.
    #[must_use]
    pub fn holds_items_of(&self, conn: u64) -> bool {
        self.pending.values().any(|p| p.conn == conn)
    }

    /// Nothing dropped unproven waits to be fetched again.
    #[must_use]
    pub fn nothing_to_refetch(&self) -> bool {
        self.refetch_from.is_empty()
    }

    /// Items connection `conn` delivered were dropped unproven.
    #[must_use]
    pub fn refetches_of(&self, conn: u64) -> bool {
        self.refetch_from.contains_key(&conn)
    }

    /// A new feed replaces every earlier connection: unanswered requests
    /// are forgotten, and items dropped unproven come again with the slot.
    pub fn connection_opened(&mut self) {
        self.waiting.clear();
        // Connections dropped without `connection_closed` (a transport
        // error) would hold back `feed_end` for good.
        self.conns.clear();
        self.refetch_all();
    }

    fn refetch_all(&mut self) {
        for (_, from) in std::mem::take(&mut self.refetch_from) {
            self.progress.handled_until = self.progress.handled_until.min(from);
        }
    }

    /// Items connection `conn` left unproven are about to be fetched again
    /// on another one: nothing before the first one counts as handled until
    /// then. Those of the other connections still wait for theirs.
    pub fn refetch_now(&mut self, conn: u64) {
        if let Some(from) = self.refetch_from.remove(&conn) {
            self.progress.handled_until = self.progress.handled_until.min(from);
        }
    }

    /// Feed connection `conn` ended. Its items still unproven will not get
    /// their paths: they are fetched again from the first one. Its last
    /// verified head, when no anchor was proven from it there, is kept for
    /// a check on the request channel.
    pub fn connection_closed(&mut self, conn: u64) {
        if let Some(view) = self.conns.remove(&conn) {
            let verified: Vec<Seen> =
                view.seen.iter().copied().filter(|s| s.tree_size > 0 && self.state.head_at(s.epoch, s.tree_size).is_some()).collect();
            let last = verified.iter().filter(|s| !s.anchor).max_by_key(|s| (s.epoch, s.tree_size));
            if let Some(last) = last {
                let anchored = verified.iter().any(|a| a.anchor && a.epoch == last.epoch && a.tree_size >= last.tree_size);
                if let (false, Some(head)) = (anchored, self.state.head_at(last.epoch, last.tree_size)) {
                    self.note_unanchored(head);
                }
            }
        }
        let orphans: Vec<u64> = self.pending.iter().filter(|(_, p)| p.conn == conn).map(|(seq, _)| *seq).collect();
        for seq in orphans {
            self.pending.remove(&seq);
            self.held.remove(&seq);
            self.refetch(seq, conn);
        }
    }

    /// A request asked on a connection that closed before its answer: it
    /// may be asked again on another one.
    pub fn forget_request(&mut self, need: &Need) {
        let Need::Consistency { checkpoint, .. } = need;
        self.waiting.retain(|w| !(w.epoch == checkpoint.epoch && w.tree_size == checkpoint.tree_size));
    }

    /// Forgets every verified checkpoint: the next one is trusted on its
    /// signature alone, as the first one was. Items handled stay handled;
    /// unproven ones are fetched again from there.
    pub fn reanchor(&mut self) {
        let feed_id = self.state.feed_id;
        self.state = FeedState::new(feed_id);
        self.feed_checkpoint_ms = 0;
        self.progress.past.clear();
        self.progress.anchors.clear();
        self.progress.unanchored.clear();
        self.progress.past_floor = None;
        self.progress.reanchoring = true;
        self.unbased.clear();
        self.refetch_all();
        self.reset_pending();
    }

    /// Drops every unproven item (the stream was invalid).
    pub fn reset_pending(&mut self) {
        self.pending.clear();
        self.held.clear();
        self.waiting.clear();
    }

    /// The item at `seq`, handed over or dropped, could not be kept: it is
    /// not handled, and is taken again when it comes again. The caller has
    /// it fetched ([`Self::keep_from`]).
    pub fn put_back(&mut self, seq: u64) {
        self.progress.handled_recent.retain(|s| *s != seq);
        self.progress.handled_until = self.progress.handled_until.min(seq);
    }

    /// Position of the first item the caller still has to fetch again:
    /// nothing from there counts as handled.
    pub fn keep_from(&mut self, seq: Option<u64>) {
        self.keep_from = seq;
    }

    /// The items dropped for lack of room since the last call, with their
    /// labels.
    pub fn take_dropped(&mut self) -> Vec<(u64, [u8; LABEL_LEN])> {
        std::mem::take(&mut self.dropped)
    }

    /// The progress to save while the items at `waiting`, handed over, are
    /// not applied and live in memory only: a restart fetches them again.
    #[must_use]
    pub fn progress_without(&self, waiting: impl Iterator<Item = u64>) -> FeedProgress {
        let mut progress = self.progress.clone();
        for seq in waiting {
            progress.handled_recent.retain(|s| *s != seq);
            progress.handled_until = progress.handled_until.min(seq);
        }
        progress
    }

    fn refetch(&mut self, seq: u64, conn: u64) {
        if seq >= self.progress.handled_until {
            self.refetch_from.entry(conn).and_modify(|r| *r = seq.min(*r)).or_insert(seq);
        }
    }

    fn drop_item(&mut self, seq: u64, label: [u8; LABEL_LEN]) {
        self.dropped.push((seq, label));
        self.keep_from = Some(self.keep_from.map_or(seq, |k| k.min(seq)));
    }

    /// `ITEM` record of feed connection `conn`: kept until its path proves
    /// it. The caller counts the drops ([`ItemOutcome`]).
    pub fn on_item(&mut self, body: &[u8], conn: u64) -> Result<ItemOutcome> {
        let item = Item::decode(body)?;
        if !self.state.initialized {
            return Err(CoreError::State("item before the first checkpoint"));
        }
        if item.seq < self.progress.handled_until.min(self.state.first_seq) && self.past_covering(item.seq).is_none() {
            return Ok(ItemOutcome::TooOld);
        }
        let after_end = self.conns.get(&conn).map_or(0, |v| v.end);
        if let Some(p) = self.pending.get_mut(&item.seq) {
            // Its path now comes on this connection.
            p.conn = conn;
            p.after_end = after_end;
            return Ok(ItemOutcome::Duplicate);
        }
        if self.progress.handled_recent.contains(&item.seq) || self.ready.contains_key(&item.seq) {
            return Ok(ItemOutcome::Duplicate);
        }
        let mut label = [0u8; LABEL_LEN];
        label.copy_from_slice(item.label);
        if self.pending.len() + self.ready.len() >= MAX_PENDING {
            // Bounded memory; the feed goes on. The last item goes, so that
            // each pass keeps the first ones and the next one starts after
            // them, whatever the order they come in.
            match self.pending.last_entry() {
                Some(last) if *last.key() > item.seq => {
                    let (seq, gone) = last.remove_entry();
                    self.held.remove(&seq);
                    self.drop_item(seq, gone.label);
                }
                _ => {
                    self.drop_item(item.seq, label);
                    return Ok(ItemOutcome::Overflow);
                }
            }
        }
        let mut envelope = Box::new([0u8; ENVELOPE_LEN]);
        envelope.copy_from_slice(item.envelope);
        self.pending.insert(item.seq, Pending { label, envelope, conn, after_end });
        Ok(ItemOutcome::Kept)
    }

    /// `CHECKPOINT` record of feed connection `conn`: signature, then its
    /// relation to the verified tree of its epoch. Returns the consistency
    /// proof needed, if any.
    ///
    /// The Poste sends the paths of a connection's items right after the
    /// checkpoint that covers them: an item of `conn` that a verified
    /// checkpoint received before this one covers, still without a path,
    /// will not get one. It is dropped and counted ([`Settled::missing`]).
    pub fn on_checkpoint(&mut self, body: &[u8], conn: u64) -> Result<Option<Need>> {
        self.on_verified_checkpoint(VerifiedCheckpoint::verify(body, &self.key)?, conn)
    }

    /// [`Self::on_checkpoint`] of a checkpoint already verified with the
    /// key of this feed.
    pub fn on_verified_checkpoint(&mut self, cp: VerifiedCheckpoint, conn: u64) -> Result<Option<Need>> {
        let cp = self.own_checkpoint(cp)?;
        self.drop_pathless(conn);
        let end = cp.first_seq + cp.tree_size;
        let view = self.conns.entry(conn).or_default();
        view.end = view.end.max(end);
        if view.seen.len() >= CONN_SEEN_KEPT {
            view.seen.pop_front();
        }
        view.seen.push_back(Seen {
            epoch: cp.epoch,
            tree_size: cp.tree_size,
            anchor: cp.tree_size == 0 || cp.time_ms.is_multiple_of(self.anchor_ms),
        });
        self.feed_end = self.feed_end.max(end);
        let (epoch, tree_size, time_ms) = (cp.epoch, cp.tree_size, cp.time_ms);
        let need = self.checkpoint(cp, Some(conn));
        if need.is_ok() {
            self.note_feed_at(epoch, tree_size, time_ms);
        }
        need
    }

    /// A checkpoint from another channel than the feed (the request
    /// channel that made a deposit): it extends the verified chain as one
    /// from the feed does, but the resumption point never passes what the
    /// feed delivered.
    pub fn on_checkpoint_elsewhere(&mut self, body: &[u8]) -> Result<Option<Need>> {
        self.on_verified_checkpoint_elsewhere(VerifiedCheckpoint::verify(body, &self.key)?)
    }

    /// [`Self::on_checkpoint_elsewhere`] of a verified checkpoint.
    pub fn on_verified_checkpoint_elsewhere(&mut self, cp: VerifiedCheckpoint) -> Result<Option<Need>> {
        let cp = self.own_checkpoint(cp)?;
        self.checkpoint(cp, None)
    }

    /// A verified checkpoint signed by this feed's key, of this feed.
    fn own_checkpoint(&self, cp: VerifiedCheckpoint) -> Result<SignedCheckpoint> {
        if !crate::kdf::ct_eq(&cp.key_id, &self.key.key_id()) {
            return Err(CoreError::UntrustedKey);
        }
        if cp.feed_id != self.state.feed_id {
            return Err(CoreError::Invalid);
        }
        Ok(cp.into_inner())
    }

    fn drop_pathless(&mut self, conn: u64) {
        let Some(end) = self.conns.get(&conn).map(|v| v.end) else {
            return;
        };
        let overdue: Vec<u64> = self
            .pending
            .iter()
            // Items fetched after a checkpoint that covers them (the stored
            // items of a new entry) get their paths after the next one.
            .filter(|(seq, p)| p.conn == conn && **seq < end && end > p.after_end && self.covering(**seq).is_some())
            .filter(|(seq, _)| {
                // A path held for a checkpoint still being proven is not late.
                !self.held.get(seq).is_some_and(|h| {
                    self.waiting.iter().chain(&self.unbased).any(|w| w.epoch == h.epoch && w.tree_size == h.tree_size)
                })
            })
            .map(|(seq, _)| *seq)
            .collect();
        for seq in overdue {
            self.pending.remove(&seq);
            self.held.remove(&seq);
            self.settled.missing += 1;
            self.refetch(seq, conn);
        }
    }

    fn checkpoint(&mut self, cp: SignedCheckpoint, conn: Option<u64>) -> Result<Option<Need>> {
        if cp.tree_size == 0 && !crate::kdf::ct_eq(&cp.root, &crate::merkle::empty_root()) {
            // The empty tree has one root.
            return Err(CoreError::MerkleMismatch);
        }
        if !self.state.initialized {
            // The first checkpoint, signed by the pinned key.
            self.state.initialized = true;
            self.state.epoch = cp.epoch;
            self.state.first_seq = cp.first_seq;
            if !std::mem::take(&mut self.progress.reanchoring) {
                // A new client starts at the head.
                self.progress.handled_until = self.progress.handled_until.max(cp.first_seq + cp.tree_size);
            }
            self.accept(cp);
            return Ok(None);
        }
        if cp.epoch > self.state.epoch {
            // A new epoch: it continues the sequence of ours.
            let our_end = self.state.first_seq + self.state.tree_size();
            if cp.first_seq < our_end {
                return Err(CoreError::State("epoch discontinuity"));
            }
            if self.state.last.as_ref().is_some_and(|old| cp.time_ms < old.time_ms) {
                return Err(CoreError::State("checkpoint time went backwards"));
            }
            if let Some(old) = self.state.last.clone() {
                self.push_past(old, true)?;
                self.state.last = None;
            }
            self.state.epoch = cp.epoch;
            self.state.first_seq = cp.first_seq;
            self.accept(cp);
            return Ok(None);
        }
        let ours = if cp.epoch == self.state.epoch {
            self.state.last.clone()
        } else {
            self.progress.past.iter().find(|p| p.epoch == cp.epoch).cloned()
        };
        let Some(ours) = ours else {
            return self.unknown_past(cp);
        };
        if cp.first_seq != ours.first_seq {
            return Err(CoreError::State("checkpoint first_seq mismatch"));
        }
        if cp.tree_size == 0 {
            // The empty tree, root checked above: a prefix of every tree.
            self.verified(cp)?;
            return Ok(None);
        }
        if cp.tree_size == ours.tree_size {
            return if crate::kdf::ct_eq(&cp.root, &ours.root) {
                Ok(None)
            } else {
                Err(CoreError::MerkleMismatch)
            };
        }
        if let Some(h) = self.state.head_at(cp.epoch, cp.tree_size) {
            // A head we verified: it must be the same tree.
            return if crate::kdf::ct_eq(&h.root, &cp.root) {
                Ok(None)
            } else {
                Err(CoreError::MerkleMismatch)
            };
        }
        if cp.epoch == self.state.epoch && cp.tree_size > ours.tree_size && cp.time_ms < ours.time_ms {
            return Err(CoreError::State("checkpoint time went backwards"));
        }
        if ours.tree_size == 0 {
            // Every tree extends the empty one.
            self.verified(cp)?;
            return Ok(None);
        }
        if self.waiting.iter().any(|w| w.epoch == cp.epoch && w.tree_size == cp.tree_size) {
            return Ok(None);
        }
        match self.base_for(&cp, conn, ours.tree_size) {
            Some(0) => {
                // The epoch's first checkpoint, delivered on this
                // connection as its anchor: every tree of the epoch
                // extends it. Our head is proven later against an anchor.
                if ours.tree_size < cp.tree_size {
                    self.leave_head(&ours);
                }
                self.verified(cp)?;
                Ok(None)
            }
            Some(from_size) => {
                self.waiting.push(cp.clone());
                Ok(Some(Need::Consistency { checkpoint: cp, from_size }))
            }
            None => {
                // Nothing this connection may name proves it (naming our
                // head would tie it to the connection that showed it). Its
                // signature alone proves nothing about the tree: it waits
                // for a proof against our head on the request channel.
                // Smaller than our head (the request channel or gossip
                // verified a later one while it was on its way), it still
                // proves the paths pushed with it once shown a prefix.
                if !self.unbased.iter().any(|u| u.epoch == cp.epoch && u.tree_size == cp.tree_size) {
                    if self.unbased.len() >= UNBASED_KEPT {
                        self.unbased.remove(0);
                    }
                    self.unbased.push(cp);
                }
                Ok(None)
            }
        }
    }

    /// A past epoch we never followed: its signature is all we can check.
    /// It must end before the current epoch starts, sit between the past
    /// epochs kept without overlapping them, and be newer than every epoch
    /// dropped; an epoch we verified heads of is never trusted again on a
    /// signature (that would accept a fork of it).
    fn unknown_past(&mut self, cp: SignedCheckpoint) -> Result<Option<Need>> {
        let end = cp.first_seq + cp.tree_size;
        if cp.epoch >= self.state.epoch || end > self.state.first_seq {
            return Err(CoreError::State("checkpoint of an unknown epoch"));
        }
        if self.state.recent.iter().any(|h| h.epoch == cp.epoch) {
            return match self.state.head_at(cp.epoch, cp.tree_size) {
                Some(h) if crate::kdf::ct_eq(&h.root, &cp.root) => Ok(None),
                Some(_) => Err(CoreError::MerkleMismatch),
                None => Err(CoreError::State("checkpoint of an epoch no longer kept")),
            };
        }
        let lowest = self.progress.past.iter().map(|p| p.epoch).min();
        if self.progress.past_floor.is_some_and(|f| cp.epoch <= f) || lowest.is_some_and(|l| cp.epoch < l) {
            return Err(CoreError::State("checkpoint older than the past epochs kept"));
        }
        let ordered = self.progress.past.iter().all(|p| {
            if p.epoch < cp.epoch {
                p.first_seq + p.tree_size <= cp.first_seq
            } else {
                end <= p.first_seq
            }
        });
        if !ordered {
            return Err(CoreError::State("past epoch ranges overlap"));
        }
        self.push_past(cp, false)?;
        Ok(None)
    }

    /// The size `cp` is proven from. On a feed connection, the largest
    /// anchor of its epoch or checkpoint that connection delivered
    /// (verified, or asked before it: the answers come in order), so the
    /// request names nothing an earlier connection saw alone, and a burst
    /// costs one proof per checkpoint; 0 when that connection delivered
    /// only the epoch's first checkpoint below it. On the request channel,
    /// our head.
    fn base_for(&self, cp: &SignedCheckpoint, conn: Option<u64>, ours: u64) -> Option<u64> {
        let Some(conn) = conn else {
            return (ours < cp.tree_size).then_some(ours);
        };
        let below = |epoch: u64, size: u64| epoch == cp.epoch && size > 0 && size < cp.tree_size;
        let on_conn = self.conns.get(&conn).into_iter().flat_map(|view| view.seen.iter()).filter(|s| {
            (s.epoch == cp.epoch && s.tree_size == 0)
                || (below(s.epoch, s.tree_size)
                    && (self.state.head_at(s.epoch, s.tree_size).is_some()
                        || self.waiting.iter().any(|w| w.epoch == s.epoch && w.tree_size == s.tree_size)))
        });
        let anchors = self.progress.anchors.iter().filter(|a| below(a.epoch, a.tree_size));
        on_conn.map(|s| s.tree_size).chain(anchors.map(|a| a.tree_size)).max()
    }

    /// Our head `ours` is passed by a checkpoint not proven from it. Unless
    /// it is an anchor, or a connection still open delivered it (that
    /// connection proves it against the next anchor, or leaves it here
    /// when it closes), it is proven later on the request channel.
    fn leave_head(&mut self, ours: &SignedCheckpoint) {
        if self.is_anchor(ours) || self.awaiting_anchor(ours.epoch, ours.tree_size) {
            return;
        }
        self.note_unanchored(Head {
            epoch: ours.epoch,
            tree_size: ours.tree_size,
            root: ours.root,
        });
    }

    /// Whether the verified head at `(epoch, tree_size)` still waits to be
    /// proven against an anchor: an open connection delivered it, or it is
    /// kept for the request channel.
    #[must_use]
    pub fn awaiting_anchor(&self, epoch: u64, tree_size: u64) -> bool {
        self.conns.values().any(|v| v.seen.iter().any(|s| s.epoch == epoch && s.tree_size == tree_size))
            || self.progress.unanchored.iter().any(|h| h.epoch == epoch && h.tree_size == tree_size)
    }

    fn note_unanchored(&mut self, head: Head) {
        if self.progress.unanchored.iter().any(|h| h.epoch == head.epoch && h.tree_size == head.tree_size) {
            return;
        }
        if self.progress.unanchored.len() >= UNANCHORED_KEPT {
            self.progress.unanchored.pop_front();
        }
        self.progress.unanchored.push_back(head);
    }

    /// An unanchored head was proven on the request channel (or can no
    /// longer be): it is not checked again.
    pub fn unanchored_settled(&mut self, head: &Head) {
        self.progress.unanchored.retain(|h| !(h.epoch == head.epoch && h.tree_size == head.tree_size));
    }

    /// A verified anchor: later connections prove from it.
    fn note_anchor(&mut self, cp: &SignedCheckpoint) {
        let known = self.progress.anchors.iter().any(|a| a.epoch == cp.epoch && a.tree_size == cp.tree_size);
        if !self.is_anchor(cp) || cp.tree_size == 0 || known {
            return;
        }
        if self.progress.anchors.len() >= ANCHORS_KEPT {
            self.progress.anchors.pop_front();
        }
        self.progress.anchors.push_back(Head {
            epoch: cp.epoch,
            tree_size: cp.tree_size,
            root: cp.root,
        });
    }

    /// Whether checkpoints wait for a proof on the request channel.
    #[must_use]
    pub fn has_unbased(&self) -> bool {
        !self.unbased.is_empty()
    }

    /// The checkpoints waiting for a proof on the request channel, each
    /// with the size it is proven from: the largest verified anchor below
    /// it, else our verified head of its epoch (or, when our head has
    /// passed it since, it is proven a prefix of that head). One of our
    /// size with another root is a split view.
    pub fn unbased_due(&mut self) -> Result<Vec<Need>> {
        let mut due = Vec::new();
        // An anchor still waiting below a checkpoint is proven first; the
        // checkpoint is proven from it after, so no request names our head
        // with a checkpoint only its connection showed.
        let anchors_waiting: Vec<(u64, u64)> =
            self.unbased.iter().filter(|u| u.tree_size > 0 && self.is_anchor(u)).map(|u| (u.epoch, u.tree_size)).collect();
        for cp in std::mem::take(&mut self.unbased) {
            if anchors_waiting.iter().any(|(e, s)| *e == cp.epoch && *s < cp.tree_size) {
                self.unbased.push(cp);
                continue;
            }
            let anchor = self
                .progress
                .anchors
                .iter()
                .filter(|a| a.epoch == cp.epoch && a.tree_size > 0 && a.tree_size < cp.tree_size)
                .map(|a| a.tree_size)
                .max();
            if let Some(from_size) = anchor {
                due.push(Need::Consistency { checkpoint: cp.clone(), from_size });
                self.unbased.push(cp);
                continue;
            }
            let Some(head) = self.head_size(cp.epoch).and_then(|size| self.state.head_at(cp.epoch, size)) else {
                // Its epoch is no longer followed.
                continue;
            };
            if head.tree_size == 0 {
                // Every tree extends the empty one.
                self.verified(cp)?;
                continue;
            }
            if head.tree_size == cp.tree_size {
                if !crate::kdf::ct_eq(&head.root, &cp.root) {
                    return Err(CoreError::MerkleMismatch);
                }
                self.verified(cp)?;
                continue;
            }
            due.push(Need::Consistency { checkpoint: cp.clone(), from_size: head.tree_size });
            self.unbased.push(cp);
        }
        Ok(due)
    }

    /// Answer to a request-channel proof of an unbased checkpoint
    /// ([`Self::unbased_due`]): from our head when it is smaller, else the
    /// checkpoint is a prefix of our head.
    pub fn on_unbased_proof(&mut self, checkpoint: &SignedCheckpoint, head_size: u64, proof: &[[u8; 32]]) -> Result<()> {
        if head_size < checkpoint.tree_size {
            return self.on_consistency(checkpoint, head_size, proof);
        }
        self.unbased.retain(|w| !(w.epoch == checkpoint.epoch && w.tree_size == checkpoint.tree_size));
        let Some(head) = self.state.head_at(checkpoint.epoch, head_size) else {
            return Ok(());
        };
        verify_consistency(checkpoint.tree_size, &checkpoint.root, head_size, &head.root, proof)
            .map_err(|_| CoreError::MerkleMismatch)?;
        self.verified(checkpoint.clone())?;
        Ok(())
    }

    /// A checkpoint the request channel would not prove: it is not asked
    /// again.
    pub fn forget_unbased(&mut self, cp: &SignedCheckpoint) {
        self.unbased.retain(|w| !(w.epoch == cp.epoch && w.tree_size == cp.tree_size));
    }

    /// Size of our verified head of `epoch`.
    fn head_size(&self, epoch: u64) -> Option<u64> {
        if self.state.initialized && epoch == self.state.epoch {
            return Some(self.state.tree_size());
        }
        self.progress.past.iter().find(|p| p.epoch == epoch).map(|p| p.tree_size)
    }

    /// Answer to a consistency [`Need`].
    pub fn on_consistency(&mut self, checkpoint: &SignedCheckpoint, from_size: u64, proof: &[[u8; 32]]) -> Result<()> {
        self.waiting.retain(|w| !(w.epoch == checkpoint.epoch && w.tree_size == checkpoint.tree_size));
        self.unbased.retain(|w| !(w.epoch == checkpoint.epoch && w.tree_size == checkpoint.tree_size));
        let anchor = self.progress.anchors.iter().copied().find(|a| a.epoch == checkpoint.epoch && a.tree_size == from_size);
        let Some(base) = self.state.head_at(checkpoint.epoch, from_size).or(anchor) else {
            // Its base was never verified (its own proof failed or was
            // lost with its connection): the items it covers come again.
            return Ok(());
        };
        verify_consistency(from_size, &base.root, checkpoint.tree_size, &checkpoint.root, proof)
            .map_err(|_| CoreError::MerkleMismatch)?;
        if let Some(ours) = self.state.last.clone() {
            if ours.epoch == checkpoint.epoch && from_size < ours.tree_size && ours.tree_size < checkpoint.tree_size {
                // Proven from a smaller checkpoint than our head.
                self.leave_head(&ours);
            }
        }
        self.verified(checkpoint.clone())?;
        Ok(())
    }

    /// `cp` is proven: it becomes the head of its epoch when larger, and
    /// its root checks the paths held for it either way.
    fn verified(&mut self, cp: SignedCheckpoint) -> Result<()> {
        if cp.epoch == self.state.epoch {
            if cp.tree_size > self.state.tree_size() {
                self.accept(cp);
            } else {
                self.record(&cp);
            }
        } else if self.progress.past.iter().find(|p| p.epoch == cp.epoch).is_none_or(|p| p.tree_size < cp.tree_size) {
            self.push_past(cp, false)?;
        } else {
            self.record(&cp);
        }
        Ok(())
    }

    /// `PROOF` batch pushed by the Poste after a checkpoint: the inclusion
    /// paths of items it sent, at `(epoch, tree_size)`. Each path of a
    /// pending item is checked once that checkpoint is verified (now, or
    /// when its consistency proof comes); paths of items not pending (a
    /// foreign item of our bucket, one already handled) are of no use.
    /// The outcome is read with [`Self::take_settled`].
    pub fn on_paths(&mut self, epoch: u64, tree_size: u64, paths: impl IntoIterator<Item = (u64, Vec<[u8; 32]>)>) {
        for (seq, hashes) in paths {
            if self.pending.contains_key(&seq) {
                self.held.insert(seq, HeldPath { epoch, tree_size, hashes });
            }
        }
        if let Some((first_seq, root)) = self.verified_at(epoch, tree_size) {
            self.release(epoch, tree_size, first_seq, &root);
        }
    }

    /// Items released and refused by pushed paths since the last call.
    pub fn take_settled(&mut self) -> Settled {
        let floor = self.pending.keys().next().copied().unwrap_or(u64::MAX);
        let later = self.ready.split_off(&floor);
        for (seq, item) in std::mem::replace(&mut self.ready, later) {
            self.note_handled(seq);
            self.settled.items.push(item);
        }
        self.advance_handled();
        std::mem::take(&mut self.settled)
    }

    /// First sequence number and root of the verified tree of `epoch` at
    /// `tree_size`, if we hold them.
    fn verified_at(&self, epoch: u64, tree_size: u64) -> Option<(u64, [u8; 32])> {
        let head = self.state.head_at(epoch, tree_size)?;
        let first_seq = if epoch == self.state.epoch && self.state.initialized {
            self.state.first_seq
        } else {
            self.progress.past.iter().find(|p| p.epoch == epoch)?.first_seq
        };
        Some((first_seq, head.root))
    }

    /// Checks the held paths at `(epoch, tree_size)` against its verified
    /// root and releases or refuses their items.
    fn release(&mut self, epoch: u64, tree_size: u64, first_seq: u64, root: &[u8; 32]) {
        let seqs: Vec<u64> = self
            .held
            .iter()
            .filter(|(_, h)| h.epoch == epoch && h.tree_size == tree_size)
            .map(|(seq, _)| *seq)
            .collect();
        if seqs.is_empty() {
            return;
        }
        let checkpoint_ms = self.time_at(epoch, tree_size);
        for seq in seqs {
            let (Some(path), Some(p)) = (self.held.remove(&seq), self.pending.remove(&seq)) else {
                continue;
            };
            let proven = seq.checked_sub(first_seq).is_some_and(|index| {
                let data = leaf_data(seq, &p.label, &p.envelope[..]);
                verify_inclusion(&data, index, tree_size, root, &path.hashes).is_ok()
            });
            if proven {
                self.ready.insert(seq, VerifiedItem {
                    seq,
                    label: p.label,
                    envelope: p.envelope,
                    checkpoint_ms,
                });
            } else {
                self.settled.refused += 1;
                self.refetch(seq, p.conn);
            }
        }
        self.advance_handled();
    }

    /// The item at `seq` was handled (released here, or an own deposit
    /// proven on the request channel): if it comes again, it is a
    /// duplicate.
    pub fn note_handled(&mut self, seq: u64) {
        // A copy already here (an own deposit proven on the request
        // channel while its item waited for a checkpoint) is not released.
        self.pending.remove(&seq);
        self.held.remove(&seq);
        self.ready.remove(&seq);
        if self.progress.handled_recent.contains(&seq) {
            return;
        }
        if self.progress.handled_recent.len() >= HANDLED_KEPT {
            self.progress.handled_recent.pop_front();
        }
        self.progress.handled_recent.push_back(seq);
    }

    /// The item at `seq` was released here (or proven on the request
    /// channel as an own deposit) not long ago.
    #[must_use]
    pub fn was_handled(&self, seq: u64) -> bool {
        self.progress.handled_recent.contains(&seq)
    }

    fn advance_handled(&mut self) {
        let until = self.verified_until().min(self.feed_end()).min(self.keep_from.unwrap_or(u64::MAX));
        self.progress.handled_until = self.progress.handled_until.max(until);
    }

    /// Every feed connection open delivered its items of ours before this
    /// position. In a rotation the connection of the old slot may still be
    /// sending items below the end of what the new one delivered, so it is
    /// the lowest of their ends.
    #[must_use]
    pub fn feed_end(&self) -> u64 {
        self.conns.values().map(|v| v.end).min().unwrap_or(self.feed_end)
    }

    /// End of the latest checkpoint any feed connection delivered.
    #[must_use]
    pub fn latest_feed_end(&self) -> u64 {
        self.feed_end
    }

    /// End of the latest verified checkpoint, from any channel.
    #[must_use]
    pub fn head_end(&self) -> u64 {
        self.state.first_seq + self.state.tree_size()
    }

    /// Every item before this position is either handled or covered by a
    /// verified checkpoint with nothing of ours waiting below it. An item
    /// proven but not taken yet ([`Self::take_settled`]) still waits.
    #[must_use]
    pub fn verified_until(&self) -> u64 {
        let head_end = self.state.first_seq + self.state.tree_size();
        let first_waiting = self.pending.keys().chain(self.ready.keys()).min().copied();
        let mut until = first_waiting.map_or(head_end, |first| first.min(head_end));
        if let Some(from) = self.refetch_from.values().min() {
            until = until.min(*from);
        }
        if let Some(hole) = self.unverified_past() {
            until = until.min(hole);
        }
        until
    }

    /// First position at or after `handled_until`, before the current
    /// epoch, that no verified checkpoint covers: the end of a past epoch
    /// whose final checkpoint still waits for its consistency proof. A
    /// client resuming after a rotation gets the new head before the items
    /// it missed in the old epoch; they must not count as handled.
    fn unverified_past(&self) -> Option<u64> {
        let past = &self.progress.past;
        let mut at = self.progress.handled_until;
        while at < self.state.first_seq {
            let next_epoch = past.iter().map(|p| p.first_seq).filter(|f| *f > at).min().unwrap_or(self.state.first_seq);
            match past.iter().filter(|p| p.first_seq <= at).max_by_key(|p| p.first_seq) {
                Some(p) if at < p.first_seq + p.tree_size => at = p.first_seq + p.tree_size,
                Some(_) => return Some(at),
                // Older than every epoch kept: it can no longer be proven.
                None => at = next_epoch,
            }
        }
        None
    }


    /// The latest verified checkpoint that covers `seq` (current or past
    /// epoch), if any.
    #[must_use]
    pub fn covering_checkpoint(&self, seq: u64) -> Option<SignedCheckpoint> {
        self.covering(seq)
    }

    /// The verified checkpoint that covers `seq`, if any.
    fn covering(&self, seq: u64) -> Option<SignedCheckpoint> {
        if let Some(last) = &self.state.last {
            if seq >= last.first_seq && seq < last.first_seq + last.tree_size {
                return Some(last.clone());
            }
        }
        self.past_covering(seq)
    }

    fn past_covering(&self, seq: u64) -> Option<SignedCheckpoint> {
        self.progress
            .past
            .iter()
            .find(|p| seq >= p.first_seq && seq < p.first_seq + p.tree_size)
            .cloned()
    }

    fn accept(&mut self, cp: SignedCheckpoint) {
        self.note_time(&cp);
        self.state.recent.push_back(Head {
            epoch: cp.epoch,
            tree_size: cp.tree_size,
            root: cp.root,
        });
        while self.state.recent.len() > MAX_RECENT_HEADS {
            self.state.recent.pop_front();
        }
        self.note_anchor(&cp);
        let (epoch, tree_size, first_seq, root) = (cp.epoch, cp.tree_size, cp.first_seq, cp.root);
        self.state.last = Some(cp);
        self.advance_handled();
        self.release(epoch, tree_size, first_seq, &root);
    }

    /// A verified checkpoint that is not the head of its epoch.
    fn record(&mut self, cp: &SignedCheckpoint) {
        self.note_time(cp);
        self.note_anchor(cp);
        self.state.recent.push_back(Head {
            epoch: cp.epoch,
            tree_size: cp.tree_size,
            root: cp.root,
        });
        while self.state.recent.len() > MAX_RECENT_HEADS {
            self.state.recent.pop_front();
        }
        self.release(cp.epoch, cp.tree_size, cp.first_seq, &cp.root);
    }

    /// Keeps `cp` as the head of its past epoch. A new past epoch beyond
    /// [`MAX_PAST_EPOCHS`] drops the oldest one no longer needed; when none
    /// can go, a checkpoint of an unknown epoch is refused, and a rotation
    /// (`rotation`) keeps them up to [`MAX_PAST_EPOCHS_HELD`].
    fn push_past(&mut self, cp: SignedCheckpoint, rotation: bool) -> Result<()> {
        let past = &self.progress.past;
        if !past.iter().any(|p| p.epoch == cp.epoch) && past.len() >= MAX_PAST_EPOCHS {
            let oldest = |candidates: &mut dyn Iterator<Item = (usize, &SignedCheckpoint)>| candidates.min_by_key(|(_, p)| p.epoch).map(|(i, _)| i);
            let victim = match oldest(&mut past.iter().enumerate().filter(|(_, p)| self.past_done(p))) {
                Some(i) => Some(i),
                None if !rotation => return Err(CoreError::State("past epochs still awaiting proofs")),
                None if past.len() >= MAX_PAST_EPOCHS_HELD => oldest(&mut past.iter().enumerate()),
                None => None,
            };
            if let Some(dropped) = victim.and_then(|i| self.progress.past.remove(i)) {
                self.progress.past_floor = Some(self.progress.past_floor.map_or(dropped.epoch, |f| f.max(dropped.epoch)));
            }
        }
        self.state.recent.push_back(Head {
            epoch: cp.epoch,
            tree_size: cp.tree_size,
            root: cp.root,
        });
        while self.state.recent.len() > MAX_RECENT_HEADS {
            self.state.recent.pop_front();
        }
        self.note_anchor(&cp);
        let (epoch, tree_size, first_seq, root) = (cp.epoch, cp.tree_size, cp.first_seq, cp.root);
        self.note_time(&cp);
        self.progress.past.retain(|p| p.epoch != cp.epoch);
        self.progress.past.push_back(cp);
        self.release(epoch, tree_size, first_seq, &root);
        Ok(())
    }

    fn note_time(&mut self, cp: &SignedCheckpoint) {
        if self.times.len() >= MAX_RECENT_HEADS {
            self.times.pop_front();
        }
        self.times.push_back((cp.epoch, cp.tree_size, cp.time_ms));
    }

    /// Signing time of the verified checkpoint `(epoch, tree_size)`; the
    /// latest one when it is no longer known (later: still an upper bound
    /// of the deposit).
    fn time_at(&self, epoch: u64, tree_size: u64) -> u64 {
        self.times
            .iter()
            .rev()
            .find(|(e, s, _)| *e == epoch && *s == tree_size)
            .map(|(_, _, t)| *t)
            .or_else(|| self.state.last.as_ref().map(|cp| cp.time_ms))
            .unwrap_or(u64::MAX)
    }

    /// A past epoch nothing waits on: no consistency proof asked for it,
    /// every item of its range handled and none pending.
    fn past_done(&self, p: &SignedCheckpoint) -> bool {
        let end = p.first_seq + p.tree_size;
        !self.waiting.iter().any(|w| w.epoch == p.epoch) && end <= self.progress.handled_until && self.pending.range(p.first_seq..end).next().is_none()
    }

    /// Compares a head reported by a contact (inside an authenticated MLS
    /// message) with ours. `Err(MerkleMismatch)` is a proof-worthy alarm.
    pub fn compare_head(&self, theirs: &Head) -> Result<GossipVerdict> {
        match self.state.head_at(theirs.epoch, theirs.tree_size) {
            Some(ours) if crate::kdf::ct_eq(&ours.root, &theirs.root) => Ok(GossipVerdict::Same),
            Some(_) => Err(CoreError::MerkleMismatch),
            None => Ok(GossipVerdict::NeedsConsistencyProof),
        }
    }
}

/// Outcome of a gossip comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipVerdict {
    Same,
    /// Different size: ask the Poste for a consistency proof between the
    /// two heads and verify it (`merkle::verify_consistency`).
    NeedsConsistencyProof,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::CheckpointSigner;
    use crate::merkle::ProofTree;
    use crate::sig::MlDsa65Key;
    use qxp_wire::body::ITEM_LEN;

    /// The feed connection of these tests.
    const C: u64 = 1;

    struct Server {
        seed: [u8; 32],
        signer: CheckpointSigner,
        tree: ProofTree,
        epoch: u64,
        first_seq: u64,
        time: u64,
    }

    impl Server {
        fn new() -> Self {
            let seed = crate::kdf::random::<32>().unwrap();
            Self {
                seed,
                signer: CheckpointSigner::new(MlDsa65Key::from_seed(&seed)),
                tree: ProofTree::new(),
                epoch: 1,
                first_seq: 0,
                time: 1,
            }
        }

        /// Another tree under the same key (a forking operator).
        fn fork(&self) -> Self {
            Self {
                seed: self.seed,
                signer: CheckpointSigner::new(MlDsa65Key::from_seed(&self.seed)),
                tree: ProofTree::new(),
                epoch: self.epoch,
                first_seq: self.first_seq,
                time: self.time,
            }
        }

        fn item(&mut self, tag: u8) -> Vec<u8> {
            let seq = self.first_seq + self.tree.len();
            let label = [tag; 32];
            let envelope = [tag; ENVELOPE_LEN];
            self.tree.push(leaf_data(seq, &label, &envelope)).unwrap();
            let mut out = [0u8; ITEM_LEN];
            Item { seq, label: &label, envelope: &envelope }.encode(&mut out).unwrap();
            out.to_vec()
        }

        fn signed(&mut self) -> SignedCheckpoint {
            self.time += 1;
            self.signer
                .sign(1, self.epoch, self.first_seq, self.tree.len(), self.tree.root(), self.time)
                .unwrap()
        }

        fn checkpoint(&mut self) -> Vec<u8> {
            self.signed().encode().unwrap().to_vec()
        }

        fn key(&self) -> MlDsa65Public {
            MlDsa65Public::from_bytes(&self.signer.public()).unwrap()
        }

        /// Answers a need as an honest Poste.
        fn answer(&self, need: &Need) -> Vec<[u8; 32]> {
            let Need::Consistency { checkpoint, from_size } = need;
            self.tree.consistency_between(*from_size, checkpoint.tree_size).unwrap()
        }

        /// The paths an honest Poste pushes after `checkpoint` for `seqs`.
        fn paths(&self, checkpoint: &SignedCheckpoint, seqs: &[u64]) -> Vec<(u64, Vec<[u8; 32]>)> {
            seqs.iter()
                .map(|seq| (*seq, self.tree.inclusion_at(seq - checkpoint.first_seq, checkpoint.tree_size).unwrap()))
                .collect()
        }
    }

    fn joined(server: &mut Server) -> FeedVerifier {
        let mut v = FeedVerifier::new(server.key(), FeedState::new(1), FeedProgress::default());
        let cp = server.checkpoint();
        assert_eq!(v.on_checkpoint(&cp, C).unwrap(), None);
        v
    }

    fn prove(v: &mut FeedVerifier, server: &Server, need: &Need) {
        let Need::Consistency { checkpoint, from_size } = need;
        v.on_consistency(checkpoint, *from_size, &server.answer(need)).unwrap();
    }

    /// Runs the consistency proof an honest server gives, then pushes the
    /// paths of the pending items our head covers; returns the released
    /// items.
    fn settle(v: &mut FeedVerifier, server: &Server, need: Option<Need>) -> Vec<VerifiedItem> {
        if let Some(need) = &need {
            prove(v, server, need);
        }
        let cp = v.state().last.clone().unwrap();
        let seqs: Vec<u64> = v.pending.keys().copied().filter(|s| *s >= cp.first_seq && *s < cp.first_seq + cp.tree_size).collect();
        v.on_paths(cp.epoch, cp.tree_size, server.paths(&cp, &seqs));
        let settled = v.take_settled();
        assert_eq!((settled.refused, settled.missing), (0, 0));
        settled.items
    }

    /// Answers, as an honest request channel, the proofs of checkpoints a
    /// connection had nothing to prove from.
    fn prove_unbased(v: &mut FeedVerifier, tree: &ProofTree) {
        for need in v.unbased_due().unwrap() {
            let Need::Consistency { checkpoint, from_size } = &need;
            let (a, b) = (*from_size.min(&checkpoint.tree_size), *from_size.max(&checkpoint.tree_size));
            v.on_unbased_proof(checkpoint, *from_size, &tree.consistency_between(a, b).unwrap()).unwrap();
        }
    }

    fn seqs(items: &[VerifiedItem]) -> Vec<u64> {
        items.iter().map(|i| i.seq).collect()
    }

    /// The first item not handled yet: what a client still waits for.
    fn first_unhandled(v: &FeedVerifier) -> Option<u64> {
        let handled = v.progress.handled_until;
        if !v.state.initialized {
            return v.progress.reanchoring.then_some(handled);
        }
        Some(v.pending.keys().next().map_or(handled, |first| handled.min(*first)))
    }

    /// A proof asked on a connection that closed is asked again on the
    /// next one.
    #[test]
    fn requests_of_a_closed_connection_are_asked_again() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let a = server.item(1);
        v.on_item(&a, C).unwrap();
        let cp = server.checkpoint();
        let need = v.on_checkpoint(&cp, C).unwrap().unwrap();
        assert_eq!(v.on_checkpoint(&cp, C).unwrap(), None, "already asked");
        v.forget_request(&need);
        assert_eq!(v.on_checkpoint(&cp, C).unwrap().as_ref(), Some(&need));
        assert_eq!(seqs(&settle(&mut v, &server, Some(need))), [1]);
    }

    /// A burst of checkpoints read at once: each is asked from the one
    /// before it on the connection, before that one is proven (the answers
    /// come in order). One request per checkpoint, each one verified, so
    /// the paths pushed with every one of them can be checked.
    #[test]
    fn a_burst_of_checkpoints_is_proven_with_one_request_each() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let mut needs = Vec::new();
        for i in 1..=50 {
            server.item(i);
            needs.push(v.on_checkpoint(&server.checkpoint(), C).unwrap().unwrap());
        }
        for (i, need) in needs.iter().enumerate() {
            let Need::Consistency { from_size, .. } = need;
            assert_eq!(*from_size, i as u64 + 1);
            prove(&mut v, &server, need);
        }
        assert_eq!(v.state().tree_size(), 51);
        assert!((1..=51).all(|size| v.state().head_at(1, size).is_some()), "every checkpoint verified");
    }

    #[test]
    fn a_signed_checkpoint_ending_past_u64_is_refused() {
        let server = Server::new();
        for (first_seq, tree_size) in [(u64::MAX, 1), (1, u64::MAX), (u64::MAX / 2 + 1, u64::MAX / 2 + 1)] {
            let cp = server.signer.sign(1, 1, first_seq, tree_size, [0; 32], 1).unwrap();
            let body = cp.encode().unwrap();
            let mut v = FeedVerifier::new(server.key(), FeedState::new(1), FeedProgress::default());
            assert_eq!(v.on_checkpoint(&body, C), Err(CoreError::Invalid));
            assert_eq!(v.on_checkpoint_elsewhere(&body), Err(CoreError::Invalid));
            assert!(!v.state().initialized);
        }
    }

    /// Pushed paths wait for their checkpoint's consistency proof, then
    /// release their items in order; with no request for any of them.
    #[test]
    fn pushed_paths_release_items_once_their_checkpoint_is_verified() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let a = server.item(1);
        server.item(2);
        let c = server.item(3);
        v.on_item(&a, C).unwrap();
        v.on_item(&c, C).unwrap();
        let cp = server.signed();
        let need = v.on_checkpoint(&cp.encode().unwrap(), C).unwrap().unwrap();
        // A path for an item never kept (another conversation's) is ignored.
        v.on_paths(cp.epoch, cp.tree_size, server.paths(&cp, &[1, 2, 3]));
        assert_eq!(v.take_settled(), Settled::default(), "not before the checkpoint is verified");
        prove(&mut v, &server, &need);
        let settled = v.take_settled();
        assert_eq!(seqs(&settled.items), [1, 3]);
        assert_eq!((settled.refused, settled.missing), (0, 0));
        assert_eq!(v.pending_len(), 0);
        assert_eq!(first_unhandled(&v), Some(4));
        // The same item pushed again later is a duplicate.
        assert_eq!(v.on_item(&a, C).unwrap(), ItemOutcome::Duplicate);
    }

    /// Items proven by a consistency proof are handed over only when the
    /// caller takes them: until then nothing past the first of them counts
    /// as verified, so an own commit ordered after a peer's waits for it.
    #[test]
    fn items_proven_but_not_taken_hold_verified_until() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let peer = server.item(1);
        server.item(2);
        v.on_item(&peer, C).unwrap();
        let cp = server.signed();
        let need = v.on_checkpoint(&cp.encode().unwrap(), C).unwrap().unwrap();
        v.on_paths(cp.epoch, cp.tree_size, server.paths(&cp, &[1]));
        prove(&mut v, &server, &need);
        assert_eq!(v.verified_until(), 1);
        assert_eq!(seqs(&v.take_settled().items), [1]);
        assert_eq!(v.verified_until(), 3);
        assert_eq!(first_unhandled(&v), Some(3));
    }

    /// In a rotation the connections of the old and the new slot run side
    /// by side. A checkpoint of the new one ending past an item the old one
    /// is still sending proves nothing about that item: it is not counted
    /// handled, it is kept when it comes, and an own commit ordered after
    /// it is not taken as delivered.
    #[test]
    fn a_checkpoint_of_the_new_slot_does_not_pass_an_item_of_the_old_one() {
        const OLD: u64 = C;
        const NEW: u64 = C + 1;
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let peer = server.item(1);
        let next = server.item(2);
        let own_commit = 3;
        server.item(3);
        v.on_item(&next, NEW).unwrap();
        let cp = server.signed();
        assert_eq!(v.on_checkpoint(&cp.encode().unwrap(), NEW).unwrap(), None);
        prove_unbased(&mut v, &server.tree);
        v.on_paths(cp.epoch, cp.tree_size, server.paths(&cp, &[2]));
        assert_eq!(seqs(&v.take_settled().items), [2]);
        assert_eq!(first_unhandled(&v), Some(1), "item 1 has not come on the old connection");
        let delivered = v.verified_until().min(v.feed_end());
        assert!(delivered <= 1, "own commit at {own_commit} taken as delivered up to {delivered}");
        assert_eq!(v.on_item(&peer, OLD).unwrap(), ItemOutcome::Kept);
        assert_eq!(v.verified_until(), 1);
        let need = v.on_checkpoint(&cp.encode().unwrap(), OLD).unwrap();
        assert_eq!(seqs(&settle(&mut v, &server, need)), [1]);
        assert_eq!(first_unhandled(&v), Some(4));
        assert_eq!(v.verified_until().min(v.feed_end()), 4);
    }

    /// A path that does not hold the item (altered, or shown to this client
    /// only) refuses it; a path for a checkpoint already verified is checked
    /// at once.
    #[test]
    fn a_pushed_path_that_does_not_hold_the_item_refuses_it() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let a = server.item(1);
        let b = server.item(2);
        v.on_item(&a, C).unwrap();
        let mut altered = b.clone();
        altered[ITEM_LEN - 1] ^= 1;
        v.on_item(&altered, C).unwrap();
        let cp = server.signed();
        let need = v.on_checkpoint(&cp.encode().unwrap(), C).unwrap().unwrap();
        prove(&mut v, &server, &need);
        v.on_paths(cp.epoch, cp.tree_size, server.paths(&cp, &[1, 2]));
        let settled = v.take_settled();
        assert_eq!(seqs(&settled.items), [1]);
        assert_eq!(settled.refused, 1);
        assert_eq!(v.pending_len(), 0);
        assert!(!v.nothing_to_refetch());
        assert_eq!(first_unhandled(&v), Some(2), "the next connection fetches it again");
        // A path naming a position outside its tree refuses too.
        v.on_item(&b, C).unwrap();
        v.on_paths(cp.epoch, 1, vec![(2, Vec::new())]);
        assert_eq!(v.take_settled().refused, 1);
    }

    /// The Poste sends a connection's paths right after the checkpoint
    /// that covers its items: an item still without one when the next
    /// checkpoint comes is never shown, counted, and fetched again.
    #[test]
    fn an_item_whose_path_never_comes_is_counted_and_fetched_again() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let a = server.item(1);
        v.on_item(&a, C).unwrap();
        let cp = server.signed();
        let need = v.on_checkpoint(&cp.encode().unwrap(), C).unwrap().unwrap();
        prove(&mut v, &server, &need);
        // Covered and verified; its path is withheld.
        let b = server.item(2);
        v.on_item(&b, C).unwrap();
        let next = server.signed();
        let need = v.on_checkpoint(&next.encode().unwrap(), C).unwrap().unwrap();
        let settled = v.take_settled();
        assert_eq!((settled.items.len(), settled.missing), (0, 1));
        assert_eq!(v.pending_len(), 1, "item 2 waits for its own checkpoint");
        v.on_paths(next.epoch, next.tree_size, server.paths(&next, &[2]));
        // Another checkpoint before the proof of the one with its path.
        server.item(3);
        let later = v.on_checkpoint(&server.checkpoint(), C).unwrap().unwrap();
        assert_eq!(v.take_settled(), Settled::default());
        prove(&mut v, &server, &need);
        assert_eq!(seqs(&v.take_settled().items), [2]);
        prove(&mut v, &server, &later);
        assert!(!v.nothing_to_refetch());
        v.connection_opened();
        assert_eq!(first_unhandled(&v), Some(1), "fetched again from the missing one");
    }

    /// A checkpoint verified on the request channel proves the latest
    /// items while the earlier ones still wait for the feed's proofs: they
    /// are released together, in sequence order, never the latest first.
    #[test]
    fn items_are_released_in_sequence_order() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let a = server.item(1);
        v.on_item(&a, C).unwrap();
        let first = server.signed();
        let need = v.on_checkpoint(&first.encode().unwrap(), C).unwrap().unwrap();
        v.on_paths(first.epoch, first.tree_size, server.paths(&first, &[1]));
        let b = server.item(2);
        v.on_item(&b, C).unwrap();
        let latest = server.signed();
        // Ahead of the feed, from the request channel.
        let elsewhere = v.on_checkpoint_elsewhere(&latest.encode().unwrap()).unwrap().unwrap();
        prove(&mut v, &server, &elsewhere);
        assert_eq!(v.on_checkpoint(&latest.encode().unwrap(), C).unwrap(), None);
        v.on_paths(latest.epoch, latest.tree_size, server.paths(&latest, &[2]));
        assert!(v.take_settled().items.is_empty(), "item 2 released before item 1");
        assert_eq!(v.on_item(&b, C).unwrap(), ItemOutcome::Duplicate);
        prove(&mut v, &server, &need);
        assert_eq!(seqs(&v.take_settled().items), [1, 2]);
    }

    /// The request channel verified a later head while a feed checkpoint
    /// was on its way. That smaller checkpoint, with nothing on its
    /// connection to prove it from, is proven as a prefix of our head, so
    /// the paths pushed with it release their items (they were dropped as
    /// missing).
    #[test]
    fn a_checkpoint_behind_our_head_is_proven_as_its_prefix() {
        let mut server = Server::new();
        server.item(0);
        let v = joined(&mut server);
        let mut v = FeedVerifier::new(server.key(), v.state().clone(), v.progress().clone());
        let a = server.item(1);
        let behind = server.signed();
        server.item(2);
        let latest = server.signed();
        let need = v.on_checkpoint_elsewhere(&latest.encode().unwrap()).unwrap().unwrap();
        prove(&mut v, &server, &need);
        assert_eq!(v.on_checkpoint(&behind.encode().unwrap(), C + 1).unwrap(), None);
        v.on_item(&a, C + 1).unwrap();
        v.on_paths(behind.epoch, behind.tree_size, server.paths(&behind, &[1]));
        assert!(v.take_settled().items.is_empty());
        let due = v.unbased_due().unwrap();
        assert!(matches!(due.as_slice(), [Need::Consistency { from_size: 3, .. }]), "{due:?}");
        prove_unbased(&mut v, &server.tree);
        assert_eq!(seqs(&v.take_settled().items), [1]);
    }

    /// The empty checkpoint of the epoch delivered after our head grew (a
    /// new connection gets it first) needs no proof: one root, a prefix of
    /// every tree. Asking one for it would be refused (no consistency from
    /// size 0) and raise a false alarm.
    #[test]
    fn an_empty_checkpoint_behind_our_head_needs_no_proof() {
        let mut server = Server::new();
        let empty = server.checkpoint();
        let mut v = FeedVerifier::new(server.key(), FeedState::new(1), FeedProgress::default());
        assert_eq!(v.on_checkpoint(&empty, C).unwrap(), None);
        server.item(0);
        server.item(1);
        assert_eq!(v.on_checkpoint(&server.checkpoint(), C).unwrap(), None);
        assert_eq!(v.state().tree_size(), 2);
        assert_eq!(v.on_checkpoint(&empty, C + 1).unwrap(), None);
        assert!(v.unbased_due().unwrap().is_empty());
    }

    /// Paths pushed for a size no checkpoint of the connection has (or
    /// for another epoch) prove nothing: the item stays unshown and, once
    /// a verified checkpoint covers it without its path, is counted.
    #[test]
    fn paths_for_an_unknown_size_release_nothing() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let a = server.item(1);
        v.on_item(&a, C).unwrap();
        let cp = server.signed();
        let path = server.paths(&cp, &[1]);
        v.on_paths(cp.epoch, cp.tree_size + 5, path.clone());
        v.on_paths(cp.epoch + 1, cp.tree_size, path);
        let need = v.on_checkpoint(&cp.encode().unwrap(), C).unwrap().unwrap();
        prove(&mut v, &server, &need);
        assert_eq!(v.take_settled(), Settled::default());
        server.item(2);
        let need = v.on_checkpoint(&server.checkpoint(), C).unwrap().unwrap();
        prove(&mut v, &server, &need);
        let settled = v.take_settled();
        assert_eq!((settled.items.len(), settled.missing), (0, 1));
    }

    /// Items fetched after a checkpoint that already covers them (a new
    /// connection's stored items, after its first checkpoint) wait for the
    /// paths that follow the next checkpoint of their epoch: a checkpoint
    /// delivered in between, the final one of an older epoch that the
    /// Poste sends first, does not make them late.
    #[test]
    fn items_fetched_after_their_covering_checkpoint_are_not_late() {
        const D: u64 = 2;
        let mut server = Server::new();
        server.item(0);
        let mut v = FeedVerifier::new(server.key(), FeedState::new(1), FeedProgress::default());
        let first = server.signed();
        assert_eq!(v.on_checkpoint(&first.encode().unwrap(), C).unwrap(), None);
        let a = server.item(1);
        let b = server.item(2);
        let snapshot = server.signed();
        assert_eq!(v.on_checkpoint(&snapshot.encode().unwrap(), D).unwrap(), None);
        prove_unbased(&mut v, &server.tree);
        v.on_item(&a, D).unwrap();
        v.on_item(&b, D).unwrap();
        assert_eq!(v.on_checkpoint(&first.encode().unwrap(), D).unwrap(), None);
        assert_eq!(v.take_settled(), Settled::default(), "nothing dropped before its paths");
        v.on_paths(snapshot.epoch, snapshot.tree_size, server.paths(&snapshot, &[1, 2]));
        assert_eq!(seqs(&v.take_settled().items), [1, 2]);
        // Once a later checkpoint has come, a pathless item is late.
        let c = server.item(3);
        v.on_item(&c, D).unwrap();
        let next = server.signed();
        let need = v.on_checkpoint(&next.encode().unwrap(), D).unwrap();
        if let Some(need) = need {
            prove(&mut v, &server, &need);
        }
        server.item(4);
        v.on_checkpoint(&server.checkpoint(), D).unwrap();
        assert_eq!(v.take_settled().missing, 1);
    }

    /// A connection that ends leaves its unproven items to the next one,
    /// which gets them again; another connection's items stay.
    #[test]
    fn items_of_a_closed_connection_are_fetched_again() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let a = server.item(1);
        let b = server.item(2);
        v.on_item(&a, C).unwrap();
        v.on_item(&b, C + 1).unwrap();
        v.connection_closed(C);
        assert_eq!(v.pending_len(), 1);
        v.connection_opened();
        assert_eq!(first_unhandled(&v), Some(1));
        assert_eq!(v.on_item(&a, C + 2).unwrap(), ItemOutcome::Kept);
        // Item 2 now comes on the new connection, with its path.
        assert_eq!(v.on_item(&b, C + 2).unwrap(), ItemOutcome::Duplicate);
        v.connection_closed(C + 1);
        assert_eq!(v.pending_len(), 2);
        let cp = server.checkpoint();
        let need = v.on_checkpoint(&cp, C + 2).unwrap();
        assert_eq!(need, None, "nothing on this connection to prove it from");
        prove_unbased(&mut v, &server.tree);
        assert_eq!(seqs(&settle(&mut v, &server, need)), [1, 2]);
        assert_eq!(first_unhandled(&v), Some(3));
    }

    #[test]
    fn a_checkpoint_from_elsewhere_never_marks_handled_what_the_feed_did_not_bring() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        // Ours, deposited and covered, still on its way on the feed.
        let ours = server.item(5);
        let need = v.on_checkpoint_elsewhere(&server.checkpoint()).unwrap();
        settle(&mut v, &server, need);
        assert_eq!(v.verified_until(), 2);
        assert_eq!(first_unhandled(&v), Some(1), "a reconnection asks for it again");
        // It arrives, with the checkpoint covering it.
        v.on_item(&ours, C).unwrap();
        let need = v.on_checkpoint(&server.checkpoint(), C).unwrap();
        assert_eq!(seqs(&settle(&mut v, &server, need)), [1]);
        assert_eq!(first_unhandled(&v), Some(2));
    }

    /// Ours, proven included on the request channel while its copy from
    /// the feed waited for the checkpoint covering it: that copy is never
    /// released (the client would take its own message for a peer's).
    #[test]
    fn an_item_handled_elsewhere_while_it_waits_is_never_released() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let ours = server.item(5);
        let theirs = server.item(6);
        v.on_item(&ours, C).unwrap();
        v.on_item(&theirs, C).unwrap();
        v.note_handled(1);
        let need = v.on_checkpoint(&server.checkpoint(), C).unwrap();
        assert_eq!(seqs(&settle(&mut v, &server, need)), [2]);
        assert_eq!(first_unhandled(&v), Some(3));
        v.on_item(&ours, C).unwrap();
        assert!(v.pending.is_empty(), "a later copy is a duplicate");
    }

    #[test]
    fn a_new_anchor_resumes_after_the_items_handled() {
        let mut honest = Server::new();
        honest.item(1);
        // Anchored on a forked head of size 1, then 2 more items handled.
        let mut forked = honest.fork();
        forked.item(9);
        let mut v = FeedVerifier::new(honest.key(), FeedState::new(1), FeedProgress { handled_until: 3, ..FeedProgress::default() });
        v.on_checkpoint(&forked.checkpoint(), C).unwrap();
        assert_eq!(first_unhandled(&v), Some(3));
        honest.item(2);
        honest.item(3);
        // The honest head does not extend the forked one.
        let need = v.on_checkpoint(&honest.checkpoint(), C).unwrap().unwrap();
        let Need::Consistency { checkpoint, from_size } = &need;
        assert!(v.on_consistency(checkpoint, *from_size, &honest.answer(&need)).is_err());
        v.reanchor();
        assert_eq!(first_unhandled(&v), Some(3), "resumes where it was, not at the head");
        let item = honest.item(4);
        v.on_checkpoint(&honest.checkpoint(), C).unwrap();
        // The catch-up from the resume point follows the new anchor.
        v.on_item(&item, C).unwrap();
        assert_eq!(seqs(&settle(&mut v, &honest, None)), [3]);
        assert!(!v.progress().reanchoring);
    }

    #[test]
    fn nothing_is_released_before_its_inclusion_is_proven() {
        let mut server = Server::new();
        for t in 0..5 {
            server.item(t);
        }
        let mut v = joined(&mut server);
        // Only the items of our labels reach us: 10 and 12, not 11.
        let a = server.item(10);
        server.item(11);
        let c = server.item(12);
        v.on_item(&a, C).unwrap();
        v.on_item(&c, C).unwrap();
        assert_eq!(v.pending_len(), 2);
        let cp = server.signed();
        // Paths before any checkpoint covering them was verified.
        v.on_paths(cp.epoch, cp.tree_size, server.paths(&cp, &[5, 7]));
        assert_eq!(v.take_settled(), Settled::default());
        let need = v.on_checkpoint(&cp.encode().unwrap(), C).unwrap();
        assert!(matches!(need, Some(Need::Consistency { from_size: 5, .. })));
        prove(&mut v, &server, need.as_ref().unwrap());
        let items = v.take_settled().items;
        assert_eq!(seqs(&items), [5, 7]);
        assert_eq!(items[0].label, [10; 32]);
        assert_eq!(v.pending_len(), 0);
        assert_eq!(first_unhandled(&v), Some(8));
    }

    #[test]
    fn an_item_shown_to_one_client_fails_its_proof_and_is_never_released() {
        let mut honest = Server::new();
        honest.item(1);
        let mut v = joined(&mut honest);
        let mut forked = honest.fork();
        forked.item(1);
        let x = forked.item(42); // only this client sees it
        honest.item(43); // the signed tree holds another item there
        v.on_item(&x, C).unwrap();
        let cp = honest.signed();
        let need = v.on_checkpoint(&cp.encode().unwrap(), C).unwrap().unwrap();
        prove(&mut v, &honest, &need);
        v.on_paths(cp.epoch, cp.tree_size, honest.paths(&cp, &[1]));
        let settled = v.take_settled();
        assert_eq!((settled.items.len(), settled.refused), (0, 1));
        assert_eq!(v.pending_len(), 0);
    }

    #[test]
    fn a_checkpoint_that_rewrites_history_is_refused() {
        let mut server = Server::new();
        server.item(1);
        server.item(2);
        let mut v = joined(&mut server);
        // Another tree of size 3 that does not extend ours of size 2.
        let mut other = server.fork();
        other.item(9);
        other.item(9);
        other.item(9);
        let cp = other.checkpoint();
        let need = v.on_checkpoint(&cp, C).unwrap().unwrap();
        let Need::Consistency { checkpoint, from_size } = &need;
        let proof = other.answer(&need);
        assert_eq!(v.on_consistency(checkpoint, *from_size, &proof), Err(CoreError::MerkleMismatch));
        assert_eq!(v.state().tree_size(), 2);
        // Same size, another root: equivocation.
        let mut twin = server.fork();
        twin.time += 10;
        twin.item(7);
        twin.item(7);
        assert_eq!(v.on_checkpoint(&twin.checkpoint(), C), Err(CoreError::MerkleMismatch));
    }

    #[test]
    fn items_of_a_rotated_epoch_are_proven_against_its_final_checkpoint() {
        let mut server = Server::new();
        server.item(0);
        let mut v = joined(&mut server);
        let a = server.item(1);
        v.on_item(&a, C).unwrap();
        // The final checkpoint of epoch 1 arrives, then epoch 2 starts.
        let fin = server.signed();
        let old_tree = std::mem::take(&mut server.tree);
        server.first_seq += old_tree.len();
        server.epoch += 1;
        let need = v.on_checkpoint(&fin.encode().unwrap(), C).unwrap().unwrap();
        let Need::Consistency { checkpoint, from_size } = &need;
        let proof = old_tree.consistency_between(*from_size, checkpoint.tree_size).unwrap();
        v.on_consistency(checkpoint, *from_size, &proof).unwrap();
        // Its path, against the final checkpoint of its epoch.
        v.on_paths(1, fin.tree_size, vec![(1, old_tree.inclusion_at(1, fin.tree_size).unwrap())]);
        assert_eq!(seqs(&v.take_settled().items), [1]);
        let first = server.checkpoint();
        assert_eq!(v.on_checkpoint(&first, C).unwrap(), None);
        assert_eq!(v.state().epoch, 2);
        // Persist, restore, continue in epoch 2.
        let mut v2 = FeedVerifier::new(server.key(), v.state().clone(), v.progress().clone());
        let b = server.item(2);
        v2.on_item(&b, C).unwrap();
        let cp = server.checkpoint();
        let need = v2.on_checkpoint(&cp, C).unwrap();
        assert_eq!(settle(&mut v2, &server, need).len(), 1);
    }

    /// The server rotates to a new, empty epoch.
    fn rotate(server: &mut Server, v: &mut FeedVerifier) {
        let old = std::mem::take(&mut server.tree);
        server.first_seq += old.len();
        server.epoch += 1;
        assert_eq!(v.on_checkpoint(&server.checkpoint(), C).unwrap(), None);
    }

    fn sign(server: &Server, epoch: u64, first_seq: u64, tree_size: u64, root: [u8; 32]) -> Vec<u8> {
        server.signer.sign(1, epoch, first_seq, tree_size, root, server.time).unwrap().encode().unwrap().to_vec()
    }

    fn past_epochs(v: &FeedVerifier) -> Vec<u64> {
        let mut epochs: Vec<u64> = v.progress().past.iter().map(|p| p.epoch).collect();
        epochs.sort_unstable();
        epochs
    }

    /// Checkpoints of old epochs, signed but never followed, cannot push
    /// the verified heads of the past epochs out and then have a fork of
    /// one of them accepted on its signature.
    #[test]
    fn signed_old_epochs_cannot_evict_verified_heads() {
        let mut server = Server::new();
        let mut v = joined(&mut server);
        let mut finals = Vec::new();
        for tag in 0..=u8::try_from(MAX_PAST_EPOCHS).unwrap() {
            let item = server.item(tag);
            v.on_item(&item, C).unwrap();
            let fin = server.signed();
            let need = v.on_checkpoint(&fin.encode().unwrap(), C).unwrap();
            settle(&mut v, &server, need);
            finals.push(fin);
            rotate(&mut server, &mut v);
        }
        let kept = past_epochs(&v);
        assert_eq!(kept.len(), MAX_PAST_EPOCHS);
        let first = finals[0].clone();
        assert_eq!(v.progress().past_floor, Some(first.epoch));
        // Tiny checkpoints of epochs at or below the one dropped.
        for epoch in 0..=first.epoch {
            let bogus = sign(&server, epoch, first.first_seq, 0, [0; 32]);
            assert!(v.on_checkpoint(&bogus, C).is_err(), "epoch {epoch}");
        }
        assert_eq!(past_epochs(&v), kept, "nothing evicted");
        // A fork of the newest past epoch, or of the dropped one.
        let last = finals.last().unwrap();
        let fork = sign(&server, last.epoch, last.first_seq, last.tree_size, [7; 32]);
        assert_eq!(v.on_checkpoint(&fork, C), Err(CoreError::MerkleMismatch));
        let fork = sign(&server, first.epoch, first.first_seq, first.tree_size, [7; 32]);
        assert_eq!(v.on_checkpoint(&fork, C), Err(CoreError::MerkleMismatch));
        let grown = sign(&server, first.epoch, first.first_seq, first.tree_size + 1, [7; 32]);
        assert!(v.on_checkpoint(&grown, C).is_err());
        assert_eq!(v.on_checkpoint(&first.encode().unwrap(), C), Ok(None));
        assert_eq!(past_epochs(&v), kept);
    }

    /// Epochs never followed: their ranges must not overlap, and a past
    /// epoch whose items are not handled is never dropped for one.
    #[test]
    fn unknown_past_epochs_keep_their_order_and_their_unhandled_items() {
        let mut server = Server::new();
        server.epoch = 30;
        server.first_seq = 10_000;
        let mut v = joined(&mut server);
        let epoch_at = |e: u64| 100 * e;
        assert_eq!(v.on_checkpoint(&sign(&server, 10, epoch_at(10), 50, [1; 32]), C), Ok(None));
        let overlapping = sign(&server, 11, epoch_at(10) + 49, 10, [1; 32]);
        assert_eq!(v.on_checkpoint(&overlapping, C), Err(CoreError::State("past epoch ranges overlap")));
        let reversed = sign(&server, 12, epoch_at(9), 10, [1; 32]);
        assert_eq!(v.on_checkpoint(&reversed, C), Err(CoreError::State("past epoch ranges overlap")));
        // An item of epoch 10 waits for its proof.
        let mut item = [0u8; ITEM_LEN];
        Item { seq: epoch_at(10) + 3, label: &[4; 32], envelope: &[4; ENVELOPE_LEN] }.encode(&mut item).unwrap();
        assert_eq!(v.on_item(&item, C).unwrap(), ItemOutcome::Kept);
        for e in 11..18 {
            assert_eq!(v.on_checkpoint(&sign(&server, e, epoch_at(e), 50, [1; 32]), C), Ok(None));
        }
        assert_eq!(past_epochs(&v), (10..18).collect::<Vec<_>>());
        // Full: the oldest epoch done goes, not the one still in use.
        assert_eq!(v.on_checkpoint(&sign(&server, 18, epoch_at(18), 50, [1; 32]), C), Ok(None));
        assert_eq!(past_epochs(&v), [10, 12, 13, 14, 15, 16, 17, 18]);
        assert_eq!(v.progress().past_floor, Some(11));
        assert!(v.covering_checkpoint(epoch_at(10) + 3).is_some());
    }

    #[test]
    fn a_new_epoch_signed_before_the_last_head_is_refused() {
        let mut server = Server::new();
        server.time = 1_000;
        let mut v = joined(&mut server);
        server.epoch += 1;
        server.time = 10;
        assert_eq!(v.on_checkpoint(&server.checkpoint(), C), Err(CoreError::State("checkpoint time went backwards")));
        server.time = 1_000;
        assert_eq!(v.on_checkpoint(&server.checkpoint(), C), Ok(None));
    }

    /// A client resuming after a rotation gets the head of the new epoch,
    /// then the items it missed in the old one, the final checkpoint of
    /// that epoch and their paths. Those items are not handled before that
    /// checkpoint is. Its old head was seen on an earlier connection only:
    /// the final checkpoint is trusted on its signature, and the old head
    /// is left for the request channel to prove.
    #[test]
    fn a_new_epoch_does_not_skip_the_unproven_end_of_the_previous_one() {
        let mut server = Server::new();
        server.item(0);
        let v = joined(&mut server);
        let missed: Vec<Vec<u8>> = (1..4).map(|tag| server.item(tag)).collect();
        let fin = server.signed();
        let old_tree = std::mem::take(&mut server.tree);
        server.first_seq += old_tree.len();
        server.epoch += 1;
        // Restarted: no connection of before is open.
        let mut v = FeedVerifier::new(server.key(), v.state().clone(), v.progress().clone());
        assert_eq!(v.on_checkpoint(&server.checkpoint(), C + 1).unwrap(), None);
        assert_eq!(v.state().epoch, 2);
        for item in &missed {
            assert_eq!(v.on_item(item, C + 1).unwrap(), ItemOutcome::Kept);
        }
        assert_eq!(first_unhandled(&v), Some(1), "the end of epoch 1 is not verified yet");
        let paths: Vec<_> = (1..4).map(|seq| (seq, old_tree.inclusion_at(seq, fin.tree_size).unwrap())).collect();
        v.on_paths(1, fin.tree_size, paths.clone());
        assert_eq!(v.take_settled(), Settled::default());
        assert_eq!(v.on_checkpoint(&fin.encode().unwrap(), C + 1).unwrap(), None);
        assert_eq!(v.take_settled(), Settled::default(), "released on its signature");
        // Proven from our head of epoch 1 on the request channel.
        prove_unbased(&mut v, &old_tree);
        assert_eq!(seqs(&v.take_settled().items), [1, 2, 3]);
        assert_eq!(first_unhandled(&v), Some(4));
        assert!(v.progress().unanchored.is_empty());
    }

    /// Server whose next checkpoint is signed at `time`.
    fn at(server: &mut Server, time: u64) -> Vec<u8> {
        server.time = time - 1;
        server.checkpoint()
    }

    /// A connection proves each checkpoint from an anchor or from one it
    /// delivered itself, never from a head only an earlier connection saw
    /// (that size would link the two). The last head of a connection that
    /// closed before an anchor was proven from it is kept for the request
    /// channel; one followed by an anchor is not.
    #[test]
    fn consistency_is_asked_only_from_anchors_or_this_connection() {
        let mut server = Server::new();
        server.item(0);
        let mut v = FeedVerifier::new(server.key(), FeedState::new(1), FeedProgress::default()).with_anchor_ms(10);
        assert_eq!(v.on_checkpoint(&at(&mut server, 3), C).unwrap(), None);
        server.item(1);
        let need = v.on_checkpoint(&at(&mut server, 10), C).unwrap().unwrap();
        prove(&mut v, &server, &need);
        assert_eq!(v.progress().anchors.iter().map(|a| a.tree_size).collect::<Vec<_>>(), [2]);
        server.item(2);
        let need = v.on_checkpoint(&at(&mut server, 11), C).unwrap().unwrap();
        assert!(matches!(need, Need::Consistency { from_size: 2, .. }));
        prove(&mut v, &server, &need);
        v.connection_closed(C);
        assert_eq!(v.progress().unanchored.iter().map(|h| h.tree_size).collect::<Vec<_>>(), [3]);
        // The next connection: from the anchor, not from size 3.
        server.item(3);
        let need = v.on_checkpoint(&at(&mut server, 12), C + 1).unwrap().unwrap();
        assert!(matches!(need, Need::Consistency { from_size: 2, .. }), "{need:?}");
        prove(&mut v, &server, &need);
        // Then from what it delivered.
        server.item(4);
        let need = v.on_checkpoint(&at(&mut server, 13), C + 1).unwrap().unwrap();
        assert!(matches!(need, Need::Consistency { from_size: 4, .. }), "{need:?}");
        prove(&mut v, &server, &need);
        // An anchor proven from its last head: nothing left to check.
        server.item(5);
        let need = v.on_checkpoint(&at(&mut server, 20), C + 1).unwrap().unwrap();
        assert!(matches!(need, Need::Consistency { from_size: 5, .. }), "{need:?}");
        prove(&mut v, &server, &need);
        v.connection_closed(C + 1);
        assert_eq!(v.progress().unanchored.len(), 1);
        let head = v.progress().unanchored[0];
        v.unanchored_settled(&head);
        assert!(v.progress().unanchored.is_empty());
    }

    /// With no anchor of the epoch verified, a new connection has nothing
    /// it may name to prove its first checkpoint from. Its signature
    /// proves nothing about the tree: nothing it covers is released until
    /// the request channel proves it from our head.
    #[test]
    fn without_an_anchor_a_new_connection_waits_for_a_proof_from_our_head() {
        let mut server = Server::new();
        server.item(0);
        let v = joined(&mut server);
        // Restarted: the connection that delivered our head is gone.
        let mut v = FeedVerifier::new(server.key(), v.state().clone(), v.progress().clone());
        v.connection_opened();
        let item = server.item(1);
        let cp = server.signed();
        assert_eq!(v.on_checkpoint(&cp.encode().unwrap(), C + 1).unwrap(), None);
        assert_eq!(v.on_item(&item, C + 1).unwrap(), ItemOutcome::Kept);
        v.on_paths(cp.epoch, cp.tree_size, server.paths(&cp, &[1]));
        assert_eq!(v.state().tree_size(), 1, "trusted on its signature");
        assert!(v.take_settled().items.is_empty(), "released unproven");
        assert!(v.progress().unanchored.is_empty());
        // A later checkpoint of that connection has no base either.
        server.item(2);
        assert_eq!(v.on_checkpoint(&server.checkpoint(), C + 1).unwrap(), None);
        assert_eq!(v.state().tree_size(), 1);
        let due = v.unbased_due().unwrap();
        assert_eq!(due.len(), 2);
        assert!(due.iter().all(|n| matches!(n, Need::Consistency { from_size: 1, .. })), "{due:?}");
        prove(&mut v, &server, &due[0]);
        assert_eq!(seqs(&v.take_settled().items), [1]);
        // Our head passed the other one meanwhile: proven as its prefix.
        server.item(9);
        let joined_cp = server.signed();
        let need = Need::Consistency { checkpoint: joined_cp.clone(), from_size: 2 };
        v.on_consistency(&joined_cp, 2, &server.answer(&need)).unwrap();
        let due = v.unbased_due().unwrap();
        let [Need::Consistency { checkpoint, from_size: 4 }] = due.as_slice() else { panic!("{due:?}") };
        assert_eq!(checkpoint.tree_size, 3);
        v.on_unbased_proof(checkpoint, 4, &server.tree.consistency_between(3, 4).unwrap()).unwrap();
        assert!(v.state().head_at(1, 3).is_some());
        assert!(v.unbased_due().unwrap().is_empty());
        // A forked one is refused.
        let mut fork = server.fork();
        for tag in 0..5 {
            fork.item(tag + 100);
        }
        let forged = fork.signed();
        assert_eq!(v.on_checkpoint(&forged.encode().unwrap(), C + 2).unwrap(), None);
        let need = v.unbased_due().unwrap().into_iter().find(|n| matches!(n, Need::Consistency { checkpoint, .. } if checkpoint.root == forged.root)).unwrap();
        let Need::Consistency { checkpoint, from_size } = &need;
        server.item(3);
        let honest = server.tree.consistency_between(*from_size, server.tree.len()).unwrap();
        assert_eq!(v.on_unbased_proof(checkpoint, *from_size, &honest), Err(CoreError::MerkleMismatch));
        assert_eq!(v.state().tree_size(), 4);
    }

    /// More unproven items than the bound: the feed goes on, every drop is
    /// reported, and the next connection resumes at the first one dropped.
    #[test]
    fn an_overflow_of_unproven_items_is_bounded_counted_and_fetched_again() {
        let mut server = Server::new();
        let mut v = joined(&mut server);
        let mut items = Vec::new();
        for i in 0..MAX_PENDING + 3 {
            items.push(server.item(u8::try_from(i % 251).unwrap()));
        }
        let outcomes: Vec<ItemOutcome> = items.iter().map(|i| v.on_item(i, C).unwrap()).collect();
        assert_eq!(outcomes.iter().filter(|o| **o == ItemOutcome::Kept).count(), MAX_PENDING);
        assert_eq!(outcomes.iter().filter(|o| **o == ItemOutcome::Overflow).count(), 3);
        assert_eq!(v.pending_len(), MAX_PENDING);
        let first_dropped = u64::try_from(MAX_PENDING).unwrap();
        // Everything kept is proven; the dropped ones are not marked handled.
        let cp = server.checkpoint();
        let need = v.on_checkpoint(&cp, C).unwrap();
        assert_eq!(settle(&mut v, &server, need).len(), MAX_PENDING);
        assert_eq!(v.pending_len(), 0);
        assert_eq!(v.progress().handled_until, first_dropped);
        assert_eq!(v.take_dropped().iter().map(|(seq, _)| *seq).collect::<Vec<_>>(), [first_dropped, first_dropped + 1, first_dropped + 2]);
        // A new connection resumes there and gets them.
        v.connection_opened();
        assert_eq!(first_unhandled(&v), Some(first_dropped));
        for item in &items[MAX_PENDING..] {
            assert_eq!(v.on_item(item, C + 1).unwrap(), ItemOutcome::Kept);
        }
        v.keep_from(None);
        assert_eq!(settle(&mut v, &server, None).len(), 3);
        assert_eq!(first_unhandled(&v), Some(first_dropped + 3));
    }

    /// The catch-up connection ends: what the live one left unproven still
    /// waits for its own next connection.
    #[test]
    fn what_a_connection_left_unproven_waits_for_its_own_next_one() {
        let (live, catch_up) = (1, 2);
        let mut server = Server::new();
        let mut v = joined(&mut server);
        let (a, b) = (server.item(1), server.item(2));
        v.on_item(&a, live).unwrap();
        v.connection_closed(live);
        v.on_item(&b, catch_up).unwrap();
        v.connection_closed(catch_up);
        v.refetch_now(catch_up);
        assert!(!v.refetches_of(catch_up));
        assert!(v.refetches_of(live), "its slot would count as read");
    }

    /// Too many items, the latest first: the first ones are kept all the
    /// same, so that every pass goes on from where the last one ended.
    #[test]
    fn an_overflow_keeps_the_first_items_whatever_the_order() {
        let mut server = Server::new();
        let mut v = joined(&mut server);
        let items: Vec<Vec<u8>> = (0..MAX_PENDING + 3).map(|i| server.item(u8::try_from(i % 251).unwrap())).collect();
        for item in items.iter().rev() {
            assert_eq!(v.on_item(item, C).unwrap(), ItemOutcome::Kept);
        }
        let mut dropped: Vec<u64> = v.take_dropped().iter().map(|(seq, _)| *seq).collect();
        dropped.sort_unstable();
        let first = u64::try_from(MAX_PENDING).unwrap();
        assert_eq!(dropped, [first, first + 1, first + 2]);
        let cp = server.checkpoint();
        let need = v.on_checkpoint(&cp, C).unwrap();
        assert_eq!(seqs(&settle(&mut v, &server, need)), (0..first).collect::<Vec<_>>());
        assert_eq!(v.progress().handled_until, first);
    }

    #[test]
    fn an_item_older_than_any_provable_checkpoint_is_reported() {
        let mut server = Server::new();
        let old = server.item(1);
        server.item(2);
        let mut v = joined(&mut server);
        // Rotation, then epoch 1 falls out of the past epochs kept
        // (MAX_PAST_EPOCHS): item 0 can no longer be proven.
        let old_tree = std::mem::take(&mut server.tree);
        server.first_seq += old_tree.len();
        server.epoch += 1;
        assert_eq!(v.on_checkpoint(&server.checkpoint(), C).unwrap(), None);
        v.progress.past.clear();
        assert_eq!(v.on_item(&old, C).unwrap(), ItemOutcome::TooOld);
        assert_eq!(v.pending_len(), 0);
        let fresh = server.item(3);
        assert_eq!(v.on_item(&fresh, C).unwrap(), ItemOutcome::Kept);
        assert_eq!(v.on_item(&fresh, C).unwrap(), ItemOutcome::Duplicate);
    }

    #[test]
    fn hostile_records_are_refused() {
        let mut server = Server::new();
        // Item before any checkpoint.
        let mut fresh = FeedVerifier::new(server.key(), FeedState::new(1), FeedProgress::default());
        assert!(fresh.on_item(&server.item(1), C).is_err());
        let mut v = joined(&mut server);
        // Checkpoint from an unknown key.
        let mut other = Server::new();
        assert_eq!(v.on_checkpoint(&other.checkpoint(), C), Err(CoreError::UntrustedKey));
        // A new epoch that starts before our tree ends.
        server.item(5);
        let cp = server.checkpoint();
        let need = v.on_checkpoint(&cp, C).unwrap();
        settle(&mut v, &server, need);
        let mut back = server.fork();
        back.epoch += 1;
        back.first_seq = 0;
        back.time += 1;
        assert_eq!(v.on_checkpoint(&back.checkpoint(), C), Err(CoreError::State("epoch discontinuity")));
    }

    #[test]
    fn gossip_comparison_flags_split_views() {
        let mut server = Server::new();
        server.item(1);
        let v = joined(&mut server);
        let ours = *v.state().recent.back().unwrap();
        assert_eq!(v.compare_head(&ours), Ok(GossipVerdict::Same));
        let mut forged = ours;
        forged.root[0] ^= 1;
        assert_eq!(v.compare_head(&forged), Err(CoreError::MerkleMismatch));
        let mut bigger = ours;
        bigger.tree_size += 3;
        assert_eq!(v.compare_head(&bigger), Ok(GossipVerdict::NeedsConsistencyProof));
    }

    impl FeedVerifier {
        /// `on_checkpoint` and `on_checkpoint_elsewhere` as written before
        /// they took a verified checkpoint (`conn`: `None` elsewhere).
        fn on_checkpoint_copy(&mut self, body: &[u8], conn: Option<u64>) -> Result<Option<Need>> {
            let cp = SignedCheckpoint::verify(body, &self.key)?;
            if cp.feed_id != self.state.feed_id {
                return Err(CoreError::Invalid);
            }
            let Some(conn) = conn else {
                return self.checkpoint(cp, None);
            };
            self.drop_pathless(conn);
            let end = cp.first_seq + cp.tree_size;
            let view = self.conns.entry(conn).or_default();
            view.end = view.end.max(end);
            if view.seen.len() >= CONN_SEEN_KEPT {
                view.seen.pop_front();
            }
            view.seen.push_back(Seen {
                epoch: cp.epoch,
                tree_size: cp.tree_size,
                anchor: cp.tree_size == 0 || cp.time_ms.is_multiple_of(self.anchor_ms),
            });
            self.feed_end = self.feed_end.max(end);
            self.checkpoint(cp, Some(conn))
        }
    }

    /// 10 000 checkpoints, honest, damaged at a random byte, of another
    /// feed or another key: verified once and handed over, they leave the
    /// verifier as the old double check did.
    #[test]
    fn a_checkpoint_verified_once_is_taken_as_before() {
        let mut server = Server::new();
        let other = Server::new();
        let first = server.checkpoint();
        let mut old = FeedVerifier::new(server.key(), FeedState::new(1), FeedProgress::default());
        let mut new = FeedVerifier::new(server.key(), FeedState::new(1), FeedProgress::default());
        assert_eq!(old.on_checkpoint_copy(&first, Some(0)), Ok(None));
        assert_eq!(new.on_checkpoint(&first, 0), Ok(None));
        let world = std::cell::RefCell::new((server, other, old, new));
        let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
            cases: 10_000,
            failure_persistence: None,
            ..proptest::test_runner::Config::default()
        });
        let strategy = (0u8..3, 0u8..8, proptest::prelude::any::<usize>(), 1u8..=255, proptest::prelude::any::<bool>());
        runner
            .run(&strategy, |(items, kind, offset, flip, elsewhere)| {
                let (server, other, old, new) = &mut *world.borrow_mut();
                for i in 0..items {
                    server.item(i);
                }
                let mut body = match kind {
                    0 => other.checkpoint(),
                    1 => server.signer.sign(2, server.epoch, 0, 1, [0; 32], 1).unwrap().encode().unwrap().to_vec(),
                    _ => server.checkpoint(),
                };
                if kind == 2 {
                    let at = offset % body.len();
                    body[at] ^= flip;
                }
                let before = old.on_checkpoint_copy(&body, (!elsewhere).then_some(0));
                let key = server.key();
                let verified = crate::checkpoint::VerifiedCheckpoint::verify(&body, &key);
                let after = verified.and_then(|cp| {
                    if elsewhere { new.on_verified_checkpoint_elsewhere(cp) } else { new.on_verified_checkpoint(cp, 0) }
                });
                proptest::prop_assert_eq!(&before, &after);
                if let Ok(need) = before {
                    settle(old, server, need.clone());
                    settle(new, server, need);
                }
                proptest::prop_assert_eq!((old.state(), old.progress(), old.feed_end()), (new.state(), new.progress(), new.feed_end()));
                Ok(())
            })
            .unwrap();
    }
}

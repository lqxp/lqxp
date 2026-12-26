//! What this client received and could not keep.
//!
//! No item counts as handled before it was processed or is kept in the
//! state. When a bound is reached (items kept for a retry, items of Kêr
//! rooms waiting for earlier ones, unproven items) the latest items go, and
//! their room and slot are written down here: the watch floor stays at that
//! slot, the room is read up to the first of them, and the next pass brings
//! them again. What the passes before already read is told apart by
//! position, epoch by epoch ([`ReadTo`]), so each pass starts where the last
//! one ended and a client always ends by catching up, however long the
//! backlog.
//!
//! A room that waits for something only a server can give (the bundle of a
//! commit, the state log of a Kêr) is blocked: it keeps its own items and
//! holds back nobody else's.

use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use super::{Client, Recipient};
use crate::model::ConversationId;
use crate::CoreError;

/// Items of a slot to fetch again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Owed {
    /// None: of no conversation yet (an answer to an invitation, a parcel).
    room: Option<ConversationId>,
    slot: u64,
    /// The first of them.
    seq: u64,
    /// A connection that brings the whole slot was opened since.
    asked: bool,
}

/// Every item of a conversation's epoch before `below` was read, or is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ReadTo {
    room: ConversationId,
    epoch: u64,
    below: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Backlog {
    owed: Vec<Owed>,
    read: Vec<ReadTo>,
    /// Conversations whose first waiting item is at this position: it needs
    /// something not to be had yet, and the later ones wait behind it.
    blocked: Vec<(ConversationId, u64)>,
}

impl Backlog {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn blocks(&self, room: ConversationId) -> bool {
        self.blocked.iter().any(|(r, _)| *r == room)
    }

    /// First position of `room` to fetch again.
    fn owed_from(&self, room: ConversationId) -> u64 {
        self.owed.iter().filter(|o| o.room == Some(room)).map(|o| o.seq).min().unwrap_or(u64::MAX)
    }

    /// First slot to fetch again now. What a blocked room could not keep
    /// would not fit again either: it waits.
    fn due_slot(&self) -> Option<u64> {
        self.owed.iter().filter(|o| o.room.is_none_or(|room| !self.blocks(room))).map(|o| o.slot).min()
    }

    fn add(&mut self, new: Owed) {
        match self.owed.iter_mut().find(|o| (o.room, o.slot, o.asked) == (new.room, new.slot, new.asked)) {
            Some(o) => o.seq = o.seq.min(new.seq),
            None => self.owed.push(new),
        }
    }

    /// What was asked in `slots` did not come whole.
    fn unask(&mut self, slots: &RangeInclusive<u64>) {
        let (asked, rest) = std::mem::take(&mut self.owed).into_iter().partition(|o| o.asked && slots.contains(&o.slot));
        self.owed = rest;
        let asked: Vec<Owed> = asked;
        asked.into_iter().for_each(|o| self.add(Owed { asked: false, ..o }));
    }
}

/// The room holding the most of `rooms`: with no place left, a flood costs
/// itself its place and nobody else's.
pub(super) fn crowded<K: Ord + Copy>(rooms: impl Iterator<Item = K>) -> Option<K> {
    let mut counts = std::collections::BTreeMap::new();
    rooms.for_each(|room| *counts.entry(room).or_insert(0usize) += 1);
    counts.into_iter().max_by_key(|(_, n)| *n).map(|(room, _)| room)
}

impl Client {
    /// The conversation and epoch `recipient` stands for, if any.
    pub(super) fn room_of(recipient: &Recipient) -> Option<(ConversationId, u64)> {
        match recipient {
            Recipient::Group { group_id, epoch } => Some((super::groups::conversation_of_group(group_id), *epoch)),
            Recipient::HeldGroup { conversation, epoch } => Some((*conversation, *epoch)),
            _ => None,
        }
    }

    pub(super) fn room_of_label(&self, label: &[u8; 32]) -> Option<ConversationId> {
        self.recipient_of(label).ok().flatten().and_then(|(r, _)| Self::room_of(&r)).map(|(room, _)| room)
    }

    /// The item at `seq`, under `label`, finds no place: it is fetched
    /// again.
    pub(super) fn owe(&mut self, room: Option<ConversationId>, label: &[u8; 32], seq: u64) {
        self.drops.pending_overflow += 1;
        self.verifier.put_back(seq);
        self.fetch_again(room, self.slot_of(label), seq);
    }

    /// Every item of `room` from `seq` on is fetched again from `slot` on.
    pub(super) fn fetch_again(&mut self, room: Option<ConversationId>, slot: u64, seq: u64) {
        let backlog = &mut self.state.ext.backlog;
        backlog.add(Owed { room, slot, seq, asked: false });
        backlog.read.iter_mut().filter(|r| Some(r.room) == room).for_each(|r| r.below = r.below.min(seq));
        self.backlog_changed();
        self.dirty = true;
    }

    /// The watch floor reaches down to what is fetched again, and the
    /// checkpoints proving it stay.
    pub(super) fn backlog_changed(&mut self) {
        let backlog = &self.state.ext.backlog;
        self.verifier.keep_from(backlog.owed.iter().map(|o| o.seq).min());
        if let (Some(slot), Some(floor)) = (backlog.due_slot(), self.state.ext.watch_from_slot) {
            self.state.ext.watch_from_slot = Some(floor.min(slot));
        }
    }

    /// The first slot to fetch again, for a watch floor about to rise.
    pub(super) fn backlog_slot(&self) -> Option<u64> {
        self.state.ext.backlog.due_slot()
    }

    /// Whether something in `slots`, not asked since, is to be fetched
    /// again now.
    pub(super) fn backlog_in(&self, slots: RangeInclusive<u64>) -> bool {
        let backlog = &self.state.ext.backlog;
        backlog.owed.iter().any(|o| !o.asked && slots.contains(&o.slot) && o.room.is_none_or(|room| !backlog.blocks(room)))
    }

    /// A connection that brings every item of `slots` opens.
    pub(super) fn backlog_asked(&mut self, slots: &RangeInclusive<u64>) {
        self.state.ext.backlog.owed.iter_mut().filter(|o| slots.contains(&o.slot)).for_each(|o| o.asked = true);
    }

    /// It ended before it did.
    pub(super) fn backlog_not_come(&mut self, slots: &RangeInclusive<u64>) {
        self.state.ext.backlog.unask(slots);
    }

    /// It brought them all: what found no place again was written down
    /// again.
    pub(super) fn backlog_came(&mut self, slots: &RangeInclusive<u64>) {
        let owed = &mut self.state.ext.backlog.owed;
        let before = owed.len();
        owed.retain(|o| !(o.asked && slots.contains(&o.slot)));
        if owed.len() != before {
            self.backlog_changed();
            self.dirty = true;
        }
    }

    /// Every item of the epochs `watched` answers for was delivered, on
    /// whatever connection: what was read of them need not be read again.
    pub(super) fn backlog_read(&mut self, watched: impl Fn(&Self, &crate::label::EpochKeys) -> bool) {
        if self.state.ext.backlog.owed.is_empty() {
            self.state.ext.backlog.read.clear();
            return;
        }
        let Ok(keys) = self.label_keys(false) else { return };
        let mut read = Vec::new();
        for (recipient, keys) in &keys {
            let Some((room, epoch)) = Self::room_of(recipient) else { continue };
            let before = self.state.ext.backlog.read.iter().find(|r| (r.room, r.epoch) == (room, epoch)).map_or(0, |r| r.below);
            let below = if watched(self, keys) { self.read_below(room).max(before) } else { before };
            if below > 0 {
                read.push(ReadTo { room, epoch, below });
            }
        }
        if self.state.ext.backlog.read != read {
            self.state.ext.backlog.read = read;
            self.dirty = true;
        }
    }

    /// The Poste no longer has the slots before `slot`.
    pub(super) fn backlog_lost(&mut self, slot: u64) {
        self.state.ext.backlog.owed.retain(|o| o.slot >= slot);
        self.backlog_changed();
        self.dirty = true;
    }

    /// Items of `room` before this position are read, or kept in the state.
    fn read_below(&self, room: ConversationId) -> u64 {
        let held = self.ker_held.iter().find(|(_, (r, _))| *r == room).map_or(u64::MAX, |(seq, _)| *seq);
        self.verifier.verified_until().min(self.verifier.feed_end()).min(self.state.ext.backlog.owed_from(room)).min(held)
    }

    /// Whether the item of `room` at `seq`, just received, needs no place:
    /// read before, kept, or behind others its blocked room has no place
    /// for.
    pub(super) fn needs_no_place(&mut self, (room, epoch): (ConversationId, u64), label: &[u8; 32], seq: u64) -> bool {
        let backlog = &self.state.ext.backlog;
        if backlog.read.iter().any(|r| (r.room, r.epoch) == (room, epoch) && seq < r.below) || self.ker_held.contains_key(&seq) || self.state.retry.iter().any(|r| r.seq == seq) {
            return true;
        }
        if backlog.blocks(room) && backlog.owed_from(room) <= seq {
            self.fetch_again(Some(room), self.slot_of(label), seq);
            return true;
        }
        false
    }

    /// Items of `room` from this position on wait: for the first of them, or
    /// to be fetched again.
    pub(super) fn kept_from(&self, room: ConversationId) -> u64 {
        let backlog = &self.state.ext.backlog;
        let blocked = backlog.blocked.iter().find(|(r, _)| *r == room).map_or(u64::MAX, |(_, seq)| *seq);
        blocked.min(backlog.owed_from(room))
    }

    pub(super) fn is_blocked_room(&self, room: ConversationId) -> bool {
        self.state.ext.backlog.blocks(room)
    }

    pub(super) fn block_room(&mut self, room: ConversationId, seq: u64) {
        self.state.ext.backlog.blocked.push((room, seq));
    }

    /// The items at hand are read again from the first.
    pub(super) fn unblock_rooms(&mut self) {
        self.state.ext.backlog.blocked.clear();
    }

    /// The groups of this client with items it could not show yet
    /// (`GroupView::behind`).
    pub(super) fn rooms_behind(&self) -> Vec<ConversationId> {
        let backlog = &self.state.ext.backlog;
        let waits = |room: ConversationId| backlog.blocks(room) || backlog.owed_from(room) != u64::MAX || self.ker_held.values().any(|(r, _)| *r == room);
        self.held_groups.iter().map(|g| g.conversation).filter(|room| waits(*room)).collect()
    }

    /// Tells of the groups that are behind now and were not `before`, or no
    /// more.
    pub(super) fn tell_behind(&mut self, before: &[ConversationId]) {
        let now = self.rooms_behind();
        let changed: Vec<ConversationId> = now.iter().filter(|r| !before.contains(r)).chain(before.iter().filter(|r| !now.contains(r))).copied().collect();
        for conversation in changed {
            self.push_event(super::state::ClientEvent::GroupChanged { conversation: conversation.to_text() });
        }
    }

    /// A download got no answer (as opposed to a refusal).
    pub(super) fn note_no_answer(&mut self, e: &CoreError) {
        if matches!(e, CoreError::Network(_) | CoreError::Timeout) {
            self.no_answer = Some(e.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;

    use async_trait::async_trait;
    use futures::future::LocalBoxFuture;
    use qxp_wire::body::{Item, Proof, ProofBatch, ProofReq, Subscribe, Subscribed, Watch, WatchEntry, Welcome, ITEM_LEN, PROOF_BATCH_MAX_LEN, PROOF_CONSISTENCY, PROOF_MAX_LEN, SUBSCRIBE_CATCH_UP};
    use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder};

    use super::*;
    use crate::checkpoint::{CheckpointSigner, SignedCheckpoint};
    use crate::client::feedconn::FeedStatus;
    use crate::client::resend::tests::{done, Room};
    use crate::client::state::StoredToken;
    use crate::client::transport::{Platform, Socket};
    use crate::group::tests::KerRoomFixture;
    use crate::merkle::{leaf_data, ProofTree};
    use crate::model::SentId;
    use crate::sig::{MlDsa65Key, MlDsa65Public};
    use crate::Result;

    const HOUR_MS: u64 = 3_600_000;

    /// An honest Poste with a feed that does not grow: every connection is
    /// given the stored items of what it watches, in order, the checkpoint
    /// and their paths.
    struct Poste {
        items: Vec<([u8; 32], Vec<u8>)>,
        tree: ProofTree,
        head: SignedCheckpoint,
        now: Cell<u64>,
        /// What each open connection has yet to read.
        out: RefCell<Vec<VecDeque<Vec<u8>>>>,
        connections: Cell<usize>,
        sent: Cell<usize>,
    }

    impl Poste {
        fn new(items: Vec<([u8; 32], Vec<u8>)>, now: u64) -> (Rc<Self>, MlDsa65Public) {
            let signer = CheckpointSigner::new(MlDsa65Key::from_seed(&[7; 32]));
            let mut tree = ProofTree::new();
            for (seq, (label, envelope)) in (0u64..).zip(&items) {
                tree.push(leaf_data(seq, label, envelope)).unwrap();
            }
            let head = signer.sign(1, 1, 0, tree.len(), tree.root(), now - 1).unwrap();
            let key = MlDsa65Public::from_bytes(&signer.public()).unwrap();
            let poste = Self { items, tree, head, now: Cell::new(now), out: RefCell::default(), connections: Cell::new(0), sent: Cell::new(0) };
            (Rc::new(poste), key)
        }

        fn put(&self, at: usize, code: u8, flags: Flags, rid: u64, body: &[u8]) {
            let mut builder = MessageBuilder::new(Direction::ServerToClient);
            builder.push(code, flags, rid, body).unwrap();
            self.out.borrow_mut()[at].push_back(builder.finish().unwrap());
        }

        fn stored(&self, at: usize, entries: &[WatchEntry]) {
            let ours = |label: &[u8; 32]| entries.iter().any(|e| WatchEntry::of_label(label, e.bits()).ok() == Some(*e));
            let seqs: Vec<u64> = (1u64..).zip(&self.items[1..]).filter(|(_, (label, _))| ours(label)).map(|(seq, _)| seq).collect();
            self.sent.set(self.sent.get() + seqs.len());
            if seqs.is_empty() {
                // The real one says its checkpoint when a connection opens;
                // with nothing for us, the next is the anchor, up to 15
                // minutes later.
                self.put(at, op::CHECKPOINT, Flags::NONE, 0, &self.head.encode().unwrap());
            }
            // A checkpoint and its paths follow every thousand items, so
            // that no more than a feed holds waits for them.
            for some in seqs.chunks(1_000) {
                for seq in some {
                    let (label, envelope) = &self.items[*seq as usize];
                    let mut body = [0u8; ITEM_LEN];
                    Item { seq: *seq, label, envelope }.encode(&mut body).unwrap();
                    self.put(at, op::ITEM, Flags::NONE, 0, &body);
                }
                self.put(at, op::CHECKPOINT, Flags::NONE, 0, &self.head.encode().unwrap());
                for few in some.chunks(8) {
                    let paths: Vec<(u64, Vec<[u8; 32]>)> = few.iter().map(|seq| (*seq, self.tree.inclusion_at(*seq, self.head.tree_size).unwrap())).collect();
                    let paths: Vec<(u64, &[[u8; 32]])> = paths.iter().map(|(seq, path)| (*seq, path.as_slice())).collect();
                    let mut body = [0u8; PROOF_BATCH_MAX_LEN];
                    let n = ProofBatch::encode(self.head.epoch, self.head.tree_size, &paths, &mut body).unwrap();
                    self.put(at, op::PROOF, Flags::NONE, 0, &body[..n]);
                }
            }
        }
    }

    struct Line {
        poste: Rc<Poste>,
        at: usize,
        catch_up: bool,
    }

    #[async_trait(?Send)]
    impl Socket for Line {
        async fn send(&mut self, frame: Vec<u8>) -> Result<()> {
            let parsed = decode_message(&frame, Direction::ClientToServer)?;
            for r in parsed.records() {
                match r.op {
                    op::HELLO => {
                        let welcome = Welcome {
                            version: qxp_wire::PROTOCOL_VERSION,
                            features: 0,
                            server_time_ms: self.poste.now.get(),
                            max_tier: 0,
                            credits: 0,
                            checkpoint_interval_ms: 1_000,
                            config_digest: [0; 32],
                        };
                        self.poste.put(self.at, op::WELCOME, Flags::NONE, r.rid, &welcome.encode());
                    }
                    op::SUBSCRIBE => {
                        let asked = Subscribe::decode(r.body)?;
                        self.catch_up = asked.mode == SUBSCRIBE_CATCH_UP;
                        let body = Subscribed { slot: asked.slot, head_seq: 0 }.encode();
                        self.poste.put(self.at, op::SUBSCRIBED, Flags::NONE, r.rid, &body);
                    }
                    op::WATCH_SET | op::WATCH_ADD => {
                        let entries: Vec<WatchEntry> = Watch::decode(r.body)?.iter().collect();
                        self.poste.stored(self.at, &entries);
                        if self.catch_up {
                            self.poste.put(self.at, op::CHECKPOINT, Flags::end(), r.rid, &self.poste.head.encode()?);
                        }
                    }
                    op::CHECKPOINT_GET => self.poste.put(self.at, op::CHECKPOINT, Flags::end(), r.rid, &self.poste.head.encode()?),
                    op::PING => self.poste.put(self.at, op::PONG, Flags::NONE, r.rid, r.body),
                    op::PROOF_REQ => {
                        let asked = ProofReq::decode(r.body)?;
                        let mut body = [0u8; PROOF_MAX_LEN];
                        let n = Proof::encode(PROOF_CONSISTENCY, &self.poste.tree.consistency_between(asked.size_a, asked.size_b)?, &mut body)?;
                        self.poste.put(self.at, op::PROOF, Flags::NONE, r.rid, &body[..n]);
                    }
                    op::FEED_COSIGNATURES_GET => {
                        let body = qxp_wire::body::ErrorBody { code: qxp_wire::body::ErrorCode::NotFound as u16, retry_after_ms: 0 }.encode();
                        self.poste.put(self.at, op::ERROR, Flags::end(), r.rid, &body);
                    }
                    _ => {}
                }
            }
            Ok(())
        }

        /// The clock moves only when no connection has anything to read.
        async fn recv(&mut self, timeout_ms: u64) -> Result<Option<Vec<u8>>> {
            let frame = self.poste.out.borrow_mut()[self.at].pop_front();
            if frame.is_some() {
                return Ok(frame);
            }
            if self.poste.out.borrow().iter().any(|q| !q.is_empty()) {
                return std::future::pending().await;
            }
            self.poste.now.set(self.poste.now.get() + timeout_ms);
            Err(CoreError::Timeout)
        }

        async fn close(&mut self) {
            self.poste.out.borrow_mut()[self.at].clear();
        }
    }

    /// The feed alone: no request is answered.
    struct Wire(Rc<Poste>, String);

    #[async_trait(?Send)]
    impl Platform for Wire {
        async fn connect(&self, url: &str) -> Result<Box<dyn Socket>> {
            if url != self.1 {
                return Err(CoreError::Network("no request channel"));
            }
            self.0.connections.set(self.0.connections.get() + 1);
            let mut out = self.0.out.borrow_mut();
            out.push(VecDeque::new());
            Ok(Box::new(Line { poste: self.0.clone(), at: out.len() - 1, catch_up: false }))
        }
        async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
            Err(CoreError::Network("offline"))
        }
        fn now_ms(&self) -> u64 {
            self.0.now.get()
        }
        fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    /// One in this many items is a message; the rest does not open, and is
    /// counted when it is dropped.
    const REAL: usize = 10;

    struct Away {
        r: Room,
        poste: Rc<Poste>,
        texts: Vec<String>,
        filler: u64,
        /// Of the filler, before the last restart.
        read_before: u64,
        /// The bundle of the commit at position 1.
        commit: Option<Vec<u8>>,
    }

    /// Alice was away while `n` items came to her room, the first of them a
    /// commit when `blocked`. `live`: they are of the slot being served.
    fn away(n: usize, blocked: bool, live: bool) -> Away {
        let mut r = Room::new();
        let now = if live { KerRoomFixture::NOW + 600_000 } else { KerRoomFixture::NOW + 2 * HOUR_MS };
        let slot = KerRoomFixture::NOW / HOUR_MS;
        let mut items = vec![([0; 32], vec![0; 4_096])];
        let commit = blocked.then(|| {
            // The epoch the rest is written in is the new one's.
            let commit = r.others.commit(None, 1);
            items.push(r.others.last_commit.clone());
            commit
        });
        let keys = r.others.keys();
        let (mut texts, mut filler) = (Vec::new(), 0);
        for i in items.len()..=n {
            if i % REAL == 0 {
                texts.push(format!("message {i}"));
                let mut id = [1; 16];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                items.push(r.others.write(2, texts.last().unwrap(), SentId::from_bytes(id)));
            } else {
                filler += 1;
                items.push((keys.make_label(slot, r.alice.slots.tag_bits(slot, keys.class)).unwrap(), vec![0; 4_096]));
            }
        }
        let (poste, key) = Poste::new(items, now);
        let c = &mut r.alice;
        c.platform = Box::new(Wire(poste.clone(), c.config.poste_feed_url.clone()));
        c.log_synced_ms = now;
        c.keys.checkpoint = key.clone();
        c.config.feed_id = 1;
        // It read the first item before it left, and heard of the head from
        // elsewhere: this Poste proves no head on the request channel.
        let mut heard = crate::feed::FeedVerifier::new(key.clone(), crate::feed::FeedState::new(1), Default::default());
        heard.on_checkpoint(&poste.head.encode().unwrap(), 1).unwrap();
        let progress = crate::feed::FeedProgress { handled_until: 1, ..Default::default() };
        c.verifier = crate::feed::FeedVerifier::new(key, heard.state().clone(), progress);
        c.state.ext.watch_from_slot = Some(slot);
        c.refresh_group_labels();
        Away { r, poste, texts, filler, read_before: 0, commit }
    }

    impl Client {
        fn standing(&self) -> impl std::fmt::Debug + '_ {
            (&self.last_error, &self.state.ext.backlog, self.state.retry.len(), self.ker_held.len(), self.state.ext.deferred_pointers.len(), self.drops.items_dropped)
        }
    }

    impl Away {
        /// The client as saved, read back.
        fn restart(&mut self) {
            let c = &mut self.r.alice;
            let mut again = Client::new(c.config.clone(), Box::new(Wire(self.poste.clone(), c.config.poste_feed_url.clone())), Some(&c.export_state().unwrap())).unwrap();
            again.import_message_store(&c.export_message_store().unwrap()).unwrap();
            again.keys.checkpoint = c.keys.checkpoint.clone();
            again.verifier = crate::feed::FeedVerifier::new(c.keys.checkpoint.clone(), again.state.feed.clone(), again.verifier.progress().clone());
            again.backlog_changed();
            again.held_groups[0].device.set_ker(c.held_groups[0].device.ker_log().unwrap());
            again.bundles = std::mem::take(&mut c.bundles);
            self.read_before += c.held_groups[0].device.drops().wrong_key;
            *c = again;
        }

        /// Reads the feed as a platform does, reconnecting when told, for
        /// `turns` calls at most or until the room is up to date.
        fn read(&mut self, turns: usize) {
            let c = &mut self.r.alice;
            let mut conn = None;
            for _ in 0..turns {
                let day = c.today();
                c.state.tokens = (0..4).map(|_| StoredToken { context: crate::tokens::Context::Subscribe.code(), day, token: vec![0; qxp_wire::body::TOKEN_LEN] }).collect();
                c.log_synced_ms = c.now();
                let open = match conn.as_mut() {
                    Some(open) => open,
                    None => conn.insert(done(c.connect_feed()).unwrap()),
                };
                if done(c.sync_feed(open, 1_000)).unwrap() == FeedStatus::Reconnect {
                    conn = None;
                    continue;
                }
                if c.feed_complete && c.state.ext.backlog.owed.is_empty() && c.ker_held.is_empty() {
                    break;
                }
            }
            if let Some(conn) = conn {
                done(conn.close());
            }
        }

        fn caught_up(&self, passes: usize) {
            let c = &self.r.alice;
            assert_eq!(self.r.shown().len(), self.texts.len(), "{:?}", c.last_error);
            assert_eq!(self.r.shown(), self.texts);
            assert_eq!(self.read_before + c.held_groups[0].device.drops().wrong_key, self.filler, "each item handled once");
            assert!(c.state.retry.is_empty() && c.ker_held.is_empty() && c.state.ext.backlog.is_empty(), "{:?}", c.state.ext.backlog);
            assert!(!c.groups()[0].behind);
            assert_eq!(c.verifier.verified_until().min(c.verifier.feed_end()), self.poste.items.len() as u64);
            assert!(self.poste.connections.get() <= passes, "{} connections", self.poste.connections.get());
        }
    }

    /// However many items wait, in a past slot or in the one served, the
    /// client ends by reading each once.
    #[test]
    fn a_long_absence_always_ends_by_catching_up() {
        for (n, live) in [(1_500, false), (3_000, false), (3_000, true), (4_200, false), (4_200, true), (10_000, false)] {
            let mut a = away(n, false, live);
            a.read(200);
            println!("{n} live {live}: {} connections, {} items sent", a.poste.connections.get(), a.poste.sent.get());
            a.caught_up(4 + n / 1_000);
        }
    }

    /// The first item is a commit whose bundle is not to be had: nothing
    /// that waits behind it is lost, over a restart either.
    #[test]
    fn nothing_behind_a_blocked_commit_is_lost() {
        for n in [1_500, 4_200] {
            let mut a = away(n, true, false);
            a.read(200);
            let c = &a.r.alice;
            assert_eq!((c.held_groups[0].device.epoch(), a.r.shown().len()), (1, 0));
            assert!(c.groups()[0].behind, "{:?}", c.standing());
            a.restart();
            assert!(a.r.alice.groups()[0].behind, "{:?}", a.r.alice.standing());
            a.r.alice.bundles.insert(1, a.commit.take().unwrap());
            done(a.r.alice.on_verified(Vec::new())).unwrap();
            for _ in 0..4 {
                a.read(15);
                a.restart();
            }
            a.read(200);
            a.caught_up(40);
        }
    }

    /// The room is blocked, its items are many: they are fetched again when
    /// it no longer is, and not before.
    #[test]
    fn a_blocked_room_is_read_to_the_end_once_it_no_longer_is() {
        let mut a = away(3_000, false, false);
        let device = &mut a.r.alice.held_groups[0].device;
        // Its state log is not read yet (a restart).
        let log = device.ker_log().unwrap();
        device.set_ker(std::sync::Arc::new(crate::ker::KerLog::new(&[0; crate::sig::SLHDSA_PK_LEN], Vec::new())));
        a.read(200);
        let c = &a.r.alice;
        assert!(a.r.shown().is_empty());
        assert!(c.groups()[0].behind, "{:?}", c.standing());
        assert_eq!(c.state.retry.len(), super::super::messaging::MAX_RETRY_ITEMS, "{:?}", c.standing());
        let before = a.poste.connections.get();
        a.read(5);
        assert!(a.poste.connections.get() <= before + 2, "asked again in a loop");
        a.r.alice.held_groups[0].device.set_ker(log);
        done(a.r.alice.on_verified(Vec::new())).unwrap();
        a.read(200);
        a.caught_up(60);
    }
}

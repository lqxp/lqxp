//! Reader side of the channel log.
//!
//! An update is refused as a whole ([`ChannelFault`]) when its checkpoint
//! is not signed by the pinned Poste key, not cosigned by enough witnesses,
//! older than the last verified head, or when the leaves do not hash to its
//! root (withheld, modified or reordered leaves). Once the leaves match a
//! cosigned root, every entry is applied in log order; an entry that breaks
//! a rule is skipped and reported ([`ChannelEvent::Rejected`]): the log
//! cannot be rewritten, so the reader goes on with the next entry.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::checkpoint::{ChannelCheckpoint, ChannelCosignature};
use super::entry::{
    ChannelText, DisplayName, EntryBody, EntryError, EntryKind, Leaf, Post, Retract, RevokeReason, Sealed, SignedEntry,
};
use super::{ChannelId, ModeratorId};
use crate::merkle::{empty_root, leaf_hash, verify_consistency, CompactRange};
use crate::sig::{MlDsa44Public, MlDsa65Public, SLHDSA_PK_LEN};
use crate::translog::MAX_WITNESSES;
use crate::{kdf, CoreError, Result};

/// Most moderator keys a channel certifies over its life, revoked ones
/// included.
pub const MAX_MODERATORS: usize = 64;
/// Most leaves in one update (16 MiB of leaves).
pub const MAX_UPDATE_LEAVES: usize = 4_096;
/// Oldest witness time a reader accepts on a head, and how long the root
/// holder waits for a revocation to appear before it raises the alarm.
/// The Poste has the current head cosigned again every
/// [`CHANNEL_HEARTBEAT_MS`], so an honest server never comes near it.
pub const CHANNEL_FRESH_MS: u64 = 60 * 60 * 1_000;
/// Interval at which the Poste signs the current channel head again and
/// has it cosigned, posts or not.
pub const CHANNEL_HEARTBEAT_MS: u64 = 15 * 60 * 1_000;

/// Keys a reader pins (signed client configuration).
#[derive(Clone)]
pub struct ChannelTrust {
    /// SLH-DSA-SHA2-128s public key of the channel root.
    pub root: [u8; SLHDSA_PK_LEN],
    /// Poste key that signs channel checkpoints.
    pub checkpoint_key: MlDsa65Public,
    pub witnesses: Vec<MlDsa65Public>,
    /// Distinct witness cosignatures required before anything is shown.
    pub threshold: usize,
}

/// What the Poste sends for one step: the checkpoint, its cosignatures
/// and every leaf from the reader's tree size up to the checkpoint's.
pub struct ChannelUpdate<'a> {
    pub checkpoint: &'a [u8],
    pub cosignatures: &'a [Vec<u8>],
    pub leaves: &'a [Vec<u8>],
}

/// Why a whole update was refused. Nothing of it was applied.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelFault {
    #[error("malformed checkpoint")]
    Malformed,
    #[error("checkpoint signed by another key")]
    UntrustedKey,
    #[error("checkpoint signature verification failed")]
    BadSignature,
    #[error("checkpoint of another channel")]
    WrongChannel,
    #[error("checkpoint not cosigned by enough witnesses")]
    NotWitnessed,
    #[error("too many leaves in one update")]
    TooManyLeaves,
    #[error("checkpoint older than the verified head")]
    Rollback,
    /// Two signed heads of this channel that are not one the prefix of
    /// the other: the Poste shows different logs to different readers.
    #[error("channel split view")]
    SplitView,
    #[error("leaves missing under the checkpoint")]
    Withheld,
    #[error("leaves do not match the checkpoint")]
    LeavesMismatch,
    /// The witnesses cosigned this head longer ago than
    /// [`CHANNEL_FRESH_MS`]: the server may be holding back newer entries
    /// (a revocation).
    #[error("checkpoint cosigned too long ago")]
    Stale,
}

/// Verified changes, in log order. Indices are leaf indices of the first
/// leaf of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelEvent {
    Genesis { index: u64, created_day: u32, name: DisplayName, description: ChannelText, listed: bool },
    ModeratorCertified {
        index: u64,
        moderator: ModeratorId,
        display_name: DisplayName,
        serial: u64,
        not_before_day: u32,
        not_after_day: u32,
    },
    ModeratorRevoked { index: u64, moderator: ModeratorId, last_valid_seq: u64, reason: RevokeReason },
    Post { index: u64, moderator: ModeratorId, seq: u64, day: u32, reply_to: Option<u64>, text: ChannelText },
    /// A sealed entry: bytes only its readers can open. A reader of a
    /// public channel shows nothing for it.
    Sealed { index: u64, moderator: ModeratorId, seq: u64, day: u32, sealed: Vec<u8> },
    Retracted { index: u64, target: u64, by_root: bool },
    /// A post, sealed entry or retract shown earlier stops counting: its moderator was
    /// revoked with a cut-off below its sequence number.
    Withdrawn { index: u64 },
    /// A post whose removal was withdrawn shows again.
    Restored { index: u64 },
    Rejected { index: u64, error: EntryError },
}

/// Counters of refused input (nothing is dropped silently).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelDiagnostics {
    pub refused_updates: u64,
    pub rejected_entries: u64,
    pub withdrawn: u64,
    pub split_views: u64,
}

#[derive(Clone)]
pub(super) struct Moderator {
    pub(super) public: MlDsa44Public,
    pub(super) display_name: DisplayName,
    pub(super) serial: u64,
    pub(super) not_before_day: u32,
    pub(super) not_after_day: u32,
    pub(super) last_seq: u64,
    pub(super) revoked_after_seq: Option<u64>,
}

#[derive(Clone, Copy)]
pub(super) struct PostRef {
    pub(super) moderator: ModeratorId,
    pub(super) seq: u64,
}

#[derive(Clone, Copy)]
pub(super) enum Remover {
    Root,
    Moderator { moderator: ModeratorId, seq: u64, index: u64 },
}

/// What the verified log says so far. Shared with the Poste's
/// [`super::ChannelLog`], so both refuse the same entries.
#[derive(Clone)]
pub(super) struct ChannelState {
    pub(super) root: [u8; SLHDSA_PK_LEN],
    pub(super) channel: ChannelId,
    pub(super) genesis: bool,
    /// What the genesis says: the Poste lists the log.
    pub(super) listed: bool,
    pub(super) moderators: BTreeMap<ModeratorId, Moderator>,
    pub(super) posts: BTreeMap<u64, PostRef>,
    pub(super) removed: BTreeMap<u64, Remover>,
    /// Sealed entries by index: a revocation withdraws those above its
    /// cut-off.
    pub(super) sealed: BTreeMap<u64, PostRef>,
}

impl ChannelState {
    pub(super) fn new(root: [u8; SLHDSA_PK_LEN]) -> Self {
        Self {
            root,
            channel: ChannelId::of_root(&root),
            genesis: false,
            listed: false,
            moderators: BTreeMap::new(),
            posts: BTreeMap::new(),
            removed: BTreeMap::new(),
            sealed: BTreeMap::new(),
        }
    }

    /// Certificate days of a moderator, when it is certified.
    pub(super) fn validity(&self, moderator: &ModeratorId) -> Option<(u32, u32)> {
        self.moderators.get(moderator).map(|m| (m.not_before_day, m.not_after_day))
    }

    /// Key of a certified moderator not revoked.
    pub(super) fn active_key(&self, moderator: &ModeratorId) -> Option<&MlDsa44Public> {
        self.moderators.get(moderator).filter(|m| m.revoked_after_seq.is_none()).map(|m| &m.public)
    }

    /// Checks a moderator's signature, revocation and sequence number;
    /// returns its validity days.
    fn moderator_action(&self, entry: &SignedEntry, moderator: ModeratorId, seq: u64) -> core::result::Result<(u32, u32), EntryError> {
        let m = self.moderators.get(&moderator).ok_or(EntryError::UnknownModerator)?;
        entry.verify_moderator(&self.channel, &m.public)?;
        if m.revoked_after_seq.is_some() {
            return Err(EntryError::Revoked);
        }
        if seq <= m.last_seq {
            return Err(EntryError::SeqReplay);
        }
        if seq != m.last_seq + 1 {
            return Err(EntryError::SeqGap);
        }
        Ok((m.not_before_day, m.not_after_day))
    }

    fn post_of(&self, target: u64) -> core::result::Result<PostRef, EntryError> {
        self.posts.get(&target).copied().ok_or(EntryError::UnknownTarget)
    }

    /// Changes nothing when it returns an error.
    pub(super) fn apply(&mut self, index: u64, entry: SignedEntry, events: &mut Vec<ChannelEvent>, withdrawn: &mut u64) -> core::result::Result<(), EntryError> {
        let kind = entry.body.kind();
        if !self.genesis && (index != 0 || kind != EntryKind::Genesis) {
            return Err(EntryError::MissingGenesis);
        }
        let mut validity = (0, 0);
        match &entry.body {
            EntryBody::Post(Post { moderator, seq, .. })
            | EntryBody::Retract(Retract { moderator, seq, .. })
            | EntryBody::Sealed(Sealed { moderator, seq, .. }) => {
                validity = self.moderator_action(&entry, *moderator, *seq)?;
            }
            _ => entry.verify_root(&self.root)?,
        }
        match entry.body {
            EntryBody::Genesis(g) => {
                if self.genesis {
                    return Err(EntryError::DuplicateGenesis);
                }
                self.genesis = true;
                self.listed = g.listed;
                events.push(ChannelEvent::Genesis { index, created_day: g.created_day, name: g.name, description: g.description, listed: g.listed });
            }
            EntryBody::ModeratorCert(cert) => {
                if cert.not_before_day > cert.not_after_day {
                    return Err(EntryError::BadValidity);
                }
                let id = cert.moderator();
                let public = MlDsa44Public::from_bytes(&cert.public).map_err(|_| EntryError::Malformed)?;
                let count = self.moderators.len();
                match self.moderators.get_mut(&id) {
                    Some(m) if m.revoked_after_seq.is_some() => return Err(EntryError::Revoked),
                    Some(m) if cert.serial <= m.serial => return Err(EntryError::StaleSerial),
                    Some(m) => {
                        m.serial = cert.serial;
                        m.not_before_day = cert.not_before_day;
                        m.not_after_day = cert.not_after_day;
                        m.display_name = cert.display_name.clone();
                    }
                    None if count >= MAX_MODERATORS => return Err(EntryError::TooManyModerators),
                    None => {
                        self.moderators.insert(
                            id,
                            Moderator {
                                public,
                                display_name: cert.display_name.clone(),
                                serial: cert.serial,
                                not_before_day: cert.not_before_day,
                                not_after_day: cert.not_after_day,
                                last_seq: 0,
                                revoked_after_seq: None,
                            },
                        );
                    }
                }
                events.push(ChannelEvent::ModeratorCertified {
                    index,
                    moderator: id,
                    display_name: cert.display_name,
                    serial: cert.serial,
                    not_before_day: cert.not_before_day,
                    not_after_day: cert.not_after_day,
                });
            }
            EntryBody::ModeratorRevoke(revoke) => {
                let m = self.moderators.get_mut(&revoke.moderator).ok_or(EntryError::UnknownModerator)?;
                if m.revoked_after_seq.is_some() {
                    return Err(EntryError::AlreadyRevoked);
                }
                m.revoked_after_seq = Some(revoke.last_valid_seq);
                events.push(ChannelEvent::ModeratorRevoked {
                    index,
                    moderator: revoke.moderator,
                    last_valid_seq: revoke.last_valid_seq,
                    reason: revoke.reason,
                });
                self.cut_off(revoke.moderator, revoke.last_valid_seq, events, withdrawn);
            }
            EntryBody::Post(post) => {
                if post.day < validity.0 || post.day > validity.1 {
                    return Err(EntryError::OutsideValidity);
                }
                let reply_to = post.reply_to.map(core::num::NonZeroU64::get);
                if reply_to.is_some_and(|r| r >= index) {
                    return Err(EntryError::UnknownTarget);
                }
                self.bump(post.moderator, post.seq);
                self.posts.insert(index, PostRef { moderator: post.moderator, seq: post.seq });
                events.push(ChannelEvent::Post { index, moderator: post.moderator, seq: post.seq, day: post.day, reply_to, text: post.text });
            }
            EntryBody::Retract(retract) => {
                let target = self.post_of(retract.target)?;
                if target.moderator != retract.moderator {
                    return Err(EntryError::NotOwnPost);
                }
                if self.removed.contains_key(&retract.target) {
                    return Err(EntryError::AlreadyRetracted);
                }
                self.bump(retract.moderator, retract.seq);
                self.removed.insert(retract.target, Remover::Moderator { moderator: retract.moderator, seq: retract.seq, index });
                events.push(ChannelEvent::Retracted { index, target: retract.target, by_root: false });
            }
            EntryBody::Sealed(sealed) => {
                if sealed.day < validity.0 || sealed.day > validity.1 {
                    return Err(EntryError::OutsideValidity);
                }
                self.bump(sealed.moderator, sealed.seq);
                self.sealed.insert(index, PostRef { moderator: sealed.moderator, seq: sealed.seq });
                events.push(ChannelEvent::Sealed { index, moderator: sealed.moderator, seq: sealed.seq, day: sealed.day, sealed: sealed.sealed.into_bytes() });
            }
            EntryBody::RootRetract(retract) => {
                self.post_of(retract.target)?;
                if matches!(self.removed.get(&retract.target), Some(Remover::Root)) {
                    return Err(EntryError::AlreadyRetracted);
                }
                self.removed.insert(retract.target, Remover::Root);
                events.push(ChannelEvent::Retracted { index, target: retract.target, by_root: true });
            }
        }
        Ok(())
    }

    fn bump(&mut self, moderator: ModeratorId, seq: u64) {
        if let Some(m) = self.moderators.get_mut(&moderator) {
            m.last_seq = seq;
        }
    }

    /// Withdraws every action of `moderator` above `last_valid_seq`,
    /// wherever it sits in the log.
    fn cut_off(&mut self, moderator: ModeratorId, last_valid_seq: u64, events: &mut Vec<ChannelEvent>, withdrawn: &mut u64) {
        let beyond = |m: ModeratorId, seq: u64| m == moderator && seq > last_valid_seq;
        let posts: Vec<u64> = self.posts.iter().filter(|(_, p)| beyond(p.moderator, p.seq)).map(|(i, _)| *i).collect();
        for index in posts {
            self.posts.remove(&index);
            self.removed.remove(&index);
            events.push(ChannelEvent::Withdrawn { index });
            *withdrawn += 1;
        }
        let sealed: Vec<u64> = self.sealed.iter().filter(|(_, p)| beyond(p.moderator, p.seq)).map(|(i, _)| *i).collect();
        for index in sealed {
            self.sealed.remove(&index);
            events.push(ChannelEvent::Withdrawn { index });
            *withdrawn += 1;
        }
        let retracts: Vec<(u64, u64)> = self
            .removed
            .iter()
            .filter_map(|(target, r)| match *r {
                Remover::Moderator { moderator: m, seq, index } if beyond(m, seq) => Some((*target, index)),
                _ => None,
            })
            .collect();
        for (target, index) in retracts {
            self.removed.remove(&target);
            events.push(ChannelEvent::Withdrawn { index });
            *withdrawn += 1;
            if self.posts.contains_key(&target) {
                events.push(ChannelEvent::Restored { index: target });
            }
        }
    }
}

/// Leaves of an entry not yet complete. A cosigned head may end inside
/// an entry; the rest comes with the next update, so the parts are kept
/// (and saved in the snapshot) rather than refused.
#[derive(Clone)]
pub(super) struct Pending {
    pub(super) start: u64,
    pub(super) kind: EntryKind,
    pub(super) parts: u8,
    pub(super) next: u8,
    pub(super) bytes: Vec<u8>,
}

/// Follows one channel for one reader.
pub struct ChannelVerifier {
    pub(super) trust: ChannelTrust,
    pub(super) range: CompactRange,
    pub(super) head: Option<ChannelCheckpoint>,
    pub(super) state: ChannelState,
    pub(super) pending: Option<Pending>,
    pub(super) diagnostics: ChannelDiagnostics,
}

impl ChannelVerifier {
    /// # Errors
    /// `Invalid` without witnesses, with more than [`MAX_WITNESSES`], or a
    /// threshold of 0 or above their number.
    pub fn new(trust: ChannelTrust) -> Result<Self> {
        if trust.threshold == 0 || trust.threshold > trust.witnesses.len() || trust.witnesses.len() > MAX_WITNESSES {
            return Err(CoreError::Invalid);
        }
        let state = ChannelState::new(trust.root);
        Ok(Self { trust, range: CompactRange::new(), head: None, state, pending: None, diagnostics: ChannelDiagnostics::default() })
    }

    /// Last sequence number a moderator used, when it is certified.
    #[must_use]
    pub fn moderator_last_seq(&self, moderator: &ModeratorId) -> Option<u64> {
        self.state.moderators.get(moderator).map(|m| m.last_seq)
    }

    /// Every moderator ever certified: id, name, revoked.
    #[must_use]
    pub fn moderators(&self) -> Vec<(ModeratorId, DisplayName, bool)> {
        self.state.moderators.iter().map(|(id, m)| (*id, m.display_name.clone(), m.revoked_after_seq.is_some())).collect()
    }

    #[must_use]
    pub fn trust(&self) -> &ChannelTrust {
        &self.trust
    }

    #[must_use]
    pub fn channel(&self) -> ChannelId {
        self.state.channel
    }

    /// Last verified, cosigned head.
    #[must_use]
    pub fn head(&self) -> Option<&ChannelCheckpoint> {
        self.head.as_ref()
    }

    /// Leaves verified so far: the next update starts at this index.
    #[must_use]
    pub fn tree_size(&self) -> u64 {
        self.range.size()
    }

    #[must_use]
    pub fn diagnostics(&self) -> ChannelDiagnostics {
        self.diagnostics
    }

    #[must_use]
    pub fn moderator_name(&self, moderator: &ModeratorId) -> Option<&DisplayName> {
        self.state.moderators.get(moderator).map(|m| &m.display_name)
    }

    /// The root-certified ML-DSA-44 public key of a moderator. Kêr uses it
    /// to verify membership certificates against the staff certificate in
    /// the already verified state log.
    #[must_use]
    pub fn moderator_public(&self, moderator: &ModeratorId) -> Option<[u8; crate::sig::MLDSA44_PK_LEN]> {
        self.state.moderators.get(moderator).map(|m| *m.public.bytes())
    }

    /// Applies one update; on a fault nothing changes but the counters.
    /// No bound on the age of the head: readers use [`Self::update_at`].
    pub fn update(&mut self, update: &ChannelUpdate<'_>) -> core::result::Result<Vec<ChannelEvent>, ChannelFault> {
        self.update_checked(update, None).map(|(events, _)| events)
    }

    /// Same as [`Self::update`], refusing a head whose witnesses cosigned
    /// it more than [`CHANNEL_FRESH_MS`] before `now_ms`. Returns the
    /// witness time of the head too: the time at which `threshold`
    /// witnesses had all seen it.
    pub fn update_at(&mut self, update: &ChannelUpdate<'_>, now_ms: u64) -> core::result::Result<(Vec<ChannelEvent>, u64), ChannelFault> {
        self.update_checked(update, Some(now_ms))
    }

    /// Whether the revocation of `moderator` is in the verified log. The
    /// root holder that handed one to the Poste at `issued_ms` reads the
    /// channel like a reader and raises the alarm when this is still false
    /// [`CHANNEL_FRESH_MS`] later.
    #[must_use]
    pub fn revoked(&self, moderator: &ModeratorId) -> bool {
        self.state.moderators.get(moderator).is_some_and(|m| m.revoked_after_seq.is_some())
    }

    fn update_checked(&mut self, update: &ChannelUpdate<'_>, now_ms: Option<u64>) -> core::result::Result<(Vec<ChannelEvent>, u64), ChannelFault> {
        let outcome = self.try_update(update, now_ms);
        if let Err(fault) = outcome {
            self.count_fault(fault);
        }
        outcome
    }

    /// Compares a head seen elsewhere (another reader, a witness) with the
    /// verified head, through an RFC 9162 consistency proof from the
    /// smaller tree to the larger. Cosignatures are not needed: one Poste
    /// signature on a diverging head proves the split.
    pub fn check_gossip(&mut self, checkpoint: &[u8], proof: &[[u8; 32]]) -> core::result::Result<(), ChannelFault> {
        let outcome = self.try_gossip(checkpoint, proof);
        if let Err(fault) = outcome {
            self.count_fault(fault);
        }
        outcome
    }

    fn count_fault(&mut self, fault: ChannelFault) {
        self.diagnostics.refused_updates += 1;
        if fault == ChannelFault::SplitView {
            self.diagnostics.split_views += 1;
        }
    }

    fn signed_checkpoint(&self, bytes: &[u8]) -> core::result::Result<ChannelCheckpoint, ChannelFault> {
        let cp = ChannelCheckpoint::verify(bytes, &self.trust.checkpoint_key).map_err(|e| match e {
            CoreError::UntrustedKey => ChannelFault::UntrustedKey,
            CoreError::BadSignature => ChannelFault::BadSignature,
            _ => ChannelFault::Malformed,
        })?;
        if cp.channel != self.state.channel {
            return Err(ChannelFault::WrongChannel);
        }
        Ok(cp)
    }

    /// The witness time of `cp`: the `threshold`-th most recent time among
    /// valid cosignatures of distinct witnesses, if there are enough.
    fn witnessed(&self, cp: &ChannelCheckpoint, cosignatures: &[Vec<u8>]) -> Option<u64> {
        let mut seen: Vec<([u8; 32], u64)> = Vec::new();
        for bytes in cosignatures.iter().take(MAX_WITNESSES * 2) {
            let Ok(cosig) = ChannelCosignature::decode(bytes) else { continue };
            if seen.iter().any(|(w, _)| *w == cosig.witness) {
                continue;
            }
            let Some(key) = self.trust.witnesses.iter().find(|k| kdf::ct_eq(&k.key_id(), &cosig.witness)) else {
                continue;
            };
            if cosig.verify(key, cp).is_ok() {
                seen.push((cosig.witness, cosig.time_ms));
            }
        }
        if seen.len() < self.trust.threshold {
            return None;
        }
        let mut times: Vec<u64> = seen.iter().map(|(_, t)| *t).collect();
        times.sort_unstable_by(|a, b| b.cmp(a));
        times.get(self.trust.threshold - 1).copied()
    }

    fn try_update(&mut self, update: &ChannelUpdate<'_>, now_ms: Option<u64>) -> core::result::Result<(Vec<ChannelEvent>, u64), ChannelFault> {
        if update.leaves.len() > MAX_UPDATE_LEAVES {
            return Err(ChannelFault::TooManyLeaves);
        }
        let cp = self.signed_checkpoint(update.checkpoint)?;
        let witnessed_ms = self.witnessed(&cp, update.cosignatures).ok_or(ChannelFault::NotWitnessed)?;
        if now_ms.is_some_and(|now| now.saturating_sub(witnessed_ms) > CHANNEL_FRESH_MS) {
            return Err(ChannelFault::Stale);
        }
        let old = self.range.size();
        if cp.tree_size < old {
            return Err(ChannelFault::Rollback);
        }
        if cp.tree_size == old && !kdf::ct_eq(&cp.root, &self.range.root()) {
            return Err(ChannelFault::SplitView);
        }
        let count = update.leaves.len() as u64;
        if count < cp.tree_size - old {
            return Err(ChannelFault::Withheld);
        }
        if count > cp.tree_size - old {
            return Err(ChannelFault::LeavesMismatch);
        }
        let mut range = self.range.clone();
        for leaf in update.leaves {
            range.append(leaf_hash(leaf)).map_err(|_| ChannelFault::LeavesMismatch)?;
        }
        let root = if range.size() == 0 { empty_root() } else { range.root() };
        if !kdf::ct_eq(&root, &cp.root) {
            return Err(ChannelFault::LeavesMismatch);
        }
        self.range = range;
        self.head = Some(cp);
        Ok((self.apply_leaves(old, update.leaves), witnessed_ms))
    }

    fn try_gossip(&mut self, checkpoint: &[u8], proof: &[[u8; 32]]) -> core::result::Result<(), ChannelFault> {
        let other = self.signed_checkpoint(checkpoint)?;
        let Some(head) = &self.head else { return Ok(()) };
        let (small, large) = if other.tree_size <= head.tree_size { (&other, head) } else { (head, &other) };
        verify_consistency(small.tree_size, &small.root, large.tree_size, &large.root, proof).map_err(|_| ChannelFault::SplitView)
    }

    fn apply_leaves(&mut self, first: u64, leaves: &[Vec<u8>]) -> Vec<ChannelEvent> {
        let mut events = Vec::new();
        let mut pending = self.pending.take();
        for (index, leaf) in (first..).zip(leaves) {
            let parsed = match Leaf::decode(leaf) {
                Ok(parsed) => parsed,
                Err(error) => {
                    if let Some(p) = pending.take() {
                        self.reject(&mut events, p.start, EntryError::PartsOutOfOrder);
                    }
                    self.reject(&mut events, index, error);
                    continue;
                }
            };
            if parsed.part == 0 {
                if let Some(p) = pending.take() {
                    self.reject(&mut events, p.start, EntryError::PartsOutOfOrder);
                }
                pending = Some(Pending { start: index, kind: parsed.kind, parts: parsed.parts, next: 1, bytes: parsed.payload.to_vec() });
            } else {
                match pending.take() {
                    Some(mut p) if p.kind == parsed.kind && p.parts == parsed.parts && p.next == parsed.part => {
                        p.bytes.extend_from_slice(parsed.payload);
                        p.next += 1;
                        pending = Some(p);
                    }
                    Some(p) => {
                        self.reject(&mut events, p.start, EntryError::PartsOutOfOrder);
                        self.reject(&mut events, index, EntryError::OrphanPart);
                    }
                    None => self.reject(&mut events, index, EntryError::OrphanPart),
                }
            }
            if let Some(p) = pending.take_if(|p| p.next == p.parts) {
                let outcome = SignedEntry::decode(&p.bytes).and_then(|entry| {
                    if entry.body.kind() != p.kind {
                        return Err(EntryError::Malformed);
                    }
                    self.state.apply(p.start, entry, &mut events, &mut self.diagnostics.withdrawn)
                });
                if let Err(error) = outcome {
                    self.reject(&mut events, p.start, error);
                }
            }
        }
        self.pending = pending;
        events
    }

    fn reject(&mut self, events: &mut Vec<ChannelEvent>, index: u64, error: EntryError) {
        self.diagnostics.rejected_entries += 1;
        events.push(ChannelEvent::Rejected { index, error });
    }
}

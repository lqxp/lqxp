//! What a reader keeps of a verified channel between sessions, so that it
//! goes on from its last verified head instead of reading the log again
//! from leaf 0.
//!
//! `"QXCV" ‖ u16 1 ‖ postcard(Snapshot)`. The snapshot holds the frontier
//! of the tree, the last head (re-checked against the pinned key and the
//! frontier on load), every moderator certified so far, the posts and
//! removals the rules still need, and the parts already read of an entry
//! that the last head cut. It is stored inside the encrypted client
//! state; a snapshot of another channel root is refused.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::checkpoint::ChannelCheckpoint;
use super::entry::{DisplayName, EntryKind, LEAF_MAX_PAYLOAD, MAX_PARTS};
use super::verify::{ChannelDiagnostics, ChannelState, ChannelTrust, ChannelVerifier, Moderator, Pending, PostRef, Remover, MAX_MODERATORS};
use super::ModeratorId;
use crate::merkle::{empty_root, CompactRange};
use crate::sig::MlDsa44Public;
use crate::{CoreError, Result};

pub const SNAPSHOT_MAGIC: &[u8; 4] = b"QXCV";
pub const SNAPSHOT_VERSION: u16 = 1;

#[derive(Serialize, Deserialize)]
struct StoredModerator {
    public: Vec<u8>,
    display_name: DisplayName,
    serial: u64,
    not_before_day: u32,
    not_after_day: u32,
    last_seq: u64,
    revoked_after_seq: Option<u64>,
}

#[derive(Serialize, Deserialize)]
enum StoredRemover {
    Root,
    Moderator { moderator: ModeratorId, seq: u64, index: u64 },
}

#[derive(Serialize, Deserialize)]
struct SnapshotBase {
    root: [u8; 32],
    size: u64,
    peaks: Vec<[u8; 32]>,
    /// `ChannelCheckpoint::encode` of the last verified head.
    head: Option<Vec<u8>>,
    genesis: bool,
    listed: bool,
    moderators: Vec<StoredModerator>,
    posts: Vec<(u64, ModeratorId, u64)>,
    removed: Vec<(u64, StoredRemover)>,
    sealed: Vec<(u64, ModeratorId, u64)>,
    diagnostics: ChannelDiagnostics,
}

#[derive(Serialize, Deserialize)]
struct StoredPending {
    start: u64,
    kind: EntryKind,
    parts: u8,
    next: u8,
    bytes: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    base: SnapshotBase,
    pending: Option<StoredPending>,
}

impl ChannelVerifier {
    /// Encodes what [`ChannelVerifier::restore`] needs.
    ///
    /// # Errors
    /// `Serialization` when postcard fails.
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        let state = &self.state;
        let body = SnapshotBase {
            root: state.root,
            size: self.range.size(),
            peaks: self.range.peaks().to_vec(),
            head: self.head.as_ref().map(ChannelCheckpoint::encode),
            genesis: state.genesis,
            listed: state.listed,
            moderators: state
                .moderators
                .values()
                .map(|m| StoredModerator {
                    public: m.public.bytes().to_vec(),
                    display_name: m.display_name.clone(),
                    serial: m.serial,
                    not_before_day: m.not_before_day,
                    not_after_day: m.not_after_day,
                    last_seq: m.last_seq,
                    revoked_after_seq: m.revoked_after_seq,
                })
                .collect(),
            posts: state.posts.iter().map(|(i, p)| (*i, p.moderator, p.seq)).collect(),
            removed: state
                .removed
                .iter()
                .map(|(target, r)| {
                    let r = match *r {
                        Remover::Root => StoredRemover::Root,
                        Remover::Moderator { moderator, seq, index } => StoredRemover::Moderator { moderator, seq, index },
                    };
                    (*target, r)
                })
                .collect(),
            sealed: state.sealed.iter().map(|(i, p)| (*i, p.moderator, p.seq)).collect(),
            diagnostics: self.diagnostics,
        };
        let pending = self.pending.as_ref().map(|p| StoredPending { start: p.start, kind: p.kind, parts: p.parts, next: p.next, bytes: p.bytes.clone() });
        let body = Snapshot { base: body, pending };
        let mut out = SNAPSHOT_MAGIC.to_vec();
        out.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
        postcard::to_extend(&body, out).map_err(|_| CoreError::Serialization)
    }

    /// Rebuilds a verifier from [`ChannelVerifier::snapshot`].
    ///
    /// # Errors
    /// `State` for an unknown version, `Invalid` for a snapshot of another
    /// channel root, a head that does not verify with the pinned key or
    /// does not match the frontier, or a malformed body.
    pub fn restore(trust: ChannelTrust, bytes: &[u8]) -> Result<Self> {
        let rest = bytes.strip_prefix(SNAPSHOT_MAGIC).ok_or(CoreError::Serialization)?;
        let (version, body) = rest.split_at_checked(2).ok_or(CoreError::Serialization)?;
        if u16::from_be_bytes([version[0], version[1]]) != SNAPSHOT_VERSION {
            return Err(CoreError::State("unsupported channel snapshot"));
        }
        let Snapshot { base: snap, pending } = postcard::from_bytes(body).map_err(|_| CoreError::Serialization)?;
        let mut verifier = Self::new(trust)?;
        if snap.root != verifier.trust.root {
            return Err(CoreError::Invalid);
        }
        let range = CompactRange::from_frontier(snap.size, snap.peaks)?;
        let head = match snap.head {
            None if snap.size == 0 => None,
            None => return Err(CoreError::Invalid),
            Some(bytes) => {
                let cp = ChannelCheckpoint::verify(&bytes, &verifier.trust.checkpoint_key)?;
                let root = if range.size() == 0 { empty_root() } else { range.root() };
                if cp.channel != verifier.state.channel || cp.tree_size != range.size() || cp.root != root {
                    return Err(CoreError::Invalid);
                }
                Some(cp)
            }
        };
        if snap.moderators.len() > MAX_MODERATORS {
            return Err(CoreError::Invalid);
        }
        let mut moderators = BTreeMap::new();
        for m in snap.moderators {
            let public = MlDsa44Public::from_bytes(&m.public)?;
            let id = ModeratorId(public.key_id());
            let moderator = Moderator {
                public,
                display_name: m.display_name,
                serial: m.serial,
                not_before_day: m.not_before_day,
                not_after_day: m.not_after_day,
                last_seq: m.last_seq,
                revoked_after_seq: m.revoked_after_seq,
            };
            if moderators.insert(id, moderator).is_some() {
                return Err(CoreError::Invalid);
            }
        }
        let size = range.size();
        let mut posts = BTreeMap::new();
        for (index, moderator, seq) in snap.posts {
            if index >= size || !moderators.contains_key(&moderator) {
                return Err(CoreError::Invalid);
            }
            posts.insert(index, PostRef { moderator, seq });
        }
        let mut removed = BTreeMap::new();
        for (target, r) in snap.removed {
            let r = match r {
                StoredRemover::Root => Remover::Root,
                StoredRemover::Moderator { moderator, seq, index } => Remover::Moderator { moderator, seq, index },
            };
            if !posts.contains_key(&target) {
                return Err(CoreError::Invalid);
            }
            removed.insert(target, r);
        }
        let mut sealed = BTreeMap::new();
        for (index, moderator, seq) in snap.sealed {
            if index >= size || posts.contains_key(&index) || !moderators.contains_key(&moderator) {
                return Err(CoreError::Invalid);
            }
            sealed.insert(index, PostRef { moderator, seq });
        }
        let pending = match pending {
            None => None,
            Some(p) => {
                let whole = p.parts <= MAX_PARTS && p.next >= 1 && p.next < p.parts;
                let read = p.bytes.len() <= usize::from(p.next) * LEAF_MAX_PAYLOAD;
                if !whole || !read || p.start.checked_add(u64::from(p.next)) != Some(size) {
                    return Err(CoreError::Invalid);
                }
                Some(Pending { start: p.start, kind: p.kind, parts: p.parts, next: p.next, bytes: p.bytes })
            }
        };
        verifier.state = ChannelState {
            root: verifier.state.root,
            channel: verifier.state.channel,
            genesis: snap.genesis,
            listed: snap.listed,
            moderators,
            posts,
            removed,
            sealed,
        };
        verifier.range = range;
        verifier.head = head;
        verifier.pending = pending;
        verifier.diagnostics = snap.diagnostics;
        Ok(verifier)
    }
}

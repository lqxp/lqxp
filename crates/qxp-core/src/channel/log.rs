//! Poste side of the channel log: an entry is appended only when the
//! stored log accepts it, under the same rules every reader applies, so a
//! forged, revoked, replayed or out-of-order entry never takes a leaf.
//! The Poste adds one rule readers cannot check: moderator actions need a
//! certificate valid on the Poste's day, and a post or a sealed entry is dated within a day
//! of it, so an expired key cannot post under an old date.

use super::entry::{split_into_leaves, EntryBody, EntryError, Leaf, Post, Retract, Sealed, SignedEntry, MAX_ENTRY_LEN};
use super::verify::ChannelState;
use super::{ChannelId, ModeratorId};
use crate::sig::SLHDSA_PK_LEN;

type EntryResult<T> = core::result::Result<T, EntryError>;

/// The stored channel log, as the Poste holds it in memory.
#[derive(Clone)]
pub struct ChannelLog {
    state: ChannelState,
    size: u64,
}

/// An entry [`ChannelLog::check`] accepted: its leaves, to store, and the
/// log state once they are stored.
pub struct Accepted {
    pub first_index: u64,
    pub leaves: Vec<Vec<u8>>,
    state: ChannelState,
}

impl ChannelLog {
    #[must_use]
    pub fn new(root: [u8; SLHDSA_PK_LEN]) -> Self {
        Self { state: ChannelState::new(root), size: 0 }
    }

    /// Rebuilds the log from the leaves the Poste stored, in index order.
    ///
    /// # Errors
    /// The first error of an entry: stored leaves were checked when they
    /// were appended, so an error means the database was changed.
    pub fn replay<'a>(root: [u8; SLHDSA_PK_LEN], leaves: impl IntoIterator<Item = &'a [u8]>) -> EntryResult<Self> {
        let mut log = Self::new(root);
        let mut entry = Vec::new();
        let (mut first, mut next) = (0, 0u8);
        for (index, bytes) in (0u64..).zip(leaves) {
            let leaf = Leaf::decode(bytes)?;
            if leaf.part != next {
                return Err(if next == 0 { EntryError::OrphanPart } else { EntryError::PartsOutOfOrder });
            }
            if leaf.part == 0 {
                first = index;
            }
            next = leaf.part + 1;
            entry.extend_from_slice(leaf.payload);
            if leaf.part + 1 == leaf.parts {
                let signed = SignedEntry::decode(&entry)?;
                if signed.body.kind() != leaf.kind {
                    return Err(EntryError::Malformed);
                }
                log.state.apply(first, signed, &mut Vec::new(), &mut 0)?;
                entry.clear();
                next = 0;
            }
            log.size = index + 1;
        }
        if next == 0 { Ok(log) } else { Err(EntryError::Truncated) }
    }

    #[must_use]
    pub fn channel(&self) -> ChannelId {
        self.state.channel
    }

    /// What the root-signed genesis says: the Poste lists the log.
    #[must_use]
    pub fn listed(&self) -> bool {
        self.state.listed
    }

    /// Leaves stored: the next entry starts at this index.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The certified, unrevoked moderator whose valid signature `entry`
    /// carries. One ML-DSA-44 verification and no state change: the Poste
    /// charges such an entry to that moderator's own budget, so entries
    /// anyone can send never use it up.
    #[must_use]
    pub fn signed_by_moderator(&self, entry: &SignedEntry) -> Option<ModeratorId> {
        let moderator = entry.body.moderator()?;
        let key = self.state.active_key(&moderator)?;
        entry.verify_moderator(&self.state.channel, key).ok().map(|()| moderator)
    }

    /// Whether `entry` is a root entry carrying a valid signature of the
    /// channel root. One SLH-DSA verification and no state change: the
    /// Poste charges root entries to a budget of their own, so entries
    /// anyone can send never delay a revocation.
    #[must_use]
    pub fn signed_by_root(&self, entry: &SignedEntry) -> bool {
        entry.body.moderator().is_none() && entry.verify_root(&self.state.root).is_ok()
    }

    /// Decides whether `entry` may be appended on day `today`. Nothing
    /// changes until [`ChannelLog::commit`].
    ///
    /// # Errors
    /// Why the entry is refused.
    pub fn check(&self, entry: &[u8], today: u32) -> EntryResult<Accepted> {
        if entry.len() > MAX_ENTRY_LEN {
            return Err(EntryError::Malformed);
        }
        let signed = SignedEntry::decode(entry)?;
        let moderator = match &signed.body {
            EntryBody::Post(Post { moderator, day, .. }) | EntryBody::Sealed(Sealed { moderator, day, .. }) => {
                if day.abs_diff(today) > 1 {
                    return Err(EntryError::WrongDay);
                }
                Some(moderator)
            }
            EntryBody::Retract(Retract { moderator, .. }) => Some(moderator),
            _ => None,
        };
        if let Some(moderator) = moderator {
            let (not_before, not_after) = self.state.validity(moderator).ok_or(EntryError::UnknownModerator)?;
            if today < not_before || today > not_after {
                return Err(EntryError::OutsideValidity);
            }
        }
        let leaves = split_into_leaves(entry)?;
        let mut state = self.state.clone();
        state.apply(self.size, signed, &mut Vec::new(), &mut 0)?;
        Ok(Accepted { first_index: self.size, leaves, state })
    }

    /// Takes in an entry accepted by [`ChannelLog::check`] on this log, once
    /// its leaves are stored.
    ///
    /// # Errors
    /// `Malformed` when the log grew since the check (nothing changes).
    pub fn commit(&mut self, accepted: Accepted) -> EntryResult<()> {
        if accepted.first_index != self.size {
            return Err(EntryError::Malformed);
        }
        self.size += accepted.leaves.len() as u64;
        self.state = accepted.state;
        Ok(())
    }
}

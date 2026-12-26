//! Persisted form of a [`GroupDevice`], next to the MLS storage that holds
//! the group state and the leaf signer (`Provider::to_bytes`). Both are
//! encrypted at rest by the caller.
//!
//! ```text
//! "QXGR" ‖ version u8 = 3 ‖ postcard(Record) ‖ postcard(GroupInfo)
//!        ‖ postcard(table) ‖ postcard(pending table)
//!        ‖ postcard(StoredEnded*) ‖ postcard(grown)
//! ```
//!
//! The restored table is verified against the digest in the MLS group
//! context. Versions 1 and 2 were never released and are refused.
//!
//! A new layout is a new version with the old decoder kept and its bytes
//! pinned by a fixture (`tests/formats.rs`), from the first release on.

use serde::{Deserialize, Serialize};

use super::bans::BanList;
use super::invite::InviteDesk;
use super::roles::RoleTable;
use super::policy::Policy;
use super::{CommitOutcome, EndedEpoch, Gap, GroupDevice, GroupDrops, GroupError, GroupInfo, GroupResult, MuteMark, OwnMute, Rights};
use crate::ker::perms::KerRoleEntry;
use crate::client::state::EpochRecord;
use crate::household::group::{DeviceGroup, DeviceLeaf, Removal, Roster};
use crate::mls::Provider;
use crate::model::{AdminAction, AdminLogEntry, MemberRef};
use crate::CoreError;

pub const RECORD_MAGIC: &[u8; 4] = b"QXGR";
pub const RECORD_VERSION: u8 = 3;

#[derive(Serialize, Deserialize)]
struct StoredRemoval {
    epoch: u64,
    leaf: u32,
    seq: Option<u64>,
}

/// `rights`: the policy and the role table of the epoch.
#[derive(Serialize, Deserialize)]
struct StoredEnded {
    epoch: u64,
    seq: u64,
    at_ms: u64,
    rights: Option<(Vec<u8>, Vec<KerRoleEntry>)>,
}

impl StoredEnded {
    fn of(e: &EndedEpoch) -> Self {
        let rights = e.rights.as_ref().map(|r| (r.policy.encode(), r.table.entries().copied().collect()));
        Self { epoch: e.epoch, seq: e.seq, at_ms: e.at_ms, rights }
    }

    fn open(self) -> Result<EndedEpoch, CoreError> {
        let rights = match self.rights {
            Some((policy, table)) => Some(Rights {
                policy: Policy::decode(&policy).map_err(|_| CoreError::Serialization)?,
                table: RoleTable::from_entries(&table).map_err(|_| CoreError::Serialization)?,
            }),
            None => None,
        };
        Ok(EndedEpoch { epoch: self.epoch, seq: self.seq, at_ms: self.at_ms, rights })
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    group_id: Vec<u8>,
    signature_public: Vec<u8>,
    identity: Vec<u8>,
    epochs: Vec<EpochRecord>,
    large_above: u32,
    sent: u64,
    pending_pointer: Option<[u8; 32]>,
    removed: bool,
    invites: InviteDesk,
    leave_epoch: Option<u64>,
    bans: Vec<MemberRef>,
    mutes: Vec<(MemberRef, MuteMark)>,
    own_mutes: Vec<OwnMute>,
    gaps: Vec<Gap>,
    log: Vec<AdminLogEntry>,
    /// What our pending commit changes: committer, ban list, log lines.
    pending: Option<(MemberRef, Vec<MemberRef>, Vec<AdminAction>)>,
    last_post: Vec<(MemberRef, u64)>,
    removed_keys: Vec<(Vec<u8>, u32)>,
    removals: Vec<StoredRemoval>,
}

impl GroupDevice {
    /// The record of this device (the MLS storage is saved apart).
    pub fn export(&self) -> GroupResult<Vec<u8>> {
        // Members gone from the group need no entry.
        let last_post = self.last_post.iter().filter(|(m, _)| !self.leaves_of(**m).is_empty()).map(|(m, t)| (*m, *t)).collect();
        let record = Record {
            group_id: self.id(),
            signature_public: self.leaf.signature_public().to_vec(),
            identity: self.leaf.identity().to_vec(),
            epochs: self.epochs.clone(),
            large_above: u32::try_from(self.large_above).unwrap_or(u32::MAX),
            sent: self.sent,
            pending_pointer: self.pending_pointer,
            removed: self.removed,
            invites: self.invites.clone(),
            leave_epoch: self.leave_epoch,
            bans: self.bans.members().copied().collect(),
            mutes: self.mutes.iter().map(|(m, mark)| (*m, *mark)).collect(),
            own_mutes: self.own_mutes.clone(),
            gaps: self.gaps.clone(),
            log: self.log.clone(),
            pending: self.pending_outcome.as_ref().map(|o| (o.committer, o.bans.members().copied().collect(), o.log.clone())),
            last_post,
            removed_keys: self.group.removed_keys().to_vec(),
            removals: self.group.removals().iter().map(|r| StoredRemoval { epoch: r.epoch, leaf: r.leaf, seq: r.seq }).collect(),
        };
        let mut out = RECORD_MAGIC.to_vec();
        out.push(RECORD_VERSION);
        out.extend(postcard::to_allocvec(&record).map_err(|_| CoreError::Serialization)?);
        out.extend(postcard::to_allocvec(&self.info).map_err(|_| CoreError::Serialization)?);
        let table: Vec<KerRoleEntry> = self.table.entries().copied().collect();
        out.extend(postcard::to_allocvec(&table).map_err(|_| CoreError::Serialization)?);
        let pending_table: Option<Vec<KerRoleEntry>> = self.pending_outcome.as_ref().map(|outcome| outcome.table.entries().copied().collect());
        out.extend(postcard::to_allocvec(&pending_table).map_err(|_| CoreError::Serialization)?);
        let ended: Vec<StoredEnded> = self.ended.iter().map(StoredEnded::of).collect();
        out.extend(postcard::to_allocvec(&(ended, self.grown)).map_err(|_| CoreError::Serialization)?);
        Ok(out)
    }

    /// A device from its record and the MLS storage saved with it.
    ///
    /// # Errors
    /// `Core(Unsupported)` for an unknown version, `Core(Serialization)`
    /// for bytes that are not a record, `Core(StateCorrupted)` when the
    /// storage lacks the group or the signer.
    pub fn restore(provider: &Provider, bytes: &[u8]) -> GroupResult<Self> {
        let rest = bytes.strip_prefix(RECORD_MAGIC.as_slice()).ok_or(CoreError::Serialization)?;
        let (&version, body) = rest.split_first().ok_or(CoreError::Serialization)?;
        if version != RECORD_VERSION {
            return Err(GroupError::Core(CoreError::Unsupported));
        }
        let (record, rest) = postcard::take_from_bytes::<Record>(body).map_err(|_| CoreError::Serialization)?;
        type Tail = (GroupInfo, Vec<KerRoleEntry>, Option<Vec<KerRoleEntry>>, Vec<StoredEnded>, u64);
        let (info, table, pending_table, ended, grown): Tail = postcard::from_bytes(rest).map_err(|_| CoreError::Serialization)?;
        let removals = record.removals.iter().map(|r| Removal { epoch: r.epoch, leaf: r.leaf, seq: r.seq }).collect();
        let group = DeviceGroup::load(provider, &record.group_id, Roster::Group, record.removed_keys.clone(), removals).map_err(|e| match e {
            CoreError::NotFound => CoreError::StateCorrupted,
            other => other,
        })?;
        let leaf = DeviceLeaf::restore(provider, &record.signature_public, record.identity.clone())?;
        let table = RoleTable::from_entries(&table).map_err(|_| CoreError::Serialization)?;
        let pending_table = pending_table.as_deref().map(RoleTable::from_entries).transpose().map_err(|_| CoreError::Serialization)?;
        if let Ok(bytes) = group.policy() {
            let policy = Policy::decode(&bytes).map_err(|_| CoreError::StateCorrupted)?;
            if let Some(pin) = policy.ker {
                if !table.matches(&pin.table_digest, pin.table_count) {
                    return Err(CoreError::StateCorrupted.into());
                }
            } else if !table.is_empty() {
                return Err(CoreError::StateCorrupted.into());
            }
        } else if !table.is_empty() {
            return Err(CoreError::StateCorrupted.into());
        }
        let mut device = Self {
            group,
            leaf,
            epochs: record.epochs.clone(),
            large_above: usize::try_from(record.large_above).unwrap_or(usize::MAX),
            ended: ended.into_iter().map(StoredEnded::open).collect::<Result<_, _>>()?,
            grown,
            sent: record.sent,
            pending_pointer: record.pending_pointer,
            removed: record.removed,
            leave_epoch: record.leave_epoch,
            invites: record.invites.clone(),
            bans: BanList::from_members(&record.bans).map_err(|_| CoreError::Serialization)?,
            table,
            pending_outcome: match &record.pending {
                Some((committer, bans, log)) => Some(CommitOutcome {
                    committer: *committer,
                    bans: BanList::from_members(bans).map_err(|_| CoreError::Serialization)?,
                    table: pending_table.clone().unwrap_or_default(),
                    log: log.clone(),
                }),
                None => None,
            },
            mutes: record.mutes.iter().copied().collect(),
            own_mutes: record.own_mutes.clone(),
            last_post: record.last_post.iter().copied().collect(),
            unchecked: false,
            gaps: record.gaps.clone(),
            log: record.log.clone(),
            drops: GroupDrops::default(),
            ker: None,
            ker_shown_ms: 0,
            info,
            icon_retry_at: 0,
        };
        device.rebuild(provider)?;
        Ok(device)
    }
}

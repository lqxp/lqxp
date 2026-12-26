//! Group conversations: one MLS group of devices, one leaf per device,
//! members named by their per-group contact key ([`MemberRef`]).
//!
//! - Messages: one MLS `PrivateMessage` per envelope under a slot label
//!   of the epoch ([`crate::label`]), as in 1:1: the caller watches the
//!   entries of [`GroupDevice::watched_keys`] and hands over the items
//!   whose MAC they match. Each envelope carries the sender's counter in
//!   the epoch; a skipped counter is counted.
//! - Commits travel as chunked bundles ([`crate::bundle`]) referenced by
//!   one pointer deposit (handshake schema 2); each member reads the
//!   replica its leaf is assigned. Adds go by reference: the Add proposals
//!   travel in their own bundle and pointer, ordered just before the
//!   commit, so the commit carries one reference per joiner instead of its
//!   KeyPackage. A commit takes effect in feed order: a
//!   peer commit ordered before ours wins and ours is dropped
//!   ([`GroupDrops::own_commits_lost`]); ours is merged when its pointer is
//!   confirmed ([`GroupDevice::confirm_own_commit`]).
//! - Welcomes go to joiners as bundles too, one replica per joiner group,
//!   without the ratchet tree: the tree of the epoch the joiners enter goes
//!   in a bundle of its own, fetched after the small Welcome is checked.
//! - A device leaves with a Remove proposal of its own leaf, deposited like
//!   a message; any member commits it ([`GroupDevice::commit_leaves`]).
//! - Self updates refill the tree where removals would otherwise encrypt to
//!   every device ([`tree`], [`GroupDevice::update_due`]).
//! - Every member checks every Add proposal and commit against the group
//!   policy of its epoch ([`policy`]) and skips, and counts, what breaks
//!   it.
//! - The server sees labels, envelopes and chunks: never the group id, a
//!   member or a leaf.

pub mod bans;
pub mod roles;
pub mod invite;
pub mod policy;
mod record;
pub mod snapshot;
pub mod tree;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::BTreeMap;

use openmls::prelude::KeyPackage;

use crate::bundle::{self, Audience, BundleError, BundleKind, Carried, Manifest, ReplicaCount, ReplicaIndex, SealedBundle};
use crate::content::{self, Body, Rejected, HANDSHAKE_SCHEMA_BUNDLE};
use crate::envelope::{open_envelope, seal_envelope};
use crate::household::group::{
    group_context_extensions, is_commit, validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, HouseholdError, PolicyFault, Refusal, Roster,
};
pub use crate::household::group::MAX_GROUP_DEVICES;
use crate::kdf;
use crate::mls::Provider;
use crate::client::state::EpochRecord;
use crate::label::{EpochKeys, SlotParams};
use crate::model::{AdminAction, AdminLogEntry, AppContent, ContactKeyId, ContentType, GroupKind, GroupRole, Label, MemberRef, MessageId, Receipt, SentId};
use crate::message_id::{message_id, MessageAuthor};
use crate::model::GroupEvent as RoomEvent;
use crate::seams::{ContextChange, OutgoingDeposit, PolicyViolation, StagedCommitView};
use bans::{BanChange, BanList};
use crate::ker::cert::MemberCert;
use crate::ker::perms::{room_perms, KerRoleTable as RoleTable};
use crate::ker::{KerLog, KerState};
use policy::{CommitChange, Flags, JoinRule, KerPin, Policy, PolicyRule};
pub use snapshot::GroupInfo;
use snapshot::GroupSnapshot;
pub use tree::{TreeShape, HYGIENE_SUBTREE_LEAVES};
use invite::{InviteDesk, InviteFault, InviteOptions, NewInvite, OpenedRequest};
use crate::model::{InviteId, Permissions};
use crate::sig::SLHDSA_PK_LEN;
use crate::CoreError;

pub use record::{RECORD_MAGIC, RECORD_VERSION};

/// A replaced epoch stays watched this long: a peer keeps writing in it
/// until it reads the commit.
pub const OLD_EPOCH_TTL_MS: u64 = crate::client::messaging::OLD_EPOCH_TTL_MS;
/// Epochs watched at most: the current one and the latest replaced ones.
pub const MAX_LIVE_EPOCHS: usize = 4;
/// Commit and Welcome chunks live as long as the feed keeps the pointer.
pub const HANDSHAKE_TTL_HOURS: u16 = crate::client::messaging::OBJECT_TTL_HOURS;
/// Lines of the admin log one device keeps (the oldest go first).
pub const MAX_ADMIN_LOG: usize = 256;
/// Skipped counters watched for their late item at once.
pub const MAX_GAPS: usize = 256;
/// How far ahead of the reader's clock a message may be dated. Honest
/// clocks stay well within it; a later date would let a muted or slowed
/// member post now under a time the rules no longer cover.
pub const MAX_CLOCK_LEAD_MS: u64 = 10 * 60_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupError {
    #[error("core: {0}")]
    Core(CoreError),
    #[error("refused: {0:?}")]
    Refused(Refusal),
    #[error("the group would hold {wanted} devices; the limit is {limit}")]
    TooManyDevices { limit: usize, wanted: usize },
    #[error("label not watched")]
    UnknownLabel,
    #[error("envelope did not open with the label's key")]
    WrongKey,
    #[error("message or commit of another leaf than its label or pointer")]
    WrongSender,
    #[error("content refused: {0:?}")]
    Content(Rejected),
    #[error("bundle: {0}")]
    Bundle(BundleError),
    #[error("this device was removed from the group")]
    Removed,
    #[error("no such member")]
    UnknownMember,
    #[error("a commit of ours is waiting for the feed")]
    CommitPending,
    /// Proposals of a peer wait for their commit; MLS sends nothing
    /// meanwhile.
    #[error("proposals wait for their commit")]
    ProposalsPending,
    #[error("nothing to commit")]
    NothingToCommit,
    #[error("invite: {0}")]
    Invite(InviteFault),
}

impl From<InviteFault> for GroupError {
    fn from(f: InviteFault) -> Self {
        Self::Invite(f)
    }
}

impl From<CoreError> for GroupError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<HouseholdError> for GroupError {
    fn from(e: HouseholdError) -> Self {
        match e {
            HouseholdError::Core(e) => Self::Core(e),
            HouseholdError::Refused(r) => Self::Refused(r),
        }
    }
}

impl From<BundleError> for GroupError {
    fn from(e: BundleError) -> Self {
        Self::Bundle(e)
    }
}

pub type GroupResult<T> = std::result::Result<T, GroupError>;

/// Items refused by this device, by cause (memory only). Roster and
/// policy refusals are counted by cause in [`GroupDevice::refused`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupDrops {
    pub unknown_label: u64,
    pub wrong_key: u64,
    pub wrong_sender: u64,
    /// MLS refused an authentic envelope or a commit (forged, replayed,
    /// from a past epoch or a non-member).
    pub mls_refused: u64,
    pub malformed: u64,
    /// Content of a newer client, shown as "update to read".
    pub unsupported: u64,
    pub bundle_refused: u64,
    /// Counters a sender skipped (withheld, or not sent yet).
    pub labels_skipped: u64,
    /// Replaced epochs no longer watched before their time was up (more
    /// than [`MAX_LIVE_EPOCHS`]).
    pub old_labels_evicted: u64,
    /// Our commit lost to a peer commit ordered first.
    pub own_commits_lost: u64,
    /// Proposals and commits refused by a rule of the group policy (each
    /// rule is counted in [`GroupDevice::refused`]).
    pub policy_rejected: u64,
    /// Commits referencing a proposal this device does not hold.
    pub missing_proposals: u64,
    /// Queued proposals dropped because their batch or their commit was
    /// refused.
    pub proposals_dropped: u64,
    /// Messages not shown: their author was muted, wrote while the chat was
    /// locked or before the slow mode delay.
    pub hidden: u64,
    /// Skipped counters not watched: [`MAX_GAPS`] already were.
    pub gaps_dropped: u64,
}

/// A counter of a peer skipped by a later one: its item may still come
/// (the feed orders deposits, not counters); still missing after the
/// client's delay, it was withheld from us.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Gap {
    epoch: u64,
    leaf: u32,
    n: u64,
    since_ms: u64,
    alarmed: bool,
}

/// Where a deposit is sealed: the slot of its label and the slot
/// parameters of the signed configuration.
#[derive(Clone, Copy)]
pub struct LabelAt<'a> {
    pub params: &'a SlotParams,
    pub slot: u64,
    /// What our device wants from the members (`proto::ACCEPTS_*`), said in
    /// each message.
    pub accepts: u32,
}

/// A commit created by this device: send `welcome` to the joiners after
/// the commit is ordered. `proposals` are the Add proposals the commit
/// references, which the other members need first.
pub struct HandshakeOut {
    pub proposals: Vec<Vec<u8>>,
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    pub joiners: usize,
}

/// A commit sealed for the other devices: deposit the proposals pointer
/// (if any), then the commit pointer, after uploading both bundles.
pub struct SealedHandshake {
    pub proposals: Option<(SealedBundle, OutgoingDeposit)>,
    pub commit: SealedBundle,
    pub pointer: OutgoingDeposit,
}

/// Proposals in one bundle: `count u16 ‖ (len u32 ‖ MLS message)*`.
fn encode_proposals(proposals: &[Vec<u8>]) -> GroupResult<Vec<u8>> {
    let count = u16::try_from(proposals.len()).map_err(|_| CoreError::TooLarge)?;
    let mut out = count.to_be_bytes().to_vec();
    for p in proposals {
        out.extend_from_slice(&u32::try_from(p.len()).map_err(|_| CoreError::TooLarge)?.to_be_bytes());
        out.extend_from_slice(p);
    }
    Ok(out)
}

fn decode_proposals(bytes: &[u8]) -> GroupResult<Vec<&[u8]>> {
    let (count, mut rest) = bytes.split_at_checked(2).ok_or(CoreError::Serialization)?;
    let count = usize::from(u16::from_be_bytes([count[0], count[1]]));
    if count == 0 || count > MAX_GROUP_DEVICES {
        return Err(CoreError::Serialization.into());
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let (len, tail) = rest.split_at_checked(4).ok_or(CoreError::Serialization)?;
        let len = usize::try_from(u32::from_be_bytes([len[0], len[1], len[2], len[3]])).map_err(|_| CoreError::Serialization)?;
        let (msg, tail) = tail.split_at_checked(len).ok_or(CoreError::Serialization)?;
        out.push(msg);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(CoreError::Serialization.into());
    }
    Ok(out)
}

/// What the policy needs to judge one commit: the policy of the epoch, the
/// devices of each member and the ban list, taken before MLS processes the
/// commit.
struct PolicyGate {
    policy: Policy,
    leaves: BTreeMap<MemberRef, usize>,
    bans: BanList,
    /// The Kêr state log of a Kêr room.
    ker: Option<std::sync::Arc<KerLog>>,
    /// Kêr room id + role table.
    room: [u8; 32],
    table: RoleTable,
}

/// What a valid commit changes besides MLS: the ban list it installs and
/// the lines it adds to the admin log.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CommitOutcome {
    committer: MemberRef,
    bans: BanList,
    table: RoleTable,
    log: Vec<AdminAction>,
}

impl PolicyGate {
    fn check_policy(&self, change: &CommitChange<'_>) -> Result<(), PolicyRule> {
        if self.policy.kind == GroupKind::KerRoom {
            self.policy.check_ker(&self.leaves, change, self.ker.as_deref(), &self.room, &self.table)
        } else {
            self.policy.check_with(&self.leaves, change, self.ker.as_deref())
        }
    }

    /// The members and their device counts after `view`.
    fn after(&self, added: &[MemberRef], removed: &[MemberRef], left: &[MemberRef]) -> BTreeMap<MemberRef, usize> {
        let mut after = self.leaves.clone();
        for member in added {
            *after.entry(*member).or_insert(0) += 1;
        }
        for member in removed.iter().chain(left) {
            let count = after.entry(*member).or_insert(0);
            *count = count.saturating_sub(1);
        }
        after.retain(|_, count| *count > 0);
        after
    }

    fn ker_state(&self, policy: &Policy) -> Result<(KerPin, KerState), PolicyRule> {
        let pin = policy.ker.ok_or(PolicyRule::Malformed)?;
        let log = self.ker.as_ref().ok_or(PolicyRule::PinUnread)?;
        if pin.log_size > log.size() {
            return Err(PolicyRule::PinUnread);
        }
        if log.root_at(pin.log_size) != Some(pin.log_root) {
            return Err(PolicyRule::PinMismatch);
        }
        let state = policy::state_at_pin(log, pin.log_size)?;
        Ok((pin, state))
    }

    /// A leave proposal, judged as the commit that would carry it: the
    /// roles of a member whose last device leaves go with it.
    fn check_leave(&self, view: &StagedCommitView) -> Result<(), PolicyViolation> {
        let left: Vec<MemberRef> = view.left.iter().map(|c| MemberRef(*c)).collect();
        let gone: Vec<MemberRef> = left.iter().copied().filter(|m| self.leaves.get(m).copied().unwrap_or(0) <= 1).collect();
        let without = self.policy.without(&gone);
        let new_policy = (without != self.policy).then_some(&without);
        let change = CommitChange { committer: MemberRef(view.committer), added: &[], removed: &[], left: &left, new_policy };
        self.check_policy(&change).map_err(PolicyViolation::Rule)
    }

    /// The policy first, then the authenticated ban changes and Kêr
    /// certificates. Every member derives the same ban list and role table;
    /// a disagreement refuses the commit before MLS merges it.
    fn check(&self, view: &StagedCommitView) -> Result<CommitOutcome, PolicyViolation> {
        let new_policy = match &view.context_change {
            Some(change) => Some(Policy::decode(&change.policy).map_err(PolicyViolation::Rule)?),
            None => None,
        };
        let committer = MemberRef(view.committer);
        let added: Vec<MemberRef> = view.added.iter().map(|c| MemberRef(*c)).collect();
        let removed: Vec<MemberRef> = view.removed.iter().map(|c| MemberRef(*c)).collect();
        let left: Vec<MemberRef> = view.left.iter().map(|c| MemberRef(*c)).collect();
        let change = CommitChange { committer, added: &added, removed: &removed, left: &left, new_policy: new_policy.as_ref() };
        self.check_policy(&change).map_err(PolicyViolation::Rule)?;
        let is_ker = self.policy.kind == GroupKind::KerRoom;
        let next = new_policy.as_ref().unwrap_or(&self.policy);
        let mut table = self.table.clone();
        let changes;
        let bans;
        if is_ker {
            let certs;
            (changes, certs) = roles::decode_commit_data(&view.aad).map_err(PolicyViolation::Rule)?;
            bans = self.bans.apply(&changes).map_err(PolicyViolation::Rule)?;
            let (pin, state) = self.ker_state(next).map_err(PolicyViolation::Rule)?;
            let after = self.after(&added, &removed, &left);
            let staff_room = next.flags.contains(Flags::STAFF);
            if view.proposal {
                // An Add proposal carries no commit data. Judge what is
                // already known; the certificate is checked at its commit.
                if !changes.is_empty() || !certs.is_empty() {
                    return Err(PolicyViolation::Rule(PolicyRule::Malformed));
                }
                for member in &added {
                    let staff = state.is_staff_member(*member);
                    if state.bans.contains(member) {
                        return Err(PolicyViolation::Rule(PolicyRule::Banned));
                    }
                    if staff_room && !staff {
                        return Err(PolicyViolation::Rule(PolicyRule::InviteNotAllowed));
                    }
                    let known = self.leaves.contains_key(member) || staff || table.get(*member).is_some_and(|e| e.roles != 0);
                    if known && !room_perms(&state, &self.room, &table, *member).contains(Permissions::VIEW) {
                        return Err(PolicyViolation::Rule(PolicyRule::InviteNotAllowed));
                    }
                }
            } else {
                table.apply_certs(&state, &certs, |member| after.contains_key(&member)).map_err(PolicyViolation::Rule)?;
                for member in &added {
                    let staff = state.is_staff_member(*member);
                    if staff_room && !staff {
                        return Err(PolicyViolation::Rule(PolicyRule::InviteNotAllowed));
                    }
                    let certified = certs.iter().any(|cert| cert.member == *member);
                    if !self.leaves.contains_key(member) && !staff && !certified {
                        return Err(PolicyViolation::Rule(PolicyRule::InviteNotAllowed));
                    }
                    if state.bans.contains(member) || !room_perms(&state, &self.room, &table, *member).contains(Permissions::VIEW) {
                        return Err(PolicyViolation::Rule(if state.bans.contains(member) { PolicyRule::Banned } else { PolicyRule::InviteNotAllowed }));
                    }
                }
                // A pin move drops certificates voided by the new state. A
                // removal drops the entry in the same commit: no role without
                // MLS keys, no MLS keys without an active role.
                table.retain_valid(&state, |member| after.contains_key(&member));
            }
            if !table.matches(&pin.table_digest, pin.table_count) {
                return Err(PolicyViolation::Rule(PolicyRule::TableMismatch));
            }
        } else {
            changes = bans::decode_changes(&view.aad).map_err(PolicyViolation::Rule)?;
            bans = self.bans.apply(&changes).map_err(PolicyViolation::Rule)?;
        }
        if !bans.matches(next) {
            return Err(PolicyViolation::Rule(PolicyRule::BansMismatch));
        }
        if added.iter().any(|m| bans.contains(m)) {
            return Err(PolicyViolation::Rule(PolicyRule::Banned));
        }
        for c in &changes {
            if let BanChange::Ban(m) = c {
                let gone = removed.iter().filter(|r| *r == m).count();
                if gone != self.leaves.get(m).copied().unwrap_or(0) {
                    return Err(PolicyViolation::Rule(PolicyRule::Banned));
                }
            }
        }
        let mut log: Vec<AdminAction> = Vec::new();
        let mut joined: Vec<MemberRef> = added.iter().copied().filter(|m| !self.leaves.contains_key(m)).collect();
        joined.dedup();
        log.extend(joined.into_iter().map(|member| AdminAction::Added { member }));
        let mut out: Vec<MemberRef> = removed.iter().copied().filter(|m| *m != committer).collect();
        out.dedup();
        for member in out {
            if !changes.contains(&BanChange::Ban(member)) {
                log.push(AdminAction::Removed { member });
            }
        }
        for c in &changes {
            log.push(match *c {
                BanChange::Ban(member) => AdminAction::Banned { member },
                BanChange::Unban(member) => AdminAction::Unbanned { member },
            });
        }
        if let Some(next) = &new_policy {
            let gone: Vec<MemberRef> = removed.iter().chain(&left).copied().collect();
            let mut touched: Vec<MemberRef> = self.policy.roles().iter().chain(next.roles()).map(|r| r.member).filter(|m| !gone.contains(m)).collect();
            touched.sort_unstable();
            touched.dedup();
            for member in touched {
                let role = next.role_of(member);
                if role != self.policy.role_of(member) {
                    log.push(AdminAction::RoleChanged { member, role });
                }
            }
            if next.settings() != self.policy.settings() {
                log.push(AdminAction::SettingsChanged);
            }
        }
        Ok(CommitOutcome { committer, bans, table, log })
    }
}

/// What one received item carried.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// `receipt`: one carried beside the content (message schema 2).
    Content { sender: MemberRef, sender_leaf: u32, msg_id: MessageId, sent_at_ms: u64, content: AppContent, receipt: Option<Receipt>, accepts: Option<u32> },
    /// An attachment body and its sender; manifests stay out of `AppContent`.
    Attachment {
        sender: MemberRef,
        sender_leaf: u32,
        msg_id: MessageId,
        sent_at_ms: u64,
        body: content::AttachmentBody,
        receipt: Option<Receipt>,
        accepts: Option<u32>,
    },
    /// A commit pointer: fetch `replica` of `manifest`, then
    /// [`GroupDevice::apply_commit`].
    Commit { committer_leaf: u32, manifest: Manifest, replica: ReplicaIndex },
    /// A pointer to Add proposals: fetch `replica` of `manifest`, then
    /// [`GroupDevice::apply_proposals`], before the commit that follows.
    Proposals { proposer_leaf: u32, manifest: Manifest, replica: ReplicaIndex },
    /// A device asked to leave; it waits for a member's commit
    /// ([`GroupDevice::commit_leaves`]), and nobody can send until then.
    LeaveProposed { member: MemberRef, leaf: u32 },
    /// A mute, an unmute, a moderator delete, a pin or an unpin by a
    /// member who may: the device applied it (the client wipes deleted
    /// messages and keeps the pins).
    Moderated { actor: MemberRef, event: RoomEvent },
    /// Content not shown: its author is muted, or wrote against the lock or
    /// the slow mode (counted in [`GroupDrops::hidden`]).
    Hidden { sender: MemberRef, rule: PolicyRule },
    /// Ringing, answer or hang-up of a group call.
    Call { sender: MemberRef, sent_at_ms: u64, control: content::CallControl },
}

/// The result of a merged peer commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitApplied {
    pub epoch: u64,
    pub removed_self: bool,
}

/// The highest defined Kêr role of `member` in this room. A lower role id
/// is a higher role; the owner's persona is above every role.
fn ker_top(state: &KerState, table: &RoleTable, member: MemberRef) -> crate::ker::Top {
    if state.owner_member() == Some(member) {
        return crate::ker::Top::Owner;
    }
    let staff = state.staff.values().find(|entry| entry.member == member).map(|entry| entry.roles);
    let roles = match staff {
        Some(roles) => roles,
        None => table.get(member).filter(|entry| crate::ker::perms::entry_valid(state, entry)).map_or(0, |entry| state.granted(entry.roles, entry.issued_ms)),
    };
    state.roles.keys().filter(|id| roles & (1u32 << **id) != 0).min().map_or(crate::ker::Top::None, |id| crate::ker::Top::Role(*id))
}

/// The hash of a contact key as members are named.
#[must_use]
pub fn member_of(contact_key: &[u8; SLHDSA_PK_LEN]) -> MemberRef {
    MemberRef(ContactKeyId::from_bytes(kdf::sha256(&[contact_key.as_slice()])))
}

/// What the members of an epoch may do: its policy (with the pin) and role
/// table.
#[derive(Clone)]
struct Rights {
    policy: Policy,
    table: RoleTable,
}

/// What a file takes, as [`GroupDevice::check_post`] asks it.
const FILE: (Option<Permissions>, bool) = (Some(Permissions::SEND_MEDIA), false);

/// Where a moderation event stands: read at a feed position, with the date
/// its sender gave, or ours, just made.
#[derive(Clone, Copy)]
enum Place {
    Feed(u64, u64),
    Own(MessageId),
}

/// The admin log line of a moderation event.
fn log_line(event: &RoomEvent) -> Option<AdminAction> {
    match event {
        RoomEvent::Mute { member, until_ms } => Some(AdminAction::Muted { member: *member, until_ms: *until_ms }),
        RoomEvent::Unmute { member } => Some(AdminAction::Unmuted { member: *member }),
        RoomEvent::ModeratorDelete { targets } => Some(AdminAction::MessagesDeleted { count: u16::try_from(targets.len()).unwrap_or(u16::MAX) }),
        _ => None,
    }
}

/// A mute (`until_ms` 0: an unmute), its feed position and who set it (none
/// for those of a snapshot).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct MuteMark {
    until_ms: u64,
    seq: u64,
    by: Option<MemberRef>,
}

/// Mutes one group remembers: what a snapshot holds, so that nobody can
/// make it unreadable to newcomers.
const MAX_MUTES: usize = policy::MAX_MEMBER_CAP as usize;
/// Of them, those one moderator set: past it their oldest gives way, and
/// nobody else's.
const MAX_MUTES_BY_ONE: usize = 256;

/// A mute or unmute of ours, sent in `epoch`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct OwnMute {
    msg_id: MessageId,
    member: MemberRef,
    until_ms: u64,
    sent_ms: u64,
    epoch: u64,
    /// Where it was read back.
    seq: Option<u64>,
}

/// Ended epochs kept at most, while the feed never settles: a message of
/// an older one counts as late.
const MAX_ENDED: usize = 64;
/// Own mutes waiting for the feed; the oldest gives way.
const MAX_OWN_MUTES: usize = 64;

/// An epoch of a Kêr room that ended.
struct EndedEpoch {
    epoch: u64,
    /// Feed position of the commit that ended it.
    seq: u64,
    /// When this device applied that commit, by its own clock.
    at_ms: u64,
    /// The rights its messages are judged with; `None` once its secrets
    /// are erased: none of them can be read any more.
    rights: Option<Rights>,
}

/// What [`GroupDevice::settle`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settled {
    /// The device changed: it must be saved, or what was erased stays on
    /// disk.
    pub changed: bool,
    /// The time ran out before the feed was settled: messages sent in time
    /// may never be read here.
    pub lost: bool,
}

/// One device's view of one group.
pub struct GroupDevice {
    group: DeviceGroup,
    leaf: DeviceLeaf,
    /// Label keys and received counters of the live epochs, oldest first.
    epochs: Vec<EpochRecord>,
    /// Members above which an epoch's labels are of the large class.
    large_above: usize,
    /// Kêr room: the past epochs, until [`Self::settle`] is done with them.
    ended: Vec<EndedEpoch>,
    /// Kêr room: the first epoch the latest newcomer reads (0: none came).
    grown: u64,
    /// Our next counter in the current epoch.
    sent: u64,
    /// Label of the pointer to our pending commit.
    pending_pointer: Option<[u8; 32]>,
    removed: bool,
    /// Epoch of our last leave proposal: a commit that does not remove us
    /// voids it, and it is asked again in the new epoch.
    leave_epoch: Option<u64>,
    invites: InviteDesk,
    bans: BanList,
    /// Kêr room role table.
    table: RoleTable,
    /// What our pending commit changes besides MLS.
    pending_outcome: Option<CommitOutcome>,
    /// The mute or unmute at the highest feed position of each member it
    /// touched.
    mutes: BTreeMap<MemberRef, MuteMark>,
    /// Ours the feed has not put in their place yet, in the order made.
    own_mutes: Vec<OwnMute>,
    /// Sender time of the last message shown of each plain member (slow
    /// mode), kept with the record so a restart decides as before.
    last_post: BTreeMap<MemberRef, u64>,
    /// Our own sends and commits skip the policy, as a modified client's
    /// would (tests of what the other members do with them).
    unchecked: bool,
    gaps: Vec<Gap>,
    log: Vec<AdminLogEntry>,
    drops: GroupDrops,
    /// The Kêr state log a Kêr room judges its commits with, as this
    /// device read it (kept by the Kêr record, not by the group record).
    ker: Option<std::sync::Arc<KerLog>>,
    /// The date of the head it was read to (0: not known).
    ker_shown_ms: u64,
    info: GroupInfo,
    /// When a failed fetch of the image is tried again (memory only).
    icon_retry_at: u64,
}

impl GroupDevice {
    /// Creates a group whose id was fixed beforehand (device certificates
    /// bind to it); the creator's member is the owner.
    ///
    /// # Errors
    /// `Refused` for a Kêr room, which needs its pin
    /// ([`Self::create_ker_room`]).
    pub fn create(provider: &Provider, leaf: DeviceLeaf, group_id: [u8; 32], kind: GroupKind, name: &str, large_above: usize) -> GroupResult<Self> {
        if kind == GroupKind::KerRoom {
            return Err(rule_refusal(PolicyRule::Malformed));
        }
        let owner = leaf_member(&leaf)?;
        Self::create_with(provider, leaf, group_id, &Policy::new(kind, owner), name, large_above)
    }

    /// Creates a room of a Kêr pinned at `pin` of `log`.
    ///
    /// # Errors
    /// `Refused` for a pin that is not one of `log`.
    pub fn create_ker_room(provider: &Provider, leaf: DeviceLeaf, group_id: [u8; 32], pin: KerPin, log: std::sync::Arc<KerLog>, name: &str, large_above: usize) -> GroupResult<Self> {
        if pin.ker != log.ker() || log.root_at(pin.log_size) != Some(pin.log_root) {
            return Err(rule_refusal(PolicyRule::PinMismatch));
        }
        let mut device = Self::create_with(provider, leaf, group_id, &Policy::ker_room(pin), name, large_above)?;
        device.ker = Some(log);
        Ok(device)
    }

    fn create_with(provider: &Provider, leaf: DeviceLeaf, group_id: [u8; 32], policy: &Policy, name: &str, large_above: usize) -> GroupResult<Self> {
        leaf.store(provider)?;
        let group = DeviceGroup::create_group(provider, &leaf, group_id, policy.encode(), name)?;
        Self::with(provider, group, leaf, large_above)
    }

    /// The Kêr state log, as read so far, of this Kêr room.
    pub fn set_ker(&mut self, log: std::sync::Arc<KerLog>) {
        self.ker = Some(log);
    }

    #[cfg(test)]
    pub(crate) fn ker_log(&self) -> Option<std::sync::Arc<KerLog>> {
        self.ker.clone()
    }

    /// The time the witnesses signed under the head [`Self::set_ker`] was
    /// read to.
    pub fn set_ker_shown(&mut self, head_ms: u64) {
        self.ker_shown_ms = head_ms;
    }

    /// Whether the log was read to a head dated after `ms`, by a margin for
    /// the clocks: every state named before then is in it.
    #[must_use]
    pub fn ker_shown_after(&self, ms: u64) -> bool {
        self.ker_shown_ms > ms.saturating_add(MAX_CLOCK_LEAD_MS)
    }

    /// How far the Kêr state log was read, by a version that knows it.
    #[must_use]
    pub fn ker_size(&self) -> u64 {
        self.ker.as_ref().map_or(0, |log| log.readable_size())
    }

    /// Whether a later version wrote in the Kêr state log: the person must
    /// update the app.
    #[must_use]
    pub fn ker_needs_update(&self) -> bool {
        self.ker.as_ref().is_some_and(|log| log.readable_size() < log.size())
    }

    /// Whether this is a Kêr room whose own pin we have not read yet:
    /// nothing in it can be judged.
    #[must_use]
    pub fn ker_behind(&self) -> bool {
        self.policy().is_ok_and(|p| p.ker.is_some_and(|pin| pin.log_size > self.ker_size()))
    }

    /// Joins from a Welcome, the ratchet tree of its epoch and the group
    /// snapshot (each as [`bundle::receive`] returned it) after the roster
    /// checks of every leaf of the tree.
    ///
    /// # Errors
    /// `Refused` for an uncertified leaf, more than [`MAX_GROUP_DEVICES`],
    /// a group context without a valid policy, or a snapshot whose ban list
    /// is not the one the policy names (nothing of the group is kept);
    /// `Core` for a Welcome this device cannot open (not for it, or its
    /// KeyPackage already used: a replay) or a tree that is not the one the
    /// Welcome's GroupInfo signs.
    pub fn join(
        provider: &Provider,
        leaf: DeviceLeaf,
        welcome: &[u8],
        tree: &[u8],
        snapshot: &[u8],
        today: u32,
        large_above: usize,
    ) -> GroupResult<Self> {
        Self::join_inner(provider, leaf, welcome, tree, snapshot, None, None, today, large_above)
    }

    /// Joins a Kêr room, checking its pin and listing against the caller's
    /// verified state log, its own `VIEW`, and the snapshot table against
    /// the digest in the MLS group context. No Kêr room is joined without
    /// this log; any failure erases the partially joined MLS group.
    #[allow(clippy::too_many_arguments)]
    pub fn join_ker(
        provider: &Provider,
        leaf: DeviceLeaf,
        welcome: &[u8],
        tree: &[u8],
        snapshot: &[u8],
        log: std::sync::Arc<KerLog>,
        membership: Option<&MemberCert>,
        today: u32,
        large_above: usize,
    ) -> GroupResult<Self> {
        Self::join_inner(provider, leaf, welcome, tree, snapshot, Some(log), membership, today, large_above)
    }

    #[allow(clippy::too_many_arguments)]
    fn join_inner(
        provider: &Provider,
        leaf: DeviceLeaf,
        welcome: &[u8],
        tree: &[u8],
        snapshot: &[u8],
        ker: Option<std::sync::Arc<KerLog>>,
        membership: Option<&MemberCert>,
        today: u32,
        large_above: usize,
    ) -> GroupResult<Self> {
        let snapshot = GroupSnapshot::decode(snapshot).map_err(rule_refusal)?;
        let member = leaf_member(&leaf)?;
        let mut group = DeviceGroup::join_with_tree(provider, welcome, Some(tree), Roster::Group, today)?;
        let policy = group.policy().map_err(rule_refusal).and_then(|p| Policy::decode(&p).map_err(rule_refusal));
        let checked = policy.and_then(|p| {
            if !snapshot.bans.matches(&p) {
                return Err(rule_refusal(PolicyRule::BansMismatch));
            }
            if p.kind == GroupKind::KerRoom {
                let log = ker.as_ref().ok_or_else(|| rule_refusal(PolicyRule::PinUnread))?;
                let pin = p.ker.ok_or_else(|| rule_refusal(PolicyRule::Malformed))?;
                let room: [u8; 32] = group.id().try_into().map_err(|_| rule_refusal(PolicyRule::Malformed))?;
                if pin.ker != log.ker() || pin.log_size > log.size() || log.root_at(pin.log_size) != Some(pin.log_root) {
                    return Err(rule_refusal(PolicyRule::PinMismatch));
                }
                let state = policy::state_at_pin(log, pin.log_size).map_err(rule_refusal)?;
                if !state.rooms.contains_key(&room) && state.staff_room != Some(room) {
                    return Err(rule_refusal(PolicyRule::InviteNotAllowed));
                }
                if !snapshot.table.matches(&pin.table_digest, pin.table_count) {
                    return Err(rule_refusal(PolicyRule::TableMismatch));
                }
                if !state.is_staff_member(member) {
                    let cert = membership.ok_or_else(|| rule_refusal(PolicyRule::InviteNotAllowed))?;
                    crate::ker::cert::cert_valid(&state, cert, member).map_err(|rule| rule_refusal(PolicyRule::Cert(rule)))?;
                }
                if (p.flags.contains(Flags::STAFF) && !state.is_staff_member(member))
                    || !room_perms(&state, &room, &snapshot.table, member).contains(Permissions::VIEW)
                {
                    return Err(rule_refusal(PolicyRule::InviteNotAllowed));
                }
            } else if !snapshot.table.is_empty() {
                return Err(rule_refusal(PolicyRule::Malformed));
            }
            Ok(())
        });
        if let Err(e) = checked {
            group.erase(provider)?;
            return Err(e);
        }
        leaf.store(provider)?;
        let mut device = Self::with(provider, group, leaf, large_above)?;
        device.bans = snapshot.bans;
        device.ker = ker;
        // In a Kêr room nothing the group signed names the mutes: a member
        // could hide an admin from a newcomer. They are left out until the
        // pin carries their digest.
        if device.ker.is_none() {
            let seq = snapshot.from_seq.unwrap_or(0);
            device.mutes = snapshot.mutes.into_iter().map(|(m, until_ms)| (m, MuteMark { until_ms, seq, by: None })).collect();
        }
        device.table = snapshot.table;
        device.info = snapshot.info;
        Ok(device)
    }

    fn with(provider: &Provider, group: DeviceGroup, leaf: DeviceLeaf, large_above: usize) -> GroupResult<Self> {
        let mut device = Self {
            group,
            leaf,
            epochs: Vec::new(),
            large_above,
            ended: Vec::new(),
            grown: 0,
            sent: 0,
            pending_pointer: None,
            removed: false,
            leave_epoch: None,
            invites: InviteDesk::default(),
            bans: BanList::default(),
            table: RoleTable::default(),
            pending_outcome: None,
            mutes: BTreeMap::new(),
            own_mutes: Vec::new(),
            last_post: BTreeMap::new(),
            unchecked: false,
            gaps: Vec::new(),
            log: Vec::new(),
            drops: GroupDrops::default(),
            ker: None,
            ker_shown_ms: 0,
            info: GroupInfo::default(),
            icon_retry_at: 0,
        };
        device.rebuild(provider)?;
        Ok(device)
    }

    #[must_use]
    pub fn id(&self) -> Vec<u8> {
        self.group.id()
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.group.epoch()
    }

    #[must_use]
    pub fn own_leaf(&self) -> u32 {
        self.group.own_leaf()
    }

    #[must_use]
    pub fn devices(&self) -> usize {
        self.group.leaves().len()
    }

    #[must_use]
    pub fn is_removed(&self) -> bool {
        self.removed
    }

    #[must_use]
    pub fn drops(&self) -> GroupDrops {
        self.drops
    }

    /// Roster and policy refusals for `reason`.
    #[must_use]
    pub fn refused(&self, reason: Refusal) -> u64 {
        self.group.refused(reason)
    }

    /// The group policy of the current epoch.
    pub fn policy(&self) -> GroupResult<Policy> {
        let bytes = self.group.policy().map_err(|r| GroupError::Refused(Refusal::Policy(PolicyFault::Rule(r))))?;
        Policy::decode(&bytes).map_err(|r| GroupError::Refused(Refusal::Policy(PolicyFault::Rule(r))))
    }

    /// Our member (the hash of our contact key in this group).
    pub fn own_member(&self) -> GroupResult<MemberRef> {
        leaf_member(&self.leaf)
    }

    /// The name in this group of the message `author` sent under `sent`.
    #[must_use]
    pub fn message_id(&self, author: MemberRef, sent: SentId) -> MessageId {
        message_id(&self.id(), MessageAuthor::Member(author), sent)
    }

    fn gate(&self) -> GroupResult<PolicyGate> {
        let mut leaves: BTreeMap<MemberRef, usize> = BTreeMap::new();
        for (_, owner) in self.group.owners() {
            *leaves.entry(member_of(&owner)).or_insert(0) += 1;
        }
        let room: [u8; 32] = self.id().try_into().map_err(|_| rule_refusal(PolicyRule::Malformed))?;
        Ok(PolicyGate { policy: self.policy()?, leaves, bans: self.bans.clone(), ker: self.ker.clone(), room, table: self.table.clone() })
    }

    /// A commit of ours as the other members will see it.
    fn own_view(&self, added: &[MemberRef], removed: &[MemberRef], left: &[MemberRef], policy: Option<&Policy>, changes: &[BanChange], certs: &[MemberCert]) -> GroupResult<StagedCommitView> {
        let ids = |ms: &[MemberRef]| ms.iter().map(|m| m.0).collect();
        Ok(StagedCommitView {
            epoch: crate::model::Epoch(self.epoch()),
            added: ids(added),
            removed: ids(removed),
            left: ids(left),
            committer: self.own_member()?.0,
            committer_leaf: self.own_leaf(),
            context_change: policy.map(|p| ContextChange { policy: p.encode() }),
            aad: if self.policy().is_ok_and(|p| p.kind == GroupKind::KerRoom) { roles::encode_commit_data(changes, certs) } else { bans::encode_changes(changes) },
            proposal: false,
        })
    }

    /// The banned members.
    #[must_use]
    pub fn bans(&self) -> &BanList {
        &self.bans
    }

    /// The Kêr room role table.
    #[must_use]
    pub fn role_table(&self) -> &RoleTable {
        &self.table
    }

    /// Rights of `member` in this epoch: its group role in a classic or
    /// community group, `room_perms` at the pinned Kêr state in a Kêr room.
    pub fn member_perms(&self, member: MemberRef) -> GroupResult<Permissions> {
        let policy = self.policy()?;
        if policy.kind != GroupKind::KerRoom {
            return Ok(policy.permissions_of(member));
        }
        self.ker_perms(&Rights { policy, table: self.table.clone() }, member).map_err(rule_refusal)
    }

    fn ker_judge(&self, policy: &Policy) -> Result<([u8; 32], KerState), PolicyRule> {
        let gate = self.gate().map_err(|_| PolicyRule::PinUnread)?;
        let (_, state) = gate.ker_state(policy)?;
        Ok((gate.room, state))
    }

    fn ker_perms(&self, rights: &Rights, member: MemberRef) -> Result<Permissions, PolicyRule> {
        let (room, state) = self.ker_judge(&rights.policy)?;
        Ok(room_perms(&state, &room, &rights.table, member))
    }

    /// The rights a message of `epoch` is judged with: those of its epoch,
    /// so a member demoted later loses nothing it sent in time, whichever
    /// a device reads first. Only a Kêr room keeps those of a past epoch.
    fn rights_at(&self, epoch: u64) -> GroupResult<Rights> {
        match self.ended.iter().find(|e| e.epoch == epoch).and_then(|e| e.rights.clone()) {
            Some(rights) => Ok(rights),
            None => Ok(Rights { policy: self.policy()?, table: self.table.clone() }),
        }
    }

    /// When `member`'s mute ends, if it is muted at `now_ms`; ours show
    /// before the feed ordered them.
    #[must_use]
    pub fn muted_until(&self, member: MemberRef, now_ms: u64) -> Option<u64> {
        let own = self.own_mutes.iter().rev().find(|o| o.member == member).map(|o| o.until_ms);
        own.or_else(|| self.mutes.get(&member).map(|m| m.until_ms)).filter(|&until| until > now_ms)
    }

    /// The mute or unmute the feed put at `seq` holds unless a later one is
    /// known. `sent_ms`, its date, says which marks are over: read by all
    /// the members alike, as their clocks are not.
    fn mark_mute(&mut self, member: MemberRef, mark: MuteMark, sent_ms: u64) {
        if self.mutes.get(&member).is_some_and(|m| m.seq >= mark.seq) {
            return;
        }
        self.mutes.insert(member, mark);
        let theirs = |mutes: &BTreeMap<MemberRef, MuteMark>| mutes.values().filter(|m| m.by == mark.by).count();
        if self.mutes.len() > MAX_MUTES || theirs(&self.mutes) > MAX_MUTES_BY_ONE {
            self.mutes.retain(|_, m| m.seq == mark.seq || m.until_ms > sent_ms);
        }
        if self.mutes.len() > MAX_MUTES || theirs(&self.mutes) > MAX_MUTES_BY_ONE {
            // Whoever set the most gives one up.
            let from = self.mutes.values().map(|m| m.by).max_by_key(|by| self.mutes.values().filter(|m| m.by == *by).count());
            let oldest = self.mutes.iter().filter(|(_, m)| Some(m.by) == from).min_by_key(|(_, m)| m.seq).map(|(member, _)| *member);
            oldest.map(|member| self.mutes.remove(&member));
        }
    }

    /// Our mute `id` was read back at `seq` (its first copy counts). In a
    /// Kêr room it takes effect in feed order ([`Self::order_own_mutes`]).
    pub fn own_mute_at(&mut self, id: &MessageId, seq: u64) {
        let Some(own) = self.own_mutes.iter_mut().find(|o| o.msg_id == *id) else { return };
        own.seq = Some(own.seq.map_or(seq, |first| first.min(seq)));
        if !self.is_ker() {
            self.order_own_mutes(u64::MAX);
        }
    }

    /// Our mutes the feed put before `until` take effect, except those the
    /// members refuse as late. Everything before `until` was read.
    fn order_own_mutes(&mut self, until: u64) {
        let (ordered, waiting): (Vec<OwnMute>, _) =
            std::mem::take(&mut self.own_mutes).into_iter().partition(|o| o.seq.is_some_and(|seq| seq < until && !self.is_late(o.epoch, seq)));
        self.own_mutes = waiting;
        let by = self.own_member().ok();
        for o in ordered {
            self.mark_mute(o.member, MuteMark { until_ms: o.until_ms, seq: o.seq.unwrap_or(0), by }, o.sent_ms);
        }
    }

    /// The members refused our moderation event `id`, or it never left:
    /// what it changed here is undone.
    pub fn own_event_refused(&mut self, id: &MessageId, event: &RoomEvent) {
        self.own_mutes.retain(|o| o.msg_id != *id);
        let (Ok(me), Some(action)) = (self.own_member(), log_line(event)) else { return };
        if let Some(at) = self.log.iter().rposition(|l| l.actor == me && l.action == action) {
            self.log.remove(at);
        }
    }

    /// How many ended epochs are remembered.
    #[cfg(test)]
    pub(crate) fn ended_epochs(&self) -> usize {
        self.ended.len()
    }

    /// The admin log, oldest first.
    #[must_use]
    pub fn admin_log(&self) -> &[AdminLogEntry] {
        &self.log
    }

    /// What a joiner of the current epoch is given beside the Welcome.
    #[must_use]
    pub fn snapshot(&self, now_ms: u64) -> GroupSnapshot {
        GroupSnapshot {
            bans: self.bans.clone(),
            mutes: self.mutes.iter().filter(|(_, m)| m.until_ms > now_ms).take(MAX_MUTES).map(|(m, mark)| (*m, mark.until_ms)).collect(),
            table: self.table.clone(),
            from_seq: None,
            info: self.info.clone(),
        }
    }

    /// The group's description and image.
    #[must_use]
    pub fn info(&self) -> &GroupInfo {
        &self.info
    }

    /// The manifest of the group's image to fetch, unless a fetch failed
    /// within the hour.
    #[must_use]
    pub fn icon_to_fetch(&self, now_ms: u64) -> Option<&[u8]> {
        self.info.icon.as_deref().filter(|_| self.icon_retry_at <= now_ms)
    }

    /// When the image can be fetched next, if there is one.
    #[must_use]
    pub fn icon_retry_at(&self) -> Option<u64> {
        self.info.icon.as_ref().map(|_| self.icon_retry_at)
    }

    /// A fetch of the image failed: tried again in an hour.
    pub fn icon_failed(&mut self, now_ms: u64) {
        self.icon_retry_at = now_ms.saturating_add(3_600_000);
    }

    /// Seals [`Self::snapshot`] for the `joiners` of one commit, as
    /// [`Self::seal_welcome`] does the Welcome.
    pub fn seal_snapshot(snapshot: &[u8], joiners: usize, max_replicas: ReplicaCount, now_ms: u64) -> GroupResult<(SealedBundle, Vec<Carried>)> {
        Self::seal_for_joiners(BundleKind::GroupSnapshot, snapshot, joiners, max_replicas, now_ms)
    }

    /// Whether this epoch carried a message, ours or a peer's.
    #[must_use]
    pub fn active_this_epoch(&self) -> bool {
        let epoch = self.group.epoch();
        self.sent > 0 || self.epochs.iter().any(|r| r.keys.epoch == epoch && !r.next_recv.is_empty())
    }

    /// Number of skipped counters whose items have not arrived yet.
    #[cfg(feature = "hostile")]
    #[must_use]
    pub fn pending_gap_count(&self) -> usize {
        self.gaps.len()
    }

    /// When [`Self::due_gaps`] next counts a skipped counter.
    #[must_use]
    pub fn next_gap_due(&self, delay_ms: u64) -> Option<u64> {
        self.gaps.iter().filter(|g| !g.alarmed).map(|g| g.since_ms.saturating_add(delay_ms)).min()
    }

    /// Skipped counters still missing `delay_ms` after they were skipped,
    /// each counted once: items withheld from this device. Counters no
    /// longer watched are forgotten.
    pub fn due_gaps(&mut self, now_ms: u64, delay_ms: u64) -> usize {
        let watched: Vec<u64> = self.watched_keys(now_ms).iter().map(|k| k.epoch).collect();
        self.gaps.retain(|g| watched.contains(&g.epoch));
        let mut due = 0;
        for g in &mut self.gaps {
            if !g.alarmed && now_ms.saturating_sub(g.since_ms) >= delay_ms {
                g.alarmed = true;
                due += 1;
            }
        }
        due
    }

    fn push_log(&mut self, at_ms: u64, actor: MemberRef, action: AdminAction) {
        if self.log.len() >= MAX_ADMIN_LOG {
            self.log.remove(0);
        }
        self.log.push(AdminLogEntry { at_ms, actor, action });
    }

    /// A commit took effect: its ban list and its admin log lines.
    fn record(&mut self, outcome: CommitOutcome, now_ms: u64) {
        self.bans = outcome.bans;
        self.table = outcome.table;
        if self.is_ker() && outcome.log.iter().any(|a| matches!(a, AdminAction::Added { .. })) {
            self.grown = self.epoch();
        }
        for action in outcome.log {
            self.push_log(now_ms, outcome.committer, action);
        }
    }

    /// Each member with the leaves of its devices, ascending.
    #[must_use]
    pub fn member_leaves(&self) -> BTreeMap<MemberRef, Vec<u32>> {
        let mut out: BTreeMap<MemberRef, Vec<u32>> = BTreeMap::new();
        for (leaf, owner) in self.group.owners() {
            out.entry(member_of(&owner)).or_default().push(leaf);
        }
        out.values_mut().for_each(|leaves| leaves.sort_unstable());
        out
    }

    /// Each member with its number of devices.
    #[must_use]
    pub fn member_devices(&self) -> Vec<(MemberRef, usize)> {
        let mut out: BTreeMap<MemberRef, usize> = BTreeMap::new();
        for (_, owner) in self.group.owners() {
            *out.entry(member_of(&owner)).or_insert(0) += 1;
        }
        out.into_iter().collect()
    }

    /// The contact key of `member` in this group, from its leaves.
    #[must_use]
    pub fn member_key(&self, member: MemberRef) -> Option<[u8; crate::sig::SLHDSA_PK_LEN]> {
        self.group.owners().into_iter().map(|(_, o)| o).find(|o| member_of(o) == member)
    }

    /// Digest of the member list: the group id and every leaf's
    /// member key and device signature key, sorted. Two members who hold
    /// the same set of devices get the same digest; a device one of them
    /// does not see (a split view, a hidden device) changes it.
    #[must_use]
    pub fn member_list_fingerprint(&self) -> [u8; 32] {
        let mut leaves = self.group.leaf_keys();
        leaves.sort_unstable();
        let id = self.id();
        let mut lens: Vec<[u8; 4]> = vec![u32::try_from(id.len()).unwrap_or(u32::MAX).to_be_bytes()];
        lens.extend(leaves.iter().map(|(_, k)| u32::try_from(k.len()).unwrap_or(u32::MAX).to_be_bytes()));
        let mut parts: Vec<&[u8]> = vec![b"qxp/member-list/v1", &lens[0], &id];
        for ((owner, key), len) in leaves.iter().zip(&lens[1..]) {
            parts.extend([owner.as_slice(), len.as_slice(), key.as_slice()]);
        }
        kdf::sha256(&parts)
    }

    /// The name each member chose for the group, from the first of its
    /// leaves that carries one, unchecked.
    #[must_use]
    pub fn member_names(&self) -> BTreeMap<MemberRef, Vec<u8>> {
        let mut out = BTreeMap::new();
        for (leaf, owner) in self.group.owners() {
            if let Some(name) = self.group.leaf_name(leaf) {
                out.entry(member_of(&owner)).or_insert_with(|| name.to_vec());
            }
        }
        out
    }

    /// Members, each once whatever its number of devices.
    #[must_use]
    pub fn members(&self) -> Vec<MemberRef> {
        let mut out: Vec<MemberRef> = self.group.owners().iter().map(|(_, o)| member_of(o)).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The leaves of the current epoch and their members.
    #[must_use]
    pub fn leaves(&self) -> Vec<(u32, MemberRef)> {
        self.group.owners().iter().map(|(leaf, o)| (*leaf, member_of(o))).collect()
    }

    /// The member of a leaf of the current epoch.
    #[must_use]
    pub fn member_at(&self, leaf: u32) -> Option<MemberRef> {
        self.group.owners().into_iter().find(|(l, _)| *l == leaf).map(|(_, o)| member_of(&o))
    }

    fn leaves_of(&self, member: MemberRef) -> Vec<u32> {
        self.group.owners().into_iter().filter(|(_, o)| member_of(o) == member).map(|(l, _)| l).collect()
    }

    /// A fresh single-use KeyPackage of this device's leaf (it supports
    /// the group policy extension) carrying the member's `name`.
    pub fn key_package(provider: &Provider, leaf: &DeviceLeaf, name: &str) -> GroupResult<Vec<u8>> {
        Ok(leaf.group_key_package(provider, name)?)
    }

    /// Keys of the epochs this device watches: the current one, then those
    /// replaced less than [`OLD_EPOCH_TTL_MS`] ago. Nothing once removed.
    #[must_use]
    pub fn watched_keys(&self, now_ms: u64) -> Vec<EpochKeys> {
        self.epochs
            .iter()
            .filter(|r| r.replaced_ms.is_none_or(|at| now_ms.saturating_sub(at) < OLD_EPOCH_TTL_MS))
            .map(|r| r.keys.clone())
            .collect()
    }

    /// Whether `label` was made with the keys of a watched epoch.
    #[must_use]
    pub fn watches(&self, label: &Label, now_ms: u64) -> bool {
        self.watched_keys(now_ms).iter().any(|k| k.matches(label.as_bytes()))
    }

    /// Adds the keys of the current epoch when missing (new epoch, or a
    /// record that predates them).
    fn rebuild(&mut self, provider: &Provider) -> GroupResult<()> {
        if self.removed {
            self.epochs.clear();
            return Ok(());
        }
        let epoch = self.group.epoch();
        if !self.epochs.iter().any(|r| r.keys.epoch == epoch) {
            let keys = self.group.epoch_keys(provider, self.large_above)?;
            self.epochs.push(EpochRecord { keys, replaced_ms: None, next_recv: BTreeMap::new() });
        }
        Ok(())
    }

    /// Counter `n` of `leaf` was read in the epoch at `index`. Counters it
    /// skipped are gaps until their items come ([`Self::due_gaps`]); a
    /// late one closes its gap.
    fn note_counter(&mut self, index: usize, leaf: u32, n: u64, now_ms: u64) {
        let Some(record) = self.epochs.get_mut(index) else {
            return;
        };
        let epoch = record.keys.epoch;
        let next = record.next_recv.entry(leaf).or_insert(0);
        if n < *next {
            self.gaps.retain(|g| (g.epoch, g.leaf, g.n) != (epoch, leaf, n));
            return;
        }
        let skipped = *next..n;
        *next = n + 1;
        self.drops.labels_skipped += skipped.end - skipped.start;
        for k in skipped {
            if self.gaps.len() < MAX_GAPS {
                self.gaps.push(Gap { epoch, leaf, n: k, since_ms: now_ms, alarmed: false });
            } else {
                self.drops.gaps_dropped += 1;
            }
        }
    }

    /// The epoch changes: the current one stays watched for late messages
    /// of the epoch being left (its keys cannot be derived after the
    /// merge), up to [`MAX_LIVE_EPOCHS`] in all.
    fn keep_epochs(&mut self, now_ms: u64) {
        for r in self.epochs.iter_mut().filter(|r| r.replaced_ms.is_none()) {
            r.replaced_ms = Some(now_ms);
        }
        self.epochs.retain(|r| r.replaced_ms.is_some_and(|at| now_ms.saturating_sub(at) < OLD_EPOCH_TTL_MS));
        while self.epochs.len() >= MAX_LIVE_EPOCHS {
            self.epochs.remove(0);
            self.drops.old_labels_evicted += 1;
        }
    }

    fn on_new_epoch(&mut self, provider: &Provider, removed_self: bool, now_ms: u64) -> GroupResult<()> {
        self.keep_epochs(now_ms);
        self.sent = 0;
        self.pending_pointer = None;
        if removed_self {
            self.forget(provider)?;
        }
        self.rebuild(provider)
    }

    fn is_ker(&self) -> bool {
        self.policy().is_ok_and(|p| p.kind == GroupKind::KerRoom)
    }

    /// `epoch`, left now, ended at `seq`, the feed position of its commit
    /// (none: no other device had to read it). `rights`: those it had.
    fn end_epoch(&mut self, epoch: u64, seq: Option<u64>, rights: Rights, now_ms: u64) {
        if rights.policy.kind != GroupKind::KerRoom {
            return;
        }
        if self.ended.len() >= MAX_ENDED {
            self.ended.remove(0);
        }
        self.ended.push(EndedEpoch { epoch, seq: seq.unwrap_or(0), at_ms: now_ms, rights: Some(rights) });
        // MLS opens no message of an epoch before these.
        let past = self.ended.len().saturating_sub(crate::mls::MAX_PAST_EPOCHS);
        for e in &mut self.ended[..past] {
            e.rights = None;
        }
    }

    /// Whether a person joined this Kêr room after `epoch`: what was
    /// written then is not for them.
    #[must_use]
    pub fn grew_since(&self, epoch: u64) -> bool {
        self.grown > epoch
    }

    /// Slow mode: a message of ours no member counts (refused as late).
    pub fn forget_post(&mut self, sent_at_ms: u64) {
        let Ok(me) = self.own_member() else { return };
        if self.last_post.get(&me) == Some(&sent_at_ms) {
            self.last_post.remove(&me);
        }
    }

    /// Whether a Kêr room refuses a message of `epoch` that the feed put at
    /// `seq`: it came after the commit that ended the epoch. Members and
    /// sender alike decide by these two positions, whatever they read
    /// first, so the sender knows it must send the message again and no
    /// member shows it twice.
    #[must_use]
    pub fn is_late(&self, epoch: u64, seq: u64) -> bool {
        epoch < self.epoch() && self.is_ker() && self.ended.iter().find(|e| e.epoch == epoch).is_none_or(|e| seq > e.seq)
    }

    /// Whether the commit that ended `epoch` is before `until`.
    #[must_use]
    pub fn ended_before(&self, epoch: u64, until: u64) -> bool {
        epoch < self.epoch() && self.ended.iter().find(|e| e.epoch == epoch).is_none_or(|e| e.seq < until)
    }

    /// Whether proposals wait for a commit: nothing is encrypted meanwhile.
    #[must_use]
    pub fn has_pending_proposals(&self) -> bool {
        self.group.pending_proposals() > 0
    }

    /// Erases the secrets of a Kêr room's past epochs. They are kept a
    /// while because a catch-up brings messages of the old epoch after the
    /// commit, and those were sent in time: until the feed delivered every
    /// item before `until` and each epoch ended before it (`None`: the feed
    /// is not settled), and [`OLD_EPOCH_TTL_MS`] after the oldest ended at
    /// most, by this device's clock: a server that never lets the feed
    /// settle does not keep them alive. The ends of the epochs outlive the
    /// secrets until the feed is settled: a late message is still told
    /// from one sent in time.
    ///
    /// # Errors
    /// `Core` when the MLS storage fails.
    // past the time the secrets of every past epoch go at once,
    // also of one that ended later; one by one if a feed stays unsettled a day
    pub fn settle(&mut self, provider: &Provider, until: Option<u64>, now_ms: u64) -> GroupResult<Settled> {
        let waiting = self.own_mutes.len();
        self.order_own_mutes(until.unwrap_or(0));
        let ordered = self.own_mutes.len() != waiting;
        if self.removed || self.ended.is_empty() {
            return Ok(Settled { changed: ordered, lost: false });
        }
        let done = until.is_some_and(|until| self.ended.iter().all(|e| e.seq < until));
        let due = self.erase_due_at().is_some_and(|at| at <= now_ms);
        if !done && !due {
            return Ok(Settled { changed: ordered, lost: false });
        }
        self.group.forget_past_epochs(provider)?;
        if done {
            self.ended.clear();
        } else {
            for e in &mut self.ended {
                e.rights = None;
            }
        }
        Ok(Settled { changed: true, lost: !done })
    }

    /// When the secrets of a past epoch must be erased at the latest.
    #[must_use]
    pub fn erase_due_at(&self) -> Option<u64> {
        if self.removed {
            return None;
        }
        self.ended.iter().filter(|e| e.rights.is_some()).map(|e| e.at_ms.saturating_add(OLD_EPOCH_TTL_MS)).min()
    }

    /// Removed: nothing of the group is kept that could open an item, past
    /// or later: labels, the MLS state of every epoch and our leaf's
    /// signing key leave memory and storage.
    fn forget(&mut self, provider: &Provider) -> GroupResult<()> {
        self.removed = true;
        self.epochs.clear();
        self.ended.clear();
        self.gaps.clear();
        self.pending_outcome = None;
        self.group.erase(provider)?;
        self.leaf.erase(provider)?;
        Ok(())
    }

    fn check_active(&self) -> GroupResult<()> {
        if self.removed {
            return Err(GroupError::Removed);
        }
        Ok(())
    }

    /// The MLS group and our leaf key, for call keys and announcements.
    #[must_use]
    pub fn call_keys(&self) -> (&DeviceGroup, &DeviceLeaf) {
        (&self.group, &self.leaf)
    }

    /// Encrypts an attachment under the existing attachment body schema.
    ///
    /// # Errors
    /// As [`Self::encrypt`]: a file is a post like a text.
    pub(crate) fn encrypt_attachment(
        &mut self,
        provider: &Provider,
        body: (u16, Vec<u8>),
        receipt: Option<&Receipt>,
        msg_id: SentId,
        now_ms: u64,
        at: LabelAt<'_>,
    ) -> GroupResult<OutgoingDeposit> {
        self.check_active()?;
        if self.change_pending() {
            return Err(GroupError::ProposalsPending);
        }
        if !self.unchecked {
            let me = self.own_member()?;
            let rights = self.rights_at(self.epoch()).ok();
            self.gate_post(me, FILE, now_ms, now_ms, rights.as_ref()).map_err(rule_refusal)?;
            self.refuse_banned(me)?;
        }
        self.seal(provider, (ContentType::Attachment, body.0, body.1), receipt, msg_id, now_ms, at)
    }

    /// Whether the members would show something we post now.
    ///
    /// # Errors
    /// `Removed`; `Refused` when we are muted, the chat is locked or the
    /// slow mode delay is not over.
    pub(crate) fn may_post(&self, now_ms: u64) -> GroupResult<()> {
        self.check_active()?;
        if self.unchecked {
            return Ok(());
        }
        let me = self.own_member()?;
        let rights = self.rights_at(self.epoch()).ok();
        self.check_post(me, FILE, now_ms, now_ms, rights.as_ref()).map_err(rule_refusal)?;
        self.refuse_banned(me)
    }

    /// Banned already in the Kêr log we read: nothing more of ours goes.
    fn refuse_banned(&self, me: MemberRef) -> GroupResult<()> {
        if self.ker.as_ref().is_some_and(|log| log.head().bans.contains(&me)) {
            return Err(rule_refusal(PolicyRule::Banned));
        }
        Ok(())
    }

    /// Whether the slow mode spaces our posts.
    pub(crate) fn slowed(&self) -> bool {
        !self.unchecked && self.own_member().is_ok_and(|me| self.rights_at(self.epoch()).is_ok_and(|rights| self.slow_mode_of(me, &rights).is_some()))
    }

    /// Whether proposals wait for their commit: nothing can be sealed
    /// until it comes.
    pub(crate) fn change_pending(&self) -> bool {
        self.group.pending_proposals() > 0
    }

    /// Encrypts a call message under our next label.
    pub fn encrypt_call(&mut self, provider: &Provider, control: &content::CallControl, msg_id: SentId, now_ms: u64, at: LabelAt<'_>) -> GroupResult<OutgoingDeposit> {
        if matches!(control, content::CallControl::Invite(_)) {
            self.may_call()?;
        }
        self.seal(provider, (ContentType::CallEvent, 1, control.encode()), None, msg_id, now_ms, at)
    }

    /// Whether we may start a call or open the voice room: the group's
    /// calls are on and, when they are for admins only, we are owner or
    /// admin (a modified client skips this).
    ///
    /// # Errors
    /// `Refused` with [`PolicyRule::CallsOff`] or
    /// [`PolicyRule::CallsAdminsOnly`].
    pub fn may_call(&self) -> GroupResult<()> {
        if self.unchecked {
            return Ok(());
        }
        let policy = self.policy()?;
        if !policy.flags.contains(Flags::CALLS_ENABLED) {
            return Err(rule_refusal(PolicyRule::CallsOff));
        }
        if policy.kind == GroupKind::KerRoom {
            if !self.member_perms(self.own_member()?)?.contains(Permissions::START_CALLS) {
                return Err(rule_refusal(PolicyRule::CallsAdminsOnly));
            }
        } else if !policy.may_start_call(self.own_member()?) {
            return Err(rule_refusal(PolicyRule::CallsAdminsOnly));
        }
        Ok(())
    }

    /// Encrypts `content` under our next label.
    ///
    /// # Errors
    /// `Refused` for a message the members would hide (we are muted, the
    /// chat is locked, the slow mode delay is not over).
    pub fn encrypt(&mut self, provider: &Provider, content: &AppContent, msg_id: SentId, now_ms: u64, at: LabelAt<'_>) -> GroupResult<OutgoingDeposit> {
        self.encrypt_carrying(provider, content, None, msg_id, now_ms, at)
    }

    /// [`Self::encrypt`], with a receipt carried beside the content.
    ///
    /// # Errors
    /// As [`Self::encrypt`].
    pub fn encrypt_carrying(
        &mut self,
        provider: &Provider,
        content: &AppContent,
        receipt: Option<&Receipt>,
        msg_id: SentId,
        now_ms: u64,
        at: LabelAt<'_>,
    ) -> GroupResult<OutgoingDeposit> {
        self.encrypt_dated(provider, content, receipt, msg_id, (now_ms, now_ms), at)
    }

    /// Encrypts again, in the current epoch, a message the members refuse
    /// as late ([`Self::is_late`]): same id, same date, today's rights.
    ///
    /// # Errors
    /// As [`Self::encrypt`].
    pub fn encrypt_again(
        &mut self,
        provider: &Provider,
        content: &AppContent,
        receipt: Option<&Receipt>,
        msg_id: SentId,
        (sent_at_ms, now_ms): (u64, u64),
        at: LabelAt<'_>,
    ) -> GroupResult<OutgoingDeposit> {
        let id = self.message_id(self.own_member()?, msg_id);
        if let AppContent::GroupEvent(event) = content {
            self.moderate_own(event, sent_at_ms, id)?;
        }
        let sealed = self.encrypt_dated(provider, content, receipt, msg_id, (sent_at_ms, now_ms), at);
        if let (Err(_), AppContent::GroupEvent(event)) = (&sealed, content) {
            self.own_event_refused(&id, event);
        }
        sealed
    }

    fn encrypt_dated(
        &mut self,
        provider: &Provider,
        content: &AppContent,
        receipt: Option<&Receipt>,
        msg_id: SentId,
        (sent_at_ms, now_ms): (u64, u64),
        at: LabelAt<'_>,
    ) -> GroupResult<OutgoingDeposit> {
        self.check_active()?;
        let me = self.own_member()?;
        // A badge code in a group would go to the fastest.
        if matches!(content, AppContent::BadgeGift(_)) {
            return Err(GroupError::Content(Rejected::Body));
        }
        if !self.unchecked {
            if let Ok(rights) = self.rights_at(self.epoch()) {
                self.gate_content(me, content, sent_at_ms, now_ms, &rights).map_err(rule_refusal)?;
            }
            self.refuse_banned(me)?;
        }
        let (t, schema, body) = content::encode_content(content, self.message_id(me, msg_id)).map_err(GroupError::Content)?;
        self.seal(provider, (t, schema, body), receipt, msg_id, sent_at_ms, at)
    }

    fn seal(
        &mut self,
        provider: &Provider,
        (t, schema, body): (ContentType, u16, Vec<u8>),
        receipt: Option<&Receipt>,
        msg_id: SentId,
        now_ms: u64,
        at: LabelAt<'_>,
    ) -> GroupResult<OutgoingDeposit> {
        self.check_active()?;
        if self.group.pending_proposals() > 0 {
            return Err(GroupError::ProposalsPending);
        }
        self.rebuild(provider)?;
        let epoch = self.group.epoch();
        let keys = self.epochs.iter().find(|r| r.keys.epoch == epoch).map(|r| r.keys.clone()).ok_or(CoreError::NotFound)?;
        let mut app = content::app_message(t, schema, body, &MessageId::from_bytes(*msg_id.as_bytes()), now_ms, None, None);
        if let Some(r) = receipt {
            app = content::with_receipt(app, r);
        }
        app.counter = self.sent;
        app.accepts = at.accepts;
        let mls = self.group.encrypt(provider, &self.leaf, &crate::proto::encode(&app))?;
        let label = keys.make_label(at.slot, at.params.tag_bits(at.slot, keys.class))?;
        let key = keys.envelope_key(&label)?;
        self.sent += 1;
        Ok(OutgoingDeposit { label: Label::from_bytes(label), envelope: seal_envelope(&key, &label, &mls)? })
    }

    /// One commit adding the devices of `key_packages` by reference and
    /// removing every device of `removes` (with their roles).
    ///
    /// # Errors
    /// Checked before any MLS work: `TooManyDevices` past
    /// [`MAX_GROUP_DEVICES`], `UnknownMember`, `CommitPending`,
    /// `ProposalsPending`; `Refused` for a KeyPackage without a valid
    /// certificate for this group or without the policy extension, and for
    /// a commit the group policy forbids us.
    pub fn commit(
        &mut self,
        provider: &Provider,
        key_packages: &[Vec<u8>],
        removes: &[MemberRef],
        today: u32,
    ) -> GroupResult<HandshakeOut> {
        self.commit_with(provider, key_packages, removes, &[], &[], today)
    }

    /// Bans `members`: one commit removing every device of those who are in
    /// the group and installing the new ban list; nobody adds them again.
    ///
    /// # Errors
    /// As [`Self::commit`]; `Refused` without the right to ban (or to
    /// remove, or to manage roles for a role holder), or for a member
    /// banned already.
    pub fn ban(&mut self, provider: &Provider, members: &[MemberRef], today: u32) -> GroupResult<HandshakeOut> {
        let present = self.members();
        let removes: Vec<MemberRef> = members.iter().copied().filter(|m| present.contains(m)).collect();
        let changes: Vec<BanChange> = members.iter().map(|m| BanChange::Ban(*m)).collect();
        self.commit_with(provider, &[], &removes, &changes, &[], today)
    }

    /// Lifts the ban of `members` (they may be added again).
    pub fn unban(&mut self, provider: &Provider, members: &[MemberRef], today: u32) -> GroupResult<HandshakeOut> {
        let changes: Vec<BanChange> = members.iter().map(|m| BanChange::Unban(*m)).collect();
        self.commit_with(provider, &[], &[], &changes, &[], today)
    }

    fn commit_with(
        &mut self,
        provider: &Provider,
        key_packages: &[Vec<u8>],
        removes: &[MemberRef],
        changes: &[BanChange],
        certs: &[MemberCert],
        today: u32,
    ) -> GroupResult<HandshakeOut> {
        self.check_active()?;
        if self.group.has_pending_commit() {
            return Err(GroupError::CommitPending);
        }
        if self.group.pending_proposals() > 0 {
            return Err(GroupError::ProposalsPending);
        }
        let mut leaves = Vec::new();
        let mut removed = Vec::new();
        for &member in removes {
            let of = self.leaves_of(member);
            if of.is_empty() || of.contains(&self.own_leaf()) {
                return Err(GroupError::UnknownMember);
            }
            removed.extend(std::iter::repeat_n(member, of.len()));
            leaves.extend(of);
        }
        self.commit_removing(provider, key_packages, removes, (leaves, removed), changes, certs, None, today)
    }

    /// Grants Kêr room access: one atomic MLS commit adds each certified
    /// device, carries its membership certificate in the authenticated
    /// data and installs the resulting role table. The returned Welcome,
    /// tree and snapshot are for the joiners, as for [`Self::commit`].
    ///
    /// `cert_day` is the day the certificates are judged on
    /// ([`Client::signed_day`](crate::client::Client::signed_day)). Only the
    /// adder judges it: members read the commit on different days, and one
    /// that refused it alone would leave the room.
    ///
    /// # Errors
    /// `Refused` for a KeyPackage/certificate member mismatch, an invalid
    /// certificate, a member without `VIEW`, or a table digest mismatch;
    /// the errors of [`Self::commit`].
    pub fn commit_certified(&mut self, provider: &Provider, joins: &[(Vec<u8>, MemberCert)], removes: &[MemberRef], today: u32, cert_day: u32) -> GroupResult<HandshakeOut> {
        if self.policy()?.kind != GroupKind::KerRoom {
            return Err(rule_refusal(PolicyRule::Malformed));
        }
        if joins.len() > roles::MAX_CERT_CHANGES {
            return Err(rule_refusal(PolicyRule::TooManyRemovals));
        }
        let key_packages: Vec<Vec<u8>> = joins.iter().map(|(kp, _)| kp.clone()).collect();
        let certs: Vec<MemberCert> = joins.iter().map(|(_, cert)| *cert).collect();
        // `cert_valid` knows only the day of the last log entry: in a quiet
        // Kêr that is long ago.
        if !self.unchecked && certs.iter().any(|c| cert_day > c.not_after_day) {
            return Err(rule_refusal(PolicyRule::Cert(crate::ker::KerRule::CertExpired)));
        }
        if !self.unchecked && certs.iter().any(|c| crate::ker::cert::day_of_ms(c.issued_ms) > cert_day) {
            return Err(rule_refusal(PolicyRule::Cert(crate::ker::KerRule::FutureDated)));
        }
        self.commit_with(provider, &key_packages, removes, &[], &certs, today)
    }

    /// Moves a Kêr room's pin to the head of `log` and, in the same MLS
    /// commit, removes up to 16 members banned there or no longer holding
    /// `VIEW`. The pin move and the removal create a new epoch: remaining
    /// members derive new message and subscription-label keys and a removed
    /// device erases its MLS state. `NothingToCommit` when no duty is due.
    pub fn commit_ker_pin(&mut self, provider: &Provider, log: std::sync::Arc<KerLog>, today: u32) -> GroupResult<HandshakeOut> {
        if self.policy()?.kind != GroupKind::KerRoom {
            return Err(rule_refusal(PolicyRule::Malformed));
        }
        let log_root = log.root_at(log.size()).ok_or_else(|| rule_refusal(PolicyRule::PinMismatch))?;
        let pin = KerPin { ker: log.ker(), log_size: log.size(), log_root, table_digest: [0; 32], table_count: 0 };
        let state = policy::state_at_pin(&log, log.size()).map_err(rule_refusal)?;
        let own = self.own_member()?;
        let owner = state.owner_member();
        let room: [u8; 32] = self.id().try_into().map_err(|_| rule_refusal(PolicyRule::Malformed))?;
        let mut table = self.table.clone();
        table.retain_valid(&state, |_| true);
        let removes: Vec<MemberRef> = self
            .members()
            .into_iter()
            .filter(|member| *member != own && Some(*member) != owner)
            .filter(|member| state.bans.contains(member) || !room_perms(&state, &room, &table, *member).contains(Permissions::VIEW))
            .take(policy::MAX_REMOVALS_PER_COMMIT)
            .collect();
        let current = self.policy()?.ker.ok_or_else(|| rule_refusal(PolicyRule::Malformed))?;
        if removes.is_empty() && current.log_size == pin.log_size && current.log_root == pin.log_root {
            return Err(GroupError::NothingToCommit);
        }
        let previous = self.ker.replace(log);
        let outcome = self.commit_with_pin(provider, &[], &removes, Some(pin), today);
        if outcome.is_err() {
            self.ker = previous;
        }
        outcome
    }

    fn commit_with_pin(&mut self, provider: &Provider, key_packages: &[Vec<u8>], removes: &[MemberRef], pin: Option<KerPin>, today: u32) -> GroupResult<HandshakeOut> {
        self.check_active()?;
        if self.group.has_pending_commit() {
            return Err(GroupError::CommitPending);
        }
        if self.group.pending_proposals() > 0 {
            return Err(GroupError::ProposalsPending);
        }
        let mut leaves = Vec::new();
        let mut removed = Vec::new();
        for &member in removes {
            let of = self.leaves_of(member);
            if of.is_empty() || of.contains(&self.own_leaf()) {
                return Err(GroupError::UnknownMember);
            }
            removed.extend(std::iter::repeat_n(member, of.len()));
            leaves.extend(of);
        }
        self.commit_removing(provider, key_packages, removes, (leaves, removed), &[], &[], pin, today)
    }

    /// Removes one other device of our own member (a revoked household
    /// device), by the SHA-256 of its signature key; our member stays.
    ///
    /// # Errors
    /// `UnknownMember` when no such device of ours is in the group; those
    /// of [`Self::commit`].
    pub fn remove_own_device(&mut self, provider: &Provider, key_hash: &[u8; 32], today: u32) -> GroupResult<HandshakeOut> {
        self.check_active()?;
        if self.group.has_pending_commit() {
            return Err(GroupError::CommitPending);
        }
        if self.group.pending_proposals() > 0 {
            return Err(GroupError::ProposalsPending);
        }
        let own = self.own_member()?;
        let own_leaf = self.own_leaf();
        let leaf = self
            .leaves_of(own)
            .into_iter()
            .filter(|&l| l != own_leaf)
            .find(|&l| self.group.signature_key_at(l).is_some_and(|k| crate::kdf::ct_eq(&crate::kdf::sha256(&[&k]), key_hash)))
            .ok_or(GroupError::UnknownMember)?;
        self.commit_removing(provider, &[], &[], (vec![leaf], vec![own]), &[], &[], None, today)
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_removing(
        &mut self,
        provider: &Provider,
        key_packages: &[Vec<u8>],
        removes: &[MemberRef],
        (leaves, removed): (Vec<u32>, Vec<MemberRef>),
        changes: &[BanChange],
        certs: &[MemberCert],
        pin: Option<KerPin>,
        today: u32,
    ) -> GroupResult<HandshakeOut> {
        let wanted = self.devices() + key_packages.len() - leaves.len();
        if wanted > MAX_GROUP_DEVICES {
            return Err(GroupError::TooManyDevices { limit: MAX_GROUP_DEVICES, wanted });
        }
        let group_id = self.id();
        let mut validated: Vec<KeyPackage> = Vec::with_capacity(key_packages.len());
        let mut added = Vec::with_capacity(key_packages.len());
        let own = self.own_member()?;
        for bytes in key_packages {
            let (kp, view) = validate_key_package(provider, bytes, Roster::Group, &group_id, today)?;
            let member = member_of(&view.owner);
            let key = kp.leaf_node().signature_key().as_slice();
            if self.group.removed_keys().iter().any(|(k, _)| k.as_slice() == key) {
                return Err(GroupError::Refused(Refusal::Policy(PolicyFault::RemovedDevice)));
            }
            if member != own && !self.leaves_of(member).is_empty() {
                return Err(GroupError::Refused(Refusal::Policy(PolicyFault::ForeignDevice)));
            }
            added.push(member);
            validated.push(kp);
        }
        let gate = self.gate()?;
        let is_ker = gate.policy.kind == GroupKind::KerRoom;
        if !certs.is_empty() {
            if !is_ker || certs.len() != key_packages.len() || certs.len() > roles::MAX_CERT_CHANGES {
                return Err(rule_refusal(PolicyRule::Malformed));
            }
            for (cert, member) in certs.iter().zip(&added) {
                if cert.member != *member {
                    return Err(rule_refusal(PolicyRule::Cert(crate::ker::KerRule::CertForeign)));
                }
            }
        }
        if pin.is_some() && !is_ker {
            return Err(rule_refusal(PolicyRule::Malformed));
        }
        // The members judge an Add at the room's pin. We also judge it at
        // the head of the log we read: someone banned since
        // the pin moved is not let in by an honest adder.
        if is_ker && !added.is_empty() && !self.unchecked {
            let log = self.ker.as_ref().ok_or_else(|| rule_refusal(PolicyRule::PinUnread))?;
            let head = policy::state_at_pin(log, log.size()).map_err(rule_refusal)?;
            let mut table = self.table.clone();
            table.apply_certs(&head, certs, |_| true).map_err(rule_refusal)?;
            if added.iter().any(|m| head.bans.contains(m)) {
                return Err(rule_refusal(PolicyRule::Banned));
            }
            if added.iter().any(|m| !room_perms(&head, &gate.room, &table, *m).contains(Permissions::VIEW)) {
                return Err(rule_refusal(PolicyRule::InviteNotAllowed));
            }
        }
        let roles_left = gate.policy.roles().iter().any(|r| removes.contains(&r.member));
        let mut new_policy = roles_left.then(|| gate.policy.without(removes));
        if !changes.is_empty() {
            let bans = self.bans.apply(changes).map_err(rule_refusal)?;
            new_policy = Some(bans.stamp(new_policy.as_ref().unwrap_or(&gate.policy)));
        }
        if is_ker {
            let mut base = new_policy.clone().unwrap_or_else(|| gate.policy.clone());
            if let Some(pin) = pin {
                base.ker = Some(pin);
            }
            let (_, state) = gate.ker_state(&base).map_err(rule_refusal)?;
            let after = gate.after(&added, &removed, &[]);
            let mut table = self.table.clone();
            if !self.unchecked {
                table.apply_certs(&state, certs, |member| after.contains_key(&member)).map_err(rule_refusal)?;
            }
            table.retain_valid(&state, |member| after.contains_key(&member));
            let stamped = table.stamp(&base);
            if stamped != gate.policy || new_policy.is_some() || pin.is_some() {
                new_policy = Some(stamped);
            }
        }
        // The rules first, on the policy as built: one that drops the
        // owner's role does not even encode.
        let committer = self.own_member()?;
        let change = CommitChange { committer, added: &added, removed: &removed, left: &[], new_policy: new_policy.as_ref() };
        let view = self.own_view(&added, &removed, &[], new_policy.as_ref(), changes, certs)?;
        let outcome = if self.unchecked {
            CommitOutcome { committer, bans: self.bans.clone(), table: self.table.clone(), log: Vec::new() }
        } else {
            gate.check_policy(&change).map_err(rule_refusal)?;
            gate.check(&view).map_err(violation_refusal)?
        };
        let out = self.commit_proposing(provider, &validated, &leaves, new_policy.as_ref(), view.aad);
        self.pending_outcome = out.is_ok().then_some(outcome);
        out
    }

    /// Replaces the group policy (roles, settings) in one commit.
    ///
    /// # Errors
    /// `Refused` with the rule our own role breaks, `CommitPending`,
    /// `ProposalsPending`.
    pub fn set_policy(&mut self, provider: &Provider, next: &Policy) -> GroupResult<HandshakeOut> {
        self.check_active()?;
        if self.group.has_pending_commit() {
            return Err(GroupError::CommitPending);
        }
        if self.group.pending_proposals() > 0 {
            return Err(GroupError::ProposalsPending);
        }
        let gate = self.gate()?;
        let outcome = gate.check(&self.own_view(&[], &[], &[], Some(next), &[], &[])?).map_err(violation_refusal)?;
        let out = self.commit_proposing(provider, &[], &[], Some(next), Vec::new())?;
        self.pending_outcome = Some(outcome);
        Ok(out)
    }

    /// Locks the chat (only role holders write) or opens it again.
    pub fn set_locked(&mut self, provider: &Provider, locked: bool) -> GroupResult<HandshakeOut> {
        let mut next = self.policy()?;
        next.flags = if locked { next.flags.with(Flags::CHAT_LOCKED) } else { next.flags.without(Flags::CHAT_LOCKED) };
        self.set_policy(provider, &next)
    }

    /// Sets the slow mode delay of plain members (0: off).
    pub fn set_slow_mode(&mut self, provider: &Provider, seconds: u16) -> GroupResult<HandshakeOut> {
        let mut next = self.policy()?;
        next.slow_mode_s = seconds;
        self.set_policy(provider, &next)
    }

    /// Gives `member` a role, or takes it back (`None`).
    pub fn set_role(&mut self, provider: &Provider, member: MemberRef, role: Option<GroupRole>) -> GroupResult<HandshakeOut> {
        if !self.members().contains(&member) {
            return Err(GroupError::UnknownMember);
        }
        let next = self.policy()?.with_role(member, role).map_err(rule_refusal)?;
        self.set_policy(provider, &next)
    }

    /// A commit with an update path and nothing else: fresh keys for our
    /// leaf and our direct path (post-compromise security, and the tree
    /// repair of [`Self::update_due`]).
    ///
    /// # Errors
    /// `CommitPending`, `ProposalsPending`, `Removed`.
    pub fn self_update(&mut self, provider: &Provider) -> GroupResult<HandshakeOut> {
        self.check_active()?;
        if self.group.has_pending_commit() {
            return Err(GroupError::CommitPending);
        }
        if self.group.pending_proposals() > 0 {
            return Err(GroupError::ProposalsPending);
        }
        let (commit, _) = self.group.commit_by_reference_with(provider, &self.leaf, &[], None, true)?;
        self.pending_outcome = None;
        Ok(HandshakeOut { proposals: Vec::new(), commit, welcome: None, joiners: 0 })
    }

    /// Commits the leave proposals queued in this epoch; the roles of
    /// members whose last device leaves go in the same commit.
    ///
    /// # Errors
    /// `NothingToCommit` without a queued leave, `CommitPending`,
    /// `Refused` for a leave the policy forbids (checked when it was
    /// queued, again here).
    pub fn commit_leaves(&mut self, provider: &Provider) -> GroupResult<HandshakeOut> {
        self.check_active()?;
        if self.group.has_pending_commit() {
            return Err(GroupError::CommitPending);
        }
        let leaving = self.group.pending_leaves();
        if leaving.is_empty() {
            return Err(GroupError::NothingToCommit);
        }
        let owners: BTreeMap<u32, MemberRef> = self.group.owners().into_iter().map(|(l, o)| (l, member_of(&o))).collect();
        let left: Vec<MemberRef> = leaving.iter().filter_map(|l| owners.get(l).copied()).collect();
        let gate = self.gate()?;
        let gone: Vec<MemberRef> = left.iter().copied().filter(|m| self.leaves_of(*m).iter().all(|l| leaving.contains(l))).collect();
        let roles_left = gate.policy.roles().iter().any(|r| gone.contains(&r.member));
        let mut new_policy = roles_left.then(|| gate.policy.without(&gone));
        if gate.policy.kind == GroupKind::KerRoom {
            let (_, state) = gate.ker_state(&gate.policy).map_err(rule_refusal)?;
            let after = gate.after(&[], &[], &left);
            let mut table = self.table.clone();
            table.retain_valid(&state, |member| after.contains_key(&member));
            let stamped = table.stamp(&gate.policy);
            if stamped != gate.policy {
                new_policy = Some(stamped);
            }
        }
        let outcome = gate.check(&self.own_view(&[], &[], &left, new_policy.as_ref(), &[], &[])?).map_err(violation_refusal)?;
        let extensions = new_policy.as_ref().map(|p| group_context_extensions(p.encode())).transpose()?;
        let (commit, _) = self.group.commit_by_reference_with(provider, &self.leaf, &[], extensions, false)?;
        self.pending_outcome = Some(outcome);
        Ok(HandshakeOut { proposals: Vec::new(), commit, welcome: None, joiners: 0 })
    }

    /// Asks to leave: a Remove proposal of our leaf under our next label.
    /// A member commits it; until then this device sends nothing more. A
    /// commit that does not remove us voids the proposal: ask again in the
    /// new epoch ([`Self::leave_due`]).
    ///
    /// # Errors
    /// `Refused` for the owner's last device, `CommitPending`, `Removed`.
    pub fn leave(&mut self, provider: &Provider, at: LabelAt<'_>) -> GroupResult<OutgoingDeposit> {
        self.check_active()?;
        if self.group.has_pending_commit() {
            return Err(GroupError::CommitPending);
        }
        // Members refuse it; asking would only repeat at every epoch.
        let me = self.own_member()?;
        if self.policy()?.role_of(me) == Some(GroupRole::Owner) && self.leaves_of(me).len() <= 1 {
            return Err(rule_refusal(PolicyRule::OwnerLeft));
        }
        self.rebuild(provider)?;
        let epoch = self.group.epoch();
        let keys = self.epochs.iter().find(|r| r.keys.epoch == epoch).map(|r| r.keys.clone()).ok_or(CoreError::NotFound)?;
        let mls = self.group.leave(provider, &self.leaf)?;
        self.leave_epoch = Some(self.epoch());
        // A proposal carries no counter: our next message takes this one's.
        let label = keys.make_label(at.slot, at.params.tag_bits(at.slot, keys.class))?;
        let key = keys.envelope_key(&label)?;
        Ok(OutgoingDeposit { label: Label::from_bytes(label), envelope: seal_envelope(&key, &label, &mls)? })
    }

    /// Whether we asked to leave: the members commit it, not us.
    #[must_use]
    pub fn is_leaving(&self) -> bool {
        !self.removed && self.leave_epoch.is_some()
    }

    /// Whether our leave was voided by a commit that kept us: ask again
    /// with [`Self::leave`].
    #[must_use]
    pub fn leave_due(&self) -> bool {
        !self.removed && self.leave_epoch.is_some_and(|e| e != self.epoch())
    }

    /// Our last message of `epoch` was not deposited: the next one takes
    /// its counter, so the members see no gap.
    pub(crate) fn unsend(&mut self, epoch: u64) {
        if self.group.epoch() == epoch {
            self.sent = self.sent.saturating_sub(1);
        }
    }

    /// Messages this device sent in the current epoch.
    #[must_use]
    pub fn sent_this_epoch(&self) -> u64 {
        self.sent
    }

    /// The ratchet tree of the current epoch, for joiners: export it after
    /// the adding commit is merged.
    pub fn export_tree(&self) -> GroupResult<Vec<u8>> {
        Ok(self.group.export_tree()?)
    }

    pub fn tree_shape(&self) -> GroupResult<TreeShape> {
        Ok(self.group.tree_shape()?)
    }

    /// Whether this device should send a [`Self::self_update`] now: it is
    /// the lowest device under a subtree of at least
    /// [`HYGIENE_SUBTREE_LEAVES`] slots whose root is blank or has
    /// unmerged leaves.
    pub fn update_due(&self) -> GroupResult<bool> {
        Ok(self.repair_level()?.is_some())
    }

    /// The level of the largest subtree our self update would repair
    /// ([`TreeShape::repair_level`]): higher levels should go first.
    pub fn repair_level(&self) -> GroupResult<Option<u32>> {
        if self.removed {
            return Ok(None);
        }
        Ok(self.tree_shape()?.repair_level(self.own_leaf(), HYGIENE_SUBTREE_LEAVES))
    }

    /// The invites this device holds as an admin.
    #[must_use]
    pub fn invites(&self) -> &InviteDesk {
        &self.invites
    }

    pub fn invites_mut(&mut self) -> &mut InviteDesk {
        &mut self.invites
    }

    /// Leave proposals queued in this epoch, waiting for a commit.
    #[must_use]
    pub fn leaves_pending(&self) -> usize {
        self.group.pending_leaves().len()
    }

    /// Creates an invite link to this group. Refused unless our member may
    /// invite: every member would refuse the commit adding its joiners.
    pub fn create_invite(&mut self, title: &str, uses: u16, approval: bool, days: u32, today: u32) -> GroupResult<NewInvite> {
        self.check_active()?;
        let policy = self.policy()?;
        let me = self.own_member()?;
        let perms = policy.permissions_of(me);
        if !self.unchecked {
            if !perms.contains(Permissions::INVITE) {
                return Err(rule_refusal(PolicyRule::InviteNotAllowed));
            }
            // The members refuse an add by someone who may not approve.
            if !approval && policy.join == JoinRule::Approval && !perms.contains(Permissions::APPROVE) {
                return Err(rule_refusal(PolicyRule::ApprovalRequired));
            }
        }
        // Devices of members who may approve read each KeyPackage object.
        let approvers: usize = self
            .member_devices()
            .into_iter()
            .filter(|(m, _)| *m == me || policy.permissions_of(*m).contains(Permissions::APPROVE))
            .map(|(_, n)| n)
            .sum();
        let approvers = u16::try_from(approvers.clamp(1, usize::from(bundle::MAX_CHUNK_READS))).map_err(|_| CoreError::TooLarge)?;
        let group_id: [u8; 32] = self.id().try_into().map_err(|_| CoreError::Invalid)?;
        let options = InviteOptions { title: title.to_owned(), uses, approval, days, approvers };
        Ok(self.invites.create(group_id, policy.kind, &options, today)?)
    }

    /// Our own sends, commits and invites skip the policy from now on, as
    /// a modified client's would.
    #[cfg(any(test, feature = "hostile"))]
    pub fn ignore_own_checks(&mut self) {
        self.unchecked = true;
    }

    /// Takes an invite shared by another admin.
    pub fn adopt_invite(&mut self, secret: crate::model::InviteSecret, uses: u16, approval: bool, expires_day: crate::model::Day, today: u32) -> GroupResult<InviteId> {
        Ok(self.invites.adopt(secret, uses, approval, expires_day, today)?)
    }

    /// Revokes an invite; returns the card's object id and delete
    /// capability.
    pub fn revoke_invite(&mut self, id: InviteId) -> GroupResult<([u8; 32], [u8; 32])> {
        Ok(self.invites.revoke(id)?)
    }

    /// Request label keys of our live invites.
    #[must_use]
    pub fn request_keys(&self, today: u32) -> Vec<EpochKeys> {
        if self.removed {
            return Vec::new();
        }
        self.invites.keys_to_watch(today)
    }

    /// Opens a join request under a label of [`Self::request_keys`]; every
    /// refusal is counted in [`InviteDesk::drops`].
    pub fn open_request(&mut self, label: &Label, envelope: &[u8], today: u32) -> Result<OpenedRequest, InviteFault> {
        self.invites.open(label, envelope, today)
    }

    /// Accepts join requests: one commit adding the devices of their
    /// KeyPackages (fetched from the requests' objects), one use of each
    /// invite counted. Nothing is counted when the commit is refused.
    ///
    /// # Errors
    /// `Invite` when an invite was revoked, expired or used up meanwhile;
    /// the errors of [`Self::commit`].
    pub fn approve(&mut self, provider: &Provider, requests: &[(InviteId, Vec<u8>)], today: u32) -> GroupResult<HandshakeOut> {
        let mut trial = self.invites.clone();
        for (invite, _) in requests {
            if let Err(fault) = trial.accept(*invite, today) {
                self.invites.count(fault);
                return Err(GroupError::Invite(fault));
            }
        }
        let kps: Vec<Vec<u8>> = requests.iter().map(|(_, kp)| kp.clone()).collect();
        let out = self.commit(provider, &kps, &[], today)?;
        self.invites = trial;
        Ok(out)
    }

    /// Which of `invites` (one per request, in order) still admit their
    /// request: a link's uses can run out partway through a batch.
    #[must_use]
    pub fn admitted(&self, invites: &[InviteId], today: u32) -> Vec<bool> {
        let mut trial = self.invites.clone();
        invites.iter().map(|invite| trial.accept(*invite, today).is_ok()).collect()
    }

    /// Whether the device of `key_package` is already in the group: its
    /// request was accepted by another approver first. Counted as a
    /// replayed request.
    pub fn joined_already(&mut self, provider: &Provider, key_package: &[u8], today: u32) -> bool {
        let joined = validate_key_package(provider, key_package, Roster::Group, &self.id(), today)
            .is_ok_and(|(kp, _)| self.group.has_signature_key(kp.leaf_node().signature_key().as_slice()));
        if joined {
            self.invites.count(InviteFault::Replayed);
        }
        joined
    }

    /// Whether the device of `key_package` belongs to a banned member: its
    /// request is refused without spoiling the batch it came in.
    pub fn is_banned(&mut self, provider: &Provider, key_package: &[u8], today: u32) -> bool {
        let banned = validate_key_package(provider, key_package, Roster::Group, &self.id(), today).is_ok_and(|(_, view)| self.bans.contains(&member_of(&view.owner)));
        if banned {
            self.drops.policy_rejected += 1;
        }
        banned
    }

    fn commit_proposing(&mut self, provider: &Provider, adds: &[KeyPackage], leaves: &[u32], policy: Option<&Policy>, aad: Vec<u8>) -> GroupResult<HandshakeOut> {
        let extensions = policy.map(|p| group_context_extensions(p.encode())).transpose()?;
        // OpenMLS consumes the group's AAD when it creates a proposal.
        // Proposals carry no application commit data; set ours only after
        // all Add proposals, immediately before building the commit.
        self.group.set_aad(Vec::new());
        let mut proposals = Vec::with_capacity(adds.len());
        for kp in adds {
            match self.group.propose_add(provider, &self.leaf, kp) {
                Ok(p) => proposals.push(p),
                Err(e) => {
                    self.group.clear_pending_proposals(provider)?;
                    return Err(e.into());
                }
            }
        }
        // Alone in the group, an update path costs no encryption and sets
        // the parents of our direct path for every joiner.
        let alone = self.devices() == 1;
        self.group.set_aad(aad);
        let (commit, welcome) = match self.group.commit_by_reference_with(provider, &self.leaf, leaves, extensions, alone) {
            Ok(out) => out,
            Err(e) => {
                self.group.clear_pending_proposals(provider)?;
                return Err(e.into());
            }
        };
        Ok(HandshakeOut { proposals, commit, welcome, joiners: adds.len() })
    }

    /// Seals our pending commit, and the proposals it references, for the
    /// other devices, with the pointer deposits that order them. `None`
    /// when no other device exists: the commit is then confirmed at once.
    pub fn seal_commit(
        &mut self,
        provider: &Provider,
        out: &HandshakeOut,
        msg_id: SentId,
        max_replicas: ReplicaCount,
        now_ms: u64,
        at: LabelAt<'_>,
    ) -> GroupResult<Option<SealedHandshake>> {
        let recipients = self.devices() - 1;
        if recipients == 0 {
            return Ok(None);
        }
        let audience = Audience {
            recipients: u32::try_from(recipients).map_err(|_| CoreError::TooLarge)?,
            max_replicas,
            ttl_hours: HANDSHAKE_TTL_HOURS,
        };
        let proposals = if out.proposals.is_empty() {
            None
        } else {
            let sealed = bundle::seal(BundleKind::Proposals, &encode_proposals(&out.proposals)?, audience, now_ms)?;
            let body = sealed.manifest.encode().to_vec();
            let id = SentId::draw()?;
            let pointer = self.seal(provider, (ContentType::HandshakeObject, HANDSHAKE_SCHEMA_BUNDLE, body), None, id, now_ms, at)?;
            Some((sealed, pointer))
        };
        let sealed = bundle::seal(BundleKind::Commit, &out.commit, audience, now_ms)?;
        let body = sealed.manifest.encode().to_vec();
        let pointer = self.seal(provider, (ContentType::HandshakeObject, HANDSHAKE_SCHEMA_BUNDLE, body), None, msg_id, now_ms, at)?;
        self.pending_pointer = Some(*pointer.label.as_bytes());
        Ok(Some(SealedHandshake { proposals, commit: sealed, pointer }))
    }

    /// Our pending commit was ordered (its pointer confirmed by the feed at
    /// `seq`; `None` when no other device needed one): it takes effect.
    pub fn confirm_own_commit(&mut self, provider: &Provider, seq: Option<u64>, now_ms: u64) -> GroupResult<()> {
        self.check_active()?;
        let (ended, rights) = (self.epoch(), self.rights_at(self.epoch()).ok());
        self.group.merge_pending_at(provider, seq)?;
        if let Some(rights) = rights {
            self.end_epoch(ended, seq, rights, now_ms);
        }
        if let Some(outcome) = self.pending_outcome.take() {
            self.record(outcome, now_ms);
        }
        self.on_new_epoch(provider, false, now_ms)
    }

    /// Seals a Welcome for `joiners` devices; returns what each of them
    /// is given, in the order of the KeyPackages of the commit.
    pub fn seal_welcome(
        welcome: &[u8],
        joiners: usize,
        max_replicas: ReplicaCount,
        now_ms: u64,
    ) -> GroupResult<(SealedBundle, Vec<Carried>)> {
        Self::seal_for_joiners(BundleKind::Welcome, welcome, joiners, max_replicas, now_ms)
    }

    /// Seals the ratchet tree ([`Self::export_tree`]) for the `joiners` of
    /// one commit, as [`Self::seal_welcome`] does the Welcome.
    pub fn seal_tree(tree: &[u8], joiners: usize, max_replicas: ReplicaCount, now_ms: u64) -> GroupResult<(SealedBundle, Vec<Carried>)> {
        Self::seal_for_joiners(BundleKind::RatchetTree, tree, joiners, max_replicas, now_ms)
    }

    fn seal_for_joiners(
        kind: BundleKind,
        content: &[u8],
        joiners: usize,
        max_replicas: ReplicaCount,
        now_ms: u64,
    ) -> GroupResult<(SealedBundle, Vec<Carried>)> {
        let recipients = u32::try_from(joiners).map_err(|_| CoreError::TooLarge)?;
        let audience = Audience { recipients, max_replicas, ttl_hours: HANDSHAKE_TTL_HOURS };
        let sealed = bundle::seal(kind, content, audience, now_ms)?;
        let positions: Vec<u32> = (0..recipients).collect();
        let carried = sealed
            .manifest
            .assign_replicas(&positions)?
            .into_iter()
            .map(|(_, replica)| sealed.carried(replica))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((sealed, carried))
    }

    /// Handles one verified feed item, at `seq`, under a label this device
    /// watches. Every refusal is counted.
    pub fn receive(&mut self, provider: &Provider, label: &Label, envelope: &[u8], seq: u64, today: u32, now_ms: u64) -> GroupResult<Received> {
        let outcome = self.receive_checked(provider, label, envelope, seq, today, now_ms);
        match &outcome {
            Err(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(_)))) => self.drops.policy_rejected += 1,
            Ok(Received::Hidden { .. }) => self.drops.hidden += 1,
            Err(GroupError::UnknownLabel) => self.drops.unknown_label += 1,
            Err(GroupError::WrongKey) => self.drops.wrong_key += 1,
            Err(GroupError::WrongSender) => self.drops.wrong_sender += 1,
            Err(GroupError::Content(_)) => self.drops.malformed += 1,
            Err(GroupError::Core(_)) => self.drops.mls_refused += 1,
            Err(GroupError::Bundle(_)) => self.drops.bundle_refused += 1,
            Ok(Received::Content { content: AppContent::Unsupported { .. }, .. }) => self.drops.unsupported += 1,
            _ => {}
        }
        outcome
    }

    fn receive_checked(&mut self, provider: &Provider, label: &Label, envelope: &[u8], seq: u64, today: u32, now_ms: u64) -> GroupResult<Received> {
        self.check_active()?;
        // Ours the feed put before this item come first, as for the others.
        self.order_own_mutes(seq);
        let label = *label.as_bytes();
        let index = self.epochs.iter().position(|r| r.keys.matches(&label)).ok_or(GroupError::UnknownLabel)?;
        let key = self.epochs[index].keys.envelope_key(&label)?;
        let mls = open_envelope(&key, &label, envelope).map_err(|_| GroupError::WrongKey)?;
        let epoch = self.epochs[index].keys.epoch;
        if self.is_late(epoch, seq) {
            return Err(GroupError::Refused(self.group.refuse(Refusal::OlderEpoch)));
        }
        // Commits travel as bundles in feed order, never in an envelope:
        // one found here is refused before MLS sees it. The only proposal
        // an envelope may carry is a leave, judged by the policy.
        if is_commit(&mls)? {
            return Err(GroupError::Content(Rejected::Header));
        }
        // A group without a policy (written before policies) accepts no
        // proposal; its messages still read.
        let gate = self.gate();
        let leave_only = |view: &StagedCommitView| {
            if view.added.is_empty() && view.removed.is_empty() && view.left.len() == 1 {
                gate.as_ref().map_err(|_| PolicyViolation::NotAllowed)?.check_leave(view)
            } else {
                Err(PolicyViolation::NotAllowed)
            }
        };
        let event = self.group.process_with(provider, &mls, Some(seq), today, &leave_only)?;
        let (sender_leaf, owner, data) = match event {
            GroupEvent::Application { sender_leaf, owner, data } => (sender_leaf, owner, data),
            GroupEvent::ProposalQueued { sender_leaf } => {
                let member = self.group.owners().into_iter().find(|(l, _)| *l == sender_leaf).map(|(_, o)| member_of(&o)).ok_or(GroupError::WrongSender)?;
                return Ok(Received::LeaveProposed { member, leaf: sender_leaf });
            }
            GroupEvent::CommitMerged { .. } => return Err(GroupError::Content(Rejected::Header)),
        };
        // Every message moves the sender's counter, even one refused next.
        if let Ok(app) = crate::proto::decode::<crate::proto::AppMessage>(&data) {
            self.note_counter(index, sender_leaf, app.counter, now_ms);
        }
        let incoming = content::decode_as(&data, |sent| self.message_id(member_of(&owner), sent)).map_err(GroupError::Content)?;
        match incoming.body {
            // Named from the credential of the message's epoch: a late
            // message of a removed device, or of a leaf another device took
            // since, keeps its author.
            // 1:1 only, in every kind of group.
            Body::Content(AppContent::BadgeGift(_)) => Err(GroupError::Content(Rejected::Body)),
            Body::Content(content) => {
                let sender = member_of(&owner);
                let rights = self.rights_at(epoch);
                if let AppContent::GroupEvent(event) = &content {
                    let rights = rights.as_ref().map_err(Clone::clone)?;
                    if let Some(moderated) = self.moderate(sender, event, now_ms, rights, Place::Feed(seq, incoming.sent_at_ms))? {
                        return Ok(moderated);
                    }
                }
                // A group without a policy judges no content.
                if let Some(Err(rule)) = rights.ok().map(|rights| self.gate_content(sender, &content, incoming.sent_at_ms, now_ms, &rights)) {
                    return Ok(Received::Hidden { sender, rule });
                }
                Ok(Received::Content { sender, sender_leaf, msg_id: incoming.msg_id, sent_at_ms: incoming.sent_at_ms, content, receipt: incoming.receipt, accepts: incoming.accepts })
            }
            Body::Attachment(body) => {
                let sender = member_of(&owner);
                // Judged with the rights of its epoch, as a text is.
                let rights = self.rights_at(epoch).ok();
                if let Err(rule) = self.gate_post(sender, FILE, incoming.sent_at_ms, now_ms, rights.as_ref()) {
                    return Ok(Received::Hidden { sender, rule });
                }
                Ok(Received::Attachment { sender, sender_leaf, msg_id: incoming.msg_id, sent_at_ms: incoming.sent_at_ms, body, receipt: incoming.receipt, accepts: incoming.accepts })
            }
            // Receipts ride only on content.
            _ if incoming.receipt.is_some() => Err(GroupError::Content(Rejected::Header)),
            Body::HandshakeBundle(manifest) => {
                if !matches!(manifest.kind, BundleKind::Commit | BundleKind::Proposals) {
                    return Err(GroupError::Bundle(BundleError::WrongKind));
                }
                let own = self.own_leaf();
                let others: Vec<u32> = self.group.leaves().into_iter().filter(|&l| l != sender_leaf).collect();
                let replica = manifest
                    .assign_replicas(&others)?
                    .into_iter()
                    .find(|(l, _)| *l == own)
                    .map(|(_, r)| r)
                    .ok_or(GroupError::Bundle(BundleError::BadReplica))?;
                Ok(match manifest.kind {
                    BundleKind::Proposals => Received::Proposals { proposer_leaf: sender_leaf, manifest, replica },
                    _ => Received::Commit { committer_leaf: sender_leaf, manifest, replica },
                })
            }
            Body::Call(control) => {
                let sender = member_of(&owner);
                if matches!(control, content::CallControl::Invite(_)) {
                    let rights = self.rights_at(epoch)?;
                    let policy = &rights.policy;
                    if !policy.flags.contains(Flags::CALLS_ENABLED) {
                        return Ok(Received::Hidden { sender, rule: PolicyRule::CallsOff });
                    }
                    let may_start = if policy.kind == GroupKind::KerRoom {
                        self.ker_perms(&rights, sender).is_ok_and(|perms| perms.contains(Permissions::START_CALLS))
                    } else {
                        policy.may_start_call(sender)
                    };
                    if !may_start {
                        return Ok(Received::Hidden { sender, rule: PolicyRule::CallsAdminsOnly });
                    }
                }
                Ok(Received::Call { sender, sent_at_ms: incoming.sent_at_ms, control })
            }
            Body::Handshake(_) => Err(GroupError::Content(Rejected::Header)),
        }
    }

    /// Applies a mute, an unmute or a moderator delete of `actor`, judged
    /// by `rights`; `None` for other events.
    fn moderate(&mut self, actor: MemberRef, event: &RoomEvent, now_ms: u64, rights: &Rights, place: Place) -> GroupResult<Option<Received>> {
        let Rights { policy, table } = rights;
        let (perms, ker_moderation) = if policy.kind == GroupKind::KerRoom {
            let (room, state) = self.ker_judge(policy).map_err(rule_refusal)?;
            let top = ker_top(&state, table, actor);
            (room_perms(&state, &room, table, actor), Some((state, top)))
        } else {
            (policy.permissions_of(actor), None)
        };
        // A role holder is moderated only by who may manage roles. In a
        // Kêr room a PutStaff target is moderated only by staff above it.
        let may = |right: Permissions, target: Option<MemberRef>| {
            perms.contains(right)
                && match (&ker_moderation, target) {
                    (Some((state, top)), Some(target)) => {
                        let staff = state.staff.values().find(|entry| entry.member == target);
                        staff.is_none_or(|entry| {
                            let target_top = state.roles.keys().filter(|id| entry.roles & (1u32 << **id) != 0).min().copied();
                            *top == crate::ker::Top::Owner || target_top.is_some_and(|id| top.above(id))
                        })
                    }
                    (Some(_), None) => true,
                    (None, target) => target.is_none_or(|t| policy.role_of(t).is_none() || perms.contains(Permissions::MANAGE_ROLES)),
                }
        };
        let pin_right = if ker_moderation.is_some() { Permissions::PIN } else { Permissions::DELETE_ANY };
        match event {
            RoomEvent::Mute { member, .. } | RoomEvent::Unmute { member } if may(Permissions::MUTE, Some(*member)) => {
                let until_ms = if let RoomEvent::Mute { until_ms, .. } = event { *until_ms } else { 0 };
                // Of members only: any other name would fill the list.
                if !self.members().contains(member) {
                    return Err(rule_refusal(PolicyRule::ModerationNotAllowed));
                }
                match place {
                    Place::Feed(seq, sent_ms) => self.mark_mute(*member, MuteMark { until_ms, seq, by: Some(actor) }, sent_ms),
                    Place::Own(msg_id) => {
                        if self.own_mutes.len() >= MAX_OWN_MUTES {
                            self.own_mutes.remove(0);
                        }
                        self.own_mutes.push(OwnMute { msg_id, member: *member, until_ms, sent_ms: now_ms, epoch: self.epoch(), seq: None });
                    }
                }
            }
            RoomEvent::ModeratorDelete { .. } if may(Permissions::DELETE_ANY, None) => {}
            // Kêr rooms use their PIN right; classic and community groups
            // keep the existing moderator-delete rule.
            RoomEvent::Pin { .. } | RoomEvent::Unpin { .. } if may(pin_right, None) => {
                return Ok(Some(Received::Moderated { actor, event: event.clone() }));
            }
            // The description and the image: who may manage the policy (no
            // admin log line). The title is not used.
            RoomEvent::Metadata { description, icon, .. } => {
                if !may(Permissions::MANAGE_POLICY, None) {
                    return Err(rule_refusal(PolicyRule::PolicyNotAllowed));
                }
                self.info = GroupInfo::checked(description.clone(), icon.clone()).map_err(rule_refusal)?;
                self.icon_retry_at = 0;
                return Ok(Some(Received::Moderated { actor, event: event.clone() }));
            }
            RoomEvent::Mute { .. } | RoomEvent::Unmute { .. } | RoomEvent::ModeratorDelete { .. } | RoomEvent::Pin { .. } | RoomEvent::Unpin { .. } => {
                return Err(rule_refusal(PolicyRule::ModerationNotAllowed));
            }
            // The ban list changes only inside the commit that installs its
            // digest.
            RoomEvent::BanEntry { .. } | RoomEvent::Unban { .. } => return Err(rule_refusal(PolicyRule::BansMismatch)),
            // Direct invitations travel in one-to-one conversations.
            RoomEvent::Invitation { .. } => return Err(GroupError::Content(Rejected::Body)),
            _ => return Ok(None),
        }
        if let Some(action) = log_line(event) {
            self.push_log(now_ms, actor, action);
        }
        Ok(Some(Received::Moderated { actor, event: event.clone() }))
    }

    /// Judges our own mute, unmute or moderator delete `msg_id` before it
    /// is sent, as the members will; a mute shows and waits for its place
    /// on the feed ([`Self::own_mute_at`]).
    ///
    /// # Errors
    /// `Refused` when our role lacks the right.
    pub fn moderate_own(&mut self, event: &RoomEvent, now_ms: u64, msg_id: MessageId) -> GroupResult<()> {
        self.check_active()?;
        let me = self.own_member()?;
        let rights = self.rights_at(self.epoch())?;
        match self.moderate(me, event, now_ms, &rights, Place::Own(msg_id)) {
            // A modified client sends what the members will refuse.
            Err(_) if self.unchecked => Ok(()),
            outcome => outcome.map(|_| ()),
        }
    }

    /// Erases a group this device was removed from (a state written before
    /// removal erased it).
    pub fn erase(&mut self, provider: &Provider) -> GroupResult<()> {
        self.forget(provider)
    }

    /// Whether a message of `sender` is shown: not while it is muted, nor
    /// against the lock or the slow mode unless it holds a role. Votes,
    /// reports and group events always pass.
    ///
    /// Mutes and the slow mode are judged on the sender's date, in feed
    /// order, so every member decides alike whenever it reads the item;
    /// only a date past our clock by more than [`MAX_CLOCK_LEAD_MS`] is
    /// judged against our clock.
    fn gate_content(&mut self, sender: MemberRef, content: &AppContent, sent_at_ms: u64, now_ms: u64, rights: &Rights) -> Result<(), PolicyRule> {
        // An edit is new text: a muted member or a locked chat refuses it too.
        let text = matches!(content, AppContent::Text(_) | AppContent::Edit(_) | AppContent::PollCreate(_) | AppContent::Unsupported { .. });
        if rights.policy.kind != GroupKind::KerRoom && !text {
            return Ok(());
        }
        let required = match content {
            AppContent::Text(_) | AppContent::Edit(_) | AppContent::Unsupported { .. } => Some(Permissions::SEND),
            AppContent::Attachment(_) => Some(Permissions::SEND_MEDIA),
            AppContent::PollCreate(_) => Some(Permissions::POLLS),
            AppContent::Pin(_) => Some(Permissions::PIN),
            _ => None,
        };
        let everyone = matches!(content, AppContent::Text(text) if text.everyone);
        self.gate_post(sender, (required, everyone), sent_at_ms, now_ms, Some(rights))
    }

    /// The rules for anything a member posts, a text or a file; counts it
    /// for the slow mode.
    fn gate_post(&mut self, sender: MemberRef, needs: (Option<Permissions>, bool), sent_at_ms: u64, now_ms: u64, rights: Option<&Rights>) -> Result<(), PolicyRule> {
        if self.check_post(sender, needs, sent_at_ms, now_ms, rights)? {
            self.last_post.insert(sender, sent_at_ms);
        }
        Ok(())
    }

    /// Whether `sender` holds a role, which the lock and the slow mode pass.
    fn role_holder(&self, sender: MemberRef, rights: &Rights) -> bool {
        if rights.policy.kind != GroupKind::KerRoom {
            return rights.policy.role_of(sender).is_some();
        }
        self.ker_judge(&rights.policy).is_ok_and(|(_, state)| ker_top(&state, &rights.table, sender) != crate::ker::Top::None)
    }

    /// The delay the slow mode puts between two posts of `sender`.
    fn slow_mode_of(&self, sender: MemberRef, rights: &Rights) -> Option<u64> {
        let policy = &rights.policy;
        if policy.slow_mode_s == 0 || self.role_holder(sender, rights) {
            return None;
        }
        if policy.kind == GroupKind::KerRoom && self.ker_perms(rights, sender).is_ok_and(|p| p.contains(Permissions::BYPASS_SLOW)) {
            return None;
        }
        Some(u64::from(policy.slow_mode_s) * 1_000)
    }

    /// Judges a post without counting it; `true` when the slow mode counts
    /// it. `needs` is the Kêr room right it takes and whether it mentions
    /// everyone. A group without a policy judges only the date and the mute.
    ///
    /// In a Kêr room, the rights of the sender are those of
    /// the pin and table of the message's epoch, and nothing else: each
    /// member reads the log at another time, and the server decides when, so
    /// judging at our own head would leave some with a message, an edit or a
    /// deletion the others refused, for good. A ban therefore takes effect
    /// at the pin, which the first member to read it moves
    /// ([`Self::commit_ker_pin`]); it is one position for all.
    fn check_post(&self, sender: MemberRef, needs: (Option<Permissions>, bool), sent_at_ms: u64, now_ms: u64, rights: Option<&Rights>) -> Result<bool, PolicyRule> {
        if let Some(Rights { policy, table }) = rights.filter(|r| r.policy.kind == GroupKind::KerRoom) {
            let (room, state) = self.ker_judge(policy)?;
            if state.bans.contains(&sender) {
                return Err(PolicyRule::Banned);
            }
            let (Some(required), everyone) = needs else { return Ok(false) };
            let perms = room_perms(&state, &room, table, sender);
            if !perms.contains(required) || (everyone && !perms.contains(Permissions::MENTION_EVERYONE)) {
                return Err(PolicyRule::NoRight);
            }
        }
        if sent_at_ms > now_ms.saturating_add(MAX_CLOCK_LEAD_MS) {
            return Err(PolicyRule::FutureDated);
        }
        if self.mutes.get(&sender).is_some_and(|m| sent_at_ms < m.until_ms) {
            return Err(PolicyRule::Muted);
        }
        let Some(rights) = rights else { return Ok(false) };
        if self.role_holder(sender, rights) {
            return Ok(false);
        }
        if rights.policy.flags.contains(Flags::CHAT_LOCKED) {
            return Err(PolicyRule::ChatLocked);
        }
        let Some(delay) = self.slow_mode_of(sender, rights) else { return Ok(false) };
        if self.last_post.get(&sender).is_some_and(|&last| sent_at_ms < last.saturating_add(delay)) {
            return Err(PolicyRule::SlowMode);
        }
        Ok(true)
    }

    /// Queues the Add proposals fetched from a proposals bundle of
    /// `proposer_leaf`, each checked against the roster and the group
    /// policy. One refused proposal drops the whole batch (its commit
    /// would be refused anyway); returns how many were queued.
    pub fn apply_proposals(&mut self, provider: &Provider, proposer_leaf: u32, bytes: &[u8], today: u32) -> GroupResult<usize> {
        self.check_active()?;
        let messages = decode_proposals(bytes).inspect_err(|_| self.drops.malformed += 1)?;
        let outcome = self.queue_proposals(provider, proposer_leaf, &messages, today);
        if outcome.is_err() {
            let queued = self.group.pending_proposals() as u64;
            self.group.clear_pending_proposals(provider)?;
            self.drops.proposals_dropped += queued;
            self.count_refusal(outcome.as_ref().err());
        }
        outcome
    }

    fn queue_proposals(&mut self, provider: &Provider, proposer_leaf: u32, messages: &[&[u8]], today: u32) -> GroupResult<usize> {
        let gate = self.gate()?;
        let check = |view: &StagedCommitView| {
            if view.committer_leaf != proposer_leaf {
                return Err(PolicyViolation::NotAllowed);
            }
            gate.check(view).map(|_| ())
        };
        for msg in messages {
            match self.group.process_with(provider, msg, None, today, &check)? {
                GroupEvent::ProposalQueued { sender_leaf } if sender_leaf == proposer_leaf => {}
                _ => return Err(GroupError::WrongSender),
            }
        }
        Ok(messages.len())
    }

    fn count_refusal(&mut self, e: Option<&GroupError>) {
        match e {
            Some(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(_)))) => self.drops.policy_rejected += 1,
            Some(GroupError::Refused(Refusal::Policy(PolicyFault::MissingProposal))) => self.drops.missing_proposals += 1,
            Some(GroupError::Core(_)) => self.drops.mls_refused += 1,
            _ => {}
        }
    }

    /// Applies a peer commit fetched from its bundle, in feed order (its
    /// pointer at `seq`). A pending commit of ours loses to it. A refused
    /// commit changes nothing and is counted.
    pub fn apply_commit(
        &mut self,
        provider: &Provider,
        committer_leaf: u32,
        commit: &[u8],
        seq: u64,
        today: u32,
        now_ms: u64,
    ) -> GroupResult<CommitApplied> {
        self.apply_commit_with(provider, committer_leaf, commit, seq, today, now_ms, &|_| Ok(()))
    }

    /// [`Self::apply_commit`] with the application policy (roles, bans).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_commit_with(
        &mut self,
        provider: &Provider,
        committer_leaf: u32,
        commit: &[u8],
        seq: u64,
        today: u32,
        now_ms: u64,
        policy: &dyn Fn(&StagedCommitView) -> Result<(), PolicyViolation>,
    ) -> GroupResult<CommitApplied> {
        self.check_active()?;
        // Our pending commit stays until the peer's commit has passed every
        // check: a refused one (forged, against the policy) changes nothing,
        // and ours, ordered after it, is still the one every member applies.
        let had_pending = self.group.has_pending_commit();
        let ended = self.epoch();
        let gate = self.gate()?;
        let rights = Rights { policy: gate.policy.clone(), table: gate.table.clone() };
        let outcome = std::cell::RefCell::new(None);
        let checked = |view: &StagedCommitView| {
            // The pointer's sender must be the commit's sender.
            if view.committer_leaf != committer_leaf {
                return Err(PolicyViolation::NotAllowed);
            }
            let checked = gate.check(view)?;
            policy(view)?;
            *outcome.borrow_mut() = Some(checked);
            Ok(())
        };
        let event = match self.group.process_with(provider, commit, Some(seq), today, &checked) {
            Ok(event) => event,
            Err(e) => {
                let e = GroupError::from(e);
                self.count_refusal(Some(&e));
                // Proposals of a refused commit can never be committed.
                let queued = self.group.pending_proposals() as u64;
                if queued > 0 {
                    self.group.clear_pending_proposals(provider)?;
                    self.drops.proposals_dropped += queued;
                }
                return Err(e);
            }
        };
        match event {
            GroupEvent::CommitMerged { removed_self, .. } => {
                if had_pending {
                    self.pending_pointer = None;
                    self.pending_outcome = None;
                    self.drops.own_commits_lost += 1;
                }
                if let Some(outcome) = outcome.into_inner() {
                    self.record(outcome, now_ms);
                }
                self.end_epoch(ended, Some(seq), rights, now_ms);
                self.on_new_epoch(provider, removed_self, now_ms)?;
                Ok(CommitApplied { epoch: self.epoch(), removed_self })
            }
            // An application message or a proposal in a commit bundle:
            // MLS accepted it, so the ratchet moved, but nothing is shown.
            _ => {
                self.drops.malformed += 1;
                Err(GroupError::Content(Rejected::Header))
            }
        }
    }

    /// Whether a commit of ours waits for the feed.
    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.group.has_pending_commit()
    }

    /// Drops our pending commit (its pointer never reached the feed).
    pub fn abandon_commit(&mut self, provider: &Provider) -> GroupResult<()> {
        self.group.clear_pending(provider)?;
        self.pending_pointer = None;
        self.pending_outcome = None;
        Ok(())
    }

    /// Whether `label` is the pointer of our pending commit.
    #[must_use]
    pub fn is_own_pointer(&self, label: &Label) -> bool {
        self.pending_pointer == Some(*label.as_bytes())
    }
}

fn leaf_member(leaf: &DeviceLeaf) -> GroupResult<MemberRef> {
    let key: [u8; SLHDSA_PK_LEN] = leaf.identity().get(..SLHDSA_PK_LEN).and_then(|b| b.try_into().ok()).ok_or(CoreError::Invalid)?;
    Ok(member_of(&key))
}

fn rule_refusal(rule: PolicyRule) -> GroupError {
    GroupError::Refused(Refusal::Policy(PolicyFault::Rule(rule)))
}

fn violation_refusal(v: PolicyViolation) -> GroupError {
    match v {
        PolicyViolation::Rule(rule) => rule_refusal(rule),
        PolicyViolation::NotAllowed | PolicyViolation::Banned(_) => GroupError::Refused(Refusal::Policy(PolicyFault::CommitRefused)),
    }
}

impl From<PolicyFault> for GroupError {
    fn from(f: PolicyFault) -> Self {
        Self::Refused(Refusal::Policy(f))
    }
}

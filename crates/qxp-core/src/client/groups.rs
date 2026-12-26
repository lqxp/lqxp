//! Group conversations held by the client: the group engine
//! ([`crate::group`]) driven by the verified feed, the request plane and
//! the message store.
//!
//! - Labels of every held group join the feed connection's watch set
//!   beside those of the one-to-one conversations; an item under one of
//!   them goes to its group once a verified checkpoint covers it.
//! - Commits, the proposals they reference and Welcomes travel as bundles;
//!   our own commit takes effect when the feed has ordered its pointer:
//!   before any later item is read, so a peer commit ordered after ours is
//!   judged against our epoch, as every other member judges it.
//! - Joiners receive an invitation (`group id ‖ len u16 ‖ Welcome
//!   reference ‖ len u16 ‖ tree reference ‖ snapshot reference`) out of
//!   band; invitations exist only once the adding commit is ordered, so a
//!   joiner never enters an epoch that lost to another commit.
//! - A device removed from a group erases the group's MLS state at once
//!   and keeps only its name ([`super::state::LeftGroup`]).

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::Client;
use crate::bundle::{self, BundleKind, Carried, Manifest, ReplicaCount, ReplicaIndex};
use crate::feed::VerifiedItem;
use crate::group::policy::{Flags, PolicyRule, MAX_MEMBER_CAP, MIN_MEMBER_CAP};
use crate::group::roles::check_cert_days;
use crate::group::snapshot::GroupSnapshot;
use crate::group::{GroupDevice, GroupError, HandshakeOut, Received};
use crate::household::group::{PolicyFault, Refusal};
use crate::seams::{PolicyViolation, StagedCommitView};
use crate::household::cert::{member_credential, DeviceConvCert, DeviceRole};
use crate::household::group::{DeviceLeaf, LeafKey};
use crate::model::{
    AdminLogEntry, Alarm, AppContent, Author, ConversationId, Epoch, ExpiryTimer, GroupKind, GroupMemberView, GroupPolicyChange, GroupPolicyView, GroupRole, GroupView, Label,
    MemberRef, MessageFlags, MessageId, MessageRecord, OutgoingContent, RecordExtras, SentId, Seq, StoredContent, Text, MAX_MENTIONS,
};
use crate::seams::IncomingContent;
use crate::sig::IdentityKey;
use crate::tokens::Context;
use crate::message_id::NewMessage;
use crate::{kdf, CoreError, Result};

use super::polls::PollAction;
use super::state::{ClientEvent, DepositKind, LeftGroup, MessageStatus, SealRef, StoredToken};

/// Groups one client holds.
pub const MAX_GROUPS: usize = 256;
/// KeyPackages made for groups not joined yet.
pub const MAX_PENDING_JOINS: usize = 64;
/// A KeyPackage nobody used within a week is forgotten.
pub const PENDING_JOIN_LIFETIME_MS: u64 = 7 * 24 * 3_600_000;
const MAX_GROUP_NAME_BYTES: usize = 64;
const GROUP_ID_LEN: usize = 32;

/// The conversation id of a group: a hash of its MLS group id.
#[must_use]
pub fn conversation_of_group(group_id: &[u8]) -> ConversationId {
    let digest = kdf::sha256(&[b"qxp/group-conversation/v1".as_slice(), group_id]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    ConversationId::from_bytes(id)
}

/// A group of this client.
pub(crate) struct HeldGroup {
    pub conversation: ConversationId,
    pub name: String,
    pub device: GroupDevice,
    /// The per-group contact key: it certifies our device leaves.
    pub contact_key: Vec<u8>,
    /// Feed position of our pending commit's pointer.
    pub pending_seq: Option<u64>,
    /// The Welcome of our pending commit and its number of joiners, sealed
    /// once the commit is ordered.
    pub pending_welcome: Option<(Vec<u8>, u32)>,
    /// Invitations of the last ordered add, in the order of its
    /// KeyPackages, until the user takes them.
    pub invitations: Vec<Vec<u8>>,
    /// The snapshot of the epoch our ordered add entered, taken when it was
    /// merged (memory only: after a restart it is taken again).
    pub pending_snapshot: Option<Vec<u8>>,
}

/// A held group's pointer to a commit or to proposals, opened (MLS opens
/// a message once) and not fetched yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeferredPointer {
    conversation: ConversationId,
    seq: u64,
    commit: bool,
    leaf: u32,
    manifest: Vec<u8>,
    replica: u8,
    /// For a commit pinned past our reading of the Kêr's state log: how
    /// far we had read it. Judged again once we have read further.
    log_size: Option<u64>,
}

/// Pointers kept, at most: one per position, and what follows it in its
/// conversation waits, so there are more than a few only when a server
/// answers the latest first.
pub(crate) const MAX_DEFERRED_POINTERS: usize = super::messaging::MAX_RETRY_ITEMS;

/// The state log of a Kêr was not read as far as an item needs: it waits.
const LOG_BEHIND: CoreError = CoreError::Network("the state log of the Kêr is behind");

impl DeferredPointer {
    fn received(&self) -> std::result::Result<Received, GroupError> {
        let manifest = Manifest::decode(&self.manifest).map_err(GroupError::Bundle)?;
        let replica = ReplicaIndex::new(self.replica);
        Ok(if self.commit {
            Received::Commit { committer_leaf: self.leaf, manifest, replica }
        } else {
            Received::Proposals { proposer_leaf: self.leaf, manifest, replica }
        })
    }
}

/// A change asked by the user, kept with its commit (in the state, so a
/// restart keeps it) to be made again on the epoch of a peer commit that
/// won. Deltas, never a whole policy: the winner's change stays.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum GroupChange {
    Add(#[serde(with = "key_packages")] Vec<Vec<u8>>),
    Remove(MemberRef),
    Role(MemberRef, Option<GroupRole>),
    Timer(ExpiryTimer),
    Policy(GroupPolicyChange),
    Ban(Vec<MemberRef>),
    Unban(Vec<MemberRef>),
}

/// KeyPackages as base64 in the JSON state (19 KB each, up to 127).
mod key_packages {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(kps: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        kps.iter().map(|k| STANDARD.encode(k)).collect::<Vec<_>>().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(d)?.iter().map(|k| STANDARD.decode(k).map_err(serde::de::Error::custom)).collect()
    }
}

/// A change of ours and where it stands: carried by our pending commit, or
/// lost with it and waiting to be committed again by the next maintenance.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct GroupChangeRecord {
    pub conversation: ConversationId,
    pub change: GroupChange,
    pub lost: bool,
}

impl Drop for HeldGroup {
    fn drop(&mut self) {
        self.contact_key.zeroize();
    }
}

/// A KeyPackage made for a group, waiting for its Welcome.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingJoin {
    pub group_id: [u8; GROUP_ID_LEN],
    pub signature_public: Vec<u8>,
    pub identity: Vec<u8>,
    pub contact_key: Vec<u8>,
    pub created_ms: u64,
}

impl Drop for PendingJoin {
    fn drop(&mut self) {
        self.contact_key.zeroize();
    }
}

/// A held group as the state blob keeps it (the MLS state is in the MLS
/// storage saved with it).
#[derive(Serialize, Deserialize)]
pub(crate) struct StoredGroup {
    pub conversation: ConversationId,
    pub name: String,
    pub record: Vec<u8>,
    pub contact_key: Vec<u8>,
    pub pending_seq: Option<u64>,
    pub pending_welcome: Option<(Vec<u8>, u32)>,
    pub invitations: Vec<Vec<u8>>,
}

impl Drop for StoredGroup {
    fn drop(&mut self) {
        self.contact_key.zeroize();
    }
}

/// The group section of a state blob (version 4).
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct GroupSection {
    pub groups: Vec<StoredGroup>,
    pub joins: Vec<PendingJoin>,
}

/// Our pending commit in `conversation` lost: its change waits to be made
/// again.
fn mark_lost(records: &mut [GroupChangeRecord], conversation: ConversationId) {
    for r in records.iter_mut().filter(|r| r.conversation == conversation) {
        r.lost = true;
    }
}

pub(crate) fn group_error(e: GroupError) -> CoreError {
    match e {
        GroupError::Core(e) => e,
        GroupError::TooManyDevices { .. } => CoreError::TooLarge,
        GroupError::UnknownMember => CoreError::NotFound,
        GroupError::CommitPending | GroupError::ProposalsPending => CoreError::Conflict("a group change is in progress"),
        GroupError::NothingToCommit => CoreError::NotFound,
        GroupError::Invite(f) => f.into(),
        GroupError::Removed => CoreError::Conflict("removed from the group"),
        GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::Muted))) => CoreError::Conflict("muted in this group"),
        GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::ChatLocked))) => CoreError::Conflict("the chat is locked"),
        GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::SlowMode))) => CoreError::Conflict("slow mode"),
        GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::ApprovalRequired))) => CoreError::Conflict("joining needs an approval"),
        GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::CallsOff))) => CoreError::Conflict("calls are off in this group"),
        GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::CallsAdminsOnly))) => CoreError::Conflict("only admins start calls in this group"),
        // A room of a Kêr whose state log this version has not, or cannot
        // read.
        GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::PinUnread | PolicyRule::PinUnknown))) => CoreError::Unsupported,
        GroupError::Refused(_) => CoreError::Conflict("refused by the group policy"),
        GroupError::Bundle(e) => e.into(),
        GroupError::UnknownLabel | GroupError::WrongKey | GroupError::WrongSender | GroupError::Content(_) => CoreError::Invalid,
    }
}

fn may_mention_everyone(device: &GroupDevice, member: MemberRef) -> bool {
    device.policy().is_ok_and(|policy| {
        // A Kêr room judged it with the rights of the message's epoch.
        policy.kind == crate::model::GroupKind::KerRoom || device.member_perms(member).is_ok_and(|perms| perms.contains(crate::model::Permissions::MANAGE_POLICY))
    })
}

fn leaf_for(contact_key: &IdentityKey, group_id: [u8; GROUP_ID_LEN], today: u32) -> Result<DeviceLeaf> {
    let key = LeafKey::generate()?;
    let cert = DeviceConvCert::issue(contact_key, group_id, key.public(), DeviceRole::Authority, today)?;
    Ok(key.certify(member_credential(&contact_key.public(), &cert)))
}

/// The owner leaf of a group not created yet: a random group id, a fresh
/// contact key and the leaf it certified on `day`. Made by
/// [`Client::prepare_group_leaf`] so [`Client::create_group`] does not wait for
/// the SLH-DSA signature (about 170 ms native, 900 ms in WASM). Memory
/// only; the contact key's secret is wiped on drop (slh-dsa `zeroize`),
/// the leaf signer's by OpenMLS.
pub(crate) struct PreparedLeaf {
    group_id: [u8; GROUP_ID_LEN],
    contact_key: IdentityKey,
    leaf: DeviceLeaf,
    day: u32,
}

impl PreparedLeaf {
    fn new(today: u32) -> Result<Self> {
        let group_id: [u8; GROUP_ID_LEN] = kdf::random()?;
        let contact_key = IdentityKey::generate()?;
        let leaf = leaf_for(&contact_key, group_id, today)?;
        Ok(Self { group_id, contact_key, leaf, day: today })
    }
}

impl Client {
    pub(crate) fn held(&self, conversation: ConversationId) -> Result<&HeldGroup> {
        self.held_groups.iter().find(|g| g.conversation == conversation).ok_or(CoreError::NotFound)
    }

    pub(crate) fn held_index(&self, conversation: ConversationId) -> Result<usize> {
        self.held_groups.iter().position(|g| g.conversation == conversation).ok_or(CoreError::NotFound)
    }

    /// Whether `conversation` is a group of this client.
    #[must_use]
    pub fn is_group(&self, conversation: ConversationId) -> bool {
        self.held_groups.iter().any(|g| g.conversation == conversation)
    }

    /// The watch entries are rebuilt from the held groups' epoch keys.
    pub(crate) fn refresh_group_labels(&mut self) {
        self.entry_maps.clear();
    }

    /// Where a group deposit made now is sealed.
    pub(crate) fn label_at(&self) -> (crate::label::SlotParams, u64, u32) {
        (self.slots, self.slot_now(), self.own_accepts(None))
    }

    /// The prepared leaf, if it was certified today: its certificate then
    /// expires on the same day as one made now.
    fn take_prepared_leaf(&mut self) -> Option<PreparedLeaf> {
        self.prepared_leaf.take().filter(|p| p.day == self.today())
    }

    /// Prepares the next group's leaf when none is ready for today: at most
    /// one SLH-DSA signature per call. The UI calls it when the user starts
    /// making a group, so most clients, which never create one, never pay
    /// for it.
    pub fn prepare_group_leaf(&mut self) -> Result<()> {
        if self.prepared_leaf.as_ref().is_some_and(|p| p.day == self.today()) {
            return Ok(());
        }
        self.prepared_leaf = None;
        self.prepared_leaf = Some(PreparedLeaf::new(self.today())?);
        Ok(())
    }

    /// Creates a group of which this device is the only member and owner.
    pub fn create_group(&mut self, name: &str, kind: GroupKind) -> Result<ConversationId> {
        if self.held_groups.len() >= MAX_GROUPS {
            return Err(CoreError::TooLarge);
        }
        let name = super::messaging::sanitize_display_name(name);
        if name.is_empty() || name.len() > MAX_GROUP_NAME_BYTES {
            return Err(CoreError::Invalid);
        }
        let PreparedLeaf { group_id, contact_key, leaf, .. } = match self.take_prepared_leaf() {
            Some(p) => p,
            None => PreparedLeaf::new(self.today())?,
        };
        let own_name = super::messaging::sanitize_display_name(&self.state.display_name);
        let device = GroupDevice::create(&self.provider, leaf, group_id, kind, &own_name, self.slots.large_class_devices()).map_err(group_error)?;
        let conversation = conversation_of_group(&group_id);
        self.held_groups.push(HeldGroup {
            conversation,
            name,
            device,
            contact_key: contact_key.to_bytes().to_vec(),
            pending_seq: None,
            pending_welcome: None,
            invitations: Vec::new(),
            pending_snapshot: None,
        });
        self.after_group_change(conversation);
        self.push_event(ClientEvent::ContactAdded { contact_id: conversation.to_text() });
        Ok(conversation)
    }

    /// The MLS group id of a group: a joiner needs it to make its
    /// KeyPackage ([`Self::group_key_package`]), its leaf certificate binds
    /// to it.
    pub fn group_id(&self, conversation: ConversationId) -> Result<Vec<u8>> {
        Ok(self.held(conversation)?.device.id())
    }

    /// A fresh per-group contact key and device leaf for `group_id`, and
    /// the KeyPackage the group's member adds; its leaf carries the name
    /// the user chose for this group, seen only by the members.
    pub fn group_key_package(&mut self, group_id: &[u8], display_name: &str) -> Result<Vec<u8>> {
        let group_id: [u8; GROUP_ID_LEN] = group_id.try_into().map_err(|_| CoreError::Invalid)?;
        if self.held_groups.iter().any(|g| g.device.id() == group_id) {
            return Err(CoreError::Conflict("already in this group"));
        }
        let now = self.now();
        self.group_joins.retain(|j| j.created_ms.saturating_add(PENDING_JOIN_LIFETIME_MS) > now);
        if self.group_joins.len() >= MAX_PENDING_JOINS {
            return Err(CoreError::TooLarge);
        }
        let contact_key = IdentityKey::generate()?;
        let leaf = leaf_for(&contact_key, group_id, self.today())?;
        leaf.store(&self.provider)?;
        let kp = GroupDevice::key_package(&self.provider, &leaf, &super::messaging::sanitize_display_name(display_name)).map_err(group_error)?;
        self.group_joins.push(PendingJoin {
            group_id,
            signature_public: leaf.signature_public().to_vec(),
            identity: leaf.identity().to_vec(),
            contact_key: contact_key.to_bytes().to_vec(),
            created_ms: now,
        });
        self.dirty = true;
        Ok(kp)
    }

    /// Joins a group from an invitation of one of its members.
    pub async fn join_group(&mut self, invitation: &[u8], name: &str) -> Result<ConversationId> {
        // A malformed invitation is `Invalid` before any lookup, as it was
        // before household joins shared this path.
        let (group_id, ..) = split_invitation(invitation)?;
        let join = self.group_joins.iter().find(|j| j.group_id == group_id).cloned().ok_or(CoreError::NotFound)?;
        let leaf = DeviceLeaf::restore(&self.provider, &join.signature_public, join.identity.clone())?;
        let conversation = self.join_group_as(invitation, name, leaf, join.contact_key.clone()).await?;
        self.group_joins.retain(|j| j.group_id != join.group_id);
        Ok(conversation)
    }

    /// Joins a group from `invitation` with `leaf`, under the per-group
    /// contact key `contact_key` (empty for a household device, which
    /// does not hold it).
    pub(crate) async fn join_group_as(&mut self, invitation: &[u8], name: &str, leaf: DeviceLeaf, contact_key: Vec<u8>) -> Result<ConversationId> {
        let (group_id, carried, tree_carried, snapshot_carried) = split_invitation(invitation)?;
        if self.is_group(conversation_of_group(group_id)) {
            return Err(CoreError::Conflict("already in this group"));
        }
        if self.held_groups.len() >= MAX_GROUPS {
            return Err(CoreError::TooLarge);
        }
        let name = super::messaging::sanitize_display_name(name);
        if name.is_empty() || name.len() > MAX_GROUP_NAME_BYTES {
            return Err(CoreError::Invalid);
        }
        let welcome = bundle::receive(self, &carried, BundleKind::Welcome, self.now()).await?;
        let tree = bundle::receive(self, &tree_carried, BundleKind::RatchetTree, self.now()).await?;
        let snapshot = bundle::receive(self, &snapshot_carried, BundleKind::GroupSnapshot, self.now()).await?;
        let device = GroupDevice::join(&self.provider, leaf, &welcome, &tree, &snapshot, self.today(), self.slots.large_class_devices()).map_err(group_error)?;
        // Members may have written in our epoch before our entries reach
        // the Poste: a live connection sends the stored items of a new
        // entry from the start of its slot, and a catch-up fetches the slot
        // before, where the commit that added us may lie.
        // one slot back; a join more than a slot after the add
        // misses what was written before it (the snapshot names the
        // commit's feed position, not its slot).
        if GroupSnapshot::decode(&snapshot).ok().and_then(|s| s.from_seq).is_some() {
            let back = self.slot_now().saturating_sub(1);
            let floor = self.state.ext.watch_from_slot.map_or(back, |f| f.min(back));
            self.state.ext.watch_from_slot = Some(floor);
        }
        let conversation = conversation_of_group(group_id);
        self.held_groups.push(HeldGroup {
            conversation,
            name,
            device,
            contact_key,
            pending_seq: None,
            pending_welcome: None,
            invitations: Vec::new(),
            pending_snapshot: None,
        });
        self.after_group_change(conversation);
        self.push_event(ClientEvent::ContactAdded { contact_id: conversation.to_text() });
        Ok(conversation)
    }

    /// Adds the devices of `key_packages` in one commit. Their invitations
    /// come from [`Self::group_invitations`] once the feed has ordered the
    /// commit.
    pub async fn add_group_members(&mut self, conversation: ConversationId, key_packages: &[Vec<u8>]) -> Result<()> {
        if key_packages.is_empty() {
            return Err(CoreError::Invalid);
        }
        let today = self.today();
        let i = self.held_index(conversation)?;
        let Client { provider, held_groups, .. } = self;
        let out = held_groups[i].device.commit(provider, key_packages, &[], today).map_err(group_error)?;
        Box::pin(self.send_commit(conversation, out, Some(GroupChange::Add(key_packages.to_vec())))).await
    }

    /// Removes every device of `member` in one commit.
    pub async fn remove_group_member(&mut self, conversation: ConversationId, member: MemberRef) -> Result<()> {
        let today = self.today();
        let i = self.held_index(conversation)?;
        let Client { provider, held_groups, .. } = self;
        let out = held_groups[i].device.commit(provider, &[], &[member], today).map_err(group_error)?;
        Box::pin(self.send_commit(conversation, out, Some(GroupChange::Remove(member)))).await
    }

    /// Gives `member` a role, or takes it back (`None`).
    pub async fn set_group_role(&mut self, conversation: ConversationId, member: MemberRef, role: Option<GroupRole>) -> Result<()> {
        let i = self.held_index(conversation)?;
        let Client { provider, held_groups, .. } = self;
        let out = held_groups[i].device.set_role(provider, member, role).map_err(group_error)?;
        Box::pin(self.send_commit(conversation, out, Some(GroupChange::Role(member, role)))).await
    }

    /// Sets the disappearing-message timer of every message sent after
    /// the commit is ordered. Needs the right to manage the policy.
    pub async fn set_group_timer(&mut self, conversation: ConversationId, timer: ExpiryTimer) -> Result<()> {
        let i = self.held_index(conversation)?;
        let mut next = self.held_groups[i].device.policy().map_err(group_error)?;
        if next.timer == timer {
            return Ok(());
        }
        next.timer = timer;
        let Client { provider, held_groups, .. } = self;
        let out = held_groups[i].device.set_policy(provider, &next).map_err(group_error)?;
        Box::pin(self.send_commit(conversation, out, Some(GroupChange::Timer(timer)))).await
    }

    /// The policy of the group's current epoch.
    pub fn group_policy(&self, conversation: ConversationId) -> Result<GroupPolicyView> {
        let p = self.held(conversation)?.device.policy().map_err(group_error)?;
        Ok(GroupPolicyView {
            kind: p.kind,
            join: p.join,
            locked: p.flags.contains(Flags::CHAT_LOCKED),
            slow_mode_seconds: p.slow_mode_s,
            member_cap: p.member_cap,
            timer: p.timer,
            bans: p.bans_count,
            calls_enabled: p.flags.contains(Flags::CALLS_ENABLED),
            calls_admins_only: p.flags.contains(Flags::CALLS_ADMINS_ONLY),
        })
    }

    /// Changes the fields of `change` in one commit. Needs the right to
    /// manage the policy; a change to the current values does nothing.
    pub async fn set_group_policy(&mut self, conversation: ConversationId, change: GroupPolicyChange) -> Result<()> {
        if change.member_cap.is_some_and(|cap| !(MIN_MEMBER_CAP..=MAX_MEMBER_CAP).contains(&cap)) {
            return Err(CoreError::Invalid);
        }
        let i = self.held_index(conversation)?;
        let current = self.held_groups[i].device.policy().map_err(group_error)?;
        let mut next = current.clone();
        if let Some(join) = change.join {
            next.join = join;
        }
        if let Some(locked) = change.locked {
            next.flags = if locked { next.flags.with(Flags::CHAT_LOCKED) } else { next.flags.without(Flags::CHAT_LOCKED) };
        }
        if let Some(on) = change.calls_enabled {
            next.flags = if on { next.flags.with(Flags::CALLS_ENABLED) } else { next.flags.without(Flags::CALLS_ENABLED) };
        }
        if let Some(only) = change.calls_admins_only {
            next.flags = if only { next.flags.with(Flags::CALLS_ADMINS_ONLY) } else { next.flags.without(Flags::CALLS_ADMINS_ONLY) };
        }
        if let Some(seconds) = change.slow_mode_seconds {
            next.slow_mode_s = seconds;
        }
        if let Some(cap) = change.member_cap {
            next.member_cap = cap;
        }
        if next == current {
            return Ok(());
        }
        let Client { provider, held_groups, .. } = self;
        let out = held_groups[i].device.set_policy(provider, &next).map_err(group_error)?;
        Box::pin(self.send_commit(conversation, out, Some(GroupChange::Policy(change)))).await
    }

    /// Takes the invitations of the last ordered add, one per added
    /// device in the order of its KeyPackages.
    pub fn group_invitations(&mut self, conversation: ConversationId) -> Result<Vec<Vec<u8>>> {
        let i = self.held_index(conversation)?;
        let taken = std::mem::take(&mut self.held_groups[i].invitations);
        if !taken.is_empty() {
            self.dirty = true;
        }
        Ok(taken)
    }

    /// Uploads our commit and the proposals it references, deposits their
    /// pointers, and remembers where the feed put the commit. Alone in the
    /// group, the commit takes effect at once.
    pub(crate) async fn send_commit(&mut self, conversation: ConversationId, out: HandshakeOut, change: Option<GroupChange>) -> Result<()> {
        let now = self.now();
        let i = self.held_index(conversation)?;
        let msg_id = SentId::draw()?;
        let (params, slot, accepts) = self.label_at();
        let Client { provider, held_groups, .. } = self;
        let at = crate::group::LabelAt { params: &params, slot, accepts };
        let sealed = held_groups[i].device.seal_commit(provider, &out, msg_id, ReplicaCount::STANDARD_MAX, now, at).map_err(group_error)?;
        let welcome = out.welcome.map(|w| (w, u32::try_from(out.joiners).unwrap_or(u32::MAX)));
        let Some(sealed) = sealed else {
            let Client { provider, held_groups, .. } = self;
            held_groups[i].device.confirm_own_commit(provider, None, now).map_err(group_error)?;
            held_groups[i].pending_welcome = welcome;
            self.publish_invitations(conversation).await?;
            self.after_group_change(conversation);
            return Ok(());
        };
        let sent = async {
            if let Some((bundle, _)) = &sealed.proposals {
                self.upload_bundle(bundle).await?;
            }
            self.upload_bundle(&sealed.commit).await?;
            if let Some((_, pointer)) = &sealed.proposals {
                Box::pin(self.deposit_group(pointer)).await?;
            }
            Box::pin(self.deposit_group(&sealed.pointer)).await
        }
        .await;
        let i = self.held_index(conversation)?;
        match sent {
            Ok(seq) => {
                self.held_groups[i].pending_seq = Some(seq);
                let conversation = self.held_groups[i].conversation;
                self.state.ext.group_changes.retain(|r| r.conversation != conversation || r.lost);
                if let Some(change) = change {
                    self.state.ext.group_changes.push(GroupChangeRecord { conversation, change, lost: false });
                }
                self.held_groups[i].pending_welcome = welcome;
                self.dirty = true;
                Ok(())
            }
            Err(e) => {
                // Not ordered: nobody will ever see this commit.
                let Client { provider, held_groups, .. } = self;
                held_groups[i].device.abandon_commit(provider).map_err(group_error)?;
                self.refresh_group_labels();
                Err(e)
            }
        }
    }

    /// Commits again a change whose commit lost. A change the winner made
    /// moot is done; one this device may no longer make is reported
    /// (`groupChangeLost`, counted); a network failure keeps it for the
    /// next maintenance.
    pub(crate) async fn redo_group_change(&mut self, conversation: ConversationId, change: GroupChange) -> Result<()> {
        let members = self.held(conversation)?.device.members();
        let outcome = match change.clone() {
            GroupChange::Add(kps) => self.add_group_members(conversation, &kps).await,
            GroupChange::Remove(m) if members.binary_search(&m).is_err() => Ok(()),
            GroupChange::Remove(m) => self.remove_group_member(conversation, m).await,
            GroupChange::Role(m, role) => self.set_group_role(conversation, m, role).await,
            GroupChange::Timer(timer) => self.set_group_timer(conversation, timer).await,
            GroupChange::Policy(p) => self.set_group_policy(conversation, p).await,
            GroupChange::Ban(ms) => self.ban_group_members(conversation, &ms).await,
            GroupChange::Unban(ms) => self.unban_group_members(conversation, &ms).await,
        };
        match outcome {
            Ok(()) => Ok(()),
            Err(e @ (CoreError::Conflict(_) | CoreError::Invalid | CoreError::TooLarge | CoreError::NotFound)) => {
                self.drops.group_changes_lost += 1;
                self.last_error = Some(format!("a group change that lost to a concurrent commit was not made again: {e}"));
                self.push_event(ClientEvent::GroupChangeLost { conversation: conversation.to_text(), message: None });
                Ok(())
            }
            Err(e) => {
                self.state.ext.group_changes.push(GroupChangeRecord { conversation, change, lost: true });
                self.dirty = true;
                Err(e)
            }
        }
    }

    async fn upload_bundle(&mut self, sealed: &bundle::SealedBundle) -> Result<()> {
        for chunk in &sealed.chunks {
            crate::seams::Poste::chunk_put(self, chunk, sealed.ttl_hours).await?;
        }
        Ok(())
    }

    /// Seals and uploads the Welcome of an ordered add of ours, and keeps
    /// one invitation per joiner.
    async fn publish_invitations(&mut self, conversation: ConversationId) -> Result<()> {
        let i = self.held_index(conversation)?;
        let Some((welcome, joiners)) = self.held_groups[i].pending_welcome.clone() else {
            return Ok(());
        };
        let now = self.now();
        let tree = self.held_groups[i].device.export_tree().map_err(group_error)?;
        // Alone in the group (or after a restart), nothing of the new epoch
        // is on the feed before the head we verified.
        let snapshot = match self.held_groups[i].pending_snapshot.take() {
            Some(snapshot) => snapshot,
            None => {
                let from_seq = self.verifier.state().first_seq + self.verifier.state().tree_size();
                GroupSnapshot { from_seq: Some(from_seq), ..self.held_groups[i].device.snapshot(now) }.encode()
            }
        };
        let joiners = joiners as usize;
        let (sealed, carried) = GroupDevice::seal_welcome(&welcome, joiners, ReplicaCount::STANDARD_MAX, now).map_err(group_error)?;
        let (tree_sealed, tree_carried) = GroupDevice::seal_tree(&tree, joiners, ReplicaCount::STANDARD_MAX, now).map_err(group_error)?;
        let (snapshot_sealed, snapshot_carried) = GroupDevice::seal_snapshot(&snapshot, joiners, ReplicaCount::STANDARD_MAX, now).map_err(group_error)?;
        self.upload_bundle(&sealed).await?;
        self.upload_bundle(&tree_sealed).await?;
        self.upload_bundle(&snapshot_sealed).await?;
        let i = self.held_index(conversation)?;
        self.held_groups[i].pending_welcome = None;
        if self.reply_to_joiners(conversation, &carried, &tree_carried, &snapshot_carried).await? {
            return Ok(());
        }
        let i = self.held_index(conversation)?;
        let group_id = self.held_groups[i].device.id();
        let mut invitations = Vec::with_capacity(carried.len());
        for ((welcome, tree), snapshot) in carried.iter().zip(&tree_carried).zip(&snapshot_carried) {
            let (welcome, tree) = (welcome.encode(), tree.encode());
            let welcome_len = u16::try_from(welcome.len()).map_err(|_| CoreError::TooLarge)?;
            let tree_len = u16::try_from(tree.len()).map_err(|_| CoreError::TooLarge)?;
            invitations.push([group_id.as_slice(), &welcome_len.to_be_bytes(), &welcome, &tree_len.to_be_bytes(), &tree, &snapshot.encode()].concat());
        }
        self.held_groups[i].invitations = invitations;
        self.held_groups[i].pending_welcome = None;
        self.dirty = true;
        Ok(())
    }

    /// Our commits take effect once their pointer, or a later item
    /// (`before`), was read on the feed, every feed connection delivered
    /// past it and every earlier item was handled; before any later item is
    /// read. The pointer is in our own bucket, so the Poste pushes it with
    /// the checkpoint covering it at once; a peer commit ordered first came
    /// on the same connection before it. Neither a checkpoint from the
    /// request channel nor silence on the feed confirms one: a slow feed
    /// may still carry the peer commit, and a pointer lost on the way comes
    /// again with its slot on the next connection.
    pub(crate) fn confirm_group_commits(&mut self, before: Option<u64>) {
        let now = self.now();
        // Items kept for a retry (a bundle that could not be fetched yet)
        // come first.
        let ordered = |room: ConversationId, seq: u64| {
            // A commit ordered first may still come with a missed slot.
            let missing = self.is_ker_conversation(room) && seq >= self.feed_settled(room).unwrap_or(0);
            !missing && seq < self.feed_delivered(room) && before.map_or_else(|| self.verifier.was_handled(seq), |b| seq < b)
        };
        let ready: Vec<ConversationId> =
            self.held_groups.iter().filter(|g| g.pending_seq.is_some_and(|seq| ordered(g.conversation, seq))).map(|g| g.conversation).collect();
        let mut changed = Vec::new();
        for g in self.held_groups.iter_mut().filter(|g| ready.contains(&g.conversation)) {
            let Some(seq) = g.pending_seq else { continue };
            g.pending_seq = None;
            let conversation = g.conversation;
            if g.device.has_pending_commit() {
                self.state.ext.group_changes.retain(|r| r.conversation != conversation || r.lost);
                match g.device.confirm_own_commit(&self.provider, Some(seq), now) {
                    Ok(()) => {
                        if g.pending_welcome.is_some() {
                            let snapshot = GroupSnapshot { from_seq: Some(seq), ..g.device.snapshot(now) };
                            g.pending_snapshot = Some(snapshot.encode());
                        }
                        changed.push(g.conversation);
                    }
                    Err(e) => self.last_error = Some(format!("group commit not merged: {e}")),
                }
            } else {
                // A peer commit ordered first won: our Welcome is void, the
                // requests it answered wait again and our change is made
                // again on the new epoch.
                g.pending_welcome = None;
                g.device.invites_mut().requeue();
                mark_lost(&mut self.state.ext.group_changes, conversation);
                changed.push(g.conversation);
            }
        }
        for conversation in changed {
            self.after_group_change(conversation);
        }
    }

    /// Seals the Welcomes of our ordered adds (after a batch of items).
    pub(crate) async fn publish_pending_invitations(&mut self) -> Result<()> {
        let ready: Vec<ConversationId> = self
            .held_groups
            .iter()
            .filter(|g| g.pending_seq.is_none() && g.pending_welcome.is_some())
            .map(|g| g.conversation)
            .collect();
        for conversation in ready {
            self.publish_invitations(conversation).await?;
            self.push_event(ClientEvent::GroupChanged { conversation: conversation.to_text() });
        }
        Ok(())
    }

    /// When a group message sent at `sent_at_ms` disappears here: the timer
    /// of the epoch it was read in (feed order), counted from the sender's
    /// date but never from later than now, so a sender clock ahead cannot
    /// keep it longer.
    pub(crate) fn group_expiry(&self, i: usize, sent_at_ms: u64, now: u64) -> Option<u64> {
        let timer = self.held_groups[i].device.policy().ok()?.timer;
        timer.duration_ms().map(|d| sent_at_ms.min(now).saturating_add(d))
    }

    fn after_group_change(&mut self, conversation: ConversationId) {
        self.remember_group_names(conversation);
        self.refresh_group_labels();
        self.dirty = true;
        self.push_event(ClientEvent::GroupChanged { conversation: conversation.to_text() });
    }

    /// Encrypts and deposits content in a group; stored as ours.
    pub(crate) async fn send_group(&mut self, conversation: ConversationId, content: OutgoingContent, flags: MessageFlags) -> Result<MessageId> {
        // Edits, reactions and deletes go through `changes`; a timer is
        // set by `set_group_timer`.
        let OutgoingContent::Text { body, format, reply_to, mut mentions, everyone } = content else {
            return Err(CoreError::Invalid);
        };
        if body.is_empty() || body.len() > super::messaging::MAX_TEXT_BYTES {
            return Err(CoreError::TooLarge);
        }
        let now = self.now();
        let i = self.held_index(conversation)?;
        mentions.sort_unstable();
        mentions.dedup();
        let device = &self.held_groups[i].device;
        let members = device.members();
        if mentions.len() > MAX_MENTIONS || mentions.iter().any(|m| members.binary_search(m).is_err()) {
            return Err(CoreError::Invalid);
        }
        if everyone && !may_mention_everyone(device, device.own_member().map_err(group_error)?) {
            return Err(CoreError::Conflict("refused by the group policy"));
        }
        let thread_root = match reply_to {
            Some(target) => Some(self.thread_of(conversation, &target).ok_or(CoreError::NotFound)?),
            None => None,
        };
        let NewMessage { sent, id: msg_id } = self.new_message(conversation)?;
        let text = Text { body, format, reply_to, thread_root, mentions, everyone, flags };
        let content = StoredContent::of(&crate::model::AppContent::Text(text.clone())).ok_or(CoreError::Invalid)?;
        let text = crate::model::AppContent::Text(text);
        let expires_at_ms = self.group_expiry(i, now, now);
        let (seal, mls, token) = self.seal_in_group(conversation, &text, true, sent).await?;
        self.store_message(MessageRecord {
            id: msg_id,
            conversation,
            author: Author::Me,
            content,
            sent_at_ms: now,
            seq: None,
            status: MessageStatus::Pending,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms,
            extras: RecordExtras { flags, ..RecordExtras::default() },
        })?;
        // Queued with the client's other deposits: a network failure or an
        // empty wallet leaves it for the maintenance, sealed again under a
        // later slot if it waits past its own, instead of losing it.
        let kind = DepositKind::GroupMessage { msg_id: *msg_id.as_bytes() };
        Box::pin(self.queue_deposit(seal, mls, kind, token, now)).await?;
        Ok(msg_id)
    }

    /// Takes a deposit token, then encrypts `content` in held group
    /// `conversation`, with the receipt waiting there beside it when
    /// `carry_receipt`. Returns what [`Self::queue_deposit`] takes: the
    /// epoch keys (they seal the MLS message again under a later slot),
    /// the MLS message, and the token, empty when the wallet is. Token
    /// first: a failure must not consume ratchet state.
    pub(crate) async fn seal_in_group(
        &mut self,
        conversation: ConversationId,
        content: &AppContent,
        carry_receipt: bool,
        sent: SentId,
    ) -> Result<(SealRef, Vec<u8>, Vec<u8>)> {
        self.held_index(conversation)?;
        let token = match self.take_token_entry(Context::Deposit).await {
            Ok(entry) => entry,
            Err(CoreError::NoToken) => StoredToken { context: Context::Deposit.code(), day: self.today(), token: Vec::new() },
            Err(e) => return Err(e),
        };
        let receipt = if carry_receipt { self.take_due_receipt(conversation) } else { None };
        self.seal_held(conversation, content, receipt, sent, None, token)
    }

    /// Queues an uploaded attachment in a held group under the existing
    /// attachment schema. The manifests were replicated to the same MLS
    /// leaves before their message id was sealed here.
    pub(crate) async fn send_group_attachment(
        &mut self,
        conversation: ConversationId,
        schema: u16,
        body: Vec<u8>,
        new: NewMessage,
    ) -> Result<()> {
        let i = self.held_index(conversation)?;
        let token = match self.take_token_entry(Context::Deposit).await {
            Ok(entry) => entry,
            Err(CoreError::NoToken) => StoredToken { context: Context::Deposit.code(), day: self.today(), token: Vec::new() },
            Err(e) => return Err(e),
        };
        let now = self.now();
        let (params, slot, accepts) = self.label_at();
        let receipt = self.take_due_receipt(conversation);
        let Client { provider, held_groups, .. } = self;
        let at = crate::group::LabelAt { params: &params, slot, accepts };
        let deposit = match held_groups[i].device.encrypt_attachment(provider, (schema, body), receipt.as_ref(), new.sent, now, at) {
            Ok(deposit) => deposit,
            Err(e) => {
                self.give_back_token(token);
                return Err(group_error(e));
            }
        };
        self.refresh_group_labels();
        let label = *deposit.label.as_bytes();
        let keys = self.held_groups[i].device.watched_keys(now).into_iter().find(|k| k.matches(&label)).ok_or(CoreError::NotFound)?;
        let mls = crate::envelope::open_envelope(&*keys.envelope_key(&label)?, &label, &deposit.envelope)?;
        let seal = SealRef::Parcel { keys };
        let kind = DepositKind::GroupMessage { msg_id: *new.id.as_bytes() };
        // The group's timer counts from now, not from when the file was
        // picked: a slow upload does not vanish before it leaves.
        let expires = self.group_expiry(i, now, now);
        self.messages.set_expiry(conversation, &new.id, expires);
        Box::pin(self.queue_deposit(seal, mls, kind, token.token, now)).await?;
        Ok(())
    }

    /// Whether `posts` more messages may go to a held group now, the files
    /// still uploading to it counted: checked before an upload starts.
    ///
    /// # Errors
    /// `NotFound` for a group we are not in, `Conflict` with the rule the
    /// members would hide them for.
    pub(crate) fn check_group_posts(&self, conversation: ConversationId, posts: usize) -> Result<()> {
        let device = &self.held(conversation)?.device;
        if device.is_removed() {
            return Err(CoreError::NotFound);
        }
        device.may_post(self.now()).map_err(group_error)?;
        if device.slowed() && posts + self.uploads_to(conversation) > 1 {
            return Err(CoreError::Conflict("slow mode"));
        }
        Ok(())
    }

    /// Sends content to a held group, checked as its members will check
    /// it, through the deposit queue; `None` when `conversation` is not a
    /// held group.
    pub(super) async fn send_to_held_group(&mut self, conversation: ConversationId, content: &AppContent) -> Result<Option<MessageId>> {
        if self.held_index(conversation).is_err() {
            return Ok(None);
        }
        let NewMessage { sent, id: msg_id } = self.new_message(conversation)?;
        let (seal, mls, token) = self.seal_in_group(conversation, content, false, sent).await?;
        let kind = DepositKind::GroupMessage { msg_id: *msg_id.as_bytes() };
        let now = self.now();
        Box::pin(self.queue_deposit(seal, mls, kind, token, now)).await?;
        Ok(Some(msg_id))
    }

    /// One verified item under a label of a held group.
    pub(crate) async fn on_held_group_item(&mut self, conversation: ConversationId, item: &VerifiedItem) -> Result<()> {
        // Our own deposit read back from its bucket: MLS does not open
        // what we sent, and what it carried was applied when we sent it.
        if let Some(pos) = self.own_group_labels.iter().position(|l| *l == item.label) {
            self.own_group_labels.remove(pos);
            return Ok(());
        }
        let today = self.today();
        let now = self.now();
        let i = self.held_index(conversation)?;
        if self.is_own_copy(i, item) {
            return Ok(());
        }
        let label = Label::from_bytes(item.label);
        // Without its state log a Kêr room judges nothing: its items wait
        // unread.
        if self.held_groups[i].device.ker_behind() {
            return Err(LOG_BEHIND);
        }
        let log_size = self.held_groups[i].device.ker_size();
        let pointers = &mut self.state.ext.deferred_pointers;
        let kept = pointers.iter().position(|d| d.conversation == conversation && d.seq == item.seq);
        // Nothing new to judge it by.
        if kept.is_some_and(|at| pointers[at].log_size.is_some_and(|size| size >= log_size)) && (self.held_groups[i].device.ker_needs_update() || !self.held_groups[i].device.ker_shown_after(item.checkpoint_ms)) {
            return Err(LOG_BEHIND);
        }
        let deferred = kept.map(|at| pointers.remove(at));
        let mut late_epoch = false;
        let Client { provider, held_groups, .. } = self;
        let received = match &deferred {
            Some(pointer) => pointer.received(),
            None => held_groups[i].device.receive(provider, &label, &item.envelope[..], item.seq, today, now),
        };
        let changer_leaf = match &received {
            Ok(Received::Commit { committer_leaf, .. }) => Some(*committer_leaf),
            Ok(Received::Proposals { proposer_leaf, .. }) => Some(*proposer_leaf),
            _ => None,
        };
        if let Ok(Received::Content { sender, sender_leaf, accepts: Some(accepts), .. } | Received::Attachment { sender, sender_leaf, accepts: Some(accepts), .. }) =
            &received
        {
            self.note_accepts(conversation, Some(*sender), *sender_leaf, item.seq, *accepts);
        }
        let outcome = match received {
            Ok(Received::Content { msg_id, .. } | Received::Attachment { msg_id, .. }) if self.messages.find(conversation, &msg_id).is_some() => {
                self.drops.duplicates += 1;
                Ok(())
            }
            Ok(Received::Attachment { sender, sender_leaf, msg_id, sent_at_ms, body, receipt, .. }) => {
                if let Some(receipt) = receipt {
                    self.on_receipt(conversation, super::receipts::ReceiptSender::Member(sender), receipt)?;
                }
                let sent_at_ms = super::message_store::received_date(sent_at_ms, item.checkpoint_ms);
                let group_id = self.held(conversation)?.device.id();
                let author = Author::Peer { leaf: sender_leaf, contact_key: sender.0 };
                let incoming = (msg_id, sent_at_ms, item.seq, item.checkpoint_ms);
                let Some(record) = self.on_attachment(&group_id, (sender_leaf, author), &conversation.to_text(), incoming, body)? else {
                    return Ok(());
                };
                self.push_event(ClientEvent::Message { contact_id: conversation.to_text(), message_id: msg_id.to_text() });
                self.on_new_message(&record);
                Ok(())
            }
            Ok(Received::Content { sender, content: AppContent::PollVote(v), .. }) => {
                self.apply_poll_action(conversation, sender, v.poll, PollAction::Vote(v.choices), (item.seq, item.checkpoint_ms));
                Ok(())
            }
            Ok(Received::Content { sender, content: AppContent::PollClose(c), .. }) => {
                self.apply_poll_action(conversation, sender, c.poll, PollAction::Close, (item.seq, item.checkpoint_ms));
                Ok(())
            }
            Ok(Received::Content { sender, content: crate::model::AppContent::GroupEvent(event), .. }) => {
                self.on_invite_event(conversation, sender, &event);
                Ok(())
            }
            Ok(Received::Moderated { event, .. }) => {
                if let crate::model::GroupEvent::ModeratorDelete { targets } = &event {
                    self.on_moderator_delete(conversation, targets);
                }
                self.on_group_pin(conversation, &event, item.seq);
                self.push_event(ClientEvent::GroupChanged { conversation: conversation.to_text() });
                Ok(())
            }
            Ok(Received::Hidden { .. }) => {
                self.drops.group_hidden += 1;
                Ok(())
            }
            Ok(Received::Content { content: crate::model::AppContent::Receipt(receipt), sender, .. }) => {
                self.on_receipt(conversation, super::receipts::ReceiptSender::Member(sender), receipt).map_err(GroupError::Core)
            }
            Ok(Received::Content { sender, sender_leaf, msg_id, sent_at_ms, content: change @ (AppContent::Edit(_) | AppContent::Delete(_) | AppContent::Reaction(_)), receipt, .. }) => {
                if let Some(receipt) = receipt {
                    self.on_receipt(conversation, super::receipts::ReceiptSender::Member(sender), receipt)?;
                }
                let author = Author::Peer { leaf: sender_leaf, contact_key: sender.0 };
                let sent_at_ms = super::message_store::received_date(sent_at_ms, item.checkpoint_ms);
                self.on_group_change(conversation, author, msg_id, sent_at_ms, Seq(item.seq), item.checkpoint_ms, change)?;
                Ok(())
            }
            Ok(Received::Content { sender, sender_leaf, msg_id, sent_at_ms, mut content, receipt, .. }) => {
                if let Some(receipt) = receipt {
                    self.on_receipt(conversation, super::receipts::ReceiptSender::Member(sender), receipt)?;
                }
                let mut mentioned = false;
                if let AppContent::Text(t) = &mut content {
                    let device = &self.held_groups[i].device;
                    if t.everyone && !may_mention_everyone(device, sender) {
                        t.everyone = false;
                        self.drops.mention_everyone_refused += 1;
                    }
                    mentioned = t.everyone || device.own_member().is_ok_and(|me| t.mentions.contains(&me));
                }
                let author = Author::Peer { leaf: sender_leaf, contact_key: sender.0 };
                let sent_at_ms = super::message_store::received_date(sent_at_ms, item.checkpoint_ms);
                let message = IncomingContent {
                    conversation,
                    author,
                    msg_id,
                    sent_at_ms,
                    seq: Seq(item.seq),
                    checkpoint_ms: item.checkpoint_ms,
                    content,
                };
                // Content a feature claims is its own to keep.
                if let Some(IncomingContent { content, .. }) = self.give_to_feature(message)? {
                    let flags = match &content {
                        AppContent::Text(t) => t.flags,
                        _ => MessageFlags::default(),
                    };
                    let stored = match content {
                        AppContent::PollCreate(poll) => Some(StoredContent::Poll { poll, votes: Vec::new(), closed_at: None }),
                        other => StoredContent::of(&other),
                    };
                    let expires_at_ms = self.group_expiry(i, sent_at_ms, now);
                    if expires_at_ms.is_some_and(|t| t <= now) {
                        self.drops.expired_on_arrival += 1;
                    } else if let Some(content) = stored {
                        let record = MessageRecord {
                            id: msg_id,
                            conversation,
                            author,
                            content,
                            sent_at_ms,
                            seq: Some(Seq(item.seq)),
                            status: MessageStatus::Received,
                            committed_at_ms: Some(item.checkpoint_ms),
                            edits: Vec::new(),
                            reactions: Vec::new(),
                            expires_at_ms,
                            extras: RecordExtras { flags, ..RecordExtras::default() },
                        };
                        self.store_message(record.clone())?;
                        self.push_event(ClientEvent::Message { contact_id: conversation.to_text(), message_id: msg_id.to_text() });
                        self.on_new_message(&record);
                        if mentioned {
                            self.push_event(ClientEvent::Mentioned { conversation: conversation.to_text(), message_id: msg_id.to_text() });
                        }
                    }
                }
                Ok(())
            }
            Ok(Received::Call { sender, sent_at_ms, control }) => {
                self.on_group_call_message(conversation, sender, item.seq, sent_at_ms, control);
                Ok(())
            }
            Ok(Received::LeaveProposed { .. }) => {
                self.schedule_leave_commit(conversation);
                self.push_event(ClientEvent::GroupChanged { conversation: conversation.to_text() });
                Ok(())
            }
            Ok(Received::Proposals { proposer_leaf, manifest, replica }) => {
                let pointer = DeferredPointer { conversation, seq: item.seq, commit: false, leaf: proposer_leaf, manifest: manifest.encode().to_vec(), replica: replica.get(), log_size: None };
                let bytes = self.fetch_pointed(pointer, &manifest, now).await?;
                let i = self.held_index(conversation)?;
                let Client { provider, held_groups, .. } = self;
                held_groups[i].device.apply_proposals(provider, proposer_leaf, &bytes, today).map(|_| ())
            }
            Ok(Received::Commit { committer_leaf, manifest, replica }) => {
                let pointer = DeferredPointer { conversation, seq: item.seq, commit: true, leaf: committer_leaf, manifest: manifest.encode().to_vec(), replica: replica.get(), log_size: None };
                let bytes = self.fetch_pointed(pointer.clone(), &manifest, now).await?;
                let i = self.held_index(conversation)?;
                let sent_day = super::transport::day_of(self.slots.slot_start_ms(self.slot_of(&item.label)));
                let is_ker = self.is_ker_room(i);
                let Client { provider, held_groups, state, .. } = self;
                let dated = |view: &StagedCommitView| if is_ker { check_cert_days(&view.aad, sent_day).map_err(PolicyViolation::Rule) } else { Ok(()) };
                match held_groups[i].device.apply_commit_with(provider, committer_leaf, &bytes, item.seq, today, now, &dated) {
                    Ok(applied) => {
                        // A peer commit ordered before ours: ours is void.
                        if held_groups[i].pending_seq.take().is_some() {
                            held_groups[i].device.invites_mut().requeue();
                            mark_lost(&mut state.ext.group_changes, conversation);
                        }
                        held_groups[i].pending_welcome = None;
                        if applied.removed_self {
                            self.leave_held(conversation);
                            self.alarm_about(Alarm::RemovedFromConversation, &conversation.to_text());
                            // Nothing of ours will carry a receipt there.
                            self.forget_receipts(conversation);
                        } else if deferred.is_some() && !is_ker {
                            // Applied late: the items of its epoch are
                            // watched only now, those written meanwhile are
                            // fetched again. (A Kêr room: `on_verified`.)
                            late_epoch = true;
                        }
                        self.after_group_change(conversation);
                        Ok(())
                    }
                    // It names a state of the Kêr we have not read: kept
                    // until we have. A log shown with a later date and
                    // still without that state proves that nobody could
                    // have read it either.
                    // its bundle is fetched again then; keep the
                    // commit itself if logs ever lag longer than bundles
                    // are stored.
                    // A state only a later version can read is no invented
                    // one: it waits for the update.
                    Err(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(rule @ (PolicyRule::PinUnread | PolicyRule::PinUnknown))))) if rule == PolicyRule::PinUnknown || !held_groups[i].device.ker_shown_after(item.checkpoint_ms) => {
                        self.keep_pointer(DeferredPointer { log_size: Some(log_size), ..pointer });
                        return Err(LOG_BEHIND);
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        };
        if let Err(e) = outcome {
            self.drops.group_refused += 1;
            if matches!(e, GroupError::Refused(crate::household::group::Refusal::Policy(crate::household::group::PolicyFault::Rule(_)))) {
                self.drops.group_policy_rejected += 1;
                // A refused change leaves the epoch as it was: its leaf
                // still names the member.
                let by = changer_leaf.and_then(|leaf| self.held(conversation).ok()?.device.member_at(leaf));
                if let Some(by) = by {
                    self.push_event(ClientEvent::GroupChangeRefused { conversation: conversation.to_text(), by: by.0.to_text() });
                }
            }
            self.last_error = Some(format!("group item refused: {e}"));
        }
        self.refresh_group_labels();
        if late_epoch {
            let slot = self.slot_of(&item.label);
            if slot < self.slot_now() {
                self.fetch_again(Some(conversation), slot, item.seq + 1);
            }
        }
        self.dirty = true;
        Ok(())
    }

    /// Fetches what a pointer names. On a transient failure the pointer is
    /// kept for its item's retry: opened again, MLS would refuse it.
    async fn fetch_pointed(&mut self, pointer: DeferredPointer, manifest: &Manifest, now: u64) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let kind = if pointer.commit { BundleKind::Commit } else { BundleKind::Proposals };
        #[cfg(test)]
        if let Some(bytes) = self.bundles.get(&pointer.seq) {
            return Ok(bytes.clone().into());
        }
        let fetched = match self.no_answer.clone() {
            Some(e) => Err(e),
            None => bundle::download(self, manifest, kind, ReplicaIndex::new(pointer.replica), now).await.map_err(CoreError::from),
        };
        if let Err(e) = &fetched {
            if super::messaging::is_transient(e) {
                self.note_no_answer(e);
                self.keep_pointer(pointer);
            }
        }
        fetched
    }

    fn keep_pointer(&mut self, pointer: DeferredPointer) {
        let pointers = &mut self.state.ext.deferred_pointers;
        pointers.push(pointer);
        if pointers.len() > MAX_DEFERRED_POINTERS {
            pointers.sort_by_key(|p| p.seq);
            pointers.pop();
            self.drops.items_dropped += 1;
        }
        self.dirty = true;
    }

    /// This device was removed (its group state is erased already): the
    /// group leaves memory and only its name is kept.
    pub(crate) fn leave_held(&mut self, conversation: ConversationId) {
        let Ok(i) = self.held_index(conversation) else { return };
        let g = self.held_groups.remove(i);
        self.state.ext.left_groups.retain(|l| l.conversation != conversation);
        self.state.ext.left_groups.push(LeftGroup { conversation, name: g.name.clone(), epoch: g.device.epoch() });
        self.state.ext.epoch_renewals.retain(|r| r.conversation != conversation);
        self.state.ext.group_changes.retain(|r| r.conversation != conversation);
        self.state.ext.ker_in_flight.retain(|f| f.conversation != conversation);
        self.state.ext.deferred_pointers.retain(|p| p.conversation != conversation);
        self.drop_group_image(conversation);
        self.forget_conversation_settings(conversation);
        self.dirty = true;
    }

    /// An invite shared or revoked by a member who may invite: devices
    /// that may approve take it, so that any of them can open its
    /// requests. Other group events are not handled here.
    fn on_invite_event(&mut self, conversation: ConversationId, sender: MemberRef, event: &crate::model::GroupEvent) {
        use crate::model::{GroupEvent, Permissions};
        let today = self.today();
        let Ok(i) = self.held_index(conversation) else { return };
        let device = &mut self.held_groups[i].device;
        let (Ok(policy), Ok(me)) = (device.policy(), device.own_member()) else { return };
        if !policy.permissions_of(me).contains(Permissions::APPROVE) {
            return;
        }
        // An invite we would accept requests of without a decision, from
        // someone who may not approve them, is how a modified client would
        // let people join past the approval rule.
        let unapproved = matches!(event, GroupEvent::InviteCreated { approval: false, .. })
            && policy.join == crate::model::JoinRule::Approval
            && !policy.permissions_of(sender).contains(Permissions::APPROVE);
        if !policy.permissions_of(sender).contains(Permissions::INVITE) || unapproved {
            if matches!(event, GroupEvent::InviteCreated { .. } | GroupEvent::InviteRevoked { .. }) {
                self.drops.group_refused += 1;
                self.drops.group_policy_rejected += 1;
            }
            return;
        }
        let outcome = match event {
            GroupEvent::InviteCreated { secret, uses, approval, expires_day, .. } => device.adopt_invite(*secret, *uses, *approval, *expires_day, today).map(|_| ()),
            GroupEvent::InviteRevoked { invite_id } => device.revoke_invite(*invite_id).map(|_| ()),
            _ => return,
        };
        if let Err(e) = outcome {
            self.last_error = Some(format!("invite event not applied: {e}"));
        }
        self.dirty = true;
        self.refresh_group_labels();
    }

    /// Our sends, commits and invites in this group skip the group policy
    /// from now on, as a modified client's would.
    #[cfg(feature = "hostile")]
    pub fn ignore_group_checks(&mut self, conversation: ConversationId) -> Result<()> {
        let i = self.held_index(conversation)?;
        self.held_groups[i].device.ignore_own_checks();
        Ok(())
    }

    /// Groups of this client, then those it was removed from.
    #[must_use]
    pub fn groups(&self) -> Vec<GroupView> {
        let behind = self.rooms_behind();
        let held = self.held_groups.iter().map(|g| {
            let policy = g.device.policy().ok();
            let own = g.device.own_member().ok();
            GroupView {
                conversation: g.conversation,
                name: g.name.clone(),
                kind: policy.as_ref().map_or(GroupKind::Classic, |p| p.kind),
                timer: policy.as_ref().map_or(ExpiryTimer::Off, |p| p.timer),
                members: u32::try_from(g.device.members().len()).unwrap_or(u32::MAX),
                devices: u32::try_from(g.device.devices()).unwrap_or(u32::MAX),
                own_role: policy.as_ref().zip(own).and_then(|(p, m)| p.role_of(m)),
                epoch: Epoch(g.device.epoch()),
                removed: g.device.is_removed(),
                locked: policy.as_ref().is_some_and(|p| p.flags.contains(crate::group::policy::Flags::CHAT_LOCKED)),
                slow_mode_s: policy.as_ref().map_or(0, |p| p.slow_mode_s),
                behind: behind.contains(&g.conversation),
                needs_update: g.device.ker_needs_update(),
            }
        });
        let left = self.state.ext.left_groups.iter().map(|l| GroupView {
            conversation: l.conversation,
            name: l.name.clone(),
            kind: GroupKind::Classic,
            timer: ExpiryTimer::Off,
            members: 0,
            devices: 0,
            own_role: None,
            epoch: Epoch(l.epoch),
            removed: true,
            locked: false,
            slow_mode_s: 0,
            behind: false,
            needs_update: false,
        });
        held.chain(left).collect()
    }

    /// The admin log of a group, oldest first.
    pub fn group_admin_log(&self, conversation: ConversationId) -> Result<Vec<AdminLogEntry>> {
        Ok(self.held(conversation)?.device.admin_log().to_vec())
    }

    /// Members banned from a group.
    pub fn group_bans(&self, conversation: ConversationId) -> Result<Vec<MemberRef>> {
        Ok(self.held(conversation)?.device.bans().members().copied().collect())
    }

    /// Bans members of a group (or people who asked to join): their devices
    /// are removed and nobody can add them again.
    pub async fn ban_group_members(&mut self, conversation: ConversationId, members: &[MemberRef]) -> Result<()> {
        let today = self.today();
        let i = self.held_index(conversation)?;
        let Client { provider, held_groups, .. } = self;
        let out = held_groups[i].device.ban(provider, members, today).map_err(group_error)?;
        Box::pin(self.send_commit(conversation, out, Some(GroupChange::Ban(members.to_vec())))).await
    }

    /// Lifts bans.
    pub async fn unban_group_members(&mut self, conversation: ConversationId, members: &[MemberRef]) -> Result<()> {
        let today = self.today();
        let i = self.held_index(conversation)?;
        let Client { provider, held_groups, .. } = self;
        let out = held_groups[i].device.unban(provider, members, today).map_err(group_error)?;
        Box::pin(self.send_commit(conversation, out, Some(GroupChange::Unban(members.to_vec())))).await
    }

    /// Mutes a member until `until_ms` (`u64::MAX`: until unmuted), or
    /// unmutes it (`None`).
    pub async fn mute_group_member(&mut self, conversation: ConversationId, member: MemberRef, until_ms: Option<u64>) -> Result<()> {
        let event = match until_ms {
            Some(until_ms) => crate::model::GroupEvent::Mute { member, until_ms },
            None => crate::model::GroupEvent::Unmute { member },
        };
        self.moderate(conversation, event).await
    }

    /// Deletes messages of anyone for everyone (at most
    /// [`crate::model::MAX_DELETE_TARGETS`] at once).
    pub async fn moderator_delete(&mut self, conversation: ConversationId, targets: Vec<MessageId>) -> Result<()> {
        self.moderate(conversation, crate::model::GroupEvent::ModeratorDelete { targets }).await
    }

    /// Sends a moderation event through the deposit queue and shows it here
    /// at once: refused when our role lacks the right. It takes its place
    /// among those of the others when it is read back.
    pub(super) async fn moderate(&mut self, conversation: ConversationId, event: crate::model::GroupEvent) -> Result<()> {
        let now = self.now();
        let i = self.held_index(conversation)?;
        let NewMessage { sent, id: msg_id } = self.new_message(conversation)?;
        self.held_groups[i].device.moderate_own(&event, now, msg_id).map_err(group_error)?;
        let content = AppContent::GroupEvent(event.clone());
        let (seal, mls, token) = match self.seal_in_group(conversation, &content, false, sent).await {
            Ok(sealed) => sealed,
            Err(e) => {
                self.own_event_not_queued(conversation, msg_id, &event);
                return Err(e);
            }
        };
        let kind = DepositKind::GroupMessage { msg_id: *msg_id.as_bytes() };
        let (id, _) = match self.enqueue_deposit(seal, mls, kind, token, now) {
            Ok(queued) => queued,
            Err(e) => {
                self.own_event_not_queued(conversation, msg_id, &event);
                return Err(e);
            }
        };
        // Queued: whatever happens to the network or the app from here, it
        // leaves, and what we show is what the others will read.
        self.show_own_event(conversation, msg_id, &event);
        if let Err(e) = Box::pin(self.send_queued(id)).await {
            self.last_error = Some(format!("deposit deferred: {e}"));
        }
        Ok(())
    }

    /// Our moderation event `msg_id` never entered the queue: it did not
    /// happen, here either.
    fn own_event_not_queued(&mut self, conversation: ConversationId, msg_id: MessageId, event: &crate::model::GroupEvent) {
        if let Ok(i) = self.held_index(conversation) {
            self.held_groups[i].device.own_event_refused(&msg_id, event);
        }
        self.state.ext.ker_in_flight.retain(|f| f.msg_id != msg_id);
        self.dirty = true;
    }

    /// What our moderation event `msg_id` changes in the messages we show.
    pub(super) fn show_own_event(&mut self, conversation: ConversationId, msg_id: MessageId, event: &crate::model::GroupEvent) {
        match event {
            crate::model::GroupEvent::ModeratorDelete { targets } => self.on_moderator_delete(conversation, targets),
            crate::model::GroupEvent::Pin { target } => self.await_group_pin(msg_id, conversation, *target, true),
            crate::model::GroupEvent::Unpin { target } => self.await_group_pin(msg_id, conversation, *target, false),
            _ => {}
        }
    }

    /// Number of skipped counters whose items have not arrived yet.
    #[cfg(feature = "hostile")]
    pub fn pending_group_gaps(&self, conversation: ConversationId) -> Result<usize> {
        Ok(self.held(conversation)?.device.pending_gap_count())
    }

    /// Members of a group with their roles and device counts.
    pub fn group_members(&self, conversation: ConversationId) -> Result<Vec<GroupMemberView>> {
        let g = self.held(conversation)?;
        let policy = g.device.policy().map_err(group_error)?;
        let own = g.device.own_member().map_err(group_error)?;
        let mut names = g.device.member_names();
        Ok(g
            .device
            .member_leaves()
            .into_iter()
            .map(|(member, leaves)| GroupMemberView {
                member,
                display_name: names
                    .remove(&member)
                    .map(|n| super::messaging::sanitize_display_name(&String::from_utf8_lossy(&n)))
                    .filter(|n| !n.is_empty()),
                role: policy.role_of(member),
                devices: u16::try_from(leaves.len()).unwrap_or(u16::MAX),
                leaves,
                me: member == own,
                muted_until_ms: g.device.muted_until(member, self.now()),
                verified: self.group_member_verified(conversation, member),
            })
            .collect())
    }

    /// The group section of the state blob.
    pub(crate) fn export_groups(&self) -> Result<GroupSection> {
        let mut groups = Vec::with_capacity(self.held_groups.len());
        for g in &self.held_groups {
            groups.push(StoredGroup {
                conversation: g.conversation,
                name: g.name.clone(),
                record: g.device.export().map_err(group_error)?,
                contact_key: g.contact_key.clone(),
                pending_seq: g.pending_seq,
                pending_welcome: g.pending_welcome.clone(),
                invitations: g.invitations.clone(),
            });
        }
        Ok(GroupSection { groups, joins: self.group_joins.clone() })
    }

    /// Restores the groups of a state blob from the MLS storage.
    pub(crate) fn import_groups(&mut self, section: GroupSection) -> Result<()> {
        if section.groups.len() > MAX_GROUPS || section.joins.len() > MAX_PENDING_JOINS {
            return Err(CoreError::Serialization);
        }
        for stored in &section.groups {
            let mut device = GroupDevice::restore(&self.provider, &stored.record).map_err(group_error)?;
            if conversation_of_group(&device.id()) != stored.conversation || self.is_group(stored.conversation) {
                return Err(CoreError::StateCorrupted);
            }
            if device.is_removed() {
                device.erase(&self.provider).map_err(group_error)?;
                self.state.ext.left_groups.push(LeftGroup { conversation: stored.conversation, name: stored.name.clone(), epoch: device.epoch() });
                self.dirty = true;
                continue;
            }
            self.held_groups.push(HeldGroup {
                conversation: stored.conversation,
                name: stored.name.clone(),
                device,
                contact_key: stored.contact_key.clone(),
                pending_seq: stored.pending_seq,
                pending_welcome: stored.pending_welcome.clone(),
                invitations: stored.invitations.clone(),
                pending_snapshot: None,
            });
        }
        self.group_joins = section.joins.clone();
        self.refresh_group_labels();
        Ok(())
    }
}

/// `group_id ‖ u16 len ‖ welcome ‖ u16 len ‖ tree ‖ snapshot`, each part a
/// carried bundle; anything else is `Invalid`.
fn split_invitation(invitation: &[u8]) -> Result<(&[u8], Carried, Carried, Carried)> {
    let (group_id, rest) = invitation.split_at_checked(GROUP_ID_LEN).ok_or(CoreError::Invalid)?;
    let (len, rest) = rest.split_at_checked(2).ok_or(CoreError::Invalid)?;
    let (welcome, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes([len[0], len[1]]))).ok_or(CoreError::Invalid)?;
    let (len, rest) = rest.split_at_checked(2).ok_or(CoreError::Invalid)?;
    let (tree, snapshot) = rest.split_at_checked(usize::from(u16::from_be_bytes([len[0], len[1]]))).ok_or(CoreError::Invalid)?;
    Ok((group_id, Carried::decode(welcome)?, Carried::decode(tree)?, Carried::decode(snapshot)?))
}

#[cfg(test)]
mod prepared_leaf {
    use super::super::bench;
    use crate::model::GroupKind;

    #[test]
    fn create_group_takes_the_prepared_leaf() {
        let mut client = bench::client().unwrap();
        client.prepare_group_leaf().unwrap();
        let prepared = client.prepared_leaf.as_ref().unwrap().group_id;
        // A second call keeps the leaf ready for today.
        client.prepare_group_leaf().unwrap();
        assert_eq!(client.prepared_leaf.as_ref().unwrap().group_id, prepared);
        let conversation = client.create_group("g", GroupKind::Classic).unwrap();
        assert_eq!(client.held(conversation).unwrap().device.id(), prepared);
        assert!(client.prepared_leaf.is_none(), "a prepared leaf serves one group");
    }

    /// A leaf certified on another day is not used: the group's certificate
    /// expires 90 days after the day it was created, not after the day
    /// the leaf was made.
    #[test]
    fn a_leaf_of_another_day_is_not_used() {
        let mut client = bench::client().unwrap();
        client.prepare_group_leaf().unwrap();
        let stale = {
            let p = client.prepared_leaf.as_mut().unwrap();
            p.day -= 1;
            p.group_id
        };
        let conversation = client.create_group("g", GroupKind::Classic).unwrap();
        assert_ne!(client.held(conversation).unwrap().device.id(), stale);
        assert!(client.prepared_leaf.is_none());
        client.prepare_group_leaf().unwrap();
        client.prepared_leaf.as_mut().unwrap().day -= 1;
        client.prepare_group_leaf().unwrap();
        assert_eq!(client.prepared_leaf.as_ref().unwrap().day, client.today());
    }
}

#[cfg(test)]
mod household {
    use super::super::bench;
    use crate::household::enrol::{GroupId, Payload};
    use crate::household::group::Roster;
    use crate::model::GroupKind;

    /// A second device of the account gets into every group through the
    /// household: the authority device
    /// offers each group it holds, with the group's own contact key.
    #[test]
    fn household_offer_holds_each_group() {
        let mut client = bench::client().unwrap();
        client.device = Some(crate::mls::Device::create(&client.provider, client.today()).unwrap());
        let groups: Vec<Vec<u8>> = [GroupKind::Classic, GroupKind::Community]
            .into_iter()
            .map(|kind| {
                let conversation = client.create_group("g", kind).unwrap();
                client.held(conversation).unwrap().device.id()
            })
            .collect();
        let mut offered = Vec::new();
        for offer in client.household_offer().unwrap() {
            let Payload::Conversations(entries) = Payload::decode(&offer).unwrap() else { panic!("conversations expected") };
            offered.extend(entries);
        }
        for group_id in &groups {
            let entry = offered.iter().find(|e| e.group_id.as_bytes()[..] == group_id[..]).expect("group offered");
            assert_eq!(entry.roster, Roster::Group);
            let held = client.held(super::conversation_of_group(group_id)).unwrap();
            let key = crate::sig::IdentityKey::from_bytes(&held.contact_key).unwrap();
            assert_eq!(entry.contact_key, key.public());
        }
    }

    #[test]
    fn a_failed_household_group_join_keeps_its_leaf() {
        use std::future::Future as _;

        let mut authority = bench::client().unwrap();
        authority.device = Some(crate::mls::Device::create(&authority.provider, authority.today()).unwrap());
        let group = authority.create_group("g", GroupKind::Community).unwrap();
        let group_id: [u8; 32] = authority.group_id(group).unwrap().try_into().unwrap();
        let offers = authority.household_offer().unwrap();
        let mut laptop = bench::client().unwrap();
        let requests = laptop.household_enrol(&offers).unwrap();
        assert_eq!(requests.len(), 1);
        let certified = std::pin::pin!(authority.household_certify(b"laptop", &requests[0])).poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        let granted = match certified {
            std::task::Poll::Ready(Ok(granted)) => granted,
            other => panic!("certification failed: {other:?}"),
        };
        assert_eq!(laptop.household_enrolled(&granted).unwrap().len(), 1);

        // The invitation is malformed after its group id: no fetch starts.
        let mut invitation = group_id.to_vec();
        invitation.push(0);
        let attempted = std::pin::pin!(laptop.household_join_group(&invitation, "g")).poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        assert!(matches!(attempted, std::task::Poll::Ready(Err(crate::CoreError::Invalid))), "{attempted:?}");
        let id = GroupId::from_bytes(group_id);
        assert!(laptop.enrollee.as_ref().is_some_and(|e| e.leaf(&id).is_some()), "the leaf is needed to retry");
        assert!(laptop.group_joins.is_empty(), "a malformed invitation leaves no pending join");

        let retried = std::pin::pin!(laptop.household_join_group(&invitation, "g")).poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        assert!(matches!(retried, std::task::Poll::Ready(Err(crate::CoreError::Invalid))));
    }
}

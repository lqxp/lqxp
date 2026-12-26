//! The group policy: roles, join rule, flags, timer, member cap and the
//! digest of the ban list, carried in the MLS group context as the private
//! extension [`POLICY_EXTENSION_TYPE`] (RFC 9420 §17.3 reserves
//! 0xF000-0xFFFF for private use). Every MLS key of an epoch derives from
//! the group context, so members who disagree on the policy cannot read
//! each other.
//!
//! One canonical encoding (TLS presentation language, big endian), one
//! strict decoder:
//!
//! ```text
//! version u8 = 1 or 2 ‖ kind u8 ‖ flags u16 ‖ join u8 ‖ timer u8 ‖ slow_mode_s u16 ‖
//! member_cap u16 ‖ roles<0..2^16-1> ‖ bans_digest[32] ‖ bans_count u32
//! ‖ only when kind = 3: ker_id[32] ‖ log_size u64 ‖ log_root[32] ‖ table_digest[32] ‖ table_count u16
//! role = member[32] ‖ role u8 ‖ perms u16
//! ```
//!
//! Version 2 is version 1 with [`Flags::CALLS_ADMINS_ONLY`] set: a policy
//! is written as version 2 exactly when it carries that flag, so a group
//! that never uses it stays readable by clients that know only version 1.
//!
//! Roles are sorted by member with no duplicate and exactly one owner;
//! whoever has no entry is a plain member. A Kêr room (kind 3) has no role
//! entry: every right in it comes from the Kêr state at the size of the
//! state log its pin names ([`KerPin`]). Every member checks every commit
//! against the policy of its epoch ([`Policy::check`]) before merging it,
//! so a commit made by a modified client that breaks a rule is skipped by
//! everyone.

use std::collections::BTreeMap;

pub use crate::model::JoinRule;
use super::roles::RoleTable;
use crate::ker::perms::room_perms;
use crate::ker::{KerLog, KerRule, KerState};
use crate::model::{ContactKeyId, ExpiryTimer, GroupKind, GroupRole, KerId, MemberRef, Permissions};

/// Extension type of the policy in the group context and in the
/// capabilities of every leaf.
pub const POLICY_EXTENSION_TYPE: u16 = 0xF0A1;
pub const POLICY_VERSION: u8 = 2;
/// Role entries one policy may hold.
pub const MAX_ROLE_ENTRIES: usize = 64;
/// Members one commit may remove (a mass removal is several commits that
/// every member sees in turn).
pub const MAX_REMOVALS_PER_COMMIT: usize = 16;
/// Groups hold at most 1 000 people.
pub const MAX_MEMBER_CAP: u16 = 1_000;
/// A Kêr's private rooms hold at most 250 people, whatever cap their policy
/// carries: each commit costs every member more with each leaf.
pub const MAX_KER_ROOM_MEMBERS: u16 = 250;
pub const MIN_MEMBER_CAP: u16 = 2;
/// Default cap of a classic group (friends).
pub const CLASSIC_MEMBER_CAP: u16 = 128;

pub(crate) const ROLE_ENTRY_LEN: usize = 32 + 1 + 2;
const FIXED_LEN: usize = 1 + 1 + 2 + 1 + 1 + 2 + 2 + 2 + 32 + 4;
/// The pin of a Kêr room.
const PIN_LEN: usize = 32 + 8 + 32 + 32 + 2;
/// Longest encoding: 64 role entries.
pub const MAX_POLICY_LEN: usize = FIXED_LEN + MAX_ROLE_ENTRIES * ROLE_ENTRY_LEN;

/// Flags of the room.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Flags(u16);

impl Flags {
    pub const CHAT_LOCKED: Self = Self(1);
    pub const HISTORY_SHARING: Self = Self(1 << 1);
    pub const CALLS_ENABLED: Self = Self(1 << 2);
    /// Only the owner and the admins start a group call or open its voice
    /// room (version 2).
    pub const CALLS_ADMINS_ONLY: Self = Self(1 << 3);
    /// The staff room of a Kêr (Kêr rooms only).
    pub const STAFF: Self = Self(1 << 9);
    const KNOWN: u16 = 0b1111;

    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl JoinRule {
    const fn to_u8(self) -> u8 {
        match self {
            Self::InviteOnly => 0,
            Self::Approval => 1,
            Self::Open => 2,
        }
    }

    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::InviteOnly),
            1 => Some(Self::Approval),
            2 => Some(Self::Open),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RoleEntry {
    pub member: MemberRef,
    pub role: GroupRole,
    pub perms: Permissions,
}

/// Why a policy or a commit was refused. Each is counted apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PolicyRule {
    /// Bytes that are not the one canonical encoding of a policy.
    Malformed,
    /// The group context has no policy, or a change removes it.
    NoPolicy,
    /// A change to the group context besides the policy.
    ForeignExtension,
    InviteNotAllowed,
    /// Under the approval rule, someone joins without an approver: an add
    /// committed, or a link that needs no approval made, by a member who
    /// may not approve.
    ApprovalRequired,
    RemoveNotAllowed,
    /// The owner is removed by someone else.
    OwnerRemoved,
    /// The owner's last device leaves: ownership goes to someone else
    /// first.
    OwnerLeft,
    /// A member holding a role is removed without the right to manage roles.
    RoleHolderRemoved,
    TooManyRemovals,
    MemberCap,
    RolesNotAllowed,
    /// The owner entry is touched, or the right to manage roles granted, by
    /// someone who is not the owner.
    OwnerOnly,
    PolicyNotAllowed,
    BansNotAllowed,
    KindChanged,
    /// A role names someone who is not a member after the commit.
    RoleOfNonMember,
    /// A banned member is added, or banned while keeping a device.
    Banned,
    /// The ban digest the commit installs is not the list its changes
    /// give, or a change bans the banned or unbans the free.
    BansMismatch,
    /// The Kêr room role table the commit installs is not the table its
    /// certificates give (fail closed).
    TableMismatch,
    /// A membership certificate carried by a Kêr room commit is invalid;
    /// the certificate rule is retained for diagnostics.
    Cert(KerRule),
    /// A Kêr room message needs a `room_perms` right its sender lacks.
    NoRight,
    /// A muted member writes.
    Muted,
    /// A plain member writes while the chat is locked.
    ChatLocked,
    /// A plain member writes again before the slow mode delay.
    SlowMode,
    /// A message dated further ahead of our clock than any honest skew,
    /// which would slip past the slow mode and timed mutes.
    FutureDated,
    /// A mute or a moderator delete by someone without the right, or
    /// aimed at a role holder by someone who may not manage roles.
    ModerationNotAllowed,
    /// A Kêr room's pin moves back.
    PinRollback,
    /// A Kêr room's pin names another Kêr, a size inside an entry, or a
    /// root this device did not verify at that size.
    PinMismatch,
    /// A Kêr room's pin names a size past the log this device has read: it
    /// fetches the log and judges the commit again.
    PinUnread,
    /// A Kêr room's pin names a state this version cannot read: a later one
    /// wrote in the log. The room waits for an update of the app.
    PinUnknown,
    /// A Kêr room's pin names a state past an entry this version cannot
    /// read and that a revocation has cut off since: refused, or a stolen
    /// staff key would hold the room for ever.
    PinCut,
    /// A group call rung while the group's calls are off.
    CallsOff,
    /// A group call rung by a member who is neither owner nor admin while
    /// calls are for admins only.
    CallsAdminsOnly,
}

/// Where a Kêr room stands in its Kêr's state log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KerPin {
    pub ker: KerId,
    /// Leaves of the state log; an entry ends there.
    pub log_size: u64,
    /// RFC 9162 root of the log at `log_size`.
    pub log_root: [u8; 32],
    /// The room's role table (slice 1c; zero until then).
    pub table_digest: [u8; 32],
    pub table_count: u16,
}

impl KerPin {
    /// The pin at `log_size` of `log`, if an entry ends there.
    #[must_use]
    pub fn of(log: &KerLog, log_size: u64) -> Option<Self> {
        Some(Self { ker: log.ker(), log_size, log_root: log.root_at(log_size)?, table_digest: [0; 32], table_count: 0 })
    }
}

/// The policy of one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub kind: GroupKind,
    pub flags: Flags,
    pub join: JoinRule,
    /// Disappearing-message timer of every message sent in the epoch.
    pub timer: ExpiryTimer,
    pub slow_mode_s: u16,
    pub member_cap: u16,
    roles: Vec<RoleEntry>,
    pub bans_digest: [u8; 32],
    pub bans_count: u32,
    /// `Some` exactly for a Kêr room.
    pub ker: Option<KerPin>,
}

const fn kind_to_u8(kind: GroupKind) -> u8 {
    match kind {
        GroupKind::Classic => 1,
        GroupKind::Community => 2,
        GroupKind::KerRoom => 3,
    }
}

const fn kind_from_u8(v: u8) -> Option<GroupKind> {
    match v {
        1 => Some(GroupKind::Classic),
        2 => Some(GroupKind::Community),
        3 => Some(GroupKind::KerRoom),
        _ => None,
    }
}

const fn role_to_u8(role: GroupRole) -> u8 {
    match role {
        GroupRole::Owner => 1,
        GroupRole::Admin => 2,
        GroupRole::Moderator => 3,
    }
}

const fn role_from_u8(v: u8) -> Option<GroupRole> {
    match v {
        1 => Some(GroupRole::Owner),
        2 => Some(GroupRole::Admin),
        3 => Some(GroupRole::Moderator),
        _ => None,
    }
}

/// Rights of a new admin: everything but managing roles, which only the
/// owner grants.
#[must_use]
pub const fn admin_permissions() -> Permissions {
    Permissions::from_bits_retain(Permissions::GROUP.bits() & !Permissions::MANAGE_ROLES.bits())
}

/// Rights of a new moderator.
#[must_use]
pub const fn moderator_permissions() -> Permissions {
    Permissions::from_bits_retain(Permissions::MUTE.bits() | Permissions::DELETE_ANY.bits() | Permissions::BAN.bits() | Permissions::REMOVE.bits())
}

/// A commit as the policy sees it: who commits, which members gain and
/// lose devices, and the new policy if the commit changes the group
/// context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitChange<'a> {
    pub committer: MemberRef,
    pub added: &'a [MemberRef],
    /// One entry per device removed by the committer.
    pub removed: &'a [MemberRef],
    /// One entry per device that left (its own Remove proposal).
    pub left: &'a [MemberRef],
    pub new_policy: Option<&'a Policy>,
}

impl Policy {
    /// The policy of a new group whose creator is `owner`. A Kêr room
    /// needs its pin: [`Self::ker_room`].
    #[must_use]
    pub fn new(kind: GroupKind, owner: MemberRef) -> Self {
        let (join, member_cap) = match kind {
            GroupKind::Classic => (JoinRule::InviteOnly, CLASSIC_MEMBER_CAP),
            GroupKind::Community => (JoinRule::Approval, MAX_MEMBER_CAP),
            GroupKind::KerRoom => (JoinRule::Approval, MAX_KER_ROOM_MEMBERS),
        };
        Self {
            kind,
            flags: Flags::CALLS_ENABLED,
            join,
            timer: ExpiryTimer::Off,
            slow_mode_s: 0,
            member_cap,
            roles: vec![RoleEntry { member: owner, role: GroupRole::Owner, perms: Permissions::GROUP }],
            bans_digest: [0; 32],
            bans_count: 0,
            ker: None,
        }
    }

    /// The policy of a new room of a Kêr, pinned at `pin`: invite only
    /// until the shared invite of slice 1b, no role entry.
    #[must_use]
    pub fn ker_room(pin: KerPin) -> Self {
        Self {
            kind: GroupKind::KerRoom,
            flags: Flags::CALLS_ENABLED,
            join: JoinRule::InviteOnly,
            timer: ExpiryTimer::Off,
            slow_mode_s: 0,
            member_cap: MAX_KER_ROOM_MEMBERS,
            roles: Vec::new(),
            bans_digest: [0; 32],
            bans_count: 0,
            ker: Some(pin),
        }
    }

    /// What a settings change touches: flags, join rule, timer, slow mode,
    /// member cap.
    #[must_use]
    pub fn settings(&self) -> (Flags, JoinRule, ExpiryTimer, u16, u16) {
        (self.flags, self.join, self.timer, self.slow_mode_s, self.member_cap)
    }

    #[must_use]
    pub fn roles(&self) -> &[RoleEntry] {
        &self.roles
    }

    #[must_use]
    pub fn owner(&self) -> MemberRef {
        // A decoded or built policy has exactly one owner.
        self.roles.iter().find(|r| r.role == GroupRole::Owner).map_or(MemberRef(ContactKeyId::from_bytes([0; 32])), |r| r.member)
    }

    #[must_use]
    pub fn role_of(&self, member: MemberRef) -> Option<GroupRole> {
        self.entry(member).map(|r| r.role)
    }

    fn entry(&self, member: MemberRef) -> Option<&RoleEntry> {
        self.roles.binary_search_by(|r| r.member.cmp(&member)).ok().map(|i| &self.roles[i])
    }

    /// Rights of `member`: those of its role, else those of every member
    /// (in a classic group anyone may invite).
    #[must_use]
    pub fn permissions_of(&self, member: MemberRef) -> Permissions {
        match self.entry(member) {
            Some(r) => r.perms,
            None => match self.kind {
                GroupKind::Classic => Permissions::INVITE,
                GroupKind::Community | GroupKind::KerRoom => Permissions::empty(),
            },
        }
    }

    /// `@everyone` notifies every device of the group: only a member allowed
    /// to manage the policy may use it.
    #[must_use]
    pub fn may_mention_everyone(&self, member: MemberRef) -> bool {
        self.permissions_of(member).contains(Permissions::MANAGE_POLICY)
    }

    /// Whether `member` may start a call or open the voice room: anyone,
    /// or only the owner and the admins under [`Flags::CALLS_ADMINS_ONLY`].
    /// Whether calls are on at all is [`Flags::CALLS_ENABLED`].
    #[must_use]
    pub fn may_start_call(&self, member: MemberRef) -> bool {
        !self.flags.contains(Flags::CALLS_ADMINS_ONLY) || matches!(self.role_of(member), Some(GroupRole::Owner | GroupRole::Admin))
    }

    /// The encoding version of this policy: 2 with the admins-only calls
    /// flag, else 1.
    const fn version(&self) -> u8 {
        if self.flags.contains(Flags::CALLS_ADMINS_ONLY) {
            2
        } else {
            1
        }
    }

    /// The same policy with `member`'s role set (`None`: plain member).
    ///
    /// # Errors
    /// `OwnerOnly` to set or clear an owner here (an owner transfer is
    /// [`Self::transfer_owner`]), `Malformed` past [`MAX_ROLE_ENTRIES`],
    /// `RolesNotAllowed` for a moderator in a classic group.
    pub fn with_role(&self, member: MemberRef, role: Option<GroupRole>) -> Result<Self, PolicyRule> {
        if role == Some(GroupRole::Owner) || self.role_of(member) == Some(GroupRole::Owner) {
            return Err(PolicyRule::OwnerOnly);
        }
        let mut next = self.clone();
        next.roles.retain(|r| r.member != member);
        if let Some(role) = role {
            let perms = match role {
                GroupRole::Owner => Permissions::GROUP,
                GroupRole::Admin => admin_permissions(),
                GroupRole::Moderator => moderator_permissions(),
            };
            next.roles.push(RoleEntry { member, role, perms });
            next.roles.sort_unstable_by_key(|r| r.member);
        }
        next.validate()?;
        Ok(next)
    }

    /// The same policy with `new_owner` as owner and the old owner an admin.
    pub fn transfer_owner(&self, new_owner: MemberRef) -> Result<Self, PolicyRule> {
        let old = self.owner();
        let mut next = self.clone();
        next.roles.retain(|r| r.member != new_owner && r.member != old);
        next.roles.push(RoleEntry { member: new_owner, role: GroupRole::Owner, perms: Permissions::GROUP });
        next.roles.push(RoleEntry { member: old, role: GroupRole::Admin, perms: admin_permissions() });
        next.roles.sort_unstable_by_key(|r| r.member);
        next.validate()?;
        Ok(next)
    }

    /// The same policy without the roles of `members` (removed people).
    #[must_use]
    pub fn without(&self, members: &[MemberRef]) -> Self {
        let mut next = self.clone();
        next.roles.retain(|r| !members.contains(&r.member));
        next
    }

    fn validate(&self) -> Result<(), PolicyRule> {
        if self.kind == GroupKind::KerRoom {
            return self.validate_ker_room();
        }
        let owners = self.roles.iter().filter(|r| r.role == GroupRole::Owner).count();
        let sorted = self.roles.windows(2).all(|w| w[0].member < w[1].member);
        let classic_moderator = self.kind == GroupKind::Classic && self.roles.iter().any(|r| r.role == GroupRole::Moderator);
        let owner_rights = self.roles.iter().all(|r| r.role != GroupRole::Owner || r.perms == Permissions::GROUP);
        let perms_known = self.roles.iter().all(|r| r.perms.bits() & !Permissions::GROUP.bits() == 0);
        let bans_canonical = self.bans_count != 0 || self.bans_digest == [0; 32];
        if owners != 1
            || !sorted
            || classic_moderator
            || !owner_rights
            || !perms_known
            || self.roles.len() > MAX_ROLE_ENTRIES
            || !(MIN_MEMBER_CAP..=MAX_MEMBER_CAP).contains(&self.member_cap)
            || self.flags.bits() & !Flags::KNOWN != 0
            || !bans_canonical
            || self.ker.is_some()
        {
            return Err(PolicyRule::Malformed);
        }
        Ok(())
    }

    /// A Kêr room: its pin, no role entry, the staff flag allowed, the
    /// role table empty and the join rule invite only until 1b and 1c.
    fn validate_ker_room(&self) -> Result<(), PolicyRule> {
        let bans_canonical = self.bans_count != 0 || self.bans_digest == [0; 32];
        let table_canonical = self.ker.is_some_and(|pin| (pin.table_count != 0 || pin.table_digest == [0; 32]) && pin.table_count <= MAX_MEMBER_CAP);
        let pin_ok = self.ker.is_some() && table_canonical;
        if !pin_ok
            || !self.roles.is_empty()
            || self.join != JoinRule::InviteOnly
            || !(MIN_MEMBER_CAP..=MAX_MEMBER_CAP).contains(&self.member_cap)
            || self.flags.bits() & !(Flags::KNOWN | Flags::STAFF.0) != 0
            || self.flags.contains(Flags::CALLS_ADMINS_ONLY)
            || !bans_canonical
        {
            return Err(PolicyRule::Malformed);
        }
        Ok(())
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_LEN + self.roles.len() * ROLE_ENTRY_LEN + self.ker.is_some() as usize * PIN_LEN);
        out.push(self.version());
        out.push(kind_to_u8(self.kind));
        out.extend_from_slice(&self.flags.bits().to_be_bytes());
        out.push(self.join.to_u8());
        // Codes 0..=7: the cast is exact.
        out.push(self.timer.code() as u8);
        out.extend_from_slice(&self.slow_mode_s.to_be_bytes());
        out.extend_from_slice(&self.member_cap.to_be_bytes());
        // At most 64 entries: the length fits u16.
        let roles_len = (self.roles.len() * ROLE_ENTRY_LEN) as u16;
        out.extend_from_slice(&roles_len.to_be_bytes());
        for r in &self.roles {
            out.extend_from_slice(r.member.0.as_bytes());
            out.push(role_to_u8(r.role));
            // Bits 0..=8 only (validated): the cast is exact.
            out.extend_from_slice(&(r.perms.bits() as u16).to_be_bytes());
        }
        out.extend_from_slice(&self.bans_digest);
        out.extend_from_slice(&self.bans_count.to_be_bytes());
        if let Some(pin) = &self.ker {
            out.extend_from_slice(pin.ker.as_bytes());
            out.extend_from_slice(&pin.log_size.to_be_bytes());
            out.extend_from_slice(&pin.log_root);
            out.extend_from_slice(&pin.table_digest);
            out.extend_from_slice(&pin.table_count.to_be_bytes());
        }
        out
    }

    /// Decodes the one canonical encoding.
    ///
    /// # Errors
    /// `Malformed` for anything else: unknown version, kind, join rule,
    /// flag or permission bit, roles unsorted or duplicated, not exactly
    /// one owner, a moderator in a classic group, a cap outside 2..=1 000,
    /// an unknown timer, a ban digest without bans, trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyRule> {
        let mut r = Reader(bytes);
        let version = r.u8()?;
        let kind = kind_from_u8(r.u8()?).ok_or(PolicyRule::Malformed)?;
        let flags = Flags(r.u16()?);
        let join = JoinRule::from_u8(r.u8()?).ok_or(PolicyRule::Malformed)?;
        let timer = ExpiryTimer::from_code(u32::from(r.u8()?)).ok_or(PolicyRule::Malformed)?;
        let slow_mode_s = r.u16()?;
        let member_cap = r.u16()?;
        let roles_len = usize::from(r.u16()?);
        if roles_len % ROLE_ENTRY_LEN != 0 || roles_len / ROLE_ENTRY_LEN > MAX_ROLE_ENTRIES {
            return Err(PolicyRule::Malformed);
        }
        let mut roles = Vec::with_capacity(roles_len / ROLE_ENTRY_LEN);
        for _ in 0..roles_len / ROLE_ENTRY_LEN {
            let member = MemberRef(ContactKeyId::from_bytes(r.array()?));
            let role = role_from_u8(r.u8()?).ok_or(PolicyRule::Malformed)?;
            let perms = Permissions::from_bits(u32::from(r.u16()?)).ok_or(PolicyRule::Malformed)?;
            roles.push(RoleEntry { member, role, perms });
        }
        let bans_digest = r.array()?;
        let bans_count = r.u32()?;
        let ker = if kind == GroupKind::KerRoom {
            let ker = KerId::from_bytes(r.array()?);
            let log_size = u64::from_be_bytes(r.array()?);
            Some(KerPin { ker, log_size, log_root: r.array()?, table_digest: r.array()?, table_count: r.u16()? })
        } else {
            None
        };
        if !r.0.is_empty() {
            return Err(PolicyRule::Malformed);
        }
        let policy = Self { kind, flags, join, timer, slow_mode_s, member_cap, roles, bans_digest, bans_count, ker };
        policy.validate()?;
        if version != policy.version() {
            return Err(PolicyRule::Malformed);
        }
        Ok(policy)
    }

    /// Checks one commit made under this policy. `leaves` counts the
    /// devices of each member before the commit. Pure: every member
    /// reaches the same answer from the same epoch and commit.
    ///
    /// # Errors
    /// The first rule the commit breaks.
    pub fn check(&self, leaves: &BTreeMap<MemberRef, usize>, change: &CommitChange<'_>) -> Result<(), PolicyRule> {
        self.check_with(leaves, change, None)
    }

    /// [`Self::check`] with the Kêr state log as this device read it, which
    /// a Kêr room needs: the kind first, then the pin the commit installs,
    /// then the rights of the Kêr state at the commit's pin.
    ///
    /// # Errors
    /// The first rule the commit breaks; `PinUnread` when this device has
    /// not read the log far enough to judge.
    pub fn check_with(&self, leaves: &BTreeMap<MemberRef, usize>, change: &CommitChange<'_>, ker: Option<&KerLog>) -> Result<(), PolicyRule> {
        self.check_inner(leaves, change, ker, None, None)
    }

    /// Kêr room check with its group id and role table: rights are
    /// `room_perms(state, room, table, committer)` at the commit's pin.
    pub fn check_ker(&self, leaves: &BTreeMap<MemberRef, usize>, change: &CommitChange<'_>, ker: Option<&KerLog>, room: &[u8; 32], table: &RoleTable) -> Result<(), PolicyRule> {
        self.check_inner(leaves, change, ker, Some(room), Some(table))
    }

    fn check_inner(&self, leaves: &BTreeMap<MemberRef, usize>, change: &CommitChange<'_>, ker: Option<&KerLog>, room: Option<&[u8; 32]>, table: Option<&RoleTable>) -> Result<(), PolicyRule> {
        if change.new_policy.is_some_and(|next| next.kind != self.kind) {
            return Err(PolicyRule::KindChanged);
        }
        // A Kêr room without its room id and table is judged conservatively:
        // only the owner has rights. Real rooms always take `check_ker`.
        let (perms, owner, ker_judge) = match self.kind {
            GroupKind::KerRoom => {
                let state = self.ker_state(change, ker)?;
                let owner = state.owner_member();
                match (room, table) {
                    (Some(room), Some(table)) => (room_perms(&state, room, table, change.committer), owner, Some((state, room, table))),
                    _ => (if owner == Some(change.committer) { Permissions::ALL } else { Permissions::empty() }, owner, None),
                }
            }
            GroupKind::Classic | GroupKind::Community => (self.permissions_of(change.committer), Some(self.owner()), None),
        };
        let committer_is_owner = owner == Some(change.committer);
        let mut after = leaves.clone();
        for m in change.added {
            *after.entry(*m).or_insert(0) += 1;
        }
        let mut gone: Vec<MemberRef> = Vec::new();
        for m in change.removed.iter().chain(change.left) {
            let n = after.entry(*m).or_insert(0);
            *n = n.saturating_sub(1);
            if *n == 0 && !gone.contains(m) {
                gone.push(*m);
            }
        }
        after.retain(|_, n| *n > 0);
        let joiners = change.added.iter().any(|m| !leaves.contains_key(m));
        // In a fully judged Kêr room the certificate carried by the commit,
        // not an INVITE right of its committer, authorises an Add. The gate
        // checks it together with VIEW. Adding one's own device needs no right.
        if ker_judge.is_none() {
            if change.added.iter().any(|m| *m != change.committer) && !perms.contains(Permissions::INVITE) {
                return Err(PolicyRule::InviteNotAllowed);
            }
            if joiners && self.join == JoinRule::Approval && !perms.contains(Permissions::APPROVE) {
                return Err(PolicyRule::ApprovalRequired);
            }
        }
        let mut removed_people: Vec<MemberRef> = change.removed.iter().copied().filter(|m| *m != change.committer).collect();
        removed_people.sort_unstable();
        removed_people.dedup();
        if removed_people.len() > MAX_REMOVALS_PER_COMMIT {
            return Err(PolicyRule::TooManyRemovals);
        }
        if let Some((state, room, table)) = &ker_judge {
            // REMOVE, a ban at the commit's pin, or the loss
            // of VIEW authorises a removal. Anyone may therefore evict a
            // banned or demoted member; nobody removes the Kêr owner.
            for member in &removed_people {
                if owner == Some(*member) {
                    return Err(PolicyRule::OwnerRemoved);
                }
                let may_remove = perms.contains(Permissions::REMOVE)
                    || state.bans.contains(member)
                    || !room_perms(state, room, table, *member).contains(Permissions::VIEW);
                if !may_remove {
                    return Err(PolicyRule::RemoveNotAllowed);
                }
            }
        } else {
            if !removed_people.is_empty() && !perms.contains(Permissions::REMOVE) {
                return Err(PolicyRule::RemoveNotAllowed);
            }
            for m in &removed_people {
                if owner == Some(*m) {
                    return Err(PolicyRule::OwnerRemoved);
                }
                if self.role_of(*m).is_some() && !perms.contains(Permissions::MANAGE_ROLES) {
                    return Err(PolicyRule::RoleHolderRemoved);
                }
            }
        }
        if change.left.iter().any(|m| gone.contains(m) && self.role_of(*m) == Some(GroupRole::Owner)) {
            return Err(PolicyRule::OwnerLeft);
        }
        let next = change.new_policy.unwrap_or(self);
        let cap = if self.kind == GroupKind::KerRoom { next.member_cap.min(MAX_KER_ROOM_MEMBERS) } else { next.member_cap };
        if joiners && after.len() > usize::from(cap) {
            return Err(PolicyRule::MemberCap);
        }
        if let Some(next) = change.new_policy {
            self.check_change(next, change.committer, perms, committer_is_owner, &gone)?;
        }
        if next.roles.iter().any(|r| !after.contains_key(&r.member)) {
            return Err(PolicyRule::RoleOfNonMember);
        }
        Ok(())
    }

    /// The Kêr state at the commit's pin (the one it installs, else ours).
    fn ker_state(&self, change: &CommitChange<'_>, ker: Option<&KerLog>) -> Result<KerState, PolicyRule> {
        let old = self.ker.ok_or(PolicyRule::Malformed)?;
        let pin = match change.new_policy {
            Some(next) => {
                let new = next.ker.ok_or(PolicyRule::Malformed)?;
                check_pin(&old, &new, ker)?;
                new
            }
            None => old,
        };
        let log = ker.ok_or(PolicyRule::PinUnread)?;
        if pin.log_size > log.size() {
            return Err(PolicyRule::PinUnread);
        }
        // the state is folded from leaf 0 for every commit; cache
        // it per pinned size if commits of big Kêrs get slow.
        state_at_pin(log, pin.log_size)
    }

    fn check_change(&self, next: &Self, committer: MemberRef, perms: Permissions, committer_is_owner: bool, gone: &[MemberRef]) -> Result<(), PolicyRule> {
        // Dropping the roles of members the commit removes is part of the
        // removal, already checked.
        let kept = self.without(gone);
        if next.roles != kept.roles {
            if !perms.contains(Permissions::MANAGE_ROLES) {
                return Err(PolicyRule::RolesNotAllowed);
            }
            if !committer_is_owner {
                let owner_touched = next.owner() != self.owner() || next.entry(self.owner()) != self.entry(self.owner());
                let grants_roles = next.roles.iter().any(|r| r.perms.contains(Permissions::MANAGE_ROLES) && r.role != GroupRole::Owner && kept.entry(r.member).is_none_or(|old| !old.perms.contains(Permissions::MANAGE_ROLES)));
                if owner_touched || grants_roles {
                    return Err(PolicyRule::OwnerOnly);
                }
            }
            // Nobody changes their own role, the owner's transfer aside.
            if !committer_is_owner && next.entry(committer) != self.entry(committer) {
                return Err(PolicyRule::OwnerOnly);
            }
        }
        if (next.bans_digest, next.bans_count) != (self.bans_digest, self.bans_count) && !perms.contains(Permissions::BAN) {
            return Err(PolicyRule::BansNotAllowed);
        }
        // Lock and slow mode are moderation tools of their own right; the
        // other settings need the right to manage the policy.
        let moderation = |p: &Self| (p.flags.contains(Flags::CHAT_LOCKED), p.slow_mode_s);
        let others = |p: &Self| (p.flags.bits() & !Flags::CHAT_LOCKED.bits(), p.join, p.timer, p.member_cap);
        let may_moderate = perms.contains(Permissions::LOCK_CHAT) || perms.contains(Permissions::MANAGE_POLICY);
        if (others(next) != others(self) && !perms.contains(Permissions::MANAGE_POLICY)) || (moderation(next) != moderation(self) && !may_moderate) {
            return Err(PolicyRule::PolicyNotAllowed);
        }
        Ok(())
    }
}

/// The state of `log` at `size`, for a room pinned there.
pub(super) fn state_at_pin(log: &KerLog, size: u64) -> Result<KerState, PolicyRule> {
    log.state_at(size).map_err(|rule| match rule {
        KerRule::UnknownOp => PolicyRule::PinUnknown,
        KerRule::Revoked => PolicyRule::PinCut,
        _ => PolicyRule::PinMismatch,
    })
}

/// A pin move: same Kêr, never back, and to a size and root this device
/// verified. No right is needed: the content is checked, not the
/// committer.
fn check_pin(old: &KerPin, new: &KerPin, log: Option<&KerLog>) -> Result<(), PolicyRule> {
    if new.ker != old.ker {
        return Err(PolicyRule::PinMismatch);
    }
    if new.log_size < old.log_size {
        return Err(PolicyRule::PinRollback);
    }
    if new == old {
        return Ok(());
    }
    let log = log.ok_or(PolicyRule::PinUnread)?;
    if log.ker() != new.ker {
        return Err(PolicyRule::PinMismatch);
    }
    if new.log_size > log.size() {
        return Err(PolicyRule::PinUnread);
    }
    match log.root_at(new.log_size) {
        Some(root) if crate::kdf::ct_eq(&root, &new.log_root) => Ok(()),
        _ => Err(PolicyRule::PinMismatch),
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], PolicyRule> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(PolicyRule::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, PolicyRule> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, PolicyRule> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, PolicyRule> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], PolicyRule> {
        self.take(N)?.try_into().map_err(|_| PolicyRule::Malformed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn m(b: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([b; 32]))
    }

    fn leaves(members: &[u8]) -> BTreeMap<MemberRef, usize> {
        members.iter().map(|&b| (m(b), 1)).collect()
    }

    fn change<'a>(committer: u8, added: &'a [MemberRef], removed: &'a [MemberRef], new_policy: Option<&'a Policy>) -> CommitChange<'a> {
        CommitChange { committer: m(committer), added, removed, left: &[], new_policy }
    }

    #[test]
    fn a_leave_needs_no_right_but_the_owner_hands_over_first() {
        let p = Policy::new(GroupKind::Community, m(5)).with_role(m(2), Some(GroupRole::Admin)).unwrap();
        let all = leaves(&[2, 5, 7, 9]);
        // Member 9 (no role, no rights in a community) leaves; member 7, a
        // plain member too, commits it.
        let left = [m(9)];
        assert_eq!(p.check(&all, &CommitChange { committer: m(7), added: &[], removed: &[], left: &left, new_policy: None }), Ok(()));
        // The admin leaves: its role goes with it in the same commit, by
        // anyone; kept, the role would name a non-member.
        let left = [m(2)];
        let without = p.without(&left);
        assert_eq!(p.check(&all, &CommitChange { committer: m(7), added: &[], removed: &[], left: &left, new_policy: Some(&without) }), Ok(()));
        assert_eq!(p.check(&all, &CommitChange { committer: m(7), added: &[], removed: &[], left: &left, new_policy: None }), Err(PolicyRule::RoleOfNonMember));
        let left = [m(5)];
        assert_eq!(p.check(&all, &CommitChange { committer: m(7), added: &[], removed: &[], left: &left, new_policy: None }), Err(PolicyRule::OwnerLeft));
        // One of the owner's two devices leaving is not the owner leaving.
        let mut two = all.clone();
        two.insert(m(5), 2);
        assert_eq!(p.check(&two, &CommitChange { committer: m(7), added: &[], removed: &[], left: &left, new_policy: None }), Ok(()));
    }

    #[test]
    fn calls_for_admins_only_is_version_2_and_version_1_still_reads() {
        let p = Policy::new(GroupKind::Community, m(5));
        let v1 = p.encode();
        assert_eq!(v1[0], 1);
        assert_eq!(Policy::decode(&v1), Ok(p.clone()));
        let mut only = p.clone();
        only.flags = only.flags.with(Flags::CALLS_ADMINS_ONLY);
        let v2 = only.encode();
        assert_eq!(v2[0], 2);
        assert_eq!(Policy::decode(&v2), Ok(only));
        // One encoding per policy: the new bit under version 1, or version
        // 2 without it, is malformed.
        let mut bit_in_v1 = v2.clone();
        bit_in_v1[0] = 1;
        assert_eq!(Policy::decode(&bit_in_v1), Err(PolicyRule::Malformed));
        let mut v2_without = v1.clone();
        v2_without[0] = 2;
        assert_eq!(Policy::decode(&v2_without), Err(PolicyRule::Malformed));
        let mut v3 = v2;
        v3[0] = 3;
        assert_eq!(Policy::decode(&v3), Err(PolicyRule::Malformed));
    }

    #[test]
    fn only_who_manages_the_policy_sets_calls_for_admins_only() {
        let p = Policy::new(GroupKind::Community, m(5)).with_role(m(2), Some(GroupRole::Admin)).unwrap().with_role(m(3), Some(GroupRole::Moderator)).unwrap();
        let all = leaves(&[2, 3, 5, 7]);
        let mut only = p.clone();
        only.flags = only.flags.with(Flags::CALLS_ADMINS_ONLY);
        assert_eq!(p.check(&all, &change(2, &[], &[], Some(&only))), Ok(()));
        assert_eq!(p.check(&all, &change(3, &[], &[], Some(&only))), Err(PolicyRule::PolicyNotAllowed));
        assert_eq!(p.check(&all, &change(7, &[], &[], Some(&only))), Err(PolicyRule::PolicyNotAllowed));
        assert!(only.may_start_call(m(5)) && only.may_start_call(m(2)));
        assert!(!only.may_start_call(m(3)) && !only.may_start_call(m(7)));
        assert!(p.may_start_call(m(7)));
    }

    #[test]
    fn round_trip_and_canonical_form() {
        let p = Policy::new(GroupKind::Community, m(5)).with_role(m(2), Some(GroupRole::Admin)).unwrap().with_role(m(9), Some(GroupRole::Moderator)).unwrap();
        let bytes = p.encode();
        assert_eq!(Policy::decode(&bytes).unwrap(), p);
        assert_eq!(bytes.len(), FIXED_LEN + 3 * ROLE_ENTRY_LEN);
        // Members 2, 5, 9 in order; swapping two entries is not canonical.
        let mut unsorted = bytes.clone();
        let first = FIXED_LEN - 36;
        let (a, b) = (first, first + ROLE_ENTRY_LEN);
        let entry_a = unsorted[a..a + ROLE_ENTRY_LEN].to_vec();
        let entry_b = unsorted[b..b + ROLE_ENTRY_LEN].to_vec();
        unsorted[a..a + ROLE_ENTRY_LEN].copy_from_slice(&entry_b);
        unsorted[b..b + ROLE_ENTRY_LEN].copy_from_slice(&entry_a);
        assert_eq!(Policy::decode(&unsorted), Err(PolicyRule::Malformed));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(Policy::decode(&trailing), Err(PolicyRule::Malformed));
        for cut in 0..bytes.len() {
            assert_eq!(Policy::decode(&bytes[..cut]), Err(PolicyRule::Malformed), "cut at {cut}");
        }
    }

    #[test]
    fn hostile_encodings_are_refused() {
        let p = Policy::new(GroupKind::Classic, m(1));
        let bytes = p.encode();
        let patched = |at: usize, v: u8| {
            let mut b = bytes.clone();
            b[at] = v;
            Policy::decode(&b)
        };
        assert_eq!(patched(0, 2), Err(PolicyRule::Malformed), "version");
        assert_eq!(patched(1, 3), Err(PolicyRule::Malformed), "kind");
        assert_eq!(patched(2, 0x80), Err(PolicyRule::Malformed), "flag bit");
        assert_eq!(patched(4, 3), Err(PolicyRule::Malformed), "join rule");
        assert_eq!(patched(5, 8), Err(PolicyRule::Malformed), "timer");
        assert_eq!(patched(5, 0xff), Err(PolicyRule::Malformed), "timer");
        assert_eq!(patched(8, 0x10), Err(PolicyRule::Malformed), "cap above 1 000");
        let role_at = FIXED_LEN - 36 + 32;
        assert_eq!(patched(role_at, 2), Err(PolicyRule::Malformed), "no owner");
        assert_eq!(patched(role_at + 1, 0x80), Err(PolicyRule::Malformed), "permission bit");
        assert_eq!(patched(role_at + 2, 0), Err(PolicyRule::Malformed), "owner without every right");
        // Two owners.
        let mut two = p.clone();
        two.roles.push(RoleEntry { member: m(2), role: GroupRole::Owner, perms: Permissions::GROUP });
        assert_eq!(Policy::decode(&two.encode()), Err(PolicyRule::Malformed));
        // A moderator in a classic group.
        let mut moderated = p.clone();
        moderated.roles.push(RoleEntry { member: m(2), role: GroupRole::Moderator, perms: moderator_permissions() });
        assert_eq!(Policy::decode(&moderated.encode()), Err(PolicyRule::Malformed));
        // A roles length that is not a whole number of entries.
        let mut odd = bytes.clone();
        odd[10] = 0;
        odd[11] = 34;
        assert_eq!(Policy::decode(&odd), Err(PolicyRule::Malformed));
        // 65 entries.
        let mut big = Policy::new(GroupKind::Community, m(0));
        for b in 1..=64 {
            big.roles.push(RoleEntry { member: m(b), role: GroupRole::Admin, perms: admin_permissions() });
        }
        assert_eq!(Policy::decode(&big.encode()), Err(PolicyRule::Malformed));
        assert_eq!(big.encode().len(), MAX_POLICY_LEN + ROLE_ENTRY_LEN);
        // Ban digest without bans.
        let mut bans = p;
        bans.bans_digest = [1; 32];
        assert_eq!(Policy::decode(&bans.encode()), Err(PolicyRule::Malformed));
    }

    #[test]
    fn everyone_is_for_owners_and_admins() {
        let p = Policy::new(GroupKind::Community, m(1))
            .with_role(m(2), Some(GroupRole::Admin))
            .unwrap()
            .with_role(m(3), Some(GroupRole::Moderator))
            .unwrap();
        let allowed: Vec<bool> = (1..=4).map(|i| p.may_mention_everyone(m(i))).collect();
        assert_eq!(allowed, [true, true, false, false]);
        let classic = Policy::new(GroupKind::Classic, m(1));
        assert_eq!((classic.may_mention_everyone(m(1)), classic.may_mention_everyone(m(2))), (true, false));
    }

    #[test]
    fn membership_rules() {
        let p = Policy::new(GroupKind::Community, m(1)).with_role(m(2), Some(GroupRole::Admin)).unwrap();
        let members = leaves(&[1, 2, 3, 4]);
        // A plain member of a community adds nobody and removes nobody.
        assert_eq!(p.check(&members, &change(3, &[m(9)], &[], None)), Err(PolicyRule::InviteNotAllowed));
        assert_eq!(p.check(&members, &change(3, &[], &[m(4)], None)), Err(PolicyRule::RemoveNotAllowed));
        assert_eq!(p.check(&members, &change(3, &[], &[m(2)], None)), Err(PolicyRule::RemoveNotAllowed));
        // ...but adds and removes its own devices.
        assert_eq!(p.check(&members, &change(3, &[m(3)], &[], None)), Ok(()));
        // The admin adds and removes members, not the owner nor itself
        // through another's role.
        assert_eq!(p.check(&members, &change(2, &[m(9)], &[m(4)], None)), Ok(()));
        assert_eq!(p.check(&members, &change(2, &[], &[m(1)], None)), Err(PolicyRule::OwnerRemoved));
        // The admin's role must leave with it: a removal that keeps the
        // role entry is refused, one that drops it passes (owner only).
        assert_eq!(p.check(&members, &change(1, &[], &[m(2)], None)), Err(PolicyRule::RoleOfNonMember));
        let dropped = p.without(&[m(2)]);
        assert_eq!(p.check(&members, &change(1, &[], &[m(2)], Some(&dropped))), Ok(()));
        // In a classic group anyone invites.
        let classic = Policy::new(GroupKind::Classic, m(1));
        assert_eq!(classic.check(&members, &change(4, &[m(9)], &[], None)), Ok(()));
        // At most 16 people per commit.
        let many: Vec<MemberRef> = (10..27).map(m).collect();
        let big: BTreeMap<MemberRef, usize> = many.iter().map(|x| (*x, 1)).chain([(m(1), 1), (m(2), 1)]).collect();
        assert_eq!(p.check(&big, &change(1, &[], &many, None)), Err(PolicyRule::TooManyRemovals));
        assert_eq!(p.check(&big, &change(1, &[], &many[..16], None)), Ok(()));
    }

    #[test]
    fn member_cap_counts_people_not_devices() {
        let mut p = Policy::new(GroupKind::Community, m(1));
        p.member_cap = 3;
        let members = leaves(&[1, 2, 3]);
        assert_eq!(p.check(&members, &change(1, &[m(4)], &[], None)), Err(PolicyRule::MemberCap));
        // A second device of a member is no new person.
        assert_eq!(p.check(&members, &change(1, &[m(2), m(2)], &[], None)), Ok(()));
        assert_eq!(p.check(&members, &change(1, &[m(4)], &[m(3)], None)), Ok(()));
    }

    #[test]
    fn role_changes() {
        let p = Policy::new(GroupKind::Community, m(1)).with_role(m(2), Some(GroupRole::Admin)).unwrap();
        let members = leaves(&[1, 2, 3, 4]);
        let as_admin = |next: &Policy, by: u8| p.check(&members, &change(by, &[], &[], Some(next)));
        // A plain member makes itself admin: refused.
        let forged = p.with_role(m(3), Some(GroupRole::Admin)).unwrap();
        assert_eq!(as_admin(&forged, 3), Err(PolicyRule::RolesNotAllowed));
        // The admin cannot either (managing roles is the owner's right
        // unless granted).
        assert_eq!(as_admin(&forged, 2), Err(PolicyRule::RolesNotAllowed));
        assert_eq!(as_admin(&forged, 1), Ok(()));
        // An admin granted the right promotes a moderator but never grants
        // that right, touches the owner or changes its own entry.
        let mut granted = p.clone();
        granted.roles.iter_mut().find(|r| r.member == m(2)).unwrap().perms = Permissions::GROUP;
        let with_mod = granted.with_role(m(3), Some(GroupRole::Moderator)).unwrap();
        assert_eq!(granted.check(&members, &change(2, &[], &[], Some(&with_mod))), Ok(()));
        let mut grant = with_mod.clone();
        grant.roles.iter_mut().find(|r| r.member == m(3)).unwrap().perms = Permissions::GROUP;
        assert_eq!(granted.check(&members, &change(2, &[], &[], Some(&grant))), Err(PolicyRule::OwnerOnly));
        let transfer = granted.transfer_owner(m(2)).unwrap();
        assert_eq!(granted.check(&members, &change(2, &[], &[], Some(&transfer))), Err(PolicyRule::OwnerOnly));
        assert_eq!(granted.check(&members, &change(1, &[], &[], Some(&transfer))), Ok(()));
        // Settings need their right; the kind never changes.
        let mut locked = p.clone();
        locked.flags = locked.flags.with(Flags::CHAT_LOCKED);
        assert_eq!(as_admin(&locked, 3), Err(PolicyRule::PolicyNotAllowed));
        assert_eq!(as_admin(&locked, 2), Ok(()));
        let mut timed = p.clone();
        timed.timer = ExpiryTimer::Min1;
        assert_eq!(as_admin(&timed, 3), Err(PolicyRule::PolicyNotAllowed));
        assert_eq!(as_admin(&timed, 2), Ok(()));
        // A moderator granted only the lock right locks and slows the chat,
        // nothing else.
        let mut lock_only = p.with_role(m(3), Some(GroupRole::Moderator)).unwrap();
        lock_only.roles.iter_mut().find(|r| r.member == m(3)).unwrap().perms = Permissions::LOCK_CHAT;
        let mut slowed = lock_only.clone();
        slowed.flags = slowed.flags.with(Flags::CHAT_LOCKED);
        slowed.slow_mode_s = 30;
        assert_eq!(lock_only.check(&members, &change(3, &[], &[], Some(&slowed))), Ok(()));
        let mut joined = lock_only.clone();
        joined.join = JoinRule::Open;
        assert_eq!(lock_only.check(&members, &change(3, &[], &[], Some(&joined))), Err(PolicyRule::PolicyNotAllowed));
        let mut kind = p.clone();
        kind.kind = GroupKind::Classic;
        assert_eq!(as_admin(&kind, 1), Err(PolicyRule::KindChanged));
        let mut banned = p.clone();
        banned.bans_count = 1;
        banned.bans_digest = [7; 32];
        assert_eq!(as_admin(&banned, 3), Err(PolicyRule::BansNotAllowed));
        assert_eq!(as_admin(&banned, 2), Ok(()));
        // A role for someone outside the group.
        let outsider = p.with_role(m(8), Some(GroupRole::Admin)).unwrap();
        assert_eq!(as_admin(&outsider, 1), Err(PolicyRule::RoleOfNonMember));
    }

    fn ker_log(root: u8, more: u64) -> KerLog {
        crate::ker::test_log(root, m(1), more)
    }

    fn ker_room(log: &KerLog, size: u64) -> Policy {
        Policy::ker_room(KerPin::of(log, size).unwrap())
    }

    #[test]
    fn policy_hostile_encodings_are_refused() {
        let log = ker_log(9, 0);
        let room = ker_room(&log, 6);
        let bytes = room.encode();
        assert_eq!(Policy::decode(&bytes), Ok(room.clone()));
        assert_eq!(bytes.len(), FIXED_LEN + PIN_LEN);
        // A Kêr room with a role entry.
        let mut with_role = room.clone();
        with_role.roles.push(RoleEntry { member: m(1), role: GroupRole::Owner, perms: Permissions::GROUP });
        assert_eq!(Policy::decode(&with_role.encode()), Err(PolicyRule::Malformed), "role entry");
        // The pin's tail on another kind, and a Kêr room without it.
        let mut tail = Policy::new(GroupKind::Community, m(1)).encode();
        tail.extend_from_slice(&bytes[FIXED_LEN..]);
        assert_eq!(Policy::decode(&tail), Err(PolicyRule::Malformed), "tail on kind 2");
        assert_eq!(Policy::decode(&bytes[..FIXED_LEN]), Err(PolicyRule::Malformed), "missing tail");
        for cut in 0..bytes.len() {
            assert_eq!(Policy::decode(&bytes[..cut]), Err(PolicyRule::Malformed), "cut at {cut}");
        }
        // Kêr-only permission bit 9 in a classic role entry.
        let p = Policy::new(GroupKind::Classic, m(1));
        let mut bit9 = p.encode();
        let perms_at = FIXED_LEN - 36 + 33;
        bit9[perms_at] = 0x02;
        assert_eq!(Policy::decode(&bit9), Err(PolicyRule::Malformed), "bit 9");
        // STAFF only on a Kêr room; bits 3 to 8 stay refused there.
        let mut staff = room.clone();
        staff.flags = staff.flags.with(Flags::STAFF);
        assert_eq!(Policy::decode(&staff.encode()), Ok(staff.clone()));
        let mut classic_staff = p.clone();
        classic_staff.flags = classic_staff.flags.with(Flags::STAFF);
        assert_eq!(Policy::decode(&classic_staff.encode()), Err(PolicyRule::Malformed), "STAFF on kind 1");
        for bit in 3..=8 {
            let mut flagged = room.clone();
            flagged.flags = Flags(flagged.flags.bits() | 1 << bit);
            assert_eq!(Policy::decode(&flagged.encode()), Err(PolicyRule::Malformed), "flag {bit}");
        }
        // 1c: a role table is allowed (its digest/count are checked against
        // the commit's certificates, fail-closed TableMismatch). A join
        // rule other than invite only is still refused before 1b.
        let mut table = room.clone();
        table.ker.as_mut().unwrap().table_count = 1;
        assert!(Policy::decode(&table.encode()).is_ok(), "table (1c)");
        let mut open = room.clone();
        open.join = JoinRule::Open;
        assert_eq!(Policy::decode(&open.encode()), Err(PolicyRule::Malformed), "join");
        // Kind 4 is unknown.
        let mut kind4 = bytes.clone();
        kind4[1] = 4;
        assert_eq!(Policy::decode(&kind4), Err(PolicyRule::Malformed), "kind 4");
    }

    fn pin_move(from: &Policy, to: &Policy, log: Option<&KerLog>, by: u8) -> Result<(), PolicyRule> {
        from.check_with(&leaves(&[1, 2]), &change(by, &[], &[], Some(to)), log)
    }

    #[test]
    fn pin_rollback_is_refused() {
        let log = ker_log(9, 2);
        let (old, new) = (ker_room(&log, 8), ker_room(&log, 10));
        // Any member moves the pin forward to a verified root.
        assert_eq!(pin_move(&old, &new, Some(&log), 2), Ok(()));
        assert_eq!(pin_move(&new, &old, Some(&log), 1), Err(PolicyRule::PinRollback));
    }

    #[test]
    fn pin_to_a_root_this_device_did_not_verify_is_refused() {
        let log = ker_log(9, 2);
        let old = ker_room(&log, 6);
        let mut forged = ker_room(&log, 10);
        forged.ker.as_mut().unwrap().log_root = [7; 32];
        assert_eq!(pin_move(&old, &forged, Some(&log), 2), Err(PolicyRule::PinMismatch));
        // A size past what this device read: it reads further, then judges.
        let short = ker_log(9, 1);
        let ahead = ker_room(&log, 10);
        assert_eq!(pin_move(&old, &ahead, Some(&short), 2), Err(PolicyRule::PinUnread));
        assert_eq!(pin_move(&old, &ahead, None, 2), Err(PolicyRule::PinUnread));
        assert_eq!(pin_move(&old, &ahead, Some(&log), 2), Ok(()));
    }

    #[test]
    fn pin_inside_an_entry_is_refused() {
        let log = ker_log(9, 2);
        let old = ker_room(&log, 6);
        // Leaf 7 of 8 is the middle of the first two-leaf entry; its root
        // is the true tree root at that size.
        let mut inside = ker_room(&log, 8);
        let pin = inside.ker.as_mut().unwrap();
        pin.log_size = 7;
        assert_eq!(log.root_at(7), None);
        assert_eq!(pin_move(&old, &inside, Some(&log), 2), Err(PolicyRule::PinMismatch));
    }

    #[test]
    fn pin_to_another_ker_is_refused() {
        let log = ker_log(9, 2);
        let other = ker_log(8, 2);
        let old = ker_room(&log, 6);
        // The other Kêr's own pin, and our log's root under its id.
        assert_eq!(pin_move(&old, &ker_room(&other, 10), Some(&log), 2), Err(PolicyRule::PinMismatch));
        assert_eq!(pin_move(&old, &ker_room(&other, 10), Some(&other), 2), Err(PolicyRule::PinMismatch));
        let mut renamed = ker_room(&log, 10);
        renamed.ker.as_mut().unwrap().ker = other.ker();
        assert_eq!(pin_move(&old, &renamed, Some(&log), 2), Err(PolicyRule::PinMismatch));
    }

    #[test]
    fn the_251st_member_of_a_ker_room_is_refused_whatever_its_policy_says() {
        let log = ker_log(9, 0);
        let mut room = ker_room(&log, 6);
        let person = |n: u16| MemberRef(ContactKeyId::from_bytes(crate::kdf::sha256(&[&n.to_be_bytes()])));
        let mut members: BTreeMap<MemberRef, usize> = (2..250).map(|n| (person(n), 1)).collect();
        members.insert(m(1), 1);
        assert_eq!(members.len(), 249);
        let add = |room: &Policy, members: &BTreeMap<MemberRef, usize>, n: u16| room.check_with(members, &change(1, &[person(n)], &[], None), Some(&log));
        assert_eq!(add(&room, &members, 250), Ok(()));
        members.insert(person(250), 1);
        assert_eq!(add(&room, &members, 251), Err(PolicyRule::MemberCap));
        // A modified creator cannot raise it.
        room.member_cap = MAX_MEMBER_CAP;
        assert_eq!(add(&room, &members, 251), Err(PolicyRule::MemberCap));
        // Another device of a member is no new person.
        assert_eq!(add(&room, &members, 250), Ok(()));
    }

    #[test]
    fn a_ker_room_stays_one_and_rights_come_from_the_pin() {
        let log = ker_log(9, 2);
        let room = ker_room(&log, 6);
        let members = leaves(&[1, 2, 3]);
        let mut classic = Policy::new(GroupKind::Community, m(1));
        classic.member_cap = 1_000;
        assert_eq!(room.check_with(&members, &change(1, &[], &[], Some(&classic)), Some(&log)), Err(PolicyRule::KindChanged));
        assert_eq!(classic.check_with(&members, &change(1, &[], &[], Some(&room)), Some(&log)), Err(PolicyRule::KindChanged));
        // Slice 1a: the owner's persona (m(1) at the pin) holds every right.
        assert_eq!(room.check_with(&members, &change(1, &[m(9)], &[m(3)], None), Some(&log)), Ok(()));
        assert_eq!(room.check_with(&members, &change(2, &[m(9)], &[], None), Some(&log)), Err(PolicyRule::InviteNotAllowed));
        assert_eq!(room.check_with(&members, &change(2, &[], &[m(3)], None), Some(&log)), Err(PolicyRule::RemoveNotAllowed));
        // A member adds its own device without a right.
        assert_eq!(room.check_with(&members, &change(2, &[m(2)], &[], None), Some(&log)), Ok(()));
        // The owner's persona is never removed by others, even holding
        // every right... and nobody else holds REMOVE in 1a.
        assert_eq!(room.check_with(&members, &change(2, &[], &[m(1)], None), Some(&log)), Err(PolicyRule::RemoveNotAllowed));
        // Settings: the owner only.
        let mut locked = room.clone();
        locked.flags = locked.flags.with(Flags::CHAT_LOCKED);
        assert_eq!(room.check_with(&members, &change(2, &[], &[], Some(&locked)), Some(&log)), Err(PolicyRule::PolicyNotAllowed));
        assert_eq!(room.check_with(&members, &change(1, &[], &[], Some(&locked)), Some(&log)), Ok(()));
        // Without the log, a Kêr room cannot be judged.
        assert_eq!(room.check(&members, &change(1, &[], &[], None)), Err(PolicyRule::PinUnread));
    }

    /// Nothing is judged, nor written, on a state a later version made.
    #[test]
    fn a_pin_on_a_state_of_a_later_version_is_not_judged() {
        let known = ker_log(9, 2);
        let mut log = known.clone();
        log.forget_last_for_tests();
        let room = ker_room(&known, 6);
        let moved = ker_room(&known, known.size());
        let members = leaves(&[1, 2, 3]);
        let judge = |log: &KerLog, room: &Policy, next: Option<&Policy>| room.check_with(&members, &change(1, &[], &[], next), Some(log));
        assert_eq!(judge(&known, &room, Some(&moved)), Ok(()));
        assert_eq!(judge(&log, &room, Some(&moved)), Err(PolicyRule::PinUnknown));
        assert_eq!(judge(&log, &moved, None), Err(PolicyRule::PinUnknown));
        assert_eq!(judge(&log, &room, None), Ok(()), "the state before it is known");
    }
}

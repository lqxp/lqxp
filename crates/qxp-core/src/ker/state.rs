//! The Kêr state: a fold of the state log.
//! [`KerLog`] keeps every entry of the log as the log layer verified
//! it (signatures, sequence numbers, validity days), opened once, with the
//! RFC 9162 root after each entry, so that a room can judge a commit
//! against the state at the size its policy pins ([`KerLog::state_at`]).
//!
//! Each op is judged on the state before its entry, with the rights of the
//! entry's signer there; one op without its right rejects the whole entry.
//! A revocation cuts off, wherever they sit in the log, the entries of its
//! key with a sequence number above the cut-off, so a stolen key cannot
//! backdate; the fold is therefore recomputed from leaf 0 for each size.

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use super::ops::{KerCategory, KerInfo, KerRole, KerRoomEntry, Op, Overwrite, NONE};
use super::{open, KerRule, SealedAt, CLASS_OWNER, CLASS_STAFF, GENESIS_TEXT};
use crate::channel::{ChannelId, ModeratorId};
use crate::merkle::{leaf_hash, CompactRange};
use crate::model::{KerId, MemberRef, Permissions};
use crate::sig::SLHDSA_PK_LEN;

/// Members one Kêr ban list holds (the cap of a group's list).
pub const MAX_KER_BANS: usize = 4_096;

/// One entry of the state log, as the log layer verified it.
// The staff public key stays inline: entries are few and the signed
// bytes are what they are; boxing would only change the API.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogEntry {
    Genesis { name: String, description: String },
    /// A root certificate of a staff key; `class` is its display name.
    StaffCert { staff: ModeratorId, class: String, public: [u8; crate::sig::MLDSA44_PK_LEN], not_before_day: u32, not_after_day: u32 },
    StaffRevoke { staff: ModeratorId, last_valid_seq: u64 },
    Sealed { staff: ModeratorId, seq: u64, day: u32, sealed: Vec<u8> },
    /// A post, retract or root retract.
    Clear,
    /// An entry the log layer refused.
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Owner,
    Staff,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
enum Body {
    Genesis { ok: bool },
    Cert { staff: ModeratorId, class: Option<Class>, public: [u8; crate::sig::MLDSA44_PK_LEN], not_before_day: u32, not_after_day: u32 },
    Revoke { staff: ModeratorId, last_valid_seq: u64 },
    Sealed { staff: ModeratorId, seq: u64, day: u32, ops: Result<Vec<Op>, KerRule> },
    Clear,
    Rejected,
}

#[derive(Clone, Debug)]
struct Item {
    /// Index of the entry's first leaf.
    index: u64,
    /// Leaves up to and with this entry.
    end: u64,
    root: [u8; 32],
    body: Body,
}

/// The state log of one Kêr as this device read it.
#[derive(Clone)]
pub struct KerLog {
    ker: KerId,
    channel: ChannelId,
    read_keys: Vec<Zeroizing<[u8; 32]>>,
    range: CompactRange,
    items: Vec<Item>,
}

impl core::fmt::Debug for KerLog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KerLog").field("ker", &self.ker).field("size", &self.range.size()).finish_non_exhaustive()
    }
}

impl KerLog {
    /// An empty log of the Kêr whose root key is `root`, read with
    /// `read_keys` (index = key epoch).
    #[must_use]
    pub fn new(root: &[u8; SLHDSA_PK_LEN], read_keys: Vec<[u8; 32]>) -> Self {
        Self {
            ker: KerId::of_root(root),
            channel: ChannelId::of_root(root),
            read_keys: read_keys.into_iter().map(Zeroizing::new).collect(),
            range: CompactRange::new(),
            items: Vec::new(),
        }
    }

    #[must_use]
    pub fn ker(&self) -> KerId {
        self.ker
    }

    #[must_use]
    pub fn channel(&self) -> ChannelId {
        self.channel
    }

    /// Leaves read.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.range.size()
    }

    /// Appends the next verified entry of the log and its leaves, as
    /// stored (the leaf hashes give the roots).
    ///
    /// # Errors
    /// `Malformed` for an entry without a leaf, or a log past `u64`.
    pub fn push(&mut self, entry: LogEntry, leaves: &[&[u8]]) -> Result<(), KerRule> {
        if leaves.is_empty() {
            return Err(KerRule::Malformed);
        }
        let index = self.range.size();
        let mut range = self.range.clone();
        for leaf in leaves {
            range.append(leaf_hash(leaf)).map_err(|_| KerRule::Malformed)?;
        }
        let body = match entry {
            LogEntry::Genesis { name, description } => Body::Genesis { ok: name == GENESIS_TEXT && description == GENESIS_TEXT },
            LogEntry::StaffCert { staff, class, public, not_before_day, not_after_day } => Body::Cert {
                staff,
                public,
                not_before_day,
                not_after_day,
                class: match class.as_str() {
                    CLASS_OWNER => Some(Class::Owner),
                    CLASS_STAFF => Some(Class::Staff),
                    _ => None,
                },
            },
            LogEntry::StaffRevoke { staff, last_valid_seq } => Body::Revoke { staff, last_valid_seq },
            LogEntry::Sealed { staff, seq, day, sealed } => {
                let at = SealedAt { channel: self.channel, staff, seq, day };
                Body::Sealed { staff, seq, day, ops: open(&self.read_keys, &at, &self.ker, &sealed) }
            }
            LogEntry::Clear => Body::Clear,
            LogEntry::Rejected => Body::Rejected,
        };
        self.items.push(Item { index, end: range.size(), root: range.root(), body });
        self.range = range;
        Ok(())
    }

    /// The root at `size`, if an entry ends there.
    #[must_use]
    pub fn root_at(&self, size: u64) -> Option<[u8; 32]> {
        self.items.iter().find(|i| i.end == size).map(|i| i.root)
    }

    /// The state after the first `size` leaves.
    ///
    /// # Errors
    /// `Malformed` if no entry ends there; `UnknownOp` if this version
    /// cannot read the log up to there; `Revoked` if, besides, the entry
    /// that stops it was cut off since, wherever the revocation sits: no
    /// update will make that state worth waiting for.
    pub fn state_at(&self, size: u64) -> Result<KerState, KerRule> {
        let n = self.items.iter().position(|i| i.end == size).ok_or(KerRule::Malformed)? + 1;
        let state = fold(self.ker, &self.items[..n]);
        let Some(stop) = state.unknown_from else { return Ok(state) };
        let cutoffs = cutoffs(&self.items);
        let cut = |i: &Item| i.index == stop && matches!(&i.body, Body::Sealed { staff, seq, .. } if cutoffs.get(staff).is_some_and(|c| seq > c));
        Err(if self.items.iter().any(cut) { KerRule::Revoked } else { KerRule::UnknownOp })
    }

    /// Leaves this version can read: [`Self::size`], or less when a later
    /// version wrote in the log.
    #[must_use]
    pub fn readable_size(&self) -> u64 {
        let unknown = |i: &Item| matches!(i.body, Body::Sealed { ops: Err(KerRule::UnknownOp), .. });
        if self.items.iter().any(unknown) { self.head().unknown_from.unwrap_or(self.size()) } else { self.size() }
    }

    #[cfg(test)]
    pub(crate) fn forget_last_for_tests(&mut self) {
        if let Some(Item { body: Body::Sealed { ops, .. }, .. }) = self.items.last_mut() {
            *ops = Err(KerRule::UnknownOp);
        }
    }

    #[cfg(test)]
    pub(crate) fn read_keys_for_tests(&self) -> &[Zeroizing<[u8; 32]>] {
        &self.read_keys
    }

    /// The state at the last leaf read, or at the last one this version can
    /// read ([`KerState::unknown_from`]).
    #[must_use]
    pub fn head(&self) -> KerState {
        fold(self.ker, &self.items)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StaffKey {
    class: Class,
    revoked: bool,
    public: [u8; crate::sig::MLDSA44_PK_LEN],
    not_before_day: u32,
    not_after_day: u32,
}

/// What `PutStaff` says of a staff key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaffEntry {
    pub member: MemberRef,
    pub roles: u32,
}

/// The last `Reassign` of a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reassigned {
    pub at_ms: u64,
    pub roles: u32,
    pub kicked: bool,
}

/// The highest place a signer holds: the owner key is above every role, a
/// lower role id is a higher role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Top {
    Owner,
    Role(u8),
    /// No role: touches no role.
    None,
}

impl Top {
    /// Whether a signer of this place may touch role `id`.
    #[must_use]
    pub fn above(self, id: u8) -> bool {
        match self {
            Self::Owner => true,
            Self::Role(top) => id > top,
            Self::None => false,
        }
    }
}

/// The Kêr state at one size of its log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KerState {
    pub ker: KerId,
    /// Day of the last accepted sealed entry.
    pub day: u32,
    pub info: Option<KerInfo>,
    pub everyone: Permissions,
    pub roles: BTreeMap<u8, KerRole>,
    /// Role numbers deleted once: the day each was created again
    /// (`u32::MAX` until it is). What was granted up to that day was for
    /// another role ([`Self::granted`]).
    // The 32 numbers are also the ranks, so they cannot be used only once.
    recreated: BTreeMap<u8, u32>,
    pub categories: BTreeMap<u8, KerCategory>,
    pub rooms: BTreeMap<[u8; 32], KerRoomEntry>,
    /// Rooms deleted once. Their id is never used again: devices may still
    /// hold messages, keys and settings under it.
    deleted_rooms: BTreeSet<[u8; 32]>,
    pub channels: BTreeSet<[u8; 32]>,
    staff_keys: BTreeMap<ModeratorId, StaffKey>,
    pub staff: BTreeMap<ModeratorId, StaffEntry>,
    pub bans: BTreeSet<MemberRef>,
    pub reassigned: BTreeMap<MemberRef, Reassigned>,
    pub staff_room: Option<[u8; 32]>,
    genesis: bool,
    /// First leaf of the entry this version cannot read
    /// ([`KerRule::UnknownOp`]): the state is the one before it, and the
    /// person must update the app.
    pub unknown_from: Option<u64>,
    /// Entries that do not count: index of the first leaf, rule.
    pub rejected: Vec<(u64, KerRule)>,
}

impl KerState {
    fn new(ker: KerId) -> Self {
        Self {
            ker,
            day: 0,
            info: None,
            everyone: Permissions::empty(),
            roles: BTreeMap::new(),
            recreated: BTreeMap::new(),
            categories: BTreeMap::new(),
            rooms: BTreeMap::new(),
            deleted_rooms: BTreeSet::new(),
            channels: BTreeSet::new(),
            staff_keys: BTreeMap::new(),
            staff: BTreeMap::new(),
            bans: BTreeSet::new(),
            reassigned: BTreeMap::new(),
            staff_room: None,
            genesis: false,
            unknown_from: None,
            rejected: Vec::new(),
        }
    }

    /// The unrevoked owner key.
    #[must_use]
    pub fn owner_key(&self) -> Option<ModeratorId> {
        self.staff_keys.iter().find(|(_, k)| k.class == Class::Owner && !k.revoked).map(|(id, _)| *id)
    }

    /// The owner's Kêr persona: the member of the owner key's `PutStaff`.
    #[must_use]
    pub fn owner_member(&self) -> Option<MemberRef> {
        self.staff.get(&self.owner_key()?).map(|e| e.member)
    }

    /// The roles of `roles` that exist and that a grant of `issued_ms`
    /// means: not a role deleted since, whose number another one took.
    /// Days are all an entry carries, so a number created again counts for
    /// grants from the next day on.
    #[must_use]
    pub fn granted(&self, roles: u32, issued_ms: u64) -> u32 {
        let day = super::cert::day_of_ms(issued_ms);
        let counts = |id: &&u8| self.recreated.get(id).is_none_or(|since| day > *since);
        self.roles.keys().filter(counts).fold(0u32, |mask, id| mask | (1u32 << id)) & roles
    }

    /// Certified staff public key + validity days (cert_valid).
    #[must_use]
    pub fn staff_key(&self, staff: &ModeratorId) -> Option<([u8; crate::sig::MLDSA44_PK_LEN], u32, u32)> {
        self.staff_keys.get(staff).filter(|k| !k.revoked).map(|k| (k.public, k.not_before_day, k.not_after_day))
    }

    /// Whether a staff key is revoked at this state (cert_valid).
    #[must_use]
    pub fn staff_key_revoked(&self, staff: &ModeratorId) -> bool {
        self.staff_keys.get(staff).is_none_or(|k| k.revoked)
    }

    /// Whether `member` is the persona of a staff key.
    #[must_use]
    pub fn is_staff_member(&self, member: MemberRef) -> bool {
        self.staff.values().any(|e| e.member == member)
    }

    fn active(&self, staff: &ModeratorId) -> Option<Class> {
        self.staff_keys.get(staff).filter(|k| !k.revoked).map(|k| k.class)
    }

    /// Rights and place of a log signer: the owner key holds every
    /// right; a staff key holds `@everyone`'s and those of its `PutStaff`
    /// roles; any other key nothing.
    #[must_use]
    pub fn signer(&self, staff: &ModeratorId) -> (Permissions, Top) {
        match self.active(staff) {
            Some(Class::Owner) => (Permissions::ALL, Top::Owner),
            Some(Class::Staff) => match self.staff.get(staff) {
                Some(e) => {
                    let held: Vec<&KerRole> = self.roles.values().filter(|r| e.roles & (1 << r.id) != 0).collect();
                    let perms = held.iter().fold(self.everyone.bits(), |p, r| p | r.perms.bits());
                    let top = held.iter().map(|r| r.id).min().map_or(Top::None, Top::Role);
                    (Permissions::from_bits_retain(perms), top)
                }
                None => (Permissions::empty(), Top::None),
            },
            None => (Permissions::empty(), Top::None),
        }
    }

    /// Records the last `Reassign` of `member`. Its time never goes back:
    /// the certificates an earlier one ended stay ended.
    fn reassign(&mut self, member: MemberRef, mut to: Reassigned) {
        to.at_ms = self.reassigned.get(&member).map_or(to.at_ms, |old| old.at_ms.max(to.at_ms));
        self.reassigned.insert(member, to);
    }

    /// Drops what names the role number `id`.
    fn forget_role(&mut self, id: u8) {
        let others = !(1u32 << id);
        self.staff.values_mut().for_each(|e| e.roles &= others);
        self.reassigned.values_mut().for_each(|r| r.roles &= others);
        self.rooms.values_mut().for_each(|r| r.overwrites.retain(|o| o.role != id));
    }

    /// Applies the ops of one entry signed by `staff`, judged with the
    /// signer's rights on the state before it.
    fn apply(&mut self, staff: &ModeratorId, ops: &[Op], day: u32) -> Result<(), KerRule> {
        let (held, top) = self.signer(staff);
        let owner_key = top == Top::Owner;
        let has = |p: Permissions| held.contains(p);
        // Bits that change must be held by the signer.
        let holds_change = |old: u32, new: u32| (old ^ new) & !held.bits() == 0;
        let need = |ok: bool| if ok { Ok(()) } else { Err(KerRule::NoRight) };
        // The rights to turn the limits `old` of a room into `new`.
        // Deleting what carries limits is removing them.
        let may_limit = |old: &[Overwrite], new: &[Overwrite]| {
            old.iter().chain(new).map(|o| o.role).all(|role| {
                let find = |list: &[Overwrite]| list.iter().find(|o| o.role == role).map_or((0, 0), |o| (o.allow.bits(), o.deny.bits()));
                let (was, now) = (find(old), find(new));
                was == now || (has(Permissions::MANAGE_ROLES) && (role == NONE || top.above(role)) && holds_change(was.0, now.0) && holds_change(was.1, now.1))
            })
        };
        let mut next = self.clone();
        for op in ops {
            match op {
                Op::SetInfo(info) => {
                    need(has(Permissions::MANAGE_KER))?;
                    next.info = Some(info.clone());
                }
                Op::SetEveryone(p) => {
                    need(has(Permissions::MANAGE_ROLES) && holds_change(next.everyone.bits(), p.bits()))?;
                    next.everyone = *p;
                }
                Op::PutRole(role) => {
                    let old = next.roles.get(&role.id).map_or(0, |r| r.perms.bits());
                    need(has(Permissions::MANAGE_ROLES) && top.above(role.id) && holds_change(old, role.perms.bits()))?;
                    if next.roles.insert(role.id, role.clone()).is_none() {
                        // Never dated before an entry already in the log.
                        if let Some(since) = next.recreated.get_mut(&role.id) {
                            *since = day.max(self.day);
                            // Nor does it take what was written for the
                            // number while no role had it.
                            next.forget_role(role.id);
                        }
                    }
                }
                Op::DelRole(id) => {
                    let old = next.roles.get(id).map_or(0, |r| r.perms.bits());
                    need(has(Permissions::MANAGE_ROLES) && top.above(*id) && holds_change(old, 0))?;
                    need(next.rooms.values().flat_map(|r| &r.overwrites).filter(|o| o.role == *id).all(|o| may_limit(&[*o], &[])))?;
                    if next.roles.remove(id).is_some() {
                        // Nothing that names the number outlives the role.
                        next.recreated.insert(*id, u32::MAX);
                        next.forget_role(*id);
                    }
                }
                Op::PutCategory(c) => {
                    need(has(Permissions::MANAGE_KER))?;
                    next.categories.insert(c.id, c.clone());
                }
                Op::DelCategory(id) => {
                    need(has(Permissions::MANAGE_KER))?;
                    // Its rooms do not join the next category of that number.
                    if next.categories.remove(id).is_some() {
                        next.rooms.values_mut().filter(|r| r.category == *id).for_each(|r| r.category = NONE);
                    }
                }
                Op::PutRoom(room) => {
                    need(has(Permissions::MANAGE_KER))?;
                    if next.deleted_rooms.contains(&room.group_id) {
                        return Err(KerRule::Reused);
                    }
                    need(may_limit(next.rooms.get(&room.group_id).map_or(&[][..], |r| &r.overwrites), &room.overwrites))?;
                    next.rooms.insert(room.group_id, (**room).clone());
                }
                Op::DelRoom(id) => {
                    need(has(Permissions::MANAGE_KER))?;
                    let staff_room = next.staff_room == Some(*id);
                    need(!staff_room || owner_key)?;
                    let old = next.rooms.remove(id);
                    need(old.as_ref().is_none_or(|r| may_limit(&r.overwrites, &[])))?;
                    if staff_room {
                        next.staff_room = None;
                    }
                    if staff_room || old.is_some() {
                        next.deleted_rooms.insert(*id);
                    }
                }
                Op::PutChannel(root) => {
                    need(has(Permissions::MANAGE_KER))?;
                    next.channels.insert(*root);
                }
                Op::DelChannel(root) => {
                    need(has(Permissions::MANAGE_KER))?;
                    next.channels.remove(root);
                }
                Op::PutStaff { staff: key, member, roles } => {
                    need(owner_key)?;
                    if next.active(key).is_none() {
                        return Err(KerRule::UnknownStaff);
                    }
                    next.staff.insert(*key, StaffEntry { member: *member, roles: *roles });
                }
                Op::DelStaff(key) => {
                    need(owner_key)?;
                    next.staff.remove(key);
                }
                Op::Ban(member) => {
                    let staff_target = next.is_staff_member(*member);
                    need(has(Permissions::BAN) && Some(*member) != next.owner_member() && (!staff_target || owner_key))?;
                    next.bans.insert(*member);
                    if next.bans.len() > MAX_KER_BANS {
                        return Err(KerRule::BanCap);
                    }
                }
                Op::Unban(member) => {
                    need(has(Permissions::BAN) && (owner_key || !next.is_staff_member(*member)))?;
                    if next.bans.remove(member) {
                        // Back as a newcomer: the ban ended every
                        // certificate issued up to this day.
                        let at_ms = (u64::from(day.max(self.day)) + 1) * 86_400_000;
                        next.reassign(*member, Reassigned { at_ms, roles: 0, kicked: true });
                    }
                }
                Op::Reassign { member, at_ms, roles, kicked } => {
                    let allowed = if *kicked {
                        has(Permissions::REMOVE)
                    } else {
                        has(Permissions::MANAGE_ROLES) && (0..32u8).filter(|r| roles & (1 << r) != 0).all(|r| top.above(r))
                    };
                    need(allowed && !next.is_staff_member(*member))?;
                    if super::cert::day_of_ms(*at_ms) > day.max(self.day).saturating_add(super::cert::MAX_DAYS_AHEAD) {
                        return Err(KerRule::FutureDated);
                    }
                    next.reassign(*member, Reassigned { at_ms: *at_ms, roles: *roles, kicked: *kicked });
                }
                Op::SetStaffRoom(id) => {
                    need(owner_key)?;
                    if next.deleted_rooms.contains(id) {
                        return Err(KerRule::Reused);
                    }
                    next.staff_room = Some(*id);
                }
            }
        }
        *self = next;
        Ok(())
    }
}

/// The cut-offs of every revocation in `items`, wherever the entries they
/// cut sit.
fn cutoffs(items: &[Item]) -> BTreeMap<ModeratorId, u64> {
    let mut cutoffs = BTreeMap::new();
    for item in items {
        if let Body::Revoke { staff, last_valid_seq } = item.body {
            cutoffs.entry(staff).or_insert(last_valid_seq);
        }
    }
    cutoffs
}

fn fold(ker: KerId, items: &[Item]) -> KerState {
    let cutoffs = cutoffs(items);
    let mut state = KerState::new(ker);
    for item in items {
        let verdict = match &item.body {
            Body::Genesis { ok } => {
                if *ok && !state.genesis {
                    state.genesis = true;
                    Ok(())
                } else {
                    Err(KerRule::NotKer)
                }
            }
            _ if !state.genesis => Err(KerRule::NotKer),
            Body::Cert { staff, class, public, not_before_day, not_after_day } => match class {
                None => Err(KerRule::StaffClass),
                Some(Class::Owner) if state.owner_key().is_some_and(|o| o != *staff) => Err(KerRule::SecondOwner),
                Some(class) => {
                    let revoked = state.staff_keys.get(staff).is_some_and(|k| k.revoked);
                    state.staff_keys.insert(*staff, StaffKey { class: *class, revoked, public: *public, not_before_day: *not_before_day, not_after_day: *not_after_day });
                    Ok(())
                }
            },
            Body::Revoke { staff, .. } => {
                if let Some(k) = state.staff_keys.get_mut(staff) {
                    k.revoked = true;
                }
                // A revoked key loses what PutStaff gave it.
                state.staff.remove(staff);
                Ok(())
            }
            Body::Sealed { staff, seq, day, ops } => {
                if cutoffs.get(staff).is_some_and(|c| seq > c) {
                    Err(KerRule::Revoked)
                } else if state.active(staff).is_none() {
                    Err(KerRule::UnknownStaff)
                } else if matches!(ops, Err(KerRule::UnknownOp)) {
                    state.unknown_from = Some(item.index);
                    return state;
                } else {
                    ops.as_ref().map_err(|e| *e).and_then(|ops| state.apply(staff, ops, *day)).map(|()| state.day = *day)
                }
            }
            Body::Clear => Err(KerRule::ClearEntry),
            Body::Rejected => Err(KerRule::Channel),
        };
        if let Err(rule) = verdict {
            state.rejected.push((item.index, rule));
        }
    }
    state
}

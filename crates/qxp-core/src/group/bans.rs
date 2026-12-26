//! The ban list of a group. The group context carries only its digest and
//! length ([`Policy::bans_digest`], [`Policy::bans_count`]); the commit
//! that changes the list carries the change itself in its authenticated
//! data, so every member derives the new list from its own and checks it
//! against the digest the commit installs. Joiners get the list in the
//! group snapshot ([`crate::group::snapshot`]) and check it the same way.
//!
//! ```text
//! changes = version u8 = 1 ‖ count u8 (1..=16) ‖ (op u8 {1 ban, 2 unban} ‖ member[32])*
//! digest  = SHA-256("qxp/group-bans/v1" ‖ sorted members), all zero when empty
//! ```
//!
//! Changes are sorted by member with no member twice: one encoding per
//! change set.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::policy::{Policy, PolicyRule, MAX_REMOVALS_PER_COMMIT};
use crate::kdf;
use crate::model::{ContactKeyId, MemberRef};

const CHANGES_VERSION: u8 = 1;
const BAN: u8 = 1;
const UNBAN: u8 = 2;
/// Members one commit may ban or unban.
pub const MAX_BAN_CHANGES: usize = MAX_REMOVALS_PER_COMMIT;
/// Banned members one group may hold (the snapshot carries them all).
pub const MAX_BANS: usize = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BanChange {
    Ban(MemberRef),
    Unban(MemberRef),
}

impl BanChange {
    #[must_use]
    pub const fn member(self) -> MemberRef {
        match self {
            Self::Ban(m) | Self::Unban(m) => m,
        }
    }
}

/// Encodes a change set; empty for no change.
#[must_use]
pub fn encode_changes(changes: &[BanChange]) -> Vec<u8> {
    if changes.is_empty() {
        return Vec::new();
    }
    let mut sorted = changes.to_vec();
    sorted.sort_unstable_by_key(|c| c.member());
    let mut out = vec![CHANGES_VERSION, u8::try_from(sorted.len()).unwrap_or(u8::MAX)];
    for c in sorted {
        out.push(match c {
            BanChange::Ban(_) => BAN,
            BanChange::Unban(_) => UNBAN,
        });
        out.extend_from_slice(c.member().0.as_bytes());
    }
    out
}

/// Decodes the authenticated data of a commit: empty is no change.
///
/// # Errors
/// `Malformed` for anything but the one canonical encoding.
pub fn decode_changes(bytes: &[u8]) -> Result<Vec<BanChange>, PolicyRule> {
    let Some((&version, rest)) = bytes.split_first() else {
        return Ok(Vec::new());
    };
    let (&count, mut rest) = rest.split_first().ok_or(PolicyRule::Malformed)?;
    let count = usize::from(count);
    if version != CHANGES_VERSION || count == 0 || count > MAX_BAN_CHANGES || rest.len() != count * 33 {
        return Err(PolicyRule::Malformed);
    }
    let mut out: Vec<BanChange> = Vec::with_capacity(count);
    while let Some((&op, tail)) = rest.split_first() {
        let (member, tail) = tail.split_at_checked(32).ok_or(PolicyRule::Malformed)?;
        let member = MemberRef(ContactKeyId::from_bytes(member.try_into().map_err(|_| PolicyRule::Malformed)?));
        if out.last().is_some_and(|last| last.member() >= member) {
            return Err(PolicyRule::Malformed);
        }
        out.push(match op {
            BAN => BanChange::Ban(member),
            UNBAN => BanChange::Unban(member),
            _ => return Err(PolicyRule::Malformed),
        });
        rest = tail;
    }
    Ok(out)
}

/// The members banned from a group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanList(BTreeSet<MemberRef>);

impl BanList {
    /// A list from members in any order.
    ///
    /// # Errors
    /// `Malformed` past [`MAX_BANS`] or with a member twice.
    pub fn from_members(members: &[MemberRef]) -> Result<Self, PolicyRule> {
        let set: BTreeSet<MemberRef> = members.iter().copied().collect();
        if set.len() != members.len() || set.len() > MAX_BANS {
            return Err(PolicyRule::Malformed);
        }
        Ok(Self(set))
    }

    #[must_use]
    pub fn contains(&self, member: &MemberRef) -> bool {
        self.0.contains(member)
    }

    pub fn members(&self) -> impl Iterator<Item = &MemberRef> {
        self.0.iter()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        if self.0.is_empty() {
            return [0; 32];
        }
        let mut parts: Vec<&[u8]> = vec![b"qxp/group-bans/v1"];
        parts.extend(self.0.iter().map(|m| m.0.as_bytes().as_slice()));
        kdf::sha256(&parts)
    }

    /// Whether `policy` names this list.
    #[must_use]
    pub fn matches(&self, policy: &Policy) -> bool {
        u32::try_from(self.0.len()).is_ok_and(|n| n == policy.bans_count) && self.digest() == policy.bans_digest
    }

    /// The list after `changes`.
    ///
    /// # Errors
    /// `BansMismatch` to ban a banned member or unban one who is not,
    /// `Malformed` past [`MAX_BANS`].
    pub fn apply(&self, changes: &[BanChange]) -> Result<Self, PolicyRule> {
        let mut next = self.0.clone();
        for c in changes {
            let changed = match c {
                BanChange::Ban(m) => next.insert(*m),
                BanChange::Unban(m) => next.remove(m),
            };
            if !changed {
                return Err(PolicyRule::BansMismatch);
            }
        }
        if next.len() > MAX_BANS {
            return Err(PolicyRule::Malformed);
        }
        Ok(Self(next))
    }

    /// `policy` with this list's digest and length.
    #[must_use]
    pub fn stamp(&self, policy: &Policy) -> Policy {
        let mut next = policy.clone();
        next.bans_digest = self.digest();
        next.bans_count = u32::try_from(self.0.len()).unwrap_or(u32::MAX);
        next
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::model::GroupKind;

    fn m(b: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([b; 32]))
    }

    #[test]
    fn changes_have_one_encoding() {
        let changes = [BanChange::Unban(m(9)), BanChange::Ban(m(2))];
        let bytes = encode_changes(&changes);
        assert_eq!(bytes.len(), 2 + 2 * 33);
        assert_eq!(decode_changes(&bytes).unwrap(), vec![BanChange::Ban(m(2)), BanChange::Unban(m(9))]);
        assert_eq!(decode_changes(&[]).unwrap(), vec![]);
        // Unsorted, a member twice, an unknown op, a wrong count, a cut, a
        // version, no change at all.
        let mut unsorted = bytes.clone();
        unsorted[3..35].fill(10);
        assert_eq!(decode_changes(&unsorted), Err(PolicyRule::Malformed));
        let mut twice = bytes.clone();
        twice[36..68].fill(2);
        assert_eq!(decode_changes(&twice), Err(PolicyRule::Malformed));
        let mut op = bytes.clone();
        op[2] = 3;
        assert_eq!(decode_changes(&op), Err(PolicyRule::Malformed));
        let mut count = bytes.clone();
        count[1] = 3;
        assert_eq!(decode_changes(&count), Err(PolicyRule::Malformed));
        assert_eq!(decode_changes(&bytes[..bytes.len() - 1]), Err(PolicyRule::Malformed));
        let mut version = bytes.clone();
        version[0] = 2;
        assert_eq!(decode_changes(&version), Err(PolicyRule::Malformed));
        assert_eq!(decode_changes(&[1, 0]), Err(PolicyRule::Malformed));
        let many: Vec<BanChange> = (0..=16).map(|b| BanChange::Ban(m(b))).collect();
        assert_eq!(decode_changes(&encode_changes(&many)), Err(PolicyRule::Malformed));
    }

    #[test]
    fn the_digest_names_the_list() {
        let empty = BanList::default();
        let policy = Policy::new(GroupKind::Community, m(1));
        assert!(empty.matches(&policy));
        let one = empty.apply(&[BanChange::Ban(m(3))]).unwrap();
        assert!(!one.matches(&policy));
        let stamped = one.stamp(&policy);
        assert!(one.matches(&stamped) && !empty.matches(&stamped));
        assert_eq!(Policy::decode(&stamped.encode()).unwrap(), stamped);
        // Order does not matter; the members do.
        let ab = BanList::from_members(&[m(4), m(3)]).unwrap();
        assert_eq!(ab.digest(), one.apply(&[BanChange::Ban(m(4))]).unwrap().digest());
        assert_ne!(ab.digest(), BanList::from_members(&[m(3), m(5)]).unwrap().digest());
        assert_eq!(one.apply(&[BanChange::Ban(m(3))]), Err(PolicyRule::BansMismatch));
        assert_eq!(one.apply(&[BanChange::Unban(m(4))]), Err(PolicyRule::BansMismatch));
        assert_eq!(one.apply(&[BanChange::Unban(m(3))]).unwrap(), empty);
        assert_eq!(BanList::from_members(&[m(3), m(3)]), Err(PolicyRule::Malformed));
    }
}

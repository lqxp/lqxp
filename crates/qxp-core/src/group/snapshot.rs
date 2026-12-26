//! What a joiner cannot learn from the Welcome: the ban list and the Kêr
//! room role table (whose digests the group context carries), the mutes in
//! force, and the group's description and image. The adder seals it as a
//! bundle next to the Welcome and the tree; the joiner refuses a snapshot
//! whose ban list or table is not the one the policy names.
//!
//! ```text
//! version u8 = 3 ‖ bans u32 ‖ member[32]* ‖ mutes u16 ‖ (member[32] ‖ until_ms u64)*
//!   ‖ table u16 ‖ (member[32] ‖ roles u32 ‖ issued_ms u64 ‖ issuer[32])*
//!   ‖ (0 | 1 ‖ from_seq u64) ‖ description<0..512> ‖ icon<0..2^16-1>
//! ```
//!
//! `<..>` is a u16 length and the bytes: the description in UTF-8, the
//! icon the manifest of one avatar object (empty: none). Versions 1 and 2
//! were never released and are refused. Members sorted, none twice, nothing after. `from_seq` is the
//! feed position of the commit that opened the joiner's epoch: every item
//! of that epoch is at or after it.

use serde::{Deserialize, Serialize};

use super::bans::{BanList, MAX_BANS};
use super::policy::{PolicyRule, MAX_MEMBER_CAP};
use super::roles::MAX_TABLE_ENTRIES;
use crate::channel::ModeratorId;
use crate::ker::perms::{KerRoleEntry, KerRoleTable};
use crate::model::{ContactKeyId, MemberRef, MAX_DESCRIPTION_BYTES};

const SNAPSHOT_VERSION: u8 = 3;

/// The description and the image of a group, set by a member who may
/// manage the policy (`GroupEvent::Metadata`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInfo {
    pub description: String,
    /// Manifest of the image: one avatar object.
    pub icon: Option<Vec<u8>>,
}

impl GroupInfo {
    /// The info of a received event or snapshot, checked.
    ///
    /// # Errors
    /// `Malformed` past [`MAX_DESCRIPTION_BYTES`] or for an icon that is
    /// not one avatar object.
    pub fn checked(description: String, icon: Option<Vec<u8>>) -> Result<Self, PolicyRule> {
        if description.len() > MAX_DESCRIPTION_BYTES {
            return Err(PolicyRule::Malformed);
        }
        let icon = match icon {
            Some(m) => Some(crate::content::profile_image(m).ok().flatten().ok_or(PolicyRule::Malformed)?),
            None => None,
        };
        Ok(Self { description, icon })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupSnapshot {
    pub bans: BanList,
    /// Sorted by member.
    pub mutes: Vec<(MemberRef, u64)>,
    /// The Kêr room role table (empty in any other group).
    pub table: KerRoleTable,
    /// Feed position of the adding commit.
    pub from_seq: Option<u64>,
    pub info: GroupInfo,
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u16::try_from(bytes.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_field(rest: &[u8]) -> Result<(&[u8], &[u8]), PolicyRule> {
    let (len, rest) = rest.split_at_checked(2).ok_or(PolicyRule::Malformed)?;
    rest.split_at_checked(usize::from(u16::from_be_bytes([len[0], len[1]]))).ok_or(PolicyRule::Malformed)
}

impl GroupSnapshot {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let icon = self.info.icon.as_deref().unwrap_or_default();
        let mut out = Vec::with_capacity(22 + self.bans.len() * 32 + self.mutes.len() * 40 + self.table.len() * 76 + self.info.description.len() + icon.len());
        out.push(SNAPSHOT_VERSION);
        out.extend_from_slice(&u32::try_from(self.bans.len()).unwrap_or(u32::MAX).to_be_bytes());
        for m in self.bans.members() {
            out.extend_from_slice(m.0.as_bytes());
        }
        out.extend_from_slice(&u16::try_from(self.mutes.len()).unwrap_or(u16::MAX).to_be_bytes());
        for (m, until) in &self.mutes {
            out.extend_from_slice(m.0.as_bytes());
            out.extend_from_slice(&until.to_be_bytes());
        }
        out.extend_from_slice(&u16::try_from(self.table.len()).unwrap_or(u16::MAX).to_be_bytes());
        for e in self.table.entries() {
            out.extend_from_slice(e.member.0.as_bytes());
            out.extend_from_slice(&e.roles.to_be_bytes());
            out.extend_from_slice(&e.issued_ms.to_be_bytes());
            out.extend_from_slice(&e.issuer.0);
        }
        match self.from_seq {
            Some(seq) => {
                out.push(1);
                out.extend_from_slice(&seq.to_be_bytes());
            }
            None => out.push(0),
        }
        push_field(&mut out, self.info.description.as_bytes());
        push_field(&mut out, icon);
        out
    }

    /// # Errors
    /// `Malformed` for anything but the one canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyRule> {
        let (&version, rest) = bytes.split_first().ok_or(PolicyRule::Malformed)?;
        let (count, mut rest) = rest.split_at_checked(4).ok_or(PolicyRule::Malformed)?;
        let count = u32::from_be_bytes(count.try_into().map_err(|_| PolicyRule::Malformed)?) as usize;
        if version != SNAPSHOT_VERSION || count > MAX_BANS {
            return Err(PolicyRule::Malformed);
        }
        let mut bans = Vec::with_capacity(count);
        for _ in 0..count {
            let (m, tail) = rest.split_at_checked(32).ok_or(PolicyRule::Malformed)?;
            bans.push(member(m)?);
            rest = tail;
        }
        let (count, rest) = rest.split_at_checked(2).ok_or(PolicyRule::Malformed)?;
        let count = usize::from(u16::from_be_bytes([count[0], count[1]]));
        if count > usize::from(MAX_MEMBER_CAP) || rest.len() < count * 40 {
            return Err(PolicyRule::Malformed);
        }
        let (mut list, rest) = rest.split_at(count * 40);
        let mut mutes = Vec::with_capacity(count);
        while let Some((m, tail)) = list.split_at_checked(32) {
            let (until, tail) = tail.split_at_checked(8).ok_or(PolicyRule::Malformed)?;
            mutes.push((member(m)?, u64::from_be_bytes(until.try_into().map_err(|_| PolicyRule::Malformed)?)));
            list = tail;
        }
        let (count, rest) = rest.split_at_checked(2).ok_or(PolicyRule::Malformed)?;
        let count = usize::from(u16::from_be_bytes([count[0], count[1]]));
        if count > MAX_TABLE_ENTRIES || rest.len() < count * 76 {
            return Err(PolicyRule::Malformed);
        }
        let (mut list, rest) = rest.split_at(count * 76);
        let mut entries = Vec::with_capacity(count);
        while let Some((head, tail)) = list.split_first_chunk::<76>() {
            entries.push(KerRoleEntry {
                member: member(&head[..32])?,
                roles: u32::from_be_bytes(head[32..36].try_into().map_err(|_| PolicyRule::Malformed)?),
                issued_ms: u64::from_be_bytes(head[36..44].try_into().map_err(|_| PolicyRule::Malformed)?),
                issuer: ModeratorId(head[44..76].try_into().map_err(|_| PolicyRule::Malformed)?),
            });
            list = tail;
        }
        if entries.windows(2).any(|pair| pair[0].member >= pair[1].member) {
            return Err(PolicyRule::Malformed);
        }
        let table = KerRoleTable::from_entries(&entries)?;
        let (from_seq, rest) = match rest {
            [0, rest @ ..] => (None, rest),
            [1, rest @ ..] => {
                let (seq, rest) = rest.split_at_checked(8).ok_or(PolicyRule::Malformed)?;
                (Some(u64::from_be_bytes(seq.try_into().map_err(|_| PolicyRule::Malformed)?)), rest)
            }
            _ => return Err(PolicyRule::Malformed),
        };
        let (description, rest) = take_field(rest)?;
        let (icon, rest) = take_field(rest)?;
        let description = String::from_utf8(description.to_vec()).map_err(|_| PolicyRule::Malformed)?;
        let info = GroupInfo::checked(description, (!icon.is_empty()).then(|| icon.to_vec()))?;
        if !rest.is_empty() || !bans.windows(2).all(|w| w[0] < w[1]) || !mutes.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err(PolicyRule::Malformed);
        }
        Ok(Self { bans: BanList::from_members(&bans)?, mutes, table, from_seq, info })
    }
}

fn member(bytes: &[u8]) -> Result<MemberRef, PolicyRule> {
    Ok(MemberRef(ContactKeyId::from_bytes(bytes.try_into().map_err(|_| PolicyRule::Malformed)?)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn m(b: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([b; 32]))
    }

    fn icon() -> Vec<u8> {
        use crate::attachment::{ClaimedMime, ExpiryHour, ReplicaCount, Upload};
        let mime = ClaimedMime::parse(crate::content::AVATAR_MIME).unwrap();
        let upload = Upload::prepare(&[7; 300], crate::model::FileKind::Avatar, mime, None, &[1], ReplicaCount::ONE, ExpiryHour::from_hours(489_408)).unwrap();
        upload.manifest().encode().to_vec()
    }

    #[test]
    fn one_encoding_per_snapshot() {
        for (from_seq, tail) in [(None, 1), (Some(9), 9)] {
            let snapshot = GroupSnapshot { bans: BanList::from_members(&[m(7), m(2)]).unwrap(), mutes: vec![(m(1), 5), (m(9), u64::MAX)], from_seq, info: GroupInfo::default(), ..GroupSnapshot::default() };
            let bytes = snapshot.encode();
            assert_eq!(bytes.len(), 1 + 4 + 64 + 2 + 80 + 2 + tail + 4);
            assert_eq!(GroupSnapshot::decode(&bytes).unwrap(), snapshot);
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert_eq!(GroupSnapshot::decode(&trailing), Err(PolicyRule::Malformed));
            for cut in 0..bytes.len() {
                assert_eq!(GroupSnapshot::decode(&bytes[..cut]), Err(PolicyRule::Malformed), "cut at {cut}");
            }
            // Bans unsorted, mutes unsorted, unknown versions, a bad tag.
            // The tag follows the (empty) table: 2 bytes after the mutes.
            let mut unsorted = bytes.clone();
            unsorted[5..37].fill(8);
            assert_eq!(GroupSnapshot::decode(&unsorted), Err(PolicyRule::Malformed));
            let mut mutes = bytes.clone();
            mutes[71..103].fill(10);
            assert_eq!(GroupSnapshot::decode(&mutes), Err(PolicyRule::Malformed));
            for v in [0, 4] {
                let mut version = bytes.clone();
                version[0] = v;
                assert_eq!(GroupSnapshot::decode(&version), Err(PolicyRule::Malformed), "version {v}");
            }
            let mut tag = bytes.clone();
            tag[153] = 2;
            assert_eq!(GroupSnapshot::decode(&tag), Err(PolicyRule::Malformed));
        }
        assert_eq!(GroupSnapshot::decode(&GroupSnapshot::default().encode()).unwrap(), GroupSnapshot::default());
    }

    /// The Kêr room role table reaches a joiner, sorted, one entry per
    /// member.
    #[test]
    fn the_role_table_travels_and_is_checked() {
        use crate::channel::ModeratorId;
        let issuer = ModeratorId([0xA0; 32]);
        let entries = [KerRoleEntry { member: m(2), roles: 5, issued_ms: 3, issuer }, KerRoleEntry { member: m(9), roles: 1, issued_ms: u64::MAX, issuer }];
        let snapshot = GroupSnapshot { table: KerRoleTable::from_entries(&entries).unwrap(), info: GroupInfo { description: "Kêr".into(), icon: None }, ..GroupSnapshot::default() };
        let bytes = snapshot.encode();
        assert_eq!(bytes.len(), 1 + 4 + 2 + 2 + 2 * 76 + 1 + 2 + snapshot.info.description.len() + 2);
        assert_eq!(GroupSnapshot::decode(&bytes).unwrap(), snapshot);
        for cut in 0..bytes.len() {
            assert_eq!(GroupSnapshot::decode(&bytes[..cut]), Err(PolicyRule::Malformed), "cut at {cut}");
        }
        // The member of the second entry sorted before the first, the same
        // member twice.
        let mut unsorted = bytes.clone();
        let at = 1 + 4 + 2 + 2;
        unsorted[at..at + 76].copy_from_slice(&bytes[at + 76..at + 152]);
        unsorted[at + 76..at + 152].copy_from_slice(&bytes[at..at + 76]);
        assert_eq!(GroupSnapshot::decode(&unsorted), Err(PolicyRule::Malformed));
        let mut twice = bytes.clone();
        twice[at + 76..at + 108].copy_from_slice(&bytes[at..at + 32]);
        assert_eq!(GroupSnapshot::decode(&twice), Err(PolicyRule::Malformed));
        // An entry without a role keeps the date of a demotion for the
        // joiner too.
        let mut no_role = bytes.clone();
        no_role[at + 32..at + 36].fill(0);
        let read = GroupSnapshot::decode(&no_role).unwrap();
        assert_eq!((read.table.entries().map(|e| (e.roles, e.issued_ms)).next(), read.encode()), (Some((0, 3)), no_role));
        // Without the table nothing reads, as in version 2 or in this one.
        for version in [2, 3] {
            let without = [&[version], &bytes[1..at - 2], &bytes[at + 152..]].concat();
            assert_eq!(GroupSnapshot::decode(&without), Err(PolicyRule::Malformed));
        }
    }

    /// The description and the image reference reach a joiner; a
    /// description past 512 bytes, one with invalid UTF-8, or an image
    /// that is not one avatar object is refused.
    #[test]
    fn the_group_info_travels_and_is_checked() {
        let info = GroupInfo { description: "Saturday climbs.".into(), icon: Some(icon()) };
        let snapshot = GroupSnapshot { info: info.clone(), ..GroupSnapshot::default() };
        assert_eq!(GroupSnapshot::decode(&snapshot.encode()).unwrap().info, info);
        let longest = GroupInfo { description: "d".repeat(MAX_DESCRIPTION_BYTES), icon: None };
        assert!(GroupSnapshot::decode(&GroupSnapshot { info: longest, ..GroupSnapshot::default() }.encode()).is_ok());
        for bad in [
            GroupInfo { description: "d".repeat(MAX_DESCRIPTION_BYTES + 1), icon: None },
            GroupInfo { description: String::new(), icon: Some(vec![1, 2, 3]) },
        ] {
            assert_eq!(GroupSnapshot::decode(&GroupSnapshot { info: bad, ..GroupSnapshot::default() }.encode()), Err(PolicyRule::Malformed));
        }
        let mut not_utf8 = GroupSnapshot { info: GroupInfo { description: "ab".into(), icon: None }, ..GroupSnapshot::default() }.encode();
        let at = not_utf8.len() - 4;
        not_utf8[at] = 0xff;
        assert_eq!(GroupSnapshot::decode(&not_utf8), Err(PolicyRule::Malformed));
    }
}

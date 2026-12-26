//! `room_perms`, a pure function, and the room role
//! table it reads. A `KerRoom` has no role entries: every right
//! comes from the Kêr state, the room's per-role overwrites and the
//! member's roles, which are its staff roles (`PutStaff`) or its entry in
//! the room's table (the roles of its certificate).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::channel::ModeratorId;
use crate::ker::ops::{KerRole, NONE};
use crate::ker::KerState;
use crate::model::{MemberRef, Permissions};

/// One room role-table entry: `member[32] ‖ roles u32 ‖
/// issued_ms u64 ‖ issuer[32]`: what the last certificate shown for the
/// member gives. Without a role, it keeps the date they were taken away.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerRoleEntry {
    pub member: MemberRef,
    pub roles: u32,
    pub issued_ms: u64,
    /// The staff key that issued the roles.
    pub issuer: ModeratorId,
}

/// Roles of members in one room, sorted by member.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KerRoleTable {
    entries: BTreeMap<MemberRef, KerRoleEntry>,
}

impl KerRoleTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an entry.
    pub fn set(&mut self, entry: KerRoleEntry) {
        self.entries.insert(entry.member, entry);
    }

    pub fn remove(&mut self, member: MemberRef) {
        self.entries.remove(&member);
    }

    #[must_use]
    pub fn get(&self, member: MemberRef) -> Option<&KerRoleEntry> {
        self.entries.get(&member)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries, sorted by member.
    pub fn entries(&self) -> impl Iterator<Item = &KerRoleEntry> {
        self.entries.values()
    }

    /// Keeps the entries `keep` accepts.
    pub fn retain(&mut self, mut keep: impl FnMut(&KerRoleEntry) -> bool) {
        self.entries.retain(|_, entry| keep(entry));
    }
}

/// Whether a table entry is still valid under `state`:
/// the member is not banned and has no `Reassign` above `issued_ms`, the
/// issuer's key is not revoked, and at least one of its roles, if it had
/// any, is still the one granted ([`KerState::granted`]).
#[must_use]
pub fn entry_valid(state: &KerState, entry: &KerRoleEntry) -> bool {
    !state.bans.contains(&entry.member)
        && !state.reassigned.get(&entry.member).is_some_and(|r| r.at_ms > entry.issued_ms)
        && !state.staff_key_revoked(&entry.issuer)
        && (entry.roles == 0 || state.granted(entry.roles, entry.issued_ms) != 0)
}

/// `table_digest`: `SHA-256("qxp/ker-table/v1" ‖
/// entries)`, the entries sorted by member, each `member[32] ‖ roles u32
/// ‖ issued_ms u64 ‖ issuer[32]` (76 B); all zero when empty. Domain
/// separation and SHA-256 reuse `kdf::sha256`; no new primitive.
#[must_use]
pub fn table_digest(table: &KerRoleTable) -> [u8; 32] {
    if table.is_empty() {
        return [0; 32];
    }
    let mut msg = Vec::with_capacity(16 + table.len() * 76);
    msg.extend_from_slice(b"qxp/ker-table/v1");
    for e in table.entries() {
        msg.extend_from_slice(e.member.0.as_bytes());
        msg.extend_from_slice(&e.roles.to_be_bytes());
        msg.extend_from_slice(&e.issued_ms.to_be_bytes());
        msg.extend_from_slice(&e.issuer.0);
    }
    crate::kdf::sha256(&[msg.as_slice()])
}

/// `room_perms(state, room, table, member)`.
///
/// - the Kêr owner's persona holds [`Permissions::ALL`];
/// - a banned member, or a room not in `state.rooms`, gives nothing;
/// - the member's roles are its `PutStaff` roles, else its table entry
///   when that entry is valid under `state` ([`entry_valid`]), else none,
///   and roles that no longer exist are ignored;
/// - `@everyone` then per-role overwrites apply, in Discord's order.
#[must_use]
pub fn room_perms(state: &KerState, room: &[u8; 32], table: &KerRoleTable, member: MemberRef) -> Permissions {
    if state.owner_member() == Some(member) {
        return Permissions::ALL;
    }
    if state.bans.contains(&member) {
        return Permissions::empty();
    }
    let Some(entry) = state.rooms.get(room) else {
        return Permissions::empty();
    };
    let roles_mask = match state.staff.values().find(|s| s.member == member) {
        Some(staff) => staff.roles,
        None => table.get(member).filter(|e| entry_valid(state, e)).map_or(0, |e| state.granted(e.roles, e.issued_ms)),
    };
    let roles: Vec<&KerRole> = state.roles.values().filter(|r| roles_mask & (1 << r.id) != 0).collect();

    // Base: @everyone, then the roles.
    let mut p = state.everyone.bits();
    for r in &roles {
        p |= r.perms.bits();
    }
    // @everyone's overwrite, then the overwrites of the roles held:
    // every deny, then every allow.
    if let Some(w) = entry.overwrites.iter().find(|w| w.role == NONE) {
        p = (p & !w.deny.bits()) | w.allow.bits();
    }
    let held: BTreeSet<u8> = roles.iter().map(|r| r.id).collect();
    let (allow, deny) = entry.overwrites.iter().filter(|w| w.role != NONE && held.contains(&w.role)).fold((0u32, 0u32), |(a, d), w| (a | w.allow.bits(), d | w.deny.bits()));
    Permissions::from_bits_retain((p & !deny) | allow)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::ker::ops::{KerRoomEntry, Overwrite, ROOM_TEXT};
    use crate::ker::testkit::{Builder, DAY_MS};
    use crate::ker::{KerLog, LogEntry, Op};
    use crate::model::ContactKeyId;

    const ROOM_A: [u8; 32] = [0xA0; 32];
    const ROOM_B: [u8; 32] = [0xB0; 32];
    const ROOM_C: [u8; 32] = [0xC0; 32];
    const ROOM_D: [u8; 32] = [0xD0; 32];
    const GONE: [u8; 32] = [0x99; 32];

    fn m(b: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([b; 32]))
    }

    fn p(bits: u32) -> Permissions {
        Permissions::from_bits_retain(bits)
    }

    fn overwrite(role: u8, allow: u32, deny: u32) -> Overwrite {
        Overwrite { role, allow: p(allow), deny: p(deny) }
    }

    fn room(id: [u8; 32], overwrites: Vec<Overwrite>) -> Op {
        Op::PutRoom(Box::new(KerRoomEntry { group_id: id, kind: ROOM_TEXT, category: NONE, position: 0, name: "r".into(), topic: String::new(), request_public: [3; 1216], join_link: [4; 32], overwrites }))
    }

    /// The state of the test vectors: owner persona
    /// m(1), `@everyone` `0x600`, roles 1 `0x4030`, 2 `0x800`, 3 `0`, rooms
    /// A, B, C, D.
    fn vectors() -> Builder {
        let mut b = Builder::new();
        b.ops(vec![Op::PutStaff { staff: b.owner(), member: m(1), roles: 0 }]);
        b.ops(vec![Op::SetEveryone(p(0x600))]);
        b.ops(vec![
            Op::PutRole(KerRole { id: 1, name: "Mod".into(), colour: 0, perms: p(0x4030), flags: 0 }),
            Op::PutRole(KerRole { id: 2, name: "Verified".into(), colour: 0, perms: p(0x800), flags: 0 }),
            Op::PutRole(KerRole { id: 3, name: "Quiet".into(), colour: 0, perms: p(0), flags: 0 }),
        ]);
        b.ops(vec![
            room(ROOM_A, vec![]),
            room(ROOM_B, vec![overwrite(1, 0x400, 0), overwrite(NONE, 0, 0x400)]),
            room(ROOM_C, vec![overwrite(2, 0x600, 0), overwrite(NONE, 0, 0x600)]),
            room(ROOM_D, vec![overwrite(2, 0x400, 0), overwrite(3, 0, 0x400)]),
        ]);
        b
    }

    /// `member` holds `roles` in the table, issued by `issuer`.
    fn table_member(member: u8, roles: u32, issuer: ModeratorId) -> KerRoleTable {
        let mut t = KerRoleTable::new();
        t.set(KerRoleEntry { member: m(member), roles, issued_ms: DAY_MS, issuer });
        t
    }

    /// The 16 rows
    #[test]
    fn room_perms_vectors() {
        let b = vectors();
        let state = b.log().head();
        let owner = b.owner();
        let none = KerRoleTable::new();
        let r1 = table_member( 9, 1 << 1, owner);
        let r2 = table_member( 9, 1 << 2, owner);
        let r23 = table_member( 9, (1 << 2) | (1 << 3), owner);
        // 1, 2, 3, 5, 15, 16.
        for room in [ROOM_A, ROOM_B, ROOM_C, ROOM_D, GONE] {
            assert_eq!(room_perms(&state, &room, &none, m(1)), Permissions::ALL, "1, 16: owner in {room:02x?}");
        }
        assert_eq!(room_perms(&state, &ROOM_A, &none, m(9)), p(0x600), "2");
        assert_eq!(room_perms(&state, &ROOM_B, &none, m(9)), p(0x200), "3");
        assert_eq!(room_perms(&state, &ROOM_C, &none, m(9)), p(0), "5");
        // 4, 6, 7, 8.
        assert_eq!(room_perms(&state, &ROOM_B, &r1, m(9)), p(0x4630), "4");
        assert_eq!(room_perms(&state, &ROOM_C, &r2, m(9)), p(0xE00), "6");
        assert_eq!(room_perms(&state, &ROOM_D, &table_member( 9, 1 << 3, owner), m(9)), p(0x200), "7");
        assert_eq!(room_perms(&state, &ROOM_D, &r23, m(9)), p(0xE00), "8");
        // 13.
        assert_eq!(room_perms(&state, &GONE, &r1, m(9)), p(0), "13");
        // 15: an overwrite of a role the member lacks does not apply.
        let mut overwritten = vectors();
        overwritten.ops(vec![room(ROOM_A, vec![overwrite(9, 0x800, 0)])]);
        assert_eq!(room_perms(&overwritten.log().head(), &ROOM_A, &none, m(9)), p(0x600), "15");
        // 12: staff roles come from the log, with no table entry.
        let mut staff = vectors();
        let key = crate::sig::MlDsa44Key::generate().unwrap();
        let id = staff.cert_staff(&key);
        staff.staff_member(id, m(5), 1 << 1);
        assert_eq!(room_perms(&staff.log().head(), &ROOM_B, &none, m(5)), p(0x4630), "12");
        // 9: banned.
        let mut banned = vectors();
        banned.ops(vec![Op::Ban(m(9))]);
        assert_eq!(room_perms(&banned.log().head(), &ROOM_A, &r1, m(9)), p(0), "9");
        // 10: a Reassign above the entry.
        let mut reassigned = vectors();
        reassigned.ops(vec![Op::Reassign { member: m(9), at_ms: DAY_MS + 1, roles: 0, kicked: false }]);
        assert_eq!(room_perms(&reassigned.log().head(), &ROOM_C, &r2, m(9)), p(0), "10");
        // 11: the role was deleted.
        let mut deleted = vectors();
        deleted.ops(vec![Op::DelRole(2)]);
        assert_eq!(room_perms(&deleted.log().head(), &ROOM_C, &r2, m(9)), p(0), "11");
        // 14: the issuer's key was revoked.
        let mut revoked = vectors();
        let key = crate::sig::MlDsa44Key::generate().unwrap();
        let issuer = revoked.cert_staff(&key);
        revoked.revoke(issuer, 0);
        assert_eq!(room_perms(&revoked.log().head(), &ROOM_B, &table_member( 9, 1 << 1, issuer), m(9)), p(0x200), "14");
        // An entry of a key never certified counts for nothing.
        assert_eq!(room_perms(&state, &ROOM_B, &table_member( 9, 1 << 1, ModeratorId([0xEE; 32])), m(9)), p(0x200));
    }

    fn push_ops(log: &mut KerLog, seq: u64, ops: Vec<Op>) {
        let key = ModeratorId([0xA0; 32]);
        let at = crate::ker::SealedAt { channel: log.channel(), staff: key, seq, day: 20_400 };
        let sealed = crate::ker::seal(&[1u8; 32], 0, &at, &log.ker(), &ops).unwrap();
        log.push(LogEntry::Sealed { staff: key, seq, day: 20_400, sealed }, &[&[9u8, seq as u8], &[10u8, seq as u8]]).unwrap();
    }

    /// The state log of `ker::test_log`, whose owner certificate names no
    /// real key, still gives the owner every right and nobody else any.
    #[test]
    fn owner_gets_all_and_strangers_nothing() {
        let mut log = crate::ker::test_log(9, m(1), 0);
        push_ops(&mut log, 2, vec![Op::SetEveryone(p(Permissions::VIEW.bits() | Permissions::SEND.bits()))]);
        push_ops(&mut log, 3, vec![room(ROOM_A, vec![])]);
        let s = log.head();
        let t = KerRoleTable::new();
        assert_eq!(room_perms(&s, &ROOM_A, &t, m(1)), Permissions::ALL);
        assert_eq!(room_perms(&s, &ROOM_A, &t, m(9)), p(0x600));
        assert_eq!(room_perms(&s, &[0x11; 32], &t, m(9)), Permissions::empty(), "a room not in the state");
    }

    #[test]
    fn table_digest_is_domain_separated_sorted_and_all_zero_when_empty() {
        let owner = ModeratorId([0xA0; 32]);
        let mut t = KerRoleTable::new();
        assert_eq!(table_digest(&t), [0; 32]);
        t.set(KerRoleEntry { member: m(9), roles: 1, issued_ms: 7, issuer: owner });
        t.set(KerRoleEntry { member: m(2), roles: 4, issued_ms: 3, issuer: owner });
        let d = table_digest(&t);
        assert_ne!(d, [0; 32]);
        assert_eq!(d, table_digest(&t));
        // The documented bytes, hashed once with the domain.
        let mut msg = b"qxp/ker-table/v1".to_vec();
        msg.extend_from_slice(m(2).0.as_bytes());
        msg.extend_from_slice(&4u32.to_be_bytes());
        msg.extend_from_slice(&3u64.to_be_bytes());
        msg.extend_from_slice(&owner.0);
        msg.extend_from_slice(m(9).0.as_bytes());
        msg.extend_from_slice(&1u32.to_be_bytes());
        msg.extend_from_slice(&7u64.to_be_bytes());
        msg.extend_from_slice(&owner.0);
        assert_eq!(msg.len(), 16 + 2 * 76);
        assert_eq!(d, crate::kdf::sha256(&[msg.as_slice()]));
        // Insertion order does not matter; any field does.
        let base = [KerRoleEntry { member: m(2), roles: 4, issued_ms: 3, issuer: owner }, KerRoleEntry { member: m(9), roles: 1, issued_ms: 7, issuer: owner }];
        let digest_of = |entries: &[KerRoleEntry]| {
            let mut t = KerRoleTable::new();
            for e in entries {
                t.set(*e);
            }
            table_digest(&t)
        };
        assert_eq!(d, digest_of(&[base[1], base[0]]));
        assert_ne!(d, digest_of(&[base[0], KerRoleEntry { issued_ms: 8, ..base[1] }]), "issued_ms");
        assert_ne!(d, digest_of(&[base[0], KerRoleEntry { roles: 2, ..base[1] }]), "roles");
        assert_ne!(d, digest_of(&[base[0], KerRoleEntry { issuer: ModeratorId([0xA1; 32]), ..base[1] }]), "issuer");
        // Without a role the entry stays, for its date.
        assert_ne!(d, digest_of(&[base[0], KerRoleEntry { roles: 0, ..base[1] }]), "no role");
        assert_ne!(digest_of(&[base[0], KerRoleEntry { roles: 0, ..base[1] }]), digest_of(&[base[0]]));
    }
}

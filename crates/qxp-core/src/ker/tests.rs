//! Negative tests, 1 to 12, written before the code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::ops::{KerJoin, Overwrite, NONE, ROOM_TEXT};
use super::*;
use crate::merkle::ProofTree;
use crate::model::{ContactKeyId, MemberRef, Permissions};

const ROOT: [u8; 32] = [9; 32];
const KEY0: [u8; 32] = [1; 32];
const KEY1: [u8; 32] = [2; 32];
const OWNER: ModeratorId = ModeratorId([0xA0; 32]);
const STAFF: ModeratorId = ModeratorId([0xB0; 32]);
const OTHER: ModeratorId = ModeratorId([0xC0; 32]);
const DAY: u32 = 20_400;

fn m(b: u8) -> MemberRef {
    MemberRef(ContactKeyId::from_bytes([b; 32]))
}

fn info(name: &str) -> Op {
    Op::SetInfo(KerInfo { name: name.into(), description: String::new(), rules: "Be kind.".into(), join: KerJoin::Approval, size_bucket: 1 })
}

fn role(id: u8, perms: Permissions) -> Op {
    Op::PutRole(KerRole { id, name: format!("r{id}"), colour: 0x00_11_22, perms, flags: 0 })
}

fn room(id: u8, overwrites: Vec<Overwrite>) -> Op {
    Op::PutRoom(Box::new(KerRoomEntry {
        group_id: [id; 32],
        kind: ROOM_TEXT,
        category: NONE,
        position: 0,
        name: "general".into(),
        topic: String::new(),
        request_public: [3; crate::household::pairing::XWING_PK_LEN],
        join_link: [4; 32],
        overwrites,
    }))
}

fn perms(bits: &[Permissions]) -> Permissions {
    Permissions::from_bits_retain(bits.iter().fold(0, |a, p| a | p.bits()))
}

/// A log under construction, with the Poste's own tree beside it.
struct Log {
    log: KerLog,
    poste: ProofTree<Vec<u8>>,
    seqs: std::collections::BTreeMap<ModeratorId, u64>,
    /// First leaf of the last entry pushed.
    last: u64,
}

impl Log {
    /// Genesis, the owner key, its `PutStaff` (persona m(1)), and the
    /// staff key certified (no `PutStaff` yet).
    fn new() -> Self {
        let mut l = Self::certified();
        l.ops(OWNER, &[Op::PutStaff { staff: OWNER, member: m(1), roles: 0 }]);
        l
    }

    /// Genesis and the two certificates.
    fn certified() -> Self {
        let mut l = Self { log: KerLog::new(&ROOT, vec![KEY0]), poste: ProofTree::new(), seqs: Default::default(), last: 0 };
        l.push(LogEntry::Genesis { name: "ker".into(), description: "ker".into() }, 2);
        l.cert(OWNER, "owner");
        l.cert(STAFF, "staff");
        l
    }

    fn push(&mut self, entry: LogEntry, leaves: usize) {
        let leaves: Vec<Vec<u8>> = (0..leaves).map(|i| vec![(self.poste.len() as u8).wrapping_add(i as u8); 40]).collect();
        let refs: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
        self.last = self.log.size();
        self.log.push(entry, &refs).unwrap();
        for leaf in leaves {
            self.poste.push(leaf).unwrap();
        }
    }

    fn cert(&mut self, staff: ModeratorId, class: &str) {
        self.push(LogEntry::StaffCert { staff, class: class.into(), public: [7; crate::sig::MLDSA44_PK_LEN], not_before_day: 20_000, not_after_day: 21_000 }, 3);
    }

    fn at(&mut self, staff: ModeratorId) -> SealedAt {
        let seq = self.seqs.entry(staff).or_insert(0);
        *seq += 1;
        SealedAt { channel: self.log.channel(), staff, seq: *seq, day: DAY }
    }

    fn sealed(&mut self, at: SealedAt, sealed: Vec<u8>) {
        self.push(LogEntry::Sealed { staff: at.staff, seq: at.seq, day: at.day, sealed }, 1);
    }

    fn ops(&mut self, staff: ModeratorId, ops: &[Op]) {
        let at = self.at(staff);
        let sealed = seal(&KEY0, 0, &at, &self.log.ker(), ops).unwrap();
        self.sealed(at, sealed);
    }

    fn plain(&mut self, staff: ModeratorId, plain: &[u8]) {
        let at = self.at(staff);
        let sealed = seal_plain(&KEY0, 0, &at, plain).unwrap();
        self.sealed(at, sealed);
    }

    fn head(&self) -> KerState {
        self.log.head()
    }

    /// The rule of the last entry, if it was rejected.
    fn last(&self) -> Option<KerRule> {
        self.head().rejected.iter().find(|(i, _)| *i == self.last).map(|(_, r)| *r)
    }

    /// Gives the staff key the roles `roles` (role ids as bits).
    fn appoint(&mut self, roles: u32) {
        self.ops(OWNER, &[Op::PutStaff { staff: STAFF, member: m(2), roles }]);
        assert_eq!(self.last(), None);
    }
}

fn plain_of(ops: &[Op]) -> Vec<u8> {
    encode_plain(&KerId::of_root(&ROOT), ops).unwrap()
}

#[test]
fn sealed_entry_hostile_encodings_are_refused() {
    let ker = KerId::of_root(&ROOT);
    let good = plain_of(&[info("Kêr")]);
    assert_eq!(good.len(), PLAIN_BUCKETS[0]);
    assert_eq!(decode_plain(&ker, &good).unwrap(), vec![info("Kêr")]);
    let refused = |bytes: &[u8]| decode_plain(&ker, bytes).err();
    // Wrong bucket.
    let mut long = good.clone();
    long.push(0);
    assert_eq!(refused(&long), Some(KerRule::Malformed), "wrong bucket");
    // A larger bucket than needed.
    let mut larger = good.clone();
    larger.resize(PLAIN_BUCKETS[1], 0);
    assert_eq!(refused(&larger), Some(KerRule::Malformed), "larger bucket");
    // Non-zero padding.
    let mut padded = good.clone();
    *padded.last_mut().unwrap() = 1;
    assert_eq!(refused(&padded), Some(KerRule::Malformed), "padding");
    // Trailing bytes in an op body: its length claims one more byte.
    let mut trailing = good.clone();
    let len = u16::from_be_bytes([trailing[35], trailing[36]]) + 1;
    trailing[35..37].copy_from_slice(&len.to_be_bytes());
    assert_eq!(refused(&trailing), Some(KerRule::Malformed), "trailing");
    // Count 0, count above 64, wrong version.
    let mut zero = good.clone();
    zero[33] = 0;
    assert_eq!(refused(&zero), Some(KerRule::Malformed), "count 0");
    let mut version = good.clone();
    version[0] = 2;
    assert_eq!(refused(&version), Some(KerRule::UnknownOp), "version");
    // Unknown op.
    let mut unknown = good.clone();
    unknown[34] = 17;
    assert_eq!(refused(&unknown), Some(KerRule::UnknownOp), "unknown op");
    // Short body: SetEveryone with three bytes.
    let mut short = vec![1];
    short.extend_from_slice(ker.as_bytes());
    short.extend_from_slice(&[1, 2, 0, 3, 0, 0, 0]);
    short.resize(PLAIN_BUCKETS[0], 0);
    assert_eq!(refused(&short), Some(KerRule::Malformed), "short body");
    // Permission bit 25, a kick carrying roles, a role id past 31, an
    // empty name, unsorted overwrites.
    let ok = plain_of(&[Op::SetEveryone(Permissions::VIEW)]);
    let mut bit25 = ok.clone();
    bit25[37] = 0x02;
    assert_eq!(refused(&bit25), Some(KerRule::UnknownOp), "bit 25");
    let kick = plain_of(&[Op::Reassign { member: m(5), at_ms: 1, roles: 0, kicked: true }]);
    let mut kick_roles = kick.clone();
    kick_roles[37 + 32 + 8 + 3] = 1;
    assert_eq!(refused(&kick_roles), Some(KerRule::Malformed), "kick with roles");
    let del = plain_of(&[Op::DelRole(31)]);
    let mut del32 = del.clone();
    del32[37] = 32;
    assert_eq!(refused(&del32), Some(KerRule::Malformed), "role 32");
    assert_eq!(encode_plain(&ker, &[info("")]), Err(KerRule::Malformed), "empty name");
    assert_eq!(encode_plain(&ker, &[]), Err(KerRule::Malformed), "no op");
    let unsorted = vec![Overwrite { role: 2, allow: Permissions::SEND, deny: Permissions::empty() }, Overwrite { role: 1, allow: Permissions::SEND, deny: Permissions::empty() }];
    assert_eq!(encode_plain(&ker, &[room(1, unsorted)]), Err(KerRule::Malformed), "unsorted overwrites");
    // Every cut of a good plaintext, and a sealed length that is no
    // bucket, are refused.
    for cut in 0..good.len() {
        assert!(refused(&good[..cut]).is_some(), "cut at {cut}");
    }
    let mut l = Log::new();
    let at = l.at(OWNER);
    let mut sealed = seal(&KEY0, 0, &at, &ker, &[info("Kêr")]).unwrap();
    sealed.push(0);
    assert_eq!(open(l.log.read_keys_for_tests(), &at, &ker, &sealed), Err(KerRule::Malformed));
    // Hostile plaintexts sealed under the right key are rejected whole by
    // the reader.
    for bytes in [long, larger, padded, trailing, zero, unknown, short, bit25, kick_roles] {
        if PLAIN_BUCKETS.contains(&bytes.len()) {
            // A log each: what a later version wrote stops the reader.
            let mut l = Log::new();
            l.plain(OWNER, &bytes);
            let fault = refused(&bytes).unwrap();
            assert_eq!(l.last(), (fault != KerRule::UnknownOp).then_some(fault));
            assert_eq!(l.head().unknown_from.is_some(), fault == KerRule::UnknownOp);
            assert_eq!(l.head().info, None);
        }
    }
}

#[test]
fn sealed_entry_of_another_ker_is_rejected() {
    let mut l = Log::new();
    let other = KerId::of_root(&[8; 32]);
    let at = l.at(OWNER);
    let sealed = seal(&KEY0, 0, &at, &other, &[info("Elsewhere")]).unwrap();
    l.sealed(at, sealed);
    assert_eq!(l.last(), Some(KerRule::ForeignKer));
    // Sealed for another log (its channel id is in the AAD): does not open.
    let mut at = l.at(OWNER);
    let real = at.channel;
    at.channel = ChannelId::of_root(&[8; 32]);
    let sealed = seal(&KEY0, 0, &at, &l.log.ker(), &[info("Elsewhere")]).unwrap();
    at.channel = real;
    l.sealed(at, sealed);
    assert_eq!(l.last(), Some(KerRule::Unreadable));
    assert_eq!(l.head().info, None);
}

#[test]
fn sealed_entry_under_another_key_epoch_does_not_open() {
    let mut l = Log::new();
    // Epoch 1: this reader has no key of it.
    let at = l.at(OWNER);
    let sealed = seal(&KEY1, 1, &at, &l.log.ker(), &[info("Later")]).unwrap();
    l.sealed(at, sealed);
    assert_eq!(l.last(), Some(KerRule::Unreadable));
    // A reader with both keys: an entry sealed under key 0 but labelled
    // epoch 1 does not open (the epoch is in the AAD and picks the key).
    let mut both = KerLog::new(&ROOT, vec![KEY0, KEY1]);
    let at = SealedAt { channel: both.channel(), staff: OWNER, seq: 1, day: DAY };
    let mut sealed = seal(&KEY0, 0, &at, &both.ker(), &[info("Relabelled")]).unwrap();
    sealed[..4].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(open(both.read_keys_for_tests(), &at, &both.ker(), &sealed), Err(KerRule::Unreadable));
    let good = seal(&KEY1, 1, &at, &both.ker(), &[info("Later")]).unwrap();
    assert_eq!(open(both.read_keys_for_tests(), &at, &both.ker(), &good), Ok(vec![info("Later")]));
    both.push(LogEntry::Rejected, &[&[0]]).unwrap();
}

#[test]
fn clear_post_in_a_state_log_is_rejected() {
    let mut l = Log::new();
    l.push(LogEntry::Clear, 1);
    assert_eq!(l.last(), Some(KerRule::ClearEntry));
    l.push(LogEntry::Rejected, 1);
    assert_eq!(l.last(), Some(KerRule::Channel));
    // A log whose genesis is not the literal `ker` is no Kêr: nothing in
    // it counts.
    let mut not_ker = KerLog::new(&ROOT, vec![KEY0]);
    not_ker.push(LogEntry::Genesis { name: "news".into(), description: "ker".into() }, &[&[1]]).unwrap();
    not_ker.push(LogEntry::StaffCert { staff: OWNER, class: "owner".into(), public: [7; crate::sig::MLDSA44_PK_LEN], not_before_day: 20_000, not_after_day: 21_000 }, &[&[2]]).unwrap();
    let head = not_ker.head();
    assert_eq!(head.rejected, vec![(0, KerRule::NotKer), (1, KerRule::NotKer)]);
    assert_eq!(head.owner_key(), None);
}

#[test]
fn staff_certificate_with_another_class_is_rejected() {
    let mut l = Log::new();
    l.cert(OTHER, "admin");
    assert_eq!(l.last(), Some(KerRule::StaffClass));
    l.cert(OTHER, "Staff");
    assert_eq!(l.last(), Some(KerRule::StaffClass));
    // Its entries count for nothing: the key is not staff.
    l.ops(OTHER, &[info("Taken")]);
    assert_eq!(l.last(), Some(KerRule::UnknownStaff));
    assert_eq!(l.head().info, None);
}

#[test]
fn a_second_owner_certificate_is_rejected() {
    let mut l = Log::new();
    l.cert(OTHER, "owner");
    assert_eq!(l.last(), Some(KerRule::SecondOwner));
    assert_eq!(l.head().owner_key(), Some(OWNER));
    // A staff key renewed as owner while the owner stands: refused too.
    l.cert(STAFF, "owner");
    assert_eq!(l.last(), Some(KerRule::SecondOwner));
    // Rotation: revoke, then certify the new owner key.
    l.push(LogEntry::StaffRevoke { staff: OWNER, last_valid_seq: 1 }, 2);
    assert_eq!(l.head().owner_member(), None);
    l.cert(OTHER, "owner");
    assert_eq!(l.last(), None);
    l.ops(OTHER, &[Op::PutStaff { staff: OTHER, member: m(1), roles: 0 }]);
    let head = l.head();
    assert_eq!((head.owner_key(), head.owner_member()), (Some(OTHER), Some(m(1))));
}

#[test]
fn op_without_its_right_rejects_the_whole_entry() {
    let mut l = Log::new();
    l.ops(OWNER, &[info("Kêr"), role(5, Permissions::SEND), room(1, vec![]), Op::PutChannel([6; 32]), Op::PutCategory(KerCategory { id: 1, name: "a".into(), position: 0 })]);
    // A staff key with no role: every op needs a right it lacks.
    l.appoint(0);
    let before = l.head();
    let ops = [
        info("Mine"),
        Op::SetEveryone(Permissions::SEND),
        role(6, Permissions::empty()),
        Op::DelRole(5),
        Op::PutCategory(KerCategory { id: 2, name: "b".into(), position: 1 }),
        Op::DelCategory(1),
        room(2, vec![]),
        Op::DelRoom([1; 32]),
        Op::PutChannel([7; 32]),
        Op::DelChannel([6; 32]),
        Op::PutStaff { staff: STAFF, member: m(2), roles: 1 << 5 },
        Op::DelStaff(OWNER),
        Op::Ban(m(9)),
        Op::Unban(m(9)),
        Op::Reassign { member: m(9), at_ms: 1, roles: 1 << 5, kicked: false },
        Op::SetStaffRoom([1; 32]),
    ];
    let mut codes: Vec<u8> = ops.iter().map(Op::code).collect();
    codes.dedup();
    assert_eq!(codes, (1..=16).collect::<Vec<u8>>(), "one case per op");
    for op in &ops {
        l.ops(STAFF, std::slice::from_ref(op));
        assert_eq!(l.last(), Some(KerRule::NoRight), "{op:?}");
    }
    // Kick without REMOVE.
    l.ops(STAFF, &[Op::Reassign { member: m(9), at_ms: 1, roles: 0, kicked: true }]);
    assert_eq!(l.last(), Some(KerRule::NoRight));
    // One allowed op beside one refused op: nothing of the entry counts.
    l.ops(OWNER, &[role(4, Permissions::MANAGE_KER)]);
    l.ops(OWNER, &[Op::PutStaff { staff: STAFF, member: m(2), roles: 1 << 4 }]);
    l.ops(STAFF, &[info("Half"), Op::Ban(m(9))]);
    assert_eq!(l.last(), Some(KerRule::NoRight));
    let head = l.head();
    assert_eq!(head.info, before.info);
    assert!(head.bans.is_empty());
    l.ops(STAFF, &[info("Whole")]);
    assert_eq!(l.head().info.unwrap().name, "Whole");
}

#[test]
fn staff_cannot_grant_a_bit_it_lacks() {
    let mut l = Log::new();
    let manager = perms(&[Permissions::MANAGE_ROLES, Permissions::MANAGE_KER, Permissions::SEND]);
    l.ops(OWNER, &[role(1, manager)]);
    l.appoint(1 << 1);
    l.ops(STAFF, &[role(2, Permissions::BAN)]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "role with BAN");
    l.ops(STAFF, &[role(2, Permissions::SEND)]);
    assert_eq!(l.last(), None, "role with a held bit");
    l.ops(STAFF, &[Op::SetEveryone(Permissions::BAN)]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "everyone with BAN");
    l.ops(STAFF, &[Op::SetEveryone(Permissions::SEND)]);
    assert_eq!(l.last(), None);
    // A room overwrite allowing (or lifting a deny of) a bit it lacks.
    l.ops(STAFF, &[room(1, vec![Overwrite { role: NONE, allow: Permissions::BAN, deny: Permissions::empty() }])]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "overwrite allow BAN");
    l.ops(OWNER, &[room(1, vec![Overwrite { role: NONE, allow: Permissions::empty(), deny: Permissions::PIN }])]);
    l.ops(STAFF, &[room(1, vec![])]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "lift a deny of PIN");
    l.ops(STAFF, &[room(1, vec![Overwrite { role: NONE, allow: Permissions::empty(), deny: perms(&[Permissions::PIN, Permissions::SEND]) }])]);
    assert_eq!(l.last(), None, "deny a held bit");
    // Overwrites need MANAGE_ROLES besides MANAGE_KER; renaming the room
    // with its overwrites unchanged does not.
    l.ops(OWNER, &[role(3, Permissions::MANAGE_KER), Op::PutStaff { staff: STAFF, member: m(2), roles: 1 << 3 }]);
    l.ops(STAFF, &[room(1, vec![])]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "overwrites without MANAGE_ROLES");
    l.ops(STAFF, &[room(1, vec![Overwrite { role: NONE, allow: Permissions::empty(), deny: perms(&[Permissions::PIN, Permissions::SEND]) }])]);
    assert_eq!(l.last(), None, "same overwrites");
}

#[test]
fn staff_cannot_touch_a_role_at_or_above_its_own() {
    let mut l = Log::new();
    let manager = perms(&[Permissions::MANAGE_ROLES, Permissions::MANAGE_KER]);
    l.ops(OWNER, &[role(0, Permissions::SEND), role(1, manager), role(3, Permissions::MANAGE_KER)]);
    l.appoint(1 << 1);
    for op in [role(1, manager), role(0, Permissions::empty()), Op::DelRole(0), Op::DelRole(1)] {
        l.ops(STAFF, std::slice::from_ref(&op));
        assert_eq!(l.last(), Some(KerRule::NoRight), "{op:?}");
    }
    l.ops(STAFF, &[role(2, Permissions::empty())]);
    assert_eq!(l.last(), None);
    l.ops(STAFF, &[Op::DelRole(3)]);
    assert_eq!(l.last(), None);
    // Assigning a role at or above its own, or an overwrite of one.
    l.ops(STAFF, &[Op::Reassign { member: m(9), at_ms: 1, roles: 1 << 1, kicked: false }]);
    assert_eq!(l.last(), Some(KerRule::NoRight));
    l.ops(STAFF, &[Op::Reassign { member: m(9), at_ms: 1, roles: 1 << 2, kicked: false }]);
    assert_eq!(l.last(), None);
    l.ops(STAFF, &[room(1, vec![Overwrite { role: 0, allow: Permissions::empty(), deny: Permissions::empty() }])]);
    assert_eq!(l.last(), None, "an empty overwrite changes nothing");
    l.ops(STAFF, &[room(1, vec![Overwrite { role: 1, allow: Permissions::MANAGE_KER, deny: Permissions::empty() }])]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "overwrite of its own role");
    // A staff key without a role touches no role, even holding
    // MANAGE_ROLES through @everyone.
    l.ops(OWNER, &[Op::SetEveryone(manager), Op::PutStaff { staff: STAFF, member: m(2), roles: 0 }]);
    l.ops(STAFF, &[role(9, Permissions::empty())]);
    assert_eq!(l.last(), Some(KerRule::NoRight));
}

#[test]
fn only_the_owner_key_writes_staff() {
    let mut l = Log::new();
    l.ops(OWNER, &[role(0, Permissions::ALL)]);
    l.appoint(1);
    l.cert(OTHER, "staff");
    for op in [Op::PutStaff { staff: OTHER, member: m(3), roles: 0 }, Op::DelStaff(OWNER), Op::SetStaffRoom([1; 32])] {
        l.ops(STAFF, std::slice::from_ref(&op));
        assert_eq!(l.last(), Some(KerRule::NoRight), "{op:?}");
    }
    l.ops(OWNER, &[Op::PutStaff { staff: OTHER, member: m(3), roles: 0 }, Op::SetStaffRoom([1; 32])]);
    assert_eq!(l.last(), None);
    // PutStaff of a key the root never certified.
    l.ops(OWNER, &[Op::PutStaff { staff: ModeratorId([0xD0; 32]), member: m(4), roles: 0 }]);
    assert_eq!(l.last(), Some(KerRule::UnknownStaff));
    l.ops(OWNER, &[Op::DelStaff(OTHER)]);
    let head = l.head();
    assert!(!head.staff.contains_key(&OTHER));
    assert_eq!(head.staff_room, Some([1; 32]));
}

#[test]
fn nobody_bans_the_owner_and_only_the_owner_bans_staff() {
    let mut l = Log::new();
    l.ops(OWNER, &[role(0, perms(&[Permissions::BAN, Permissions::REMOVE, Permissions::MANAGE_ROLES]))]);
    l.appoint(1);
    l.cert(OTHER, "staff");
    l.ops(OWNER, &[Op::PutStaff { staff: OTHER, member: m(3), roles: 0 }]);
    for op in [Op::Ban(m(1)), Op::Ban(m(3)), Op::Reassign { member: m(3), at_ms: 1, roles: 0, kicked: true }, Op::Reassign { member: m(1), at_ms: 1, roles: 0, kicked: true }] {
        l.ops(STAFF, std::slice::from_ref(&op));
        assert_eq!(l.last(), Some(KerRule::NoRight), "{op:?}");
    }
    l.ops(OWNER, &[Op::Ban(m(1))]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "the owner bans its own persona");
    l.ops(STAFF, &[Op::Ban(m(9))]);
    assert_eq!(l.last(), None);
    l.ops(OWNER, &[Op::Ban(m(3))]);
    assert_eq!(l.last(), None);
    assert_eq!(l.head().bans.iter().copied().collect::<Vec<_>>(), vec![m(3), m(9)]);
}

#[test]
fn entries_of_a_revoked_staff_key_stop_counting() {
    let mut l = Log::new();
    l.ops(OWNER, &[role(0, Permissions::MANAGE_KER)]);
    l.appoint(1);
    l.ops(STAFF, &[info("First")]); // seq 1
    l.ops(STAFF, &[info("Stolen")]); // seq 2, by a thief
    let before = l.log.size();
    assert_eq!(l.head().info.unwrap().name, "Stolen");
    // Revoked with the cut-off at 1: seq 2 stops counting where it sits.
    l.push(LogEntry::StaffRevoke { staff: STAFF, last_valid_seq: 1 }, 2);
    let head = l.head();
    assert_eq!(head.info.as_ref().unwrap().name, "First");
    assert!(head.rejected.iter().any(|(_, r)| *r == KerRule::Revoked));
    assert!(!head.staff.contains_key(&STAFF), "a revoked key loses its PutStaff");
    assert_eq!(head.signer(&STAFF).0, Permissions::empty());
    // The state before the revocation is what a room pinned then saw.
    assert_eq!(l.log.state_at(before).unwrap().info.unwrap().name, "Stolen");
    // Nothing it signs afterwards counts.
    l.ops(STAFF, &[info("After")]);
    assert_eq!(l.last(), Some(KerRule::Revoked));
    assert_eq!(l.head().info.unwrap().name, "First");
}

#[test]
fn roots_are_those_of_the_poste_and_only_at_entry_boundaries() {
    let mut l = Log::new();
    l.push(LogEntry::Clear, 3);
    for size in 1..=l.log.size() {
        let boundary = l.log.state_at(size).is_ok();
        assert_eq!(l.log.root_at(size).is_some(), boundary, "size {size}");
        if boundary {
            assert_eq!(l.log.root_at(size).unwrap(), l.poste.root_at(size).unwrap(), "size {size}");
        }
    }
    // Genesis 2 leaves, certificates 3 each: 1 and 3 fall inside entries.
    assert!(l.log.root_at(1).is_none() && l.log.root_at(3).is_none() && l.log.root_at(2).is_some());
    assert!(l.log.root_at(0).is_none());
}

fn deny(role: u8, bits: Permissions) -> Overwrite {
    Overwrite { role, allow: Permissions::empty(), deny: bits }
}

/// Deleting a room lifts its limits: it needs the rights to lift them,
/// also when the same entry puts the room back.
#[test]
fn deleting_a_room_needs_the_rights_its_limits_need() {
    let mut l = Log::new();
    let manager = perms(&[Permissions::MANAGE_ROLES, Permissions::MANAGE_KER, Permissions::SEND]);
    l.ops(OWNER, &[role(1, manager), role(2, Permissions::MANAGE_KER)]);
    l.ops(OWNER, &[room(1, vec![deny(NONE, Permissions::SEND)]), room(2, vec![]), room(3, vec![deny(NONE, Permissions::PIN)])]);
    l.appoint(1 << 2);
    for ops in [&[Op::DelRoom([1; 32])][..], &[Op::DelRoom([1; 32]), room(1, vec![])]] {
        l.ops(STAFF, ops);
        assert_eq!(l.last(), Some(KerRule::NoRight), "without MANAGE_ROLES: {ops:?}");
    }
    assert_eq!(l.head().rooms[&[1; 32]].overwrites, vec![deny(NONE, Permissions::SEND)]);
    l.ops(STAFF, &[Op::DelRoom([2; 32])]);
    assert_eq!(l.last(), None, "a room without limits");
    l.appoint(1 << 1);
    l.ops(STAFF, &[Op::DelRoom([3; 32])]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "a limit on a right it lacks");
    l.ops(STAFF, &[Op::DelRoom([1; 32])]);
    assert_eq!(l.last(), None);
    // Only the owner names the staff room, so only the owner deletes it.
    l.ops(OWNER, &[room(4, vec![]), Op::SetStaffRoom([4; 32])]);
    l.ops(STAFF, &[Op::DelRoom([4; 32])]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "the staff room");
    l.ops(OWNER, &[Op::DelRoom([4; 32])]);
    assert_eq!((l.last(), l.head().staff_room), (None, None));
}

#[test]
fn the_id_of_a_deleted_room_is_never_used_again() {
    let mut l = Log::new();
    l.ops(OWNER, &[room(1, vec![]), room(2, vec![])]);
    l.ops(OWNER, &[Op::DelRoom([1; 32])]);
    for ops in [&[room(1, vec![])][..], &[Op::SetStaffRoom([1; 32])], &[Op::DelRoom([2; 32]), room(2, vec![])]] {
        l.ops(OWNER, ops);
        assert_eq!(l.last(), Some(KerRule::Reused), "{ops:?}");
    }
    assert_eq!(l.head().rooms.keys().copied().collect::<Vec<_>>(), vec![[2; 32]]);
    // Deleting a room that never was reserves nothing.
    l.ops(OWNER, &[Op::DelRoom([3; 32])]);
    l.ops(OWNER, &[room(3, vec![])]);
    assert_eq!(l.last(), None);
}

/// A deleted role takes its limits out of every room; the next role of
/// that number starts without any.
#[test]
fn deleting_a_role_needs_the_rights_its_room_limits_need() {
    let mut l = Log::new();
    let manager = perms(&[Permissions::MANAGE_ROLES, Permissions::SEND]);
    let limited = || room(1, vec![deny(3, Permissions::PIN)]);
    l.ops(OWNER, &[role(1, manager), role(3, Permissions::empty()), role(4, Permissions::empty()), limited()]);
    l.ops(OWNER, &[room(2, vec![deny(4, Permissions::SEND)])]);
    l.appoint(1 << 1);
    l.ops(STAFF, &[Op::DelRole(3)]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "lifts a deny of PIN");
    l.ops(STAFF, &[Op::DelRole(4)]);
    assert_eq!(l.last(), None, "lifts a deny of a held bit");
    l.ops(OWNER, &[Op::DelRole(3)]);
    // An old copy of the room, written after the role went.
    l.ops(OWNER, &[limited(), Op::PutStaff { staff: STAFF, member: m(2), roles: (1 << 1) | (1 << 3) }]);
    l.ops(OWNER, &[role(3, Permissions::BAN)]);
    let head = l.head();
    assert_eq!(l.last(), None);
    assert!(head.rooms[&[1; 32]].overwrites.is_empty());
    assert_eq!(head.staff[&STAFF].roles, 1 << 1);
}

#[test]
fn a_new_category_does_not_take_the_rooms_of_a_deleted_one() {
    let mut l = Log::new();
    let category = |name: &str| Op::PutCategory(KerCategory { id: 1, name: name.into(), position: 0 });
    let Op::PutRoom(mut inside) = room(1, vec![]) else { unreachable!() };
    inside.category = 1;
    l.ops(OWNER, &[category("Old"), Op::PutRoom(inside)]);
    l.ops(OWNER, &[Op::DelCategory(1)]);
    l.ops(OWNER, &[category("New")]);
    assert_eq!(l.head().rooms[&[1; 32]].category, NONE);
}

#[test]
fn only_the_owner_lifts_the_ban_of_a_staff_member() {
    let mut l = Log::new();
    l.ops(OWNER, &[role(0, Permissions::BAN)]);
    l.appoint(1);
    l.ops(OWNER, &[Op::Ban(m(2))]);
    l.ops(STAFF, &[Op::Unban(m(2))]);
    assert_eq!(l.last(), Some(KerRule::NoRight), "a banned staff member lets itself back in");
    l.ops(OWNER, &[Op::Unban(m(2))]);
    assert!(l.head().bans.is_empty());
}

/// Nothing deletes a Kêr in its log, and nothing starts it over.
#[test]
fn a_second_genesis_does_not_start_a_ker_over() {
    let mut l = Log::new();
    l.ops(OWNER, &[room(1, vec![deny(NONE, Permissions::SEND)]), Op::Ban(m(9))]);
    let before = l.head();
    l.push(LogEntry::Genesis { name: "ker".into(), description: "ker".into() }, 2);
    assert_eq!(l.last(), Some(KerRule::NotKer));
    let after = l.head();
    assert_eq!((after.rooms, after.bans, after.staff), (before.rooms, before.bans, before.staff));
}

/// One replay vector per rule of the state log,
/// written apart from this code: every
/// client must judge the same log alike.
#[test]
fn state_rules_vectors_replay() {
    use serde_json::{json, Map, Value};
    let file: Value = serde_json::from_str(include_str!("../../tests/data/ker/state-rules-v1.json")).unwrap();
    let hex = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
    assert_eq!(hex(&file["root"]), ROOT);
    assert_eq!(hex(&file["ker_id"]), KerId::of_root(&ROOT).as_bytes());
    assert_eq!((hex(&file["owner_key"]), hex(&file["staff_key"])), (OWNER.0.to_vec(), STAFF.0.to_vec()));
    let member = |m: &MemberRef| hex::encode(m.0.as_bytes());
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    let mut wrong = Vec::new();
    for case in cases {
        let name = format!("{} {}", case["rule"], case["name"]);
        let mut l = Log::certified();
        for (n, entry) in case["entries"].as_array().unwrap().iter().enumerate() {
            let key = |name: &Value| match name.as_str().unwrap() {
                "owner" => OWNER,
                "staff" => STAFF,
                _ => OTHER,
            };
            if entry["by"] == "root" && entry["certify"].is_string() {
                l.cert(key(&entry["certify"]), entry["class"].as_str().unwrap());
            } else if entry["by"] == "root" {
                l.push(LogEntry::StaffRevoke { staff: key(&entry["revoke"]), last_valid_seq: entry["last_valid_seq"].as_u64().unwrap() }, 2);
            } else if entry["by"] == "unknown kind" {
                l.push(LogEntry::Rejected, 1);
            } else {
                let mut plain = hex(&entry["plain"]);
                plain.resize(PLAIN_BUCKETS.into_iter().find(|b| *b >= plain.len()).unwrap(), 0);
                let at = SealedAt { day: u32::try_from(entry["day"].as_u64().unwrap()).unwrap(), ..l.at(key(&entry["by"])) };
                let sealed = seal_plain(&KEY0, 0, &at, &plain).unwrap();
                l.sealed(at, sealed);
            }
            let verdict = match l.head().unknown_from {
                Some(at) if at == l.last => "UnknownOp".to_owned(),
                Some(_) => "not read".to_owned(),
                None => l.last().map_or("ok".to_owned(), |r| format!("{r:?}")),
            };
            if entry["verdict"] != verdict {
                wrong.push(format!("{name}, entry {n}: {verdict}, not {}", entry["verdict"]));
            }
        }
        let s = l.head();
        let rooms: Map<_, _> = s.rooms.iter().map(|(id, r)| {
            let overwrites: Vec<_> = r.overwrites.iter().map(|o| json!([o.role, o.allow.bits(), o.deny.bits()])).collect();
            (hex::encode(id), json!({ "category": r.category, "overwrites": overwrites }))
        }).collect();
        let state = json!({
            "roles": s.roles.iter().map(|(id, r)| (id.to_string(), json!(r.perms.bits()))).collect::<Map<_, _>>(),
            "categories": s.categories.keys().collect::<Vec<_>>(),
            "rooms": rooms,
            "staff": s.staff.iter().map(|(k, e)| (hex::encode(k.0), json!([member(&e.member), e.roles]))).collect::<Map<_, _>>(),
            "bans": s.bans.iter().map(member).collect::<Vec<_>>(),
            "reassigned": s.reassigned.iter().map(|(m, r)| (member(m), json!({ "at_ms": r.at_ms, "roles": r.roles, "kicked": r.kicked }))).collect::<Map<_, _>>(),
            "staff_room": s.staff_room.map(hex::encode),
        });
        if state != case["state"] {
            wrong.push(format!("{name}, state: {state}, not {}", case["state"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What a later version may write, in an entry that is canonical but for
/// it: another op, plaintext version, room kind, right, role flag, way to
/// join.
fn of_a_later_version() -> Vec<(&'static str, Vec<u8>)> {
    let changed = |ops: &[Op], at: usize, value: u8| {
        let mut plain = plain_of(ops);
        plain[at] = value;
        plain
    };
    // Header 34, op code 1, length 2: a body starts at 37.
    let role_flags = 37 + 1 + 1 + 2 + 3 + 4;
    let join = 37 + 1 + 4 + 2 + 2 + "Be kind.".len();
    vec![
        ("op", changed(&[info("Kêr")], 34, 17)),
        ("version", changed(&[info("Kêr")], 0, 2)),
        ("room kind", changed(&[room(1, vec![])], 37 + 32, 2)),
        ("right", changed(&[Op::SetEveryone(Permissions::VIEW)], 37, 2)),
        ("role flag", changed(&[role(5, Permissions::SEND)], role_flags, 8)),
        ("join", changed(&[info("Kêr")], join, 3)),
    ]
}

/// To skip what a later version wrote would judge every right after it
/// otherwise than the devices that know it: the reader stops there.
#[test]
fn an_entry_of_a_later_version_stops_the_reader() {
    for (what, plain) in of_a_later_version() {
        let mut l = Log::new();
        let before = l.log.size();
        l.plain(OWNER, &plain);
        assert_eq!(l.head().unknown_from, Some(before), "{what}");
        l.ops(OWNER, &[Op::Ban(m(9))]);
        let head = l.head();
        assert!(head.bans.is_empty(), "{what}: judged past it");
        assert_eq!((head.unknown_from, l.log.readable_size()), (Some(before), before), "{what}");
        assert_eq!(l.log.state_at(l.log.size()), Err(KerRule::UnknownOp), "{what}");
        assert_eq!(l.log.state_at(before).unwrap().unknown_from, None, "{what}");
    }
}

/// Only who may write in the log stops it, and the owner lifts it: a
/// revocation cuts the entry off.
#[test]
fn a_revocation_lifts_the_stop_of_a_stolen_key() {
    let (_, plain) = of_a_later_version().remove(0);
    let mut l = Log::new();
    l.plain(OTHER, &plain);
    assert_eq!((l.last(), l.head().unknown_from), (Some(KerRule::UnknownStaff), None));
    l.ops(OWNER, &[role(0, Permissions::MANAGE_KER)]);
    l.appoint(1);
    l.plain(STAFF, &plain); // seq 1
    let stopped = l.log.size();
    assert!(l.head().unknown_from.is_some());
    // The end of another key, or of this one from a later entry on, is no
    // reason to refuse what may be an update's.
    let mut spared = l.log.clone();
    spared.push(LogEntry::StaffRevoke { staff: OTHER, last_valid_seq: 0 }, &[&[1; 40]]).unwrap();
    spared.push(LogEntry::StaffRevoke { staff: STAFF, last_valid_seq: 1 }, &[&[2; 40]]).unwrap();
    assert_eq!(spared.state_at(stopped), Err(KerRule::UnknownOp));
    l.push(LogEntry::StaffRevoke { staff: STAFF, last_valid_seq: 0 }, 2);
    l.ops(OWNER, &[Op::Ban(m(9))]);
    let head = l.head();
    assert_eq!((head.unknown_from, head.bans.len(), l.log.readable_size()), (None, 1, l.log.size()));
    // A room pinned before the revocation can never be judged there: the
    // entry counts for no version any more.
    assert_eq!(l.log.state_at(stopped), Err(KerRule::Revoked));
    // The owner key itself was stolen: the root revokes it and certifies
    // another.
    l.plain(OWNER, &plain);
    assert!(l.head().unknown_from.is_some());
    let good = l.seqs[&OWNER] - 1;
    l.push(LogEntry::StaffRevoke { staff: OWNER, last_valid_seq: good }, 2);
    l.cert(OTHER, "owner");
    let head = l.head();
    assert_eq!((head.unknown_from, head.owner_key(), head.bans.len()), (None, Some(OTHER), 1));
}

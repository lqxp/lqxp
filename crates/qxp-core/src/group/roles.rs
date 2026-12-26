//! The room role table of a Kêr room, modelled on
//! the ban list ([`super::bans`]). The group context carries the table's
//! `table_digest` and `table_count` ([`KerPin`]); a commit carries the
//! membership certificates that change it in its authenticated data, so
//! every member derives the same table from its own and refuses the
//! commit that disagrees ([`PolicyRule::TableMismatch`]). Joiners get the
//! table in the group snapshot and check it against the digest.
//!
//! ```text
//! entry  = member[32] ‖ roles u32 ‖ issued_ms u64 ‖ issuer[32]                76 B, sorted by member
//! digest = SHA-256("qxp/ker-table/v1" ‖ entries), all zero when empty
//! aad    = version u8 = 1 ‖ ban_count u8 (0..=16) ‖ (op u8 ‖ member[32])*
//!        ‖ cert_count u8 (0..=16) ‖ MemberCert*
//! ```
//!
//! Empty authenticated data is no change. Bans are sorted by member, no
//! member twice; so are certificates. MLS signs the data with the commit
//! (`FramedContentTBS`) and the transcript hash covers it. No invented
//! cryptography: the digest is [`table_digest`], a certificate is the
//! [`MemberCert`].

use super::bans::{decode_changes, encode_changes, BanChange, MAX_BAN_CHANGES};
use super::policy::{Policy, PolicyRule, MAX_MEMBER_CAP};
use crate::ker::cert::{cert_valid, day_of_ms, MemberCert, MAX_DAYS_AHEAD, MEMBER_CERT_LEN};
use crate::ker::perms::{entry_valid, table_digest, KerRoleEntry, KerRoleTable};
use crate::ker::{KerRule, KerState};
use crate::model::MemberRef;

/// The room role table used by the group engine and `room_perms`.
pub type RoleTable = KerRoleTable;

/// Certificates one commit may carry.
pub const MAX_CERT_CHANGES: usize = MAX_BAN_CHANGES;
/// Entries one room table holds: one per member at most.
pub const MAX_TABLE_ENTRIES: usize = MAX_MEMBER_CAP as usize;
const TABLE_AAD_VERSION: u8 = 1;

/// Decodes the authenticated data of a Kêr room commit: the ban changes,
/// then the certificates. Empty is no change.
///
/// # Errors
/// `Malformed` for anything but the one canonical encoding.
pub fn decode_commit_data(bytes: &[u8]) -> Result<(Vec<BanChange>, Vec<MemberCert>), PolicyRule> {
    if bytes.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let (&version, rest) = bytes.split_first().ok_or(PolicyRule::Malformed)?;
    let (&ban_count, _) = rest.split_first().ok_or(PolicyRule::Malformed)?;
    if version != TABLE_AAD_VERSION || usize::from(ban_count) > MAX_BAN_CHANGES {
        return Err(PolicyRule::Malformed);
    }
    // The ban section is the encoding of `bans`; here only it may count 0.
    let bans_len = 2 + usize::from(ban_count) * 33;
    let (section, rest) = bytes.split_at_checked(bans_len).ok_or(PolicyRule::Malformed)?;
    let bans = if ban_count == 0 { Vec::new() } else { decode_changes(section)? };
    let (&cert_count, rest) = rest.split_first().ok_or(PolicyRule::Malformed)?;
    let cert_count = usize::from(cert_count);
    if cert_count > MAX_CERT_CHANGES || rest.len() != cert_count * MEMBER_CERT_LEN {
        return Err(PolicyRule::Malformed);
    }
    let mut certs: Vec<MemberCert> = Vec::with_capacity(cert_count);
    for bytes in rest.as_chunks::<MEMBER_CERT_LEN>().0 {
        let cert = MemberCert::decode(bytes).map_err(|_| PolicyRule::Malformed)?;
        if certs.last().is_some_and(|last| last.member >= cert.member) {
            return Err(PolicyRule::Malformed);
        }
        certs.push(cert);
    }
    Ok((bans, certs))
}

/// Encodes the authenticated data of a Kêr room commit: the ban changes
/// sorted by member, then the certificates sorted by member. Empty for no
/// change.
#[must_use]
pub fn encode_commit_data(bans: &[BanChange], certs: &[MemberCert]) -> Vec<u8> {
    if bans.is_empty() && certs.is_empty() {
        return Vec::new();
    }
    let mut out = if bans.is_empty() { vec![TABLE_AAD_VERSION, 0] } else { encode_changes(bans) };
    // More than 255 cannot decode: the length byte refuses it.
    out.push(u8::try_from(certs.len()).unwrap_or(u8::MAX));
    let mut sorted: Vec<&MemberCert> = certs.iter().collect();
    sorted.sort_unstable_by_key(|c| c.member);
    for c in sorted {
        out.extend_from_slice(&c.encode());
    }
    out
}

/// Refuses the commit data `aad` for a certificate issued after `day`, the
/// day of the slot in the label of the commit's pointer. Every member reads
/// the same label, whenever it reads it, and the Poste takes a label only
/// during its slot: they all judge alike, which no clock of theirs allows.
///
/// # Errors
/// `Cert(FutureDated)`, or `Malformed`.
pub fn check_cert_days(aad: &[u8], day: u32) -> Result<(), PolicyRule> {
    let (_, certs) = decode_commit_data(aad)?;
    if certs.iter().any(|c| day_of_ms(c.issued_ms) > day.saturating_add(MAX_DAYS_AHEAD)) {
        return Err(PolicyRule::Cert(KerRule::FutureDated));
    }
    Ok(())
}

impl KerRoleTable {
    /// A table from entries in any order: one per member. An entry without
    /// a role keeps the date it was taken away.
    ///
    /// # Errors
    /// `Malformed` for a member twice, or more than [`MAX_TABLE_ENTRIES`].
    pub fn from_entries(entries: &[KerRoleEntry]) -> Result<Self, PolicyRule> {
        let mut table = Self::new();
        for e in entries {
            if table.get(e.member).is_some() {
                return Err(PolicyRule::Malformed);
            }
            table.set(*e);
        }
        if table.len() > MAX_TABLE_ENTRIES {
            return Err(PolicyRule::Malformed);
        }
        Ok(table)
    }

    /// Whether this table is the one a policy names.
    #[must_use]
    pub fn matches(&self, digest: &[u8; 32], count: u16) -> bool {
        self.len() == usize::from(count) && table_digest(self) == *digest
    }

    /// `policy` with this table's digest and length.
    #[must_use]
    pub fn stamp(&self, policy: &Policy) -> Policy {
        let mut next = policy.clone();
        if let Some(pin) = &mut next.ker {
            pin.table_digest = table_digest(self);
            pin.table_count = u16::try_from(self.len()).unwrap_or(u16::MAX);
        }
        next
    }

    /// Applies the certificates of a commit, judged on `state`, the state
    /// at the commit's pin. Each must pass [`cert_valid`] and be for a
    /// member the commit adds or that stays in the room (`stays`). A
    /// certificate sets its member's entry when its issue time is above
    /// the one it replaces (the same certificate twice has
    /// no effect). With `roles == 0` the entry stays, without a role: its
    /// date keeps an older certificate, still valid, from giving the roles
    /// back.
    ///
    /// # Errors
    /// `Cert` with the rule the certificate breaks, `InviteNotAllowed` for
    /// a member that is neither added nor staying.
    pub fn apply_certs(&mut self, state: &KerState, certs: &[MemberCert], stays: impl Fn(MemberRef) -> bool) -> Result<(), PolicyRule> {
        let mut next = self.clone();
        for cert in certs {
            cert_valid(state, cert, cert.member).map_err(PolicyRule::Cert)?;
            if !stays(cert.member) {
                return Err(PolicyRule::InviteNotAllowed);
            }
            if next.get(cert.member).is_none_or(|old| cert.issued_ms > old.issued_ms) {
                next.set(KerRoleEntry { member: cert.member, roles: cert.roles, issued_ms: cert.issued_ms, issuer: cert.issuer });
            }
        }
        *self = next;
        Ok(())
    }

    /// Keeps the entries still valid under `state` (a
    /// banned member, a `Reassign` above `issued_ms`, a revoked issuer, a
    /// deleted role) and whose member stays in the room. No role without
    /// MLS keys.
    pub fn retain_valid(&mut self, state: &KerState, stays: impl Fn(MemberRef) -> bool) {
        self.retain(|e| entry_valid(state, e) && stays(e.member));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::channel::ModeratorId;
    use crate::group::policy::KerPin;
    use crate::ker::ops::{KerRole, ROLE_SELF_ASSIGNABLE};
    use crate::ker::perms::table_digest;
    use crate::ker::testkit::{Builder, DAY_MS};
    use crate::ker::Op;
    use crate::model::{ContactKeyId, Permissions};

    const MOD: u32 = 1 << 1;

    fn m(b: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([b; 32]))
    }

    fn member_of(i: u32) -> MemberRef {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&i.to_be_bytes());
        MemberRef(ContactKeyId::from_bytes(bytes))
    }

    /// Owner persona m(1); role 1 "Mod" (`MUTE`, self-assignable).
    fn ker() -> Builder {
        let mut b = Builder::new();
        b.ops(vec![Op::PutStaff { staff: b.owner(), member: m(1), roles: 0 }]);
        b.ops(vec![Op::PutRole(KerRole { id: 1, name: "Mod".into(), colour: 0, perms: Permissions::MUTE, flags: ROLE_SELF_ASSIGNABLE })]);
        b
    }

    fn cert(b: &Builder, member: u8, roles: u32, issued_ms: u64) -> MemberCert {
        MemberCert::issue(b.ker(), m(member), roles, issued_ms, b.owner_key()).unwrap()
    }

    #[test]
    fn a_table_is_sorted_capped_and_matches_its_digest() {
        let owner = ModeratorId([0xA0; 32]);
        let entries = [KerRoleEntry { member: m(9), roles: 2, issued_ms: 100, issuer: owner }, KerRoleEntry { member: m(2), roles: 4, issued_ms: 3, issuer: owner }];
        let t = KerRoleTable::from_entries(&entries).unwrap();
        assert_eq!(t.entries().map(|e| e.member).collect::<Vec<_>>(), vec![m(2), m(9)]);
        assert!(t.matches(&table_digest(&t), 2));
        assert!(!t.matches(&[0; 32], 2));
        assert!(!t.matches(&table_digest(&t), 1));
        assert!(!t.matches(&table_digest(&t), 0));
        // Empty: all zero, count 0.
        let empty = KerRoleTable::new();
        assert!(empty.matches(&[0; 32], 0) && !empty.matches(&[0; 32], 1));
        // The same member twice.
        assert_eq!(KerRoleTable::from_entries(&[entries[0], entries[0]]), Err(PolicyRule::Malformed));
        assert!(KerRoleTable::from_entries(&[KerRoleEntry { roles: 0, ..entries[0] }]).is_ok(), "a member without a role any more");
        // The cap is the member cap.
        let at_cap: Vec<KerRoleEntry> = (0..MAX_TABLE_ENTRIES as u32).map(|i| KerRoleEntry { member: member_of(i), roles: 1, issued_ms: 0, issuer: owner }).collect();
        assert_eq!(KerRoleTable::from_entries(&at_cap).unwrap().len(), MAX_TABLE_ENTRIES);
        let past: Vec<KerRoleEntry> = at_cap.iter().copied().chain([KerRoleEntry { member: member_of(MAX_TABLE_ENTRIES as u32), roles: 1, issued_ms: 0, issuer: owner }]).collect();
        assert_eq!(KerRoleTable::from_entries(&past), Err(PolicyRule::Malformed));
        // The stamp names the table in the policy of a Kêr room.
        let log = crate::ker::test_log(9, m(1), 0);
        let policy = Policy::ker_room(KerPin::of(&log, 6).unwrap());
        let stamped = t.stamp(&policy);
        assert_ne!(stamped, policy);
        let pin = stamped.ker.as_ref().unwrap();
        assert!(t.matches(&pin.table_digest, pin.table_count));
        assert_eq!(Policy::decode(&stamped.encode()), Ok(stamped));
        // A policy of another kind has no pin to stamp.
        let classic = Policy::new(crate::model::GroupKind::Classic, m(1));
        assert_eq!(t.stamp(&classic), classic);
    }

    #[test]
    fn certificates_set_the_entries_and_forged_ones_are_refused() {
        let b = ker();
        let state = b.log().head();
        let everyone = |_: MemberRef| true;
        let issued = |offset| DAY_MS + offset;
        let mut t = KerRoleTable::new();
        // A valid grant; an older certificate changes nothing; a newer one
        // with no role removes the entry.
        t.apply_certs(&state, &[cert(&b, 9, MOD, issued(200))], everyone).unwrap();
        assert_eq!(t.get(m(9)).unwrap().roles, MOD);
        t.apply_certs(&state, &[cert(&b, 9, 0, issued(50))], everyone).unwrap();
        assert_eq!(t.get(m(9)).unwrap().roles, MOD);
        t.apply_certs(&state, &[cert(&b, 9, 0, issued(200))], everyone).unwrap();
        assert_eq!(t.get(m(9)).unwrap().roles, MOD, "the same issue time does not replace");
        t.apply_certs(&state, &[cert(&b, 9, 0, issued(201))], everyone).unwrap();
        assert_eq!(t.get(m(9)).map(|e| e.roles), Some(0));
        // The date of the demotion stays, on the pin moves too and for who
        // joins: the older certificate, valid for weeks yet, gives nothing
        // back.
        t.retain_valid(&state, everyone);
        let mut t = KerRoleTable::from_entries(&t.entries().copied().collect::<Vec<_>>()).unwrap();
        t.apply_certs(&state, &[cert(&b, 9, MOD, issued(200))], everyone).unwrap();
        assert_eq!(t.get(m(9)).map(|e| e.roles), Some(0), "an old certificate undid the demotion");
        t.apply_certs(&state, &[cert(&b, 9, MOD, issued(202))], everyone).unwrap();
        assert_eq!(t.get(m(9)).map(|e| e.roles), Some(MOD), "a new one gives the role again");
        // A certificate for someone neither added nor staying.
        assert_eq!(t.apply_certs(&state, &[cert(&b, 9, MOD, issued(300))], |_| false), Err(PolicyRule::InviteNotAllowed));
        // Forged: the signature, the issuer, the role, the Kêr.
        let mut forged = cert(&b, 9, MOD, issued(300));
        forged.signature[0] ^= 1;
        assert_eq!(t.apply_certs(&state, &[forged], everyone), Err(PolicyRule::Cert(KerRule::CertSignature)));
        let outsider = crate::sig::MlDsa44Key::generate().unwrap();
        let mut named = MemberCert { issuer: ModeratorId(outsider.key_id()), ..cert(&b, 9, MOD, issued(300)) };
        named.signature = outsider.sign(&named.message(), crate::ker::cert::MEMBER_CERT_CONTEXT).unwrap();
        assert_eq!(t.apply_certs(&state, &[named], everyone), Err(PolicyRule::Cert(KerRule::CertIssuer)));
        assert_eq!(t.apply_certs(&state, &[cert(&b, 9, 1 << 7, issued(300))], everyone), Err(PolicyRule::Cert(KerRule::CertRole)));
        let mut other_ker = MemberCert { ker: crate::model::KerId::from_bytes([7; 32]), ..cert(&b, 9, MOD, issued(300)) };
        other_ker.signature = b.owner_key().sign(&other_ker.message(), crate::ker::cert::MEMBER_CERT_CONTEXT).unwrap();
        assert_eq!(t.apply_certs(&state, &[other_ker], everyone), Err(PolicyRule::Cert(KerRule::CertForeign)));
        // Shown for another member than its own.
        assert_eq!(cert_valid(&state, &cert(&b, 9, MOD, issued(300)), m(8)), Err(KerRule::CertForeign));
        // The first bad certificate stops the whole commit, and nothing
        // of it was applied.
        let mut fresh = KerRoleTable::new();
        let bad = fresh.apply_certs(&state, &[cert(&b, 9, MOD, issued(300)), forged], everyone);
        assert_eq!(bad, Err(PolicyRule::Cert(KerRule::CertSignature)));
        assert!(fresh.is_empty());
    }

    /// One day after the slot of the commit is two clocks at midnight; more
    /// is a certificate made to outlive its cancellation.
    #[test]
    fn a_certificate_of_the_future_is_refused() {
        let b = ker();
        let day = crate::ker::testkit::DAY;
        let on = |days: u64| encode_commit_data(&[], &[cert(&b, 9, MOD, DAY_MS + days * 86_400_000)]);
        assert_eq!(check_cert_days(&on(1), day), Ok(()));
        for days in [2, 60] {
            assert_eq!(check_cert_days(&on(days), day), Err(PolicyRule::Cert(KerRule::FutureDated)), "{days} days ahead");
        }
        assert_eq!(check_cert_days(&on(60), day + 60), Ok(()), "a quiet Kêr: the log is old, the certificate is not");
        assert_eq!(check_cert_days(&[], day), Ok(()));
        // The same for the entry that cancels them.
        for (days, held) in [(1, true), (2, false)] {
            let mut b = ker();
            b.ops(vec![Op::Reassign { member: m(9), at_ms: DAY_MS + days * 86_400_000, roles: 0, kicked: true }]);
            assert_eq!(b.log().head().reassigned.contains_key(&m(9)), held, "{days} days ahead");
        }
    }

    #[test]
    fn entries_no_longer_valid_are_dropped() {
        let b = ker();
        let everyone = |_: MemberRef| true;
        let mut t = KerRoleTable::new();
        t.apply_certs(&b.log().head(), &[cert(&b, 9, MOD, DAY_MS), cert(&b, 8, MOD, DAY_MS)], everyone).unwrap();
        assert_eq!(t.len(), 2);
        // A member that leaves the room loses its entry: no role without
        // MLS keys.
        let mut left = t.clone();
        left.retain_valid(&b.log().head(), |member| member == m(9));
        assert_eq!(left.entries().map(|e| e.member).collect::<Vec<_>>(), vec![m(9)]);
        // At the same state nothing else is dropped.
        let mut same = t.clone();
        same.retain_valid(&b.log().head(), everyone);
        assert_eq!(same, t);
        // A Reassign above the entry, a ban, a deleted role: dropped when
        // the pin passes them.
        for op in [
            Op::Reassign { member: m(9), at_ms: DAY_MS + 1, roles: 0, kicked: false },
            Op::Ban(m(9)),
            Op::DelRole(1),
        ] {
            let mut moved = ker();
            moved.ops(vec![op.clone()]);
            let mut table = t.clone();
            table.retain_valid(&moved.log().head(), everyone);
            assert!(table.get(m(9)).is_none(), "{op:?}");
        }
        // A revoked issuer.
        let mut revoked = ker();
        let staff_key = crate::sig::MlDsa44Key::generate().unwrap();
        let staff = revoked.cert_staff(&staff_key);
        revoked.ops(vec![Op::PutRole(KerRole { id: 3, name: "A".into(), colour: 0, perms: Permissions::APPROVE, flags: 0 })]);
        revoked.staff_member(staff, m(2), 1 << 3);
        let issued = MemberCert::issue(revoked.ker(), m(8), MOD, DAY_MS, &staff_key).unwrap();
        let mut table = KerRoleTable::new();
        table.apply_certs(&revoked.log().head(), &[issued], everyone).unwrap();
        assert_eq!(table.len(), 1);
        revoked.revoke(staff, 0);
        table.retain_valid(&revoked.log().head(), everyone);
        assert!(table.is_empty());
    }

    #[test]
    fn commit_data_round_trip_and_hostile() {
        let b = ker();
        let first = cert(&b, 3, MOD, DAY_MS);
        let second = cert(&b, 9, MOD, DAY_MS);
        // Nothing: empty.
        assert!(encode_commit_data(&[], &[]).is_empty());
        assert_eq!(decode_commit_data(&[]).unwrap(), (vec![], vec![]));
        // Bans only: the encoding of bans, then no certificate.
        let bans = [BanChange::Ban(m(5))];
        let mut bytes = encode_changes(&bans);
        bytes.push(0);
        assert_eq!(encode_commit_data(&bans, &[]), bytes);
        assert_eq!(decode_commit_data(&bytes).unwrap(), (bans.to_vec(), vec![]));
        // Certificates only: `1 ‖ 0`, the count, the certificates sorted by
        // member whatever their order.
        let mut only = vec![1, 0, 2];
        only.extend_from_slice(&first.encode());
        only.extend_from_slice(&second.encode());
        assert_eq!(encode_commit_data(&[], &[second, first]), only);
        assert_eq!(decode_commit_data(&only).unwrap(), (vec![], vec![first, second]));
        // Both.
        let both = encode_commit_data(&bans, &[first]);
        assert_eq!(decode_commit_data(&both).unwrap(), (bans.to_vec(), vec![first]));
        // Hostile: a wrong version, a count past the cap, a missing or
        // trailing field, the encoding of bans without the certificate
        // count, an empty ban encoding alone.
        let hostile: Vec<Vec<u8>> = vec![vec![1], vec![1, 0], vec![2, 0, 0], vec![1, 17, 0], vec![1, 0, 17], vec![1, 1, 1], vec![1, 0, 0, 0], encode_changes(&bans)];
        for bad in &hostile {
            assert_eq!(decode_commit_data(bad), Err(PolicyRule::Malformed), "{bad:?}");
        }
        for cut in 1..both.len() {
            assert_eq!(decode_commit_data(&both[..cut]), Err(PolicyRule::Malformed), "cut at {cut}");
        }
        let mut trailing = both.clone();
        trailing.push(0);
        assert_eq!(decode_commit_data(&trailing), Err(PolicyRule::Malformed));
        // Unsorted certificates, a member twice.
        let mut twice = vec![1, 0, 2];
        twice.extend_from_slice(&first.encode());
        twice.extend_from_slice(&first.encode());
        assert_eq!(decode_commit_data(&twice), Err(PolicyRule::Malformed));
        let mut unsorted = vec![1, 0, 2];
        unsorted.extend_from_slice(&second.encode());
        unsorted.extend_from_slice(&first.encode());
        assert_eq!(decode_commit_data(&unsorted), Err(PolicyRule::Malformed));
        // 17 certificates: the count is refused.
        let many: Vec<MemberCert> = (0..=16).map(|i| cert(&b, i, MOD, DAY_MS)).collect();
        let encoded = encode_commit_data(&[], &many);
        assert_eq!(encoded[2], 17);
        assert_eq!(decode_commit_data(&encoded), Err(PolicyRule::Malformed));
        // A tampered certificate still decodes (every field is
        // fixed-length): the table refuses it, as the test above shows.
        let mut tampered = both.clone();
        let at = tampered.len() - 1;
        tampered[at] ^= 1;
        let (decoded_bans, decoded_certs) = decode_commit_data(&tampered).unwrap();
        assert_eq!(decoded_bans, bans);
        assert_eq!(decoded_certs.len(), 1);
        assert_eq!(decoded_certs[0].member, first.member);
        assert_ne!(decoded_certs, vec![first]);
        assert!(!decoded_certs[0].verify_signature(&b.owner_key().public()));
    }
}

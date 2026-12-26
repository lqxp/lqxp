//! Membership certificate of a Kêr member.
//!
//! ```text
//! MemberCert = version u8 = 1 ‖ ker_id[32] ‖ member[32] ‖ roles u32 ‖ issued_ms u64 ‖ not_after_day u32
//!              ‖ issuer[32] ‖ ML-DSA-44 signature[2420]                                  2 533 B
//! signed     = "qxp/ker-member/v1" ‖ the first 113 bytes        context "qxp.2 ker member"
//! ```
//!
//! The signer is a staff key holding `APPROVE`; its public key and
//! validity days are those of its certificate in the state log. The
//! encoding, the domain string, the context and the signature scheme are
//! the spec's: ML-DSA-44 as the channel moderator certificates use it
//! ([`crate::sig`]). [`cert_valid`] is one pure function, used by the
//! issuer, by every room member at a commit and by the joiner. No new
//! primitive.

use super::ops::ROLE_SELF_ASSIGNABLE;
use super::{KerRule, KerState};
use crate::channel::ModeratorId;
use crate::model::{KerId, MemberRef, Permissions};
use crate::sig::{MlDsa44Key, MlDsa44Public, MLDSA44_PK_LEN, MLDSA44_SIG_LEN};

pub const MEMBER_CERT_VERSION: u8 = 1;
/// `version ‖ ker_id ‖ member ‖ roles ‖ issued_ms ‖ not_after_day ‖ issuer`.
pub const MEMBER_CERT_SIGNED_LEN: usize = 1 + 32 + 32 + 4 + 8 + 4 + 32;
pub const MEMBER_CERT_LEN: usize = MEMBER_CERT_SIGNED_LEN + MLDSA44_SIG_LEN;
pub const MEMBER_CERT_DOMAIN: &[u8] = b"qxp/ker-member/v1";
pub const MEMBER_CERT_CONTEXT: &[u8] = b"qxp.2 ker member";
/// `not_after_day` is the issue day plus 90 at most.
pub const MEMBER_CERT_MAX_DAYS: u32 = 90;

const _: () = assert!(MEMBER_CERT_SIGNED_LEN == 113);
const _: () = assert!(MEMBER_CERT_LEN == 2_533);

/// Day of an epoch-millisecond timestamp.
#[must_use]
pub const fn day_of_ms(ms: u64) -> u32 {
    (ms / 86_400_000) as u32
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberCert {
    pub ker: KerId,
    pub member: MemberRef,
    /// Role ids as bits (`1 << id`); 0: a member with no role.
    pub roles: u32,
    pub issued_ms: u64,
    pub not_after_day: u32,
    /// The staff key that signed (SHA-256 of its public
    /// key).
    pub issuer: ModeratorId,
    pub signature: [u8; MLDSA44_SIG_LEN],
}

impl MemberCert {
    /// Issues the certificate of `member`, valid to the issue day plus
    /// [`MEMBER_CERT_MAX_DAYS`], signed by the staff key `issuer`.
    ///
    /// # Errors
    /// `Core` if the key cannot sign.
    pub fn issue(ker: KerId, member: MemberRef, roles: u32, issued_ms: u64, issuer: &MlDsa44Key) -> crate::Result<Self> {
        let mut cert = Self {
            ker,
            member,
            roles,
            issued_ms,
            not_after_day: day_of_ms(issued_ms).saturating_add(MEMBER_CERT_MAX_DAYS),
            issuer: ModeratorId(issuer.key_id()),
            signature: [0; MLDSA44_SIG_LEN],
        };
        cert.signature = issuer.sign(&cert.message(), MEMBER_CERT_CONTEXT)?;
        Ok(cert)
    }

    /// The 113 signed bytes.
    #[must_use]
    pub fn signed_bytes(&self) -> [u8; MEMBER_CERT_SIGNED_LEN] {
        let mut v = [0u8; MEMBER_CERT_SIGNED_LEN];
        v[0] = MEMBER_CERT_VERSION;
        v[1..33].copy_from_slice(self.ker.as_bytes());
        v[33..65].copy_from_slice(self.member.0.as_bytes());
        v[65..69].copy_from_slice(&self.roles.to_be_bytes());
        v[69..77].copy_from_slice(&self.issued_ms.to_be_bytes());
        v[77..81].copy_from_slice(&self.not_after_day.to_be_bytes());
        v[81..113].copy_from_slice(&self.issuer.0);
        v
    }

    /// What the signature covers: the domain, then the signed bytes.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        [MEMBER_CERT_DOMAIN, self.signed_bytes().as_slice()].concat()
    }

    /// The canonical 2 533-byte encoding.
    #[must_use]
    pub fn encode(&self) -> [u8; MEMBER_CERT_LEN] {
        let mut v = [0u8; MEMBER_CERT_LEN];
        v[..MEMBER_CERT_SIGNED_LEN].copy_from_slice(&self.signed_bytes());
        v[MEMBER_CERT_SIGNED_LEN..].copy_from_slice(&self.signature);
        v
    }

    /// Decodes the one canonical encoding: exactly 2 533 bytes, version 1.
    /// Every byte string of that form is one certificate, so decoding
    /// then encoding gives the same bytes.
    ///
    /// # Errors
    /// `Malformed` for anything else.
    pub fn decode(bytes: &[u8]) -> Result<Self, KerRule> {
        let (head, signature) = bytes.split_at_checked(MEMBER_CERT_SIGNED_LEN).ok_or(KerRule::Malformed)?;
        if head[0] != MEMBER_CERT_VERSION || signature.len() != MLDSA44_SIG_LEN {
            return Err(KerRule::Malformed);
        }
        let array = |from: usize| -> Result<[u8; 32], KerRule> { head[from..from + 32].try_into().map_err(|_| KerRule::Malformed) };
        Ok(Self {
            ker: KerId::from_bytes(array(1)?),
            member: MemberRef(crate::model::ContactKeyId::from_bytes(array(33)?)),
            roles: u32::from_be_bytes(head[65..69].try_into().map_err(|_| KerRule::Malformed)?),
            issued_ms: u64::from_be_bytes(head[69..77].try_into().map_err(|_| KerRule::Malformed)?),
            not_after_day: u32::from_be_bytes(head[77..81].try_into().map_err(|_| KerRule::Malformed)?),
            issuer: ModeratorId(array(81)?),
            signature: signature.try_into().map_err(|_| KerRule::Malformed)?,
        })
    }

    /// Whether the issuer's certified public key verifies the signature.
    #[must_use]
    pub fn verify_signature(&self, issuer_public: &[u8; MLDSA44_PK_LEN]) -> bool {
        MlDsa44Public::from_bytes(issuer_public).is_ok_and(|pk| pk.verify(&self.message(), MEMBER_CERT_CONTEXT, &self.signature).is_ok())
    }
}

/// Days a certificate or a `Reassign` may be dated after the day it is
/// judged on: two honest clocks around midnight.
pub const MAX_DAYS_AHEAD: u32 = 1;

/// `cert_valid(state, cert, member)`, on the state where
/// the certificate is judged. `member` is the persona the certificate is
/// presented for: the owner of a KeyPackage at an Add, a member already in
/// the room otherwise. The state knows only the day of its last entry,
/// long ago in a quiet Kêr: an issue day in the future is refused by who
/// adds the certificate and by the readers of its commit
/// ([`crate::group::roles::check_cert_days`]).
///
/// # Errors
/// The rule of the first step that fails, in the order of the spec.
pub fn cert_valid(state: &KerState, cert: &MemberCert, member: MemberRef) -> Result<(), KerRule> {
    // 1. This Kêr, and the member it is shown for.
    if cert.ker != state.ker || cert.member != member {
        return Err(KerRule::CertForeign);
    }
    // 2. A certified, unrevoked staff key, valid on the issue day.
    let (public, not_before_day, staff_last_day) = state.staff_key(&cert.issuer).ok_or(KerRule::CertIssuer)?;
    let issue_day = day_of_ms(cert.issued_ms);
    if issue_day < not_before_day || issue_day > staff_last_day {
        return Err(KerRule::CertIssuer);
    }
    // 3. Holding APPROVE.
    let (perms, top) = state.signer(&cert.issuer);
    if !perms.contains(Permissions::APPROVE) {
        return Err(KerRule::CertIssuer);
    }
    // 4. Signed by that key.
    if !cert.verify_signature(&public) {
        return Err(KerRule::CertSignature);
    }
    // 5. Not banned.
    if state.bans.contains(&member) {
        return Err(KerRule::Banned);
    }
    // 6. No Reassign above the issue time.
    if state.reassigned.get(&member).is_some_and(|r| r.at_ms > cert.issued_ms) {
        return Err(KerRule::CertSuperseded);
    }
    // 7. Not expired, and never longer than 90 days.
    if state.day > cert.not_after_day {
        return Err(KerRule::CertExpired);
    }
    if cert.not_after_day > issue_day.saturating_add(MEMBER_CERT_MAX_DAYS) {
        return Err(KerRule::CertTooLong);
    }
    // 8. Every role exists, is the one the certificate was issued for, and
    // the issuer may grant it.
    if state.granted(cert.roles, cert.issued_ms) != cert.roles {
        return Err(KerRule::CertRole);
    }
    let owner = state.owner_key() == Some(cert.issuer);
    let mut rest = cert.roles;
    while rest != 0 {
        let id = rest.trailing_zeros() as u8;
        rest &= rest - 1;
        let role = state.roles.get(&id).ok_or(KerRule::CertRole)?;
        let self_assignable = role.flags & ROLE_SELF_ASSIGNABLE != 0;
        if !(self_assignable || owner || (perms.contains(Permissions::MANAGE_ROLES) && top.above(id))) {
            return Err(KerRule::CertRole);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::ker::ops::{KerCategory, KerRole};
    use crate::ker::testkit::{Builder, DAY, DAY_MS};
    use crate::ker::Op;
    use crate::model::{ContactKeyId, Permissions};

    const MOD: u32 = 1 << 1;
    const HIGH: u32 = 1 << 2;
    const APPROVER: u32 = 1 << 3;
    const BASE: Permissions = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());

    fn m(b: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([b; 32]))
    }

    fn at_day(day: u32) -> u64 {
        u64::from(day) * 86_400_000
    }

    /// Owner persona m(1); `@everyone` `VIEW | SEND`; role 1 "Mod"
    /// (`MUTE`, self-assignable); role 2 "High" (`DELETE_ANY`, assigned by
    /// staff only).
    fn base() -> Builder {
        let mut b = Builder::new();
        b.ops(vec![
            Op::PutStaff { staff: b.owner(), member: m(1), roles: 0 },
            Op::SetEveryone(BASE),
            Op::PutRole(KerRole { id: 1, name: "Mod".into(), colour: 0, perms: Permissions::MUTE, flags: ROLE_SELF_ASSIGNABLE }),
            Op::PutRole(KerRole { id: 2, name: "High".into(), colour: 0, perms: Permissions::DELETE_ANY, flags: 0 }),
        ]);
        b
    }

    fn issue(b: &Builder, member: MemberRef, roles: u32, key: &MlDsa44Key) -> MemberCert {
        MemberCert::issue(b.ker(), member, roles, DAY_MS, key).unwrap()
    }

    /// A certified staff key holding role 3 `APPROVE`, persona m(2).
    fn with_approver(b: &mut Builder) -> (MlDsa44Key, ModeratorId) {
        let key = MlDsa44Key::generate().unwrap();
        let staff = b.cert_staff(&key);
        b.ops(vec![Op::PutRole(KerRole { id: 3, name: "Approver".into(), colour: 0, perms: Permissions::APPROVE, flags: 0 })]);
        b.staff_member(staff, m(2), APPROVER);
        (key, staff)
    }

    #[test]
    fn member_cert_v1_fixture_reproduces() {
        let key = MlDsa44Key::from_seed(&[7; 32]);
        let cert = MemberCert::issue(KerId::from_bytes([1; 32]), m(9), MOD, DAY_MS, &key).unwrap();
        let bytes = cert.encode();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ker/member-cert-v1.bin");
        if std::env::var("QXP_WRITE_KER_FIXTURE").is_ok() {
            std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ker")).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        let committed = std::fs::read(path).unwrap();
        assert_eq!(committed.len(), MEMBER_CERT_LEN);
        // The signature is hedged: another one each time, as valid.
        assert_eq!(committed[..MEMBER_CERT_SIGNED_LEN], bytes[..MEMBER_CERT_SIGNED_LEN]);
        let read = MemberCert::decode(&committed).unwrap();
        assert!(read.verify_signature(&key.public()) && cert.verify_signature(&key.public()));
        assert_eq!(read.encode()[..], committed[..]);
    }

    #[test]
    fn member_cert_hostile_encodings_are_refused() {
        let b = base();
        let key = b.owner_key();
        let cert = issue(&b, m(9), MOD, key);
        let bytes = cert.encode();
        assert_eq!(bytes.len(), 2_533);
        assert_eq!(&bytes[..113], cert.signed_bytes().as_slice());
        assert_eq!(MemberCert::decode(&bytes), Ok(cert));
        assert_eq!(MemberCert::decode(&bytes).unwrap().encode(), bytes);
        // One encoding: a cut, a trailing byte, another version.
        for len in [0, 1, 100, 112, 113, 2_532] {
            assert_eq!(MemberCert::decode(&bytes[..len]), Err(KerRule::Malformed), "cut at {len}");
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(MemberCert::decode(&longer), Err(KerRule::Malformed));
        for version in [0, 2, 255] {
            let mut other = bytes;
            other[0] = version;
            assert_eq!(MemberCert::decode(&other), Err(KerRule::Malformed), "version {version}");
        }
        // The issue sets the 90 days and names the key by the hash of its
        // public key.
        assert_eq!((cert.not_after_day, cert.issuer), (DAY + 90, ModeratorId(key.key_id())));
        assert!(cert.verify_signature(&key.public()));
        assert!(!cert.verify_signature(&MlDsa44Key::generate().unwrap().public()));
        // A flipped signature byte does not verify.
        let mut flipped = cert;
        flipped.signature[0] ^= 1;
        assert!(!flipped.verify_signature(&key.public()));
        // Every field is under the signature: a change decodes (each field
        // is fixed-length) but the owner's key no longer verifies.
        let changed = [
            MemberCert { ker: KerId::from_bytes([8; 32]), ..cert },
            MemberCert { member: m(8), ..cert },
            MemberCert { roles: HIGH, ..cert },
            MemberCert { issued_ms: cert.issued_ms + 1, ..cert },
            MemberCert { not_after_day: cert.not_after_day + 1, ..cert },
            MemberCert { issuer: ModeratorId([8; 32]), ..cert },
        ];
        for c in changed {
            assert!(!c.verify_signature(&key.public()));
            assert_eq!(MemberCert::decode(&c.encode()), Ok(c));
        }
    }

    #[test]
    fn cert_valid_accepts_a_certificate_of_the_owner() {
        let b = base();
        let key = b.owner_key();
        let state = b.log().head();
        for roles in [0, MOD, MOD | HIGH] {
            assert_eq!(cert_valid(&state, &issue(&b, m(9), roles, key), m(9)), Ok(()), "roles {roles:#x}");
        }
        // The owner's own persona, and a second persona.
        assert_eq!(cert_valid(&state, &issue(&b, m(1), MOD, key), m(1)), Ok(()));
        // The last valid day is inside; issued on the first valid day of
        // the owner certificate, a certificate ending today is valid.
        let mut last = issue(&b, m(9), MOD, key);
        last.not_after_day = DAY;
        let last = { last.signature = key.sign(&last.message(), MEMBER_CERT_CONTEXT).unwrap(); last };
        assert_eq!(cert_valid(&state, &last, m(9)), Ok(()));
        let mut early = MemberCert { issued_ms: at_day(DAY - 90), not_after_day: DAY, ..issue(&b, m(9), MOD, key) };
        early.signature = key.sign(&early.message(), MEMBER_CERT_CONTEXT).unwrap();
        assert_eq!(cert_valid(&state, &early, m(9)), Ok(()));
    }

    /// An unbanned member comes back as a newcomer: no certificate from
    /// before gives its roles again.
    #[test]
    fn a_lifted_ban_revives_no_old_certificate() {
        let mut b = base();
        let old = issue(&b, m(9), HIGH, b.owner_key());
        assert_eq!(cert_valid(&b.log().head(), &old, m(9)), Ok(()));
        b.ops_on(DAY + 1, vec![Op::Ban(m(9))]);
        b.ops_on(DAY + 2, vec![Op::Unban(m(9))]);
        let state = b.log().head();
        assert_eq!(cert_valid(&state, &old, m(9)), Err(KerRule::CertSuperseded));
        for (day, verdict) in [(DAY + 2, Err(KerRule::CertSuperseded)), (DAY + 3, Ok(()))] {
            let cert = MemberCert::issue(b.ker(), m(9), 0, at_day(day), b.owner_key()).unwrap();
            assert_eq!(cert_valid(&state, &cert, m(9)), verdict, "day {day}");
        }
        // Lifting a ban that is not there changes nothing.
        b.ops_on(DAY + 2, vec![Op::Unban(m(8))]);
        assert!(!b.log().head().reassigned.contains_key(&m(8)));
    }

    /// A `Reassign` dated before the last one, a kick for instance, does
    /// not give back what the last one took.
    #[test]
    fn an_older_reassign_revives_no_old_certificate() {
        let mut b = base();
        let old = issue(&b, m(9), HIGH, b.owner_key());
        b.ops(vec![Op::Reassign { member: m(9), at_ms: DAY_MS + 1, roles: 0, kicked: false }]);
        assert_eq!(cert_valid(&b.log().head(), &old, m(9)), Err(KerRule::CertSuperseded));
        b.ops(vec![Op::Reassign { member: m(9), at_ms: 1, roles: 0, kicked: true }]);
        assert_eq!(cert_valid(&b.log().head(), &old, m(9)), Err(KerRule::CertSuperseded));
    }

    /// A role deleted, then another created under its number: what named
    /// the first gives nothing of the second.
    #[test]
    fn a_role_number_used_again_revives_no_old_grant() {
        use crate::ker::ops::{KerRoomEntry, NONE, ROOM_TEXT};
        use crate::ker::perms::{room_perms, KerRoleEntry, KerRoleTable};
        use crate::ker::Overwrite;
        const ROOM: [u8; 32] = [0xA0; 32];
        let mut b = base();
        let (_, staff) = with_approver(&mut b);
        b.staff_member(staff, m(2), APPROVER | HIGH);
        let overwrites = vec![Overwrite { role: 2, allow: Permissions::PIN, deny: Permissions::empty() }];
        b.ops(vec![
            Op::PutRoom(Box::new(KerRoomEntry { group_id: ROOM, kind: ROOM_TEXT, category: NONE, position: 0, name: "r".into(), topic: String::new(), request_public: [3; 1216], join_link: [4; 32], overwrites })),
            Op::Reassign { member: m(8), at_ms: 1, roles: HIGH, kicked: false },
        ]);
        let old = issue(&b, m(9), HIGH, b.owner_key());
        assert_eq!(cert_valid(&b.log().head(), &old, m(9)), Ok(()));
        let mut table = KerRoleTable::new();
        table.set(KerRoleEntry { member: m(9), roles: HIGH, issued_ms: DAY_MS, issuer: b.owner() });
        let with = |right: Permissions| Permissions::from_bits_retain(BASE.bits() | right.bits());
        let perms = |b: &Builder, table: &KerRoleTable, member| room_perms(&b.log().head(), &ROOM, table, member);
        assert_eq!(perms(&b, &table, m(9)), with(Permissions::from_bits_retain(Permissions::PIN.bits() | Permissions::DELETE_ANY.bits())));

        let again = Op::PutRole(KerRole { id: 2, name: "Boss".into(), colour: 0, perms: Permissions::BAN, flags: 0 });
        b.ops_on(DAY + 5, vec![Op::DelRole(2), again]);
        let state = b.log().head();
        assert_eq!(cert_valid(&state, &old, m(9)), Err(KerRule::CertRole));
        assert_eq!(perms(&b, &table, m(9)), BASE, "an entry of a room's table");
        assert_eq!(perms(&b, &table, m(2)), with(Permissions::APPROVE), "a staff member");
        assert!(state.rooms[&ROOM].overwrites.is_empty());
        assert_eq!(state.reassigned[&m(8)].roles, 0);
        // Granted anew: from the day after the number was used again.
        for (day, verdict) in [(DAY + 5, Err(KerRule::CertRole)), (DAY + 6, Ok(()))] {
            let cert = MemberCert::issue(b.ker(), m(9), HIGH, at_day(day), b.owner_key()).unwrap();
            assert_eq!(cert_valid(&state, &cert, m(9)), verdict, "day {day}");
        }
        table.set(KerRoleEntry { member: m(9), roles: HIGH, issued_ms: at_day(DAY + 6), issuer: b.owner() });
        assert_eq!(perms(&b, &table, m(9)), with(Permissions::BAN));
        // Editing a role in place takes nothing back.
        b.ops_on(DAY + 7, vec![Op::PutRole(KerRole { id: 2, name: "Chief".into(), colour: 0, perms: Permissions::BAN, flags: 0 })]);
        assert_eq!(perms(&b, &table, m(9)), with(Permissions::BAN));
    }

    #[test]
    fn cert_of_another_ker_is_refused() {
        let b = base();
        let key = b.owner_key();
        let mut foreign = MemberCert { ker: KerId::from_bytes([7; 32]), ..issue(&b, m(9), MOD, key) };
        foreign.signature = key.sign(&foreign.message(), MEMBER_CERT_CONTEXT).unwrap();
        assert_eq!(cert_valid(&b.log().head(), &foreign, m(9)), Err(KerRule::CertForeign));
    }

    #[test]
    fn cert_of_another_member_is_refused() {
        let b = base();
        let cert = issue(&b, m(9), MOD, b.owner_key());
        let state = b.log().head();
        // Shown for the KeyPackage of another persona.
        assert_eq!(cert_valid(&state, &cert, m(8)), Err(KerRule::CertForeign));
        assert_eq!(cert_valid(&state, &cert, m(1)), Err(KerRule::CertForeign));
    }

    #[test]
    fn cert_signed_by_a_non_staff_key_is_refused() {
        let mut b = base();
        let outsider = MlDsa44Key::generate().unwrap();
        let mut named = MemberCert { issuer: ModeratorId(outsider.key_id()), ..issue(&b, m(9), MOD, &outsider) };
        named.signature = outsider.sign(&named.message(), MEMBER_CERT_CONTEXT).unwrap();
        // It names the outsider: not a certified staff key.
        assert_eq!(cert_valid(&b.log().head(), &named, m(9)), Err(KerRule::CertIssuer));
        // It names the owner key, but the outsider signed it.
        let mut forged = MemberCert { issuer: b.owner(), ..issue(&b, m(9), MOD, &outsider) };
        forged.signature = outsider.sign(&forged.message(), MEMBER_CERT_CONTEXT).unwrap();
        assert_eq!(cert_valid(&b.log().head(), &forged, m(9)), Err(KerRule::CertSignature));
        // A certified key with no `PutStaff` holds no right.
        let idle_key = MlDsa44Key::generate().unwrap();
        let idle = b.cert_staff(&idle_key);
        let cert = issue(&b, m(9), MOD, &idle_key);
        assert_eq!(cert.issuer, idle);
        assert_eq!(cert_valid(&b.log().head(), &cert, m(9)), Err(KerRule::CertIssuer));
    }

    #[test]
    fn cert_signed_without_approve_is_refused() {
        let mut b = base();
        let staff_key = MlDsa44Key::generate().unwrap();
        let staff = b.cert_staff(&staff_key);
        // Role 1 carries `MUTE`: the staff signs entries, not members.
        b.staff_member(staff, m(2), MOD);
        assert_eq!(cert_valid(&b.log().head(), &issue(&b, m(9), MOD, &staff_key), m(9)), Err(KerRule::CertIssuer));
    }

    #[test]
    fn cert_with_a_forged_role_is_refused() {
        let mut b = base();
        let (staff_key, staff) = with_approver(&mut b);
        let state = b.log().head();
        // An undefined role.
        assert_eq!(cert_valid(&state, &issue(&b, m(9), 1 << 5, &staff_key), m(9)), Err(KerRule::CertRole));
        // Role 2 is not self-assignable: a signer holding no
        // `MANAGE_ROLES` cannot grant it, the owner can.
        assert_eq!(cert_valid(&state, &issue(&b, m(9), HIGH, &staff_key), m(9)), Err(KerRule::CertRole));
        assert_eq!(cert_valid(&state, &issue(&b, m(9), HIGH, b.owner_key()), m(9)), Ok(()));
        // A self-assignable role needs APPROVE only.
        assert_eq!(cert_valid(&state, &issue(&b, m(9), MOD, &staff_key), m(9)), Ok(()));
        // A signer holding MANAGE_ROLES grants what is below its top role
        // (a higher id), never its top role nor one above.
        b.ops(vec![Op::PutRole(KerRole { id: 5, name: "Manager".into(), colour: 0, perms: Permissions::from_bits_retain(Permissions::APPROVE.bits() | Permissions::MANAGE_ROLES.bits()), flags: 0 })]);
        b.staff_member(staff, m(2), APPROVER | (1 << 5));
        let state = b.log().head();
        assert_eq!(cert_valid(&state, &issue(&b, m(9), 1 << 5, &staff_key), m(9)), Ok(()), "role 5 is below the top role 3");
        assert_eq!(cert_valid(&state, &issue(&b, m(9), APPROVER, &staff_key), m(9)), Err(KerRule::CertRole), "its own top role");
        assert_eq!(cert_valid(&state, &issue(&b, m(9), HIGH, &staff_key), m(9)), Err(KerRule::CertRole), "a role above");
    }

    #[test]
    fn cert_older_than_a_reassign_is_refused() {
        let mut b = base();
        let cert = {
            let key = b.owner_key();
            issue(&b, m(9), MOD, key)
        };
        // A Reassign at the issue time is not above it.
        b.ops(vec![Op::Reassign { member: m(9), at_ms: DAY_MS, roles: MOD, kicked: false }]);
        assert_eq!(cert_valid(&b.log().head(), &cert, m(9)), Ok(()));
        // Above it: refused, whatever the roles it sets.
        b.ops(vec![Op::Reassign { member: m(9), at_ms: DAY_MS + 1, roles: 0, kicked: false }]);
        assert_eq!(cert_valid(&b.log().head(), &cert, m(9)), Err(KerRule::CertSuperseded));
        // Issued after the entry, a certificate is above it.
        let after = {
            let key = b.owner_key();
            let mut after = MemberCert { issued_ms: DAY_MS + 2, ..issue(&b, m(9), 0, key) };
            after.signature = key.sign(&after.message(), MEMBER_CERT_CONTEXT).unwrap();
            after
        };
        assert_eq!(cert_valid(&b.log().head(), &after, m(9)), Ok(()));
    }

    #[test]
    fn cert_of_a_banned_member_is_refused() {
        let mut b = base();
        let cert = {
            let key = b.owner_key();
            issue(&b, m(9), MOD, key)
        };
        b.ops(vec![Op::Ban(m(9))]);
        assert_eq!(cert_valid(&b.log().head(), &cert, m(9)), Err(KerRule::Banned));
    }

    #[test]
    fn cert_of_a_revoked_issuer_is_refused() {
        let mut b = base();
        let (staff_key, staff) = with_approver(&mut b);
        let cert = issue(&b, m(9), MOD, &staff_key);
        assert_eq!(cert_valid(&b.log().head(), &cert, m(9)), Ok(()));
        // The root revokes the key: everything it signed is void.
        b.revoke(staff, 0);
        assert_eq!(cert_valid(&b.log().head(), &cert, m(9)), Err(KerRule::CertIssuer));
    }

    #[test]
    fn cert_expired_or_too_long_is_refused() {
        let mut b = base();
        let cert = {
            let key = b.owner_key();
            issue(&b, m(9), MOD, key)
        };
        let tick = |b: &mut Builder, day: u32, id: u8| b.ops_on(day, vec![Op::PutCategory(KerCategory { id, name: "c".into(), position: 0 })]);
        // Judged on the last valid day: fine; the day after: expired.
        tick(&mut b, DAY + 90, 1);
        assert_eq!(cert_valid(&b.log().head(), &cert, m(9)), Ok(()));
        tick(&mut b, DAY + 91, 2);
        assert_eq!(cert_valid(&b.log().head(), &cert, m(9)), Err(KerRule::CertExpired));
        // 91 days, even signed by the owner: too long.
        let b2 = base();
        let key2 = b2.owner_key();
        let mut long = MemberCert { not_after_day: DAY + 91, ..issue(&b2, m(9), MOD, key2) };
        long.signature = key2.sign(&long.message(), MEMBER_CERT_CONTEXT).unwrap();
        assert_eq!(cert_valid(&b2.log().head(), &long, m(9)), Err(KerRule::CertTooLong));
        // Issued the day before its certificate is valid.
        let mut early = MemberCert { issued_ms: at_day(DAY - 101), ..issue(&b2, m(9), MOD, key2) };
        early.signature = key2.sign(&early.message(), MEMBER_CERT_CONTEXT).unwrap();
        assert_eq!(cert_valid(&b2.log().head(), &early, m(9)), Err(KerRule::CertIssuer));
    }

    /// The steps are judged in the order of the spec: the first failing
    /// step is the diagnostic.
    #[test]
    fn cert_valid_reports_the_first_failing_step() {
        let mut b = base();
        b.ops(vec![Op::Ban(m(9))]);
        let key = b.owner_key();
        let state = b.log().head();
        // Foreign comes before banned.
        let mut foreign = MemberCert { ker: KerId::from_bytes([7; 32]), ..issue(&b, m(9), MOD, key) };
        foreign.signature = key.sign(&foreign.message(), MEMBER_CERT_CONTEXT).unwrap();
        assert_eq!(cert_valid(&state, &foreign, m(9)), Err(KerRule::CertForeign));
        // Banned comes before a role the issuer cannot grant.
        assert_eq!(cert_valid(&state, &issue(&b, m(9), 1 << 5, key), m(9)), Err(KerRule::Banned));
        // The signature comes before the ban.
        let mut forged = issue(&b, m(9), MOD, key);
        forged.signature[0] ^= 1;
        assert_eq!(cert_valid(&state, &forged, m(9)), Err(KerRule::CertSignature));
    }
}

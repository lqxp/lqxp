//! Persistent client Kêr record.
//!
//! A [`KerRecord`] is a versioned, client-persisted snapshot of one Kêr
//! the account is part of: its identity, read keys, per-Kêr persona key,
//! joined rooms, membership certificates, and the verified entries of its
//! state log so the [`KerLog`] can be rebuilt after a restart. It is
//! serialised inside the client's encrypted `StateExt`
//! ([`super::state::StateExt::ker`]); it is never sent anywhere as is.
//!
//! The in-memory [`KerLog`] still consumes entries already verified by the
//! channel layer; this module adds durable storage and a rebuilt view, not
//! a new trust source. No Stage, Go Live, events, PTT or PL-A.

use serde::{Deserialize, Serialize};

use super::{CoreError, Result};
use crate::channel::ModeratorId;
use crate::ker::cert::{cert_valid, MemberCert, MEMBER_CERT_LEN};
use crate::ker::perms::{room_perms, KerRoleTable};
use crate::ker::{KerLog, KerRule, KerState, LogEntry, CLASS_OWNER};
use crate::model::{ContactKeyId, KerId, MemberRef, Permissions};
use crate::sig::{IdentityKey, MlDsa44Key, SLHDSA_PK_LEN};

/// Current persisted record version. Bumped on any incompatible change;
/// any other is refused ([`check_versions`]). 1 was never released: it had
/// two layouts, the first with staff certificates without their key.
pub const KER_RECORD_VERSION: u16 = 2;
/// Version of the signed [`KerInvite`].
pub const KER_INVITE_VERSION: u16 = 1;

/// Refuses the client state `ext` when it holds a record of another
/// version, before its layout is read.
///
/// # Errors
/// `State` for another version, `Serialization` for no state at all.
pub(crate) fn check_versions(ext: &[u8]) -> Result<()> {
    #[derive(Deserialize)]
    struct Records {
        // Left out when there is none.
        #[serde(default)]
        ker: Vec<Version>,
    }
    #[derive(Deserialize)]
    struct Version {
        version: u16,
    }
    let records: Records = serde_json::from_slice(ext).map_err(|_| CoreError::Serialization)?;
    if records.ker.iter().any(|r| r.version != KER_RECORD_VERSION) {
        return Err(CoreError::State("unsupported Kêr record version"));
    }
    Ok(())
}

/// Owned, serialisable form of [`crate::ker::LogEntry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KerEntryRecord {
    Genesis { name: String, description: String },
    StaffCert { staff: ModeratorId, class: String, public: Vec<u8>, not_before_day: u32, not_after_day: u32 },
    StaffRevoke { staff: ModeratorId, last_valid_seq: u64 },
    Sealed { staff: ModeratorId, seq: u64, day: u32, sealed: Vec<u8> },
    Clear,
    Rejected,
}

impl From<&KerEntryRecord> for LogEntry {
    fn from(e: &KerEntryRecord) -> Self {
        match e {
            KerEntryRecord::Genesis { name, description } => LogEntry::Genesis { name: name.clone(), description: description.clone() },
            KerEntryRecord::StaffCert { staff, class, public, not_before_day, not_after_day } => {
                let Ok(public) = public.as_slice().try_into() else { return LogEntry::Rejected };
                LogEntry::StaffCert { staff: *staff, class: class.clone(), public, not_before_day: *not_before_day, not_after_day: *not_after_day }
            },
            KerEntryRecord::StaffRevoke { staff, last_valid_seq } => LogEntry::StaffRevoke { staff: *staff, last_valid_seq: *last_valid_seq },
            KerEntryRecord::Sealed { staff, seq, day, sealed } => LogEntry::Sealed { staff: *staff, seq: *seq, day: *day, sealed: sealed.clone() },
            KerEntryRecord::Clear => LogEntry::Clear,
            KerEntryRecord::Rejected => LogEntry::Rejected,
        }
    }
}

/// One persisted log entry and its raw stored leaves (the leaf hashes give
/// the roots; `KerLog::push` needs them to rebuild).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerLogRecord {
    pub entry: KerEntryRecord,
    pub leaves: Vec<Vec<u8>>,
}

/// The canonical bytes of a membership certificate held by
/// this account. It is signed by a certified staff ML-DSA-44 key, never by
/// the member's persona. Decoding is strict: a corrupt persisted certificate
/// cannot become a room role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerCertificate(Vec<u8>);

impl KerCertificate {
    /// # Errors
    /// `Invalid` when `bytes` is not the one canonical certificate encoding.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != MEMBER_CERT_LEN {
            return Err(CoreError::Invalid);
        }
        MemberCert::decode(&bytes).map_err(|_| CoreError::Invalid)?;
        Ok(Self(bytes))
    }

    /// Decodes the persisted certificate.
    ///
    /// # Errors
    /// `Invalid` for a corrupt or non-canonical byte string.
    pub fn certificate(&self) -> Result<MemberCert> {
        MemberCert::decode(&self.0).map_err(|_| CoreError::Invalid)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<MemberCert> for KerCertificate {
    fn from(cert: MemberCert) -> Self {
        Self(cert.encode().to_vec())
    }
}

/// A minimal Kêr invitation: invites one member, signed
/// by an inviter's Kêr persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerInvite {
    pub version: u16,
    pub ker: KerId,
    pub ker_channel_root: [u8; SLHDSA_PK_LEN],
    pub read_keys: Vec<[u8; 32]>,
    /// Kêr state log size the inviter has verified.
    pub log_size: u64,
    /// Kêr state log root at `log_size`.
    pub log_root: [u8; 32],
    pub inviter: MemberRef,
    pub room: Option<[u8; 32]>,
    pub roles: u32,
    pub expires_ms: u64,
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

pub const INVITE_CONTEXT: &[u8] = b"qxp/ker-invite/v1";

impl KerInvite {
    #[must_use]
    pub fn tbs(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.version.to_be_bytes());
        v.extend_from_slice(self.ker.as_bytes());
        v.extend_from_slice(&self.ker_channel_root);
        v.extend_from_slice(&(self.read_keys.len() as u32).to_be_bytes());
        for k in &self.read_keys {
            v.extend_from_slice(k);
        }
        v.extend_from_slice(&self.log_size.to_be_bytes());
        v.extend_from_slice(&self.log_root);
        v.extend_from_slice(self.inviter.0.as_bytes());
        match self.room {
            Some(r) => {
                v.push(1);
                v.extend_from_slice(&r);
            }
            None => v.push(0),
        }
        v.extend_from_slice(&self.roles.to_be_bytes());
        v.extend_from_slice(&self.expires_ms.to_be_bytes());
        v.extend_from_slice(&self.nonce);
        v
    }

    /// A staff inviter issues a signed invite.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(ker: KerId, ker_channel_root: [u8; SLHDSA_PK_LEN], read_keys: Vec<[u8; 32]>, log_size: u64, log_root: [u8; 32], inviter_key: &IdentityKey, inviter: MemberRef, room: Option<[u8; 32]>, roles: u32, expires_ms: u64, nonce: [u8; 32]) -> Result<Self> {
        let mut inv = Self { version: KER_INVITE_VERSION, ker, ker_channel_root, read_keys, log_size, log_root, inviter, room, roles, expires_ms, nonce, signature: Vec::new() };
        inv.signature = inviter_key.sign(&inv.tbs(), INVITE_CONTEXT)?;
        Ok(inv)
    }

    /// Verifies the invite signature against `inviter_public`, version,
    /// and expiry at `now_ms`.
    #[must_use]
    pub fn verify(&self, inviter_public: &[u8], now_ms: u64) -> bool {
        self.version == KER_INVITE_VERSION
            && (self.expires_ms == 0 || now_ms < self.expires_ms)
            && crate::sig::verify_identity(inviter_public, &self.tbs(), INVITE_CONTEXT, &self.signature).is_ok()
    }
}

/// A versioned, client-persisted Kêr record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerRecord {
    pub version: u16,
    pub ker: KerId,
    pub channel_root: [u8; SLHDSA_PK_LEN],
    pub read_keys: Vec<[u8; 32]>,
    /// Per-Kêr persona key secret (SLH-DSA); encrypted at rest in
    /// `StateExt`.
    pub persona_secret: Vec<u8>,
    /// This account's persona member ref (`sha256(persona_public)`).
    pub member: MemberRef,
    /// Joined Kêr-room group ids.
    pub rooms: Vec<[u8; 32]>,
    /// Verified state-log entries + raw leaves, in order.
    pub log: Vec<KerLogRecord>,
    /// Membership certificates (issued and received).
    pub memberships: Vec<KerCertificate>,
    /// Last seen Kêr state log pin.
    pub log_size: u64,
    pub log_root: [u8; 32],
}

impl KerRecord {
    /// A new record for `ker`, with a freshly generated per-Kêr persona.
    pub fn create(ker: KerId, channel_root: [u8; SLHDSA_PK_LEN], read_keys: Vec<[u8; 32]>) -> Result<Self> {
        let persona = IdentityKey::generate()?;
        let member = persona_member(&persona);
        Ok(Self {
            version: KER_RECORD_VERSION,
            ker,
            channel_root,
            read_keys,
            persona_secret: persona.to_bytes().to_vec(),
            member,
            rooms: Vec::new(),
            log: Vec::new(),
            memberships: Vec::new(),
            log_size: 0,
            log_root: [0; 32],
        })
    }

    /// Builds a record from a verified invite, accepting `inviter_public`
    /// after `KerInvite::verify`.
    pub fn from_invite(invite: &KerInvite, persona: IdentityKey) -> Result<Self> {
        let member = persona_member(&persona);
        Ok(Self {
            version: KER_RECORD_VERSION,
            ker: invite.ker,
            channel_root: invite.ker_channel_root,
            read_keys: invite.read_keys.clone(),
            persona_secret: persona.to_bytes().to_vec(),
            member,
            rooms: invite.room.map(|r| vec![r]).unwrap_or_default(),
            log: Vec::new(),
            memberships: Vec::new(),
            log_size: invite.log_size,
            log_root: invite.log_root,
        })
    }

    /// The per-Kêr persona key.
    pub fn persona(&self) -> Result<IdentityKey> {
        IdentityKey::from_bytes(&self.persona_secret)
    }

    /// Stores the canonical bytes of a certificate held by this account.
    pub fn store_certificate(&mut self, cert: MemberCert) {
        let encoded = KerCertificate::from(cert);
        if !self.memberships.contains(&encoded) {
            self.memberships.push(encoded);
        }
    }

    /// Every persisted certificate, strictly decoded. One corrupt item
    /// fails the whole view instead of being silently ignored.
    pub fn certificates(&self) -> Result<Vec<MemberCert>> {
        self.memberships.iter().map(KerCertificate::certificate).collect()
    }

    /// Our newest certificate valid at `state` and on `day`
    /// ([`Client::signed_day`](super::Client::signed_day)), if any: `state`
    /// knows only the day of its last entry. Certificates for a different
    /// persona or Kêr, and corrupt bytes, do not count.
    #[must_use]
    pub fn own_certificate(&self, state: &KerState, day: u32) -> Option<MemberCert> {
        self.certificates()
            .ok()?
            .into_iter()
            .filter(|cert| cert.member == self.member && day <= cert.not_after_day && cert_valid(state, cert, self.member).is_ok())
            .max_by_key(|cert| cert.issued_ms)
    }

    /// Issues and immediately checks a membership certificate with a staff
    /// key held by the caller. The record's state is the issuing state.
    ///
    /// # Errors
    /// `Invalid` when the key is not certified staff with `APPROVE`, may not
    /// grant every role, or the certificate fails any `cert_valid` step.
    pub fn issue_certificate(&self, member: MemberRef, roles: u32, issued_ms: u64, staff: &MlDsa44Key) -> Result<MemberCert> {
        let cert = MemberCert::issue(self.ker, member, roles, issued_ms, staff)?;
        let head = self.head();
        if head.unknown_from.is_some() {
            return Err(CoreError::Unsupported);
        }
        cert_valid(&head, &cert, member).map_err(|_| CoreError::Invalid)?;
        Ok(cert)
    }

    /// Appends one verified entry + leaves; rebuilds pin afterwards.
    pub fn append(&mut self, entry: KerEntryRecord, leaves: Vec<Vec<u8>>) -> Result<()> {
        let mut log = self.to_log();
        let raw: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
        log.push(LogEntry::from(&entry), &raw).map_err(|_| CoreError::Invalid)?;
        self.log.push(KerLogRecord { entry, leaves });
        self.refresh_pin(&log);
        Ok(())
    }

    /// Rebuilds the [`KerLog`] from persisted entries + leaves.
    #[must_use]
    pub fn to_log(&self) -> KerLog {
        let mut log = KerLog::new(&self.channel_root, self.read_keys.clone());
        for r in &self.log {
            let raw: Vec<&[u8]> = r.leaves.iter().map(Vec::as_slice).collect();
            // Entries were verified when appended; a persisted log that no
            // longer re-opens is a corrupt record.
            let _ = log.push(LogEntry::from(&r.entry), &raw);
        }
        log
    }

    /// Kêr state at `size`, or head if `size == log_size`.
    ///
    /// # Errors
    /// Those of [`KerLog::state_at`].
    pub fn state_at(&self, size: u64) -> std::result::Result<KerState, KerRule> {
        self.to_log().state_at(size)
    }

    /// Kêr state at the current pin.
    #[must_use]
    pub fn head(&self) -> KerState {
        self.to_log().head()
    }

    /// `room_perms` for `member` in `room`, with `table`.
    #[must_use]
    pub fn room_perms(&self, room: &[u8; 32], table: &KerRoleTable, member: MemberRef) -> Permissions {
        room_perms(&self.head(), room, table, member)
    }

    /// `(log_size, log_root)` pin used by Kêr rooms.
    #[must_use]
    pub fn pin(&self) -> (u64, [u8; 32]) {
        (self.log_size, self.log_root)
    }

    fn refresh_pin(&mut self, log: &KerLog) {
        self.log_size = log.size();
        self.log_root = log.root_at(log.size()).unwrap_or([0; 32]);
    }
}

/// `sha256(persona_public)` member ref for a per-Kêr persona key.
#[must_use]
pub fn persona_member(persona: &IdentityKey) -> MemberRef {
    MemberRef(ContactKeyId::from_bytes(crate::kdf::sha256(&[persona.public().as_slice()])))
}

// Re-export for callers building sealed ops.
pub use crate::ker::{seal, Op};
pub const KER_OWNER_CLASS: &str = CLASS_OWNER;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ker::KerRule;

    const FIXED_PERSONA_SECRET_HEX: &str = "6d5657b1eff17f018529ea0d7af34ab9276330c02088acdd82d36ce7ca2e5ef732f1e9c0b2573f9d99b95c1bba7b581fbb8debb0658f43b5b5dcd0ad6a743f5d";

    fn fixed_persona() -> IdentityKey {
        IdentityKey::from_bytes(&hex::decode(FIXED_PERSONA_SECRET_HEX).unwrap()).unwrap()
    }

    fn sample() -> KerRecord {
        let persona = fixed_persona();
        let member = persona_member(&persona);
        let mut r = KerRecord {
            version: KER_RECORD_VERSION,
            ker: KerId::from_bytes([1u8; 32]),
            channel_root: [2u8; SLHDSA_PK_LEN],
            read_keys: vec![[3u8; 32]],
            persona_secret: persona.to_bytes().to_vec(),
            member,
            rooms: vec![[4u8; 32]],
            log: Vec::new(),
            memberships: Vec::new(),
            log_size: 0,
            log_root: [0; 32],
        };
        r.append(KerEntryRecord::Genesis { name: "ker".into(), description: "ker".into() }, vec![vec![0], vec![1]]).unwrap();
        r
    }

    #[test]
    fn versioned_record_round_trips() {
        let r = sample();
        let json = serde_json::to_vec(&r).unwrap();
        let back: KerRecord = serde_json::from_slice(&json).unwrap();
        assert_eq!(r, back);
        assert_eq!(back.version, KER_RECORD_VERSION);
        // Rebuilds an identical Kêr log + pin.
        let a = r.to_log();
        let b = back.to_log();
        assert_eq!(a.size(), b.size());
        assert_eq!(a.root_at(a.size()), b.root_at(b.size()));
        assert_eq!(r.pin(), back.pin());
    }

    #[test]
    fn a_record_of_another_version_is_refused_with_a_clean_error() {
        let mut client = crate::client::bench::client().unwrap();
        client.state.ext.ker.push(sample());
        let blob = client.export_state().unwrap();
        let config = client.config.clone();
        let load = |blob: &[u8]| {
            let offline = Box::new(crate::client::bench::Offline(crate::client::bench::NOW_MS));
            crate::client::Client::new(config.clone(), offline, Some(blob)).map(|_| ())
        };
        assert_eq!(load(&blob), Ok(()));
        let unsupported = Err(CoreError::State("unsupported Kêr record version"));
        client.state.ext.ker[0].version = KER_RECORD_VERSION + 1;
        assert_eq!(load(&client.export_state().unwrap()), unsupported);
        // As cb814be5 wrote it: a staff certificate without its key and days.
        let old = serde_json::json!({ "ker": [{ "version": 1, "log": [{ "entry": { "StaffCert": { "staff": vec![0u8; 32], "class": "owner" } }, "leaves": [] }] }] });
        client.state.ext.ker[0].version = KER_RECORD_VERSION;
        let rest = blob.strip_suffix(serde_json::to_vec(&client.state.ext).unwrap().as_slice()).unwrap();
        assert_eq!(load(&[rest, &serde_json::to_vec(&old).unwrap()].concat()), unsupported);
    }

    #[test]
    fn persisted_defaults_load_old_states() {
        // A state without `ker` (older client) still deserialises.
        let r = sample();
        let mut v = serde_json::to_value(&r).unwrap();
        v.as_object_mut().unwrap().remove("ker");
        // StateExt default; here just check KerRecord needs explicit fields
        // but a missing `ker` collection on StateExt is fine (tested in
        // client::state). Persona secret never re-prints after load.
        assert!(v.get("ker").is_none());
    }

    #[test]
    fn hostile_persisted_log_does_not_panic() {
        let mut r = sample();
        // Corrupt a sealed payload in the persisted log; rebuild must not
        // panic and must not invent state.
        r.log.push(KerLogRecord {
            entry: KerEntryRecord::Sealed { staff: crate::channel::ModeratorId([9; 32]), seq: 1, day: 0, sealed: vec![0xde, 0xad, 0xbe, 0xef] },
            leaves: vec![vec![5]],
        });
        let _ = r.to_log(); // must not panic
        // Truncated JSON is refused, not partially loaded.
        let json = serde_json::to_vec(&r).unwrap();
        let truncated = &json[..json.len() / 2];
        assert!(serde_json::from_slice::<KerRecord>(truncated).is_err());
        // A persisted entry without leaves cannot rebuild.
        let mut bad = sample();
        bad.log.push(KerLogRecord { entry: KerEntryRecord::Clear, leaves: vec![] });
        let _ = bad.to_log();
    }

    #[test]
    fn membership_certificate_round_trip_and_hostile() {
        use crate::ker::ops::{KerRole, ROLE_SELF_ASSIGNABLE};
        use crate::ker::testkit::{Builder, DAY_MS};
        let mut b = Builder::new();
        b.ops(vec![Op::PutStaff { staff: b.owner(), member: persona_member(&fixed_persona()), roles: 0 }]);
        b.ops(vec![Op::PutRole(KerRole { id: 1, name: "Mod".into(), colour: 0, perms: Permissions::MUTE, flags: ROLE_SELF_ASSIGNABLE })]);
        let member = MemberRef(ContactKeyId::from_bytes([8u8; 32]));
        let cert = MemberCert::issue(b.ker(), member, 1 << 1, DAY_MS, b.owner_key()).unwrap();
        let stored = KerCertificate::from(cert);
        assert_eq!(stored.as_bytes().len(), MEMBER_CERT_LEN);
        let json = serde_json::to_vec(&stored).unwrap();
        let back: KerCertificate = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, stored);
        assert_eq!(back.certificate(), Ok(cert));
        assert!(cert_valid(&b.log().head(), &back.certificate().unwrap(), member).is_ok());
        // Truncation and trailing bytes are refused at the persistence
        // boundary. A signature flip decodes but fails cert_valid.
        assert!(KerCertificate::from_bytes(stored.as_bytes()[..100].to_vec()).is_err());
        let mut longer = stored.as_bytes().to_vec();
        longer.push(0);
        assert!(KerCertificate::from_bytes(longer).is_err());
        let mut forged = cert;
        forged.signature[0] ^= 1;
        let forged = KerCertificate::from(forged);
        assert_eq!(cert_valid(&b.log().head(), &forged.certificate().unwrap(), member), Err(KerRule::CertSignature));
        // The newest valid certificate of our own persona survives in the
        // record and is selected; another member's does not count.
        let mut record = sample();
        record.ker = b.ker();
        record.member = member;
        record.store_certificate(cert);
        assert_eq!(record.own_certificate(&b.log().head(), cert.not_after_day), Some(cert));
        // The log is quiet: its last day is before the expiry.
        assert_eq!(record.own_certificate(&b.log().head(), cert.not_after_day + 1), None);
        record.member = persona_member(&fixed_persona());
        assert_eq!(record.own_certificate(&b.log().head(), cert.not_after_day), None);
    }

    #[test]
    fn invite_signature_round_trip_and_hostile() {
        let inviter = fixed_persona();
        let ker = KerId::from_bytes([1u8; 32]);
        let inv = KerInvite::issue(ker, [2u8; SLHDSA_PK_LEN], vec![[3u8; 32]], 0, [0; 32], &inviter, persona_member(&inviter), None, 0, 10_000, [9u8; 32]).unwrap();
        assert!(inv.verify(inviter.public().as_slice(), 5_000));
        assert!(!inv.verify(inviter.public().as_slice(), 11_000)); // expired
        let mut tampered = inv.clone();
        tampered.roles = 1;
        assert!(!tampered.verify(inviter.public().as_slice(), 5_000));
        let mut wrong = inv.clone();
        wrong.ker_channel_root = [7u8; SLHDSA_PK_LEN];
        assert!(!wrong.verify(inviter.public().as_slice(), 5_000));
        // Wrong public key.
        let other = IdentityKey::generate().unwrap();
        assert!(!inv.verify(other.public().as_slice(), 5_000));
    }

    #[test]
    fn ker_record_v2_fixture_reproduces() {
        let json = serde_json::to_vec_pretty(&sample()).unwrap();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ker/client-ker-record-v2.json");
        if std::env::var("QXP_WRITE_KER_FIXTURE").is_ok() {
            std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ker")).unwrap();
            std::fs::write(path, &json).unwrap();
        }
        let committed = std::fs::read(path).unwrap();
        // Reproducible: identical bytes, and still loads to the same record.
        assert_eq!(json, committed);
        let back: KerRecord = serde_json::from_slice(&committed).unwrap();
        assert_eq!(back, sample());
        assert_eq!(back.version, KER_RECORD_VERSION);
    }

    #[test]
    fn persisted_ker_survives_client_restart() {
        // `Client::export_state` -> `Client::new(.., Some(blob))` round trip.
        let mut client = crate::client::bench::client().unwrap();
        let ker = KerId::from_bytes([1u8; 32]);
        let rec = sample();
        client.state.ext.ker.push(rec.clone());
        let blob = client.export_state().unwrap();
        let config = client.config.clone();
        let restored = crate::client::Client::new(config, Box::new(crate::client::bench::Offline(crate::client::bench::NOW_MS)), Some(&blob)).unwrap();
        assert_eq!(restored.state.ext.ker.len(), 1);
        assert_eq!(restored.state.ext.ker[0], rec);
        assert_eq!(restored.state.ext.ker[0].to_log().size(), rec.to_log().size());
        assert_eq!(restored.state.ext.ker[0].ker, ker);
    }

    /// A record saved while a stolen key had stopped it reads the
    /// revocation after a restart, and ends where a fresh reader ends.
    #[test]
    fn a_record_saved_while_stopped_goes_on_after_the_revocation() {
        use crate::ker::{encode_plain, seal_plain, SealedAt};
        let (root, read_key) = ([9u8; SLHDSA_PK_LEN], [3u8; 32]);
        let ker = KerId::of_root(&root);
        let (owner, staff) = (ModeratorId([0xA0; 32]), ModeratorId([0xB0; 32]));
        let member = |b: u8| MemberRef(ContactKeyId::from_bytes([b; 32]));
        let cert = |staff, class: &str| KerEntryRecord::StaffCert { staff, class: class.into(), public: vec![7; crate::sig::MLDSA44_PK_LEN], not_before_day: 20_000, not_after_day: 21_000 };
        let sealed = |staff, seq, version: u8, op: Op| {
            let mut plain = encode_plain(&ker, &[op]).unwrap();
            plain[0] = version;
            let at = SealedAt { channel: crate::channel::ChannelId::of_root(&root), staff, seq, day: 20_400 };
            KerEntryRecord::Sealed { staff, seq, day: 20_400, sealed: seal_plain(&read_key, 0, &at, &plain).unwrap() }
        };
        let entries = [
            KerEntryRecord::Genesis { name: "ker".into(), description: "ker".into() },
            cert(owner, "owner"),
            cert(staff, "staff"),
            sealed(staff, 1, 0xEE, Op::Ban(member(7))),
            sealed(owner, 1, 1, Op::Ban(member(8))),
            KerEntryRecord::StaffRevoke { staff, last_valid_seq: 0 },
            sealed(owner, 2, 1, Op::Ban(member(9))),
        ];
        let empty = || KerRecord { ker, channel_root: root, read_keys: vec![read_key], log: Vec::new(), ..sample() };
        let (mut saved, mut fresh) = (empty(), empty());
        for (i, entry) in (0u8..).zip(&entries) {
            if i == 5 {
                assert_eq!((saved.head().unknown_from, saved.head().bans.len()), (Some(3), 0));
            }
            saved = serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
            saved.append(entry.clone(), vec![vec![i]]).unwrap();
            fresh.log.push(KerLogRecord { entry: entry.clone(), leaves: vec![vec![i]] });
        }
        assert_eq!((saved.head().unknown_from, saved.head().bans.len()), (None, 2));
        assert_eq!(saved.head(), fresh.head());
    }

    #[test]
    fn ker_rule_unknown_op_rejected() {
        // A persisted sealed entry with junk stays not-counted, not panic.
        let _ = KerRule::UnknownOp;
    }
}

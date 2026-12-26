//! Kêr: a community whose state (name, rules, roles, categories, rooms,
//! channels, staff, bans) lives in an encrypted channel log, its state log.
//! Its rooms are MLS groups of
//! kind [`crate::model::GroupKind::KerRoom`] that pin a size and root of the
//! log in their policy.
//!
//! A sealed entry, signed by a certified staff key like a channel post:
//!
//! ```text
//! sealed = key_epoch u32 ‖ salt[16] ‖ ChaCha20-Poly1305(k, nonce = 0, aad, plain)
//! k      = HKDF(read_key[key_epoch], salt, "qxp/ker-entry/v1")
//! aad    = channel_id ‖ staff ‖ seq ‖ day ‖ key_epoch
//! ```
//!
//! The salt keeps keys unique if two devices of one staff person use the
//! same `seq` (the construction of envelopes, `envelope.rs`).

pub mod cert;
pub mod ops;
pub mod perms;
pub mod reader;
pub mod state;

#[cfg(test)]
mod tests;

/// A state log for tests of rooms: genesis (2 leaves), owner certificate
/// (3), the owner's `PutStaff` naming `owner` (1), then `more` entries of
/// two leaves each: entries end at 2, 5, 6, 8, 10...
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn test_log(root: u8, owner: crate::model::MemberRef, more: u64) -> KerLog {
    let key = ModeratorId([0xA0; 32]);
    let mut log = KerLog::new(&[root; 32], vec![[1; 32]]);
    log.push(LogEntry::Genesis { name: GENESIS_TEXT.into(), description: GENESIS_TEXT.into() }, &[&[0], &[1]]).unwrap();
    log.push(LogEntry::StaffCert { staff: key, class: CLASS_OWNER.into(), public: [7; crate::sig::MLDSA44_PK_LEN], not_before_day: 20_000, not_after_day: 21_000 }, &[&[2], &[3], &[4]]).unwrap();
    for seq in 1..=1 + more {
        let at = SealedAt { channel: log.channel(), staff: key, seq, day: 20_400 };
        let op = if seq == 1 { Op::PutStaff { staff: key, member: owner, roles: 0 } } else { Op::PutChannel([seq as u8; 32]) };
        let sealed = seal(&[1; 32], 0, &at, &log.ker(), &[op]).unwrap();
        let leaves: &[&[u8]] = if seq == 1 { &[&[5]] } else { &[&[6, seq as u8], &[7, seq as u8]] };
        log.push(LogEntry::Sealed { staff: key, seq, day: 20_400, sealed }, leaves).unwrap();
    }
    log
}

/// A state log under construction for tests of certificates and rooms,
/// with a real owner key: the certificates it issues verify.
#[cfg(test)]
pub(crate) mod testkit {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::model::MemberRef;
    use crate::sig::MlDsa44Key;

    pub const ROOT: [u8; 32] = [9; 32];
    pub const READ_KEY: [u8; 32] = [1; 32];
    pub const DAY: u32 = 20_400;
    /// `DAY` in epoch milliseconds.
    pub const DAY_MS: u64 = DAY as u64 * 86_400_000;

    /// The id of a staff key.
    pub fn staff_id(key: &MlDsa44Key) -> ModeratorId {
        ModeratorId(key.key_id())
    }

    pub struct Builder {
        log: KerLog,
        owner_key: MlDsa44Key,
        seq: std::collections::BTreeMap<ModeratorId, u64>,
        leaves: u64,
    }

    impl Builder {
        /// The genesis (2 leaves) and the owner certificate (3).
        pub fn new() -> Self {
            let owner_key = MlDsa44Key::generate().unwrap();
            let mut b = Self { log: KerLog::new(&ROOT, vec![READ_KEY]), owner_key, seq: Default::default(), leaves: 0 };
            b.push(LogEntry::Genesis { name: GENESIS_TEXT.into(), description: GENESIS_TEXT.into() }, 2);
            let (staff, public) = (b.owner(), b.owner_key.public());
            b.push(LogEntry::StaffCert { staff, class: CLASS_OWNER.into(), public, not_before_day: DAY - 100, not_after_day: DAY + 100 }, 3);
            b
        }

        #[must_use]
        pub fn owner_key(&self) -> &MlDsa44Key {
            &self.owner_key
        }

        #[must_use]
        pub fn owner(&self) -> ModeratorId {
            staff_id(&self.owner_key)
        }

        #[must_use]
        pub fn ker(&self) -> crate::model::KerId {
            self.log.ker()
        }

        #[must_use]
        pub fn log(&self) -> &KerLog {
            &self.log
        }

        fn push(&mut self, entry: LogEntry, leaves: usize) {
            let bytes: Vec<Vec<u8>> = (0..leaves).map(|_| vec![u8::try_from(self.leaves % 251).unwrap(); 40]).collect();
            self.leaves += leaves as u64;
            let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
            self.log.push(entry, &refs).unwrap();
        }

        /// The log as an older version reads it: it does not know the last
        /// entry.
        pub fn log_with_unknown_end(&self) -> KerLog {
            let mut log = self.log.clone();
            log.forget_last_for_tests();
            log
        }

        /// An entry of `staff` that no version of the app knows. Returns
        /// the log as an app that reads on past it has it.
        pub fn unknown_by(&mut self, staff: ModeratorId) -> KerLog {
            self.ops_by(staff, vec![Op::PutChannel([0xEE; 32])], DAY);
            let read_on = self.log.clone();
            self.log.forget_last_for_tests();
            read_on
        }

        /// Certifies `key` as a staff key (3 leaves).
        pub fn cert_staff(&mut self, key: &MlDsa44Key) -> ModeratorId {
            let staff = staff_id(key);
            let public = key.public();
            self.push(LogEntry::StaffCert { staff, class: CLASS_STAFF.into(), public, not_before_day: DAY - 100, not_after_day: DAY + 100 }, 3);
            staff
        }

        /// Revokes `staff` above `last_valid_seq`.
        pub fn revoke(&mut self, staff: ModeratorId, last_valid_seq: u64) {
            self.push(LogEntry::StaffRevoke { staff, last_valid_seq }, 3);
        }

        /// The owner's `PutStaff` naming `member`: only the owner key
        /// writes staff.
        pub fn staff_member(&mut self, staff: ModeratorId, member: MemberRef, roles: u32) {
            self.ops(vec![Op::PutStaff { staff, member, roles }]);
        }

        fn ops_by(&mut self, staff: ModeratorId, ops: Vec<Op>, day: u32) {
            self.ops_with_leaves(staff, ops, day, 1);
        }

        fn ops_with_leaves(&mut self, staff: ModeratorId, ops: Vec<Op>, day: u32, leaves: usize) {
            let seq = {
                let next = self.seq.entry(staff).or_insert(0);
                *next += 1;
                *next
            };
            let at = SealedAt { channel: self.log.channel(), staff, seq, day };
            let sealed = seal(&READ_KEY, 0, &at, &self.log.ker(), &ops).unwrap();
            self.push(LogEntry::Sealed { staff, seq, day, sealed }, leaves);
        }

        /// Ops of the owner key (the next sequence number, `DAY`).
        pub fn ops(&mut self, ops: Vec<Op>) {
            let owner = self.owner();
            self.ops_by(owner, ops, DAY);
        }

        /// Ops of the owner key, dated `day`.
        pub fn ops_on(&mut self, day: u32, ops: Vec<Op>) {
            let owner = self.owner();
            self.ops_by(owner, ops, day);
        }

        /// Owner ops in an entry ending two leaves later (room pin tests).
        pub fn ops_wide(&mut self, ops: Vec<Op>) {
            let owner = self.owner();
            self.ops_with_leaves(owner, ops, DAY, 2);
        }

    }
}

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::Zeroizing;

use crate::channel::{ChannelId, ModeratorId};
use crate::kdf;
use crate::model::KerId;
pub use ops::{decode_plain, encode_plain, KerCategory, KerInfo, KerJoin, KerRole, KerRoomEntry, Op, Overwrite, PLAIN_BUCKETS};
pub use state::{KerLog, KerState, LogEntry, Top};

pub const ENTRY_KEY_INFO: &[u8] = b"qxp/ker-entry/v1";
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
/// `key_epoch ‖ salt ‖ tag` around the plaintext.
pub const SEALED_OVERHEAD: usize = 4 + SALT_LEN + TAG_LEN;
/// Display name of the root's certificate of the owner key and of every
/// other staff key: the class of the key.
pub const CLASS_OWNER: &str = "owner";
pub const CLASS_STAFF: &str = "staff";
/// Name and description of a state log's genesis: the real ones are in
/// the encrypted state.
pub const GENESIS_TEXT: &str = "ker";

/// Why an entry of the state log does not count. Each is counted apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KerRule {
    /// Not the one canonical encoding.
    Malformed,
    /// Something this version does not know, written by a later one. The
    /// state stops there: to go on without it would judge rights otherwise
    /// than the devices that know it.
    UnknownOp,
    /// The plaintext names another Kêr.
    ForeignKer,
    /// No read key of that epoch, or the AEAD does not open.
    Unreadable,
    /// A post, retract or root retract: a state log holds none.
    ClearEntry,
    /// A staff certificate whose name is neither `owner` nor `staff`.
    StaffClass,
    /// An owner certificate while another owner key is unrevoked.
    SecondOwner,
    /// Not a Kêr log: its genesis is not the literal `ker`, or an entry
    /// comes before it.
    NotKer,
    /// Signed by a key that is not certified, or revoked before this entry.
    UnknownStaff,
    /// Signed by a revoked key with a sequence number past its cut-off.
    Revoked,
    /// One op of the entry needs a right its signer lacks.
    NoRight,
    /// A room under the id of a deleted one.
    Reused,
    /// More bans than a list holds.
    BanCap,
    /// The log layer refused the entry (its own error is counted there).
    Channel,
    // `cert_valid`, in the order of its steps.
    /// Membership certificate of another version or Kêr, or for another
    /// member than the one it is shown for.
    CertForeign,
    /// Membership certificate: issuer not certified, revoked, without
    /// `APPROVE`, or issue day outside the issuer's validity.
    CertIssuer,
    /// Membership certificate signature invalid.
    CertSignature,
    /// Membership certificate of a banned member.
    Banned,
    /// Membership certificate superseded by a later `Reassign`.
    CertSuperseded,
    /// Membership certificate expired at the judging state.
    CertExpired,
    /// Membership certificate validity above 90 days.
    CertTooLong,
    /// Membership certificate role not defined, or not assignable by issuer.
    CertRole,
    /// Dated after the day it is judged on: a certificate of the future
    /// would outlive the `Reassign` meant to cancel it, and a `Reassign` of
    /// the future would cancel those still to be issued.
    FutureDated,
}

/// Where a sealed entry sits: what its signature covers besides the
/// sealed bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedAt {
    pub channel: ChannelId,
    pub staff: ModeratorId,
    pub seq: u64,
    pub day: u32,
}

impl SealedAt {
    fn aad(&self, key_epoch: u32) -> Vec<u8> {
        let mut aad = Vec::with_capacity(32 + 32 + 8 + 4 + 4);
        aad.extend_from_slice(&self.channel.0);
        aad.extend_from_slice(&self.staff.0);
        aad.extend_from_slice(&self.seq.to_be_bytes());
        aad.extend_from_slice(&self.day.to_be_bytes());
        aad.extend_from_slice(&key_epoch.to_be_bytes());
        aad
    }
}

fn entry_key(read_key: &[u8; 32], salt: &[u8]) -> Result<ChaCha20Poly1305, KerRule> {
    let k = Zeroizing::new(kdf::hkdf::<32>(read_key, salt, ENTRY_KEY_INFO).map_err(|_| KerRule::Unreadable)?);
    Ok(ChaCha20Poly1305::new((&*k).into()))
}

/// Seals `ops` of the Kêr `ker` under `read_key` of epoch `key_epoch`.
///
/// # Errors
/// `Malformed` for ops that have no canonical plaintext; `Unreadable` if
/// no random salt or key can be made.
pub fn seal(read_key: &[u8; 32], key_epoch: u32, at: &SealedAt, ker: &KerId, ops: &[Op]) -> Result<Vec<u8>, KerRule> {
    seal_plain(read_key, key_epoch, at, &Zeroizing::new(encode_plain(ker, ops)?))
}

/// Seals a plaintext as given (tests seal hostile ones).
pub(crate) fn seal_plain(read_key: &[u8; 32], key_epoch: u32, at: &SealedAt, plain: &[u8]) -> Result<Vec<u8>, KerRule> {
    let salt = kdf::random::<SALT_LEN>().map_err(|_| KerRule::Unreadable)?;
    let aad = at.aad(key_epoch);
    let ct = entry_key(read_key, &salt)?.encrypt(&[0u8; 12].into(), Payload { msg: plain, aad: &aad }).map_err(|_| KerRule::Unreadable)?;
    let mut out = Vec::with_capacity(SEALED_OVERHEAD + plain.len());
    out.extend_from_slice(&key_epoch.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a sealed entry with the read keys known, by epoch, and decodes
/// its ops.
///
/// # Errors
/// `Malformed` for a length that is no bucket; `Unreadable` for an epoch
/// without a key or a box that does not open; then the errors of
/// [`decode_plain`].
pub fn open(read_keys: &[Zeroizing<[u8; 32]>], at: &SealedAt, ker: &KerId, sealed: &[u8]) -> Result<Vec<Op>, KerRule> {
    if !PLAIN_BUCKETS.iter().any(|b| b + SEALED_OVERHEAD == sealed.len()) {
        return Err(KerRule::Malformed);
    }
    let (epoch, rest) = sealed.split_at(4);
    let (salt, ct) = rest.split_at(SALT_LEN);
    let key_epoch = u32::from_be_bytes([epoch[0], epoch[1], epoch[2], epoch[3]]);
    let read_key = usize::try_from(key_epoch).ok().and_then(|e| read_keys.get(e)).ok_or(KerRule::Unreadable)?;
    let aad = at.aad(key_epoch);
    let plain = Zeroizing::new(entry_key(read_key, salt)?.decrypt(&[0u8; 12].into(), Payload { msg: ct, aad: &aad }).map_err(|_| KerRule::Unreadable)?);
    decode_plain(ker, &plain)
}

//! Bringing a paired device into the user's conversations
//! (steps 2 and 3).
//!
//! Everything below travels inside the household, so the Poste sees
//! anonymous deposits and objects and never which conversations one user
//! holds; contacts see only the Add commit in their conversation.
//!
//! ```text
//! E -> N  Conversations   group id, contact key and kind of each conversation
//! N -> E  KeyRequest      a fresh ML-DSA-44 key per conversation
//! E -> N  Certificates    CK_c-signed certificate of each key (ordinary role)
//! N -> *  KeyPackages     one KeyPackage per conversation
//! M -> N  Welcomes        where to fetch the Welcome of each conversation
//!
//! D -> E  PoolRequest     fresh keys for conversations not started yet
//! E -> D  PoolGrant       per key: an invitation secret (the conversation
//!                         id derives from it) and the certificate under a
//!                         new contact key derived from IK
//! D -> E  PoolUsed        conversations started from the pool
//!
//! D -> E  Recertify       keys E certified for D under a contact key
//!                         rotated since, to certify again under the
//!                         current one (answered with Certificates)
//! ```
//!
//! `E` is an authority device (it holds the contact keys), `N` the new
//! device, `M` any device of the user already in that conversation, which
//! proposes and commits the Add by reference at a random time within six
//! hours unless the user asks for "now".
//!
//! The pool (`D` any household device) lets an ordinary device start a
//! conversation while no authority device is online: the certificate binds
//! the conversation id, so the id is fixed when the certificate is signed.
//! Joining a conversation someone else started goes through a delegated
//! acceptance capability ([`super::delegate`]) while no authority device
//! is online.
//!
//! Each refusal has its own [`EnrolRefusal`] and is counted by the side
//! that refused it. What the authority device must remember across
//! restarts (keys certified, daily budget, revoked devices, the pool) is
//! [`Issuer::records`].

use std::collections::{HashMap, HashSet};

use openmls::prelude::KeyPackage;
use serde::{Deserialize, Serialize};

use super::cert::{verify_member_credential, CertFault, DeviceConvCert, DeviceRole, CERT_VALIDITY_DAYS, MEMBER_CREDENTIAL_LEN};
use super::group::{validate_key_package, DeviceGroup, DeviceLeaf, HouseholdError, LeafKey, Refusal, Roster};
use super::restore::contact_key_for;
use crate::bundle::Carried;
use crate::mls::Provider;
use crate::sig::{IdentityKey, MLDSA44_PK_LEN, SLHDSA_PK_LEN};
use crate::{kdf, CoreError, Result};

/// Conversations in one payload; a user with more sends several.
pub const MAX_BATCH: usize = 256;
/// Longest KeyPackage accepted in a payload (one leaf with the PQ suite is
/// about 16 KB).
pub const MAX_KEY_PACKAGE_LEN: usize = 32 * 1024;
/// Longest wait before a sponsor commits an Add: spreads the add times of
/// one device across conversations so that members of two conversations
/// cannot match them.
pub const ADD_JITTER_MS: u64 = 6 * 3_600_000;
/// Unused pool certificates one device may hold.
pub const POOL_SIZE: usize = 32;

const VERSION: u8 = 1;
const ENTRY_LEN: usize = 32 + SLHDSA_PK_LEN + 1;
const KEY_ENTRY_LEN: usize = 32 + MLDSA44_PK_LEN;
const POOL_ENTRY_LEN: usize = 32 + MEMBER_CREDENTIAL_LEN;
const LONGEST_CARRIED: usize = 2 + crate::bundle::MANIFEST_LEN;
const RECORDS_VERSION: u8 = 1;

const KIND_ONE_TO_ONE: u8 = 1;
const KIND_GROUP: u8 = 2;

pub(super) fn kind_code(roster: Roster) -> Result<u8> {
    match roster {
        Roster::OneToOne => Ok(KIND_ONE_TO_ONE),
        Roster::Group => Ok(KIND_GROUP),
        Roster::Household { .. } => Err(CoreError::Invalid),
    }
}

pub(super) fn kind_of(code: u8) -> Result<Roster> {
    match code {
        KIND_ONE_TO_ONE => Ok(Roster::OneToOne),
        KIND_GROUP => Ok(Roster::Group),
        _ => Err(CoreError::Invalid),
    }
}

/// A household device as the authority device knows it: the SHA-256 of
/// its household signature key. Not its leaf index, which MLS gives to
/// the next device added after a removal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceId([u8; 32]);

impl DeviceId {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(super) const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn of_key(household_signature_key: &[u8]) -> Self {
        Self(kdf::sha256(&[household_signature_key]))
    }

    /// The device at `leaf` of the household group, as MLS authenticated
    /// the message it sent.
    #[must_use]
    pub fn at(household: &DeviceGroup, leaf: u32) -> Option<Self> {
        household.signature_key_at(leaf).map(|k| Self::of_key(&k))
    }
}

/// The MLS group id of one conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GroupId([u8; 32]);

impl GroupId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConversationEntry {
    pub group_id: GroupId,
    pub contact_key: [u8; SLHDSA_PK_LEN],
    /// [`Roster::OneToOne`] or [`Roster::Group`].
    pub roster: Roster,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub group_id: GroupId,
    pub device_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertEntry {
    pub group_id: GroupId,
    /// Leaf credential identity: `CK_pub ‖ certificate`.
    pub credential: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackageEntry {
    pub group_id: GroupId,
    pub key_package: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeEntry {
    pub group_id: GroupId,
    pub welcome: Carried,
}

/// A pool certificate: the conversation id derives from `secret`
/// ([`crate::envelope::invite_keys`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolEntry {
    pub secret: [u8; 32],
    /// Leaf credential identity: `CK_pub ‖ certificate`.
    pub credential: Vec<u8>,
}

/// One household application message of the enrolment or the pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Conversations(Vec<ConversationEntry>),
    KeyRequest(Vec<KeyEntry>),
    Certificates(Vec<CertEntry>),
    KeyPackages(Vec<KeyPackageEntry>),
    Welcomes(Vec<WelcomeEntry>),
    PoolRequest(Vec<Vec<u8>>),
    PoolGrant(Vec<PoolEntry>),
    PoolUsed(Vec<GroupId>),
    Recertify(Vec<KeyEntry>),
    Transparency(Vec<KtEntry>),
}

/// Key-transparency state of a 1:1 the authority device gives a new
/// device of the household: the key of the conversation's labels, our
/// side, and the contact keys of each side so far, oldest first (the last
/// one in use).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KtEntry {
    pub group_id: GroupId,
    pub key: [u8; 32],
    pub role: crate::translog::KtRole,
    pub own: Vec<[u8; 32]>,
    pub peer: Vec<[u8; 32]>,
}

/// Contact keys of one side a [`KtEntry`] carries at most (the most
/// generations a check reads).
pub const MAX_KT_KEYS: usize = 64;

fn put_keys(out: &mut Vec<u8>, keys: &[[u8; 32]]) -> Result<()> {
    if keys.is_empty() || keys.len() > MAX_KT_KEYS {
        return Err(CoreError::Invalid);
    }
    out.push(u8::try_from(keys.len()).map_err(|_| CoreError::Invalid)?);
    for k in keys {
        out.extend_from_slice(k);
    }
    Ok(())
}

fn take_keys(r: &mut Reader<'_>) -> Result<Vec<[u8; 32]>> {
    let n = usize::from(r.take(1)?[0]);
    if n == 0 || n > MAX_KT_KEYS {
        return Err(CoreError::Invalid);
    }
    (0..n).map(|_| r.take(32)?.try_into().map_err(|_| CoreError::Invalid)).collect()
}

const TAG_CONVERSATIONS: u8 = 1;
const TAG_KEY_REQUEST: u8 = 2;
const TAG_CERTIFICATES: u8 = 3;
const TAG_KEY_PACKAGES: u8 = 4;
const TAG_WELCOMES: u8 = 5;
const TAG_POOL_REQUEST: u8 = 6;
const TAG_POOL_GRANT: u8 = 7;
const TAG_POOL_USED: u8 = 8;
const TAG_RECERTIFY: u8 = 9;
const TAG_TRANSPARENCY: u8 = 10;

pub(super) fn put_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
    out.extend_from_slice(&u32::try_from(len).map_err(|_| CoreError::Invalid)?.to_be_bytes());
    Ok(())
}

pub(super) struct Reader<'a> {
    pub(super) rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.rest.split_at_checked(n).ok_or(CoreError::Invalid)?;
        self.rest = rest;
        Ok(head)
    }

    pub(super) fn group_id(&mut self) -> Result<GroupId> {
        Ok(GroupId(self.take(32)?.try_into().map_err(|_| CoreError::Invalid)?))
    }

    /// A `u32` length, then that many bytes, at most `max`.
    pub(super) fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| CoreError::Invalid)?);
        let len = usize::try_from(len).map_err(|_| CoreError::Invalid)?;
        if len == 0 || len > max {
            return Err(CoreError::Invalid);
        }
        self.take(len)
    }
}

impl Payload {
    fn entries(&self) -> usize {
        match self {
            Self::Conversations(v) => v.len(),
            Self::KeyRequest(v) | Self::Recertify(v) => v.len(),
            Self::Certificates(v) => v.len(),
            Self::KeyPackages(v) => v.len(),
            Self::Welcomes(v) => v.len(),
            Self::PoolRequest(v) => v.len(),
            Self::PoolGrant(v) => v.len(),
            Self::PoolUsed(v) => v.len(),
            Self::Transparency(v) => v.len(),
        }
    }

    /// `version ‖ tag ‖ count u16 ‖ entries`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let count = self.entries();
        if count == 0 || count > MAX_BATCH {
            return Err(CoreError::Invalid);
        }
        let tag = match self {
            Self::Conversations(_) => TAG_CONVERSATIONS,
            Self::KeyRequest(_) => TAG_KEY_REQUEST,
            Self::Certificates(_) => TAG_CERTIFICATES,
            Self::KeyPackages(_) => TAG_KEY_PACKAGES,
            Self::Welcomes(_) => TAG_WELCOMES,
            Self::PoolRequest(_) => TAG_POOL_REQUEST,
            Self::PoolGrant(_) => TAG_POOL_GRANT,
            Self::PoolUsed(_) => TAG_POOL_USED,
            Self::Recertify(_) => TAG_RECERTIFY,
            Self::Transparency(_) => TAG_TRANSPARENCY,
        };
        let mut out = vec![VERSION, tag];
        out.extend_from_slice(&u16::try_from(count).map_err(|_| CoreError::Invalid)?.to_be_bytes());
        match self {
            Self::Conversations(v) => {
                for e in v {
                    out.extend_from_slice(&e.group_id.0);
                    out.extend_from_slice(&e.contact_key);
                    out.push(kind_code(e.roster)?);
                }
            }
            Self::KeyRequest(v) | Self::Recertify(v) => {
                for e in v {
                    if e.device_key.len() != MLDSA44_PK_LEN {
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(&e.group_id.0);
                    out.extend_from_slice(&e.device_key);
                }
            }
            Self::Certificates(v) => {
                for e in v {
                    if e.credential.len() != MEMBER_CREDENTIAL_LEN {
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(&e.group_id.0);
                    out.extend_from_slice(&e.credential);
                }
            }
            Self::KeyPackages(v) => {
                for e in v {
                    if e.key_package.is_empty() || e.key_package.len() > MAX_KEY_PACKAGE_LEN {
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(&e.group_id.0);
                    put_len(&mut out, e.key_package.len())?;
                    out.extend_from_slice(&e.key_package);
                }
            }
            Self::Welcomes(v) => {
                for e in v {
                    let carried = e.welcome.encode();
                    if !matches!(e.welcome, Carried::Chunked { .. }) {
                        // A conversation Welcome always comes as a bundle:
                        // its ratchet tree alone is larger than a message.
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(&e.group_id.0);
                    put_len(&mut out, carried.len())?;
                    out.extend_from_slice(&carried);
                }
            }
            Self::PoolRequest(v) => {
                for key in v {
                    if key.len() != MLDSA44_PK_LEN {
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(key);
                }
            }
            Self::PoolGrant(v) => {
                for e in v {
                    if e.credential.len() != MEMBER_CREDENTIAL_LEN {
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(&e.secret);
                    out.extend_from_slice(&e.credential);
                }
            }
            Self::PoolUsed(v) => {
                for g in v {
                    out.extend_from_slice(&g.0);
                }
            }
            Self::Transparency(v) => {
                for e in v {
                    out.extend_from_slice(&e.group_id.0);
                    out.extend_from_slice(&e.key);
                    out.push(e.role.code());
                    put_keys(&mut out, &e.own)?;
                    put_keys(&mut out, &e.peer)?;
                }
            }
        }
        Ok(out)
    }

    /// Strict decoder: known version and tag, 1..=[`MAX_BATCH`] entries,
    /// fixed sizes where they are fixed, nothing left over.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { rest: bytes };
        let head = r.take(4)?;
        if head[0] != VERSION {
            return Err(CoreError::Invalid);
        }
        let count = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if count == 0 || count > MAX_BATCH {
            return Err(CoreError::Invalid);
        }
        let payload = match head[1] {
            TAG_CONVERSATIONS => {
                if r.rest.len() != count * ENTRY_LEN {
                    return Err(CoreError::Invalid);
                }
                let mut v = Vec::with_capacity(count);
                for _ in 0..count {
                    let group_id = r.group_id()?;
                    let contact_key = r.take(SLHDSA_PK_LEN)?.try_into().map_err(|_| CoreError::Invalid)?;
                    let roster = kind_of(r.take(1)?[0])?;
                    v.push(ConversationEntry { group_id, contact_key, roster });
                }
                Self::Conversations(v)
            }
            TAG_KEY_REQUEST | TAG_RECERTIFY => {
                if r.rest.len() != count * KEY_ENTRY_LEN {
                    return Err(CoreError::Invalid);
                }
                let mut v = Vec::with_capacity(count);
                for _ in 0..count {
                    let group_id = r.group_id()?;
                    v.push(KeyEntry { group_id, device_key: r.take(MLDSA44_PK_LEN)?.to_vec() });
                }
                if head[1] == TAG_RECERTIFY {
                    Self::Recertify(v)
                } else {
                    Self::KeyRequest(v)
                }
            }
            TAG_CERTIFICATES => {
                if r.rest.len() != count * (32 + MEMBER_CREDENTIAL_LEN) {
                    return Err(CoreError::Invalid);
                }
                let mut v = Vec::with_capacity(count);
                for _ in 0..count {
                    let group_id = r.group_id()?;
                    v.push(CertEntry { group_id, credential: r.take(MEMBER_CREDENTIAL_LEN)?.to_vec() });
                }
                Self::Certificates(v)
            }
            TAG_KEY_PACKAGES => {
                let mut v = Vec::new();
                for _ in 0..count {
                    let group_id = r.group_id()?;
                    v.push(KeyPackageEntry { group_id, key_package: r.bytes(MAX_KEY_PACKAGE_LEN)?.to_vec() });
                }
                Self::KeyPackages(v)
            }
            TAG_WELCOMES => {
                let mut v = Vec::new();
                for _ in 0..count {
                    let group_id = r.group_id()?;
                    let welcome = Carried::decode(r.bytes(LONGEST_CARRIED)?).map_err(|_| CoreError::Invalid)?;
                    if !matches!(welcome, Carried::Chunked { .. }) {
                        return Err(CoreError::Invalid);
                    }
                    v.push(WelcomeEntry { group_id, welcome });
                }
                Self::Welcomes(v)
            }
            TAG_POOL_REQUEST => {
                if r.rest.len() != count * MLDSA44_PK_LEN {
                    return Err(CoreError::Invalid);
                }
                let mut v = Vec::with_capacity(count);
                for _ in 0..count {
                    v.push(r.take(MLDSA44_PK_LEN)?.to_vec());
                }
                Self::PoolRequest(v)
            }
            TAG_POOL_GRANT => {
                if r.rest.len() != count * POOL_ENTRY_LEN {
                    return Err(CoreError::Invalid);
                }
                let mut v = Vec::with_capacity(count);
                for _ in 0..count {
                    let secret = r.take(32)?.try_into().map_err(|_| CoreError::Invalid)?;
                    v.push(PoolEntry { secret, credential: r.take(MEMBER_CREDENTIAL_LEN)?.to_vec() });
                }
                Self::PoolGrant(v)
            }
            TAG_TRANSPARENCY => {
                let mut v = Vec::new();
                for _ in 0..count {
                    let group_id = r.group_id()?;
                    let key = r.take(32)?.try_into().map_err(|_| CoreError::Invalid)?;
                    let role = crate::translog::KtRole::from_code(r.take(1)?[0]).ok_or(CoreError::Invalid)?;
                    v.push(KtEntry { group_id, key, role, own: take_keys(&mut r)?, peer: take_keys(&mut r)? });
                }
                Self::Transparency(v)
            }
            TAG_POOL_USED => {
                if r.rest.len() != count * 32 {
                    return Err(CoreError::Invalid);
                }
                let mut v = Vec::with_capacity(count);
                for _ in 0..count {
                    v.push(r.group_id()?);
                }
                Self::PoolUsed(v)
            }
            _ => return Err(CoreError::Invalid),
        };
        if !r.rest.is_empty() {
            return Err(CoreError::Invalid);
        }
        Ok(payload)
    }
}

/// Why one entry or one payload of the enrolment was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnrolRefusal {
    /// A conversation this authority device holds no contact key for.
    UnknownConversation,
    /// The same conversation twice in one payload.
    DuplicateConversation,
    /// A key this authority device already certified (under the current
    /// contact key, for a recertification).
    ReplayedKey,
    /// A recertification of a key this authority device never certified
    /// for that device and conversation.
    UnknownKey,
    /// This household device already got a certificate for this
    /// conversation today.
    DailyBudget,
    /// A certificate or Welcome for a conversation this device never asked
    /// to join.
    Unrequested,
    /// The certificate is not for the key, conversation or contact key
    /// this device asked for.
    BadCertificate(CertFault),
    /// The conversation's policy or certificate check refused the
    /// KeyPackage or the Welcome.
    Refused(Refusal),
    /// A KeyPackage or Welcome that does not parse or verify as MLS.
    Malformed,
    /// A KeyPackage of a device of another person.
    ForeignDevice,
    /// The KeyPackage's leaf is already in the conversation (a replayed or
    /// stale offer).
    AlreadyMember,
    /// A payload of another step than the one expected.
    WrongStep,
    /// From a household device that was removed.
    Revoked,
    /// More unused pool certificates than [`POOL_SIZE`].
    PoolFull,
    /// An acceptance capability that does not verify, or was issued to
    /// another device.
    BadCapability,
    /// A use past the acceptances the capability allows.
    Exhausted,
    /// A use minted outside the capability's validity.
    CapabilityExpired,
    /// A use of a capability the authority device withdrew.
    Withdrawn,
    /// A capability use reported a second time.
    ReplayedUse,
}

fn refusal_of(e: HouseholdError) -> EnrolRefusal {
    match e {
        HouseholdError::Refused(r) => EnrolRefusal::Refused(r),
        HouseholdError::Core(_) => EnrolRefusal::Malformed,
    }
}

/// Why the issuer certified nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum CertifyError {
    Refused(EnrolRefusal),
    /// Signing failed (no randomness): nothing was certified or recorded.
    Core(CoreError),
}

/// Refusals counted by one side (nothing is dropped silently).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refusals(HashMap<EnrolRefusal, u64>);

impl Refusals {
    pub(super) fn count(&mut self, r: EnrolRefusal) -> EnrolRefusal {
        *self.0.entry(r).or_insert(0) += 1;
        r
    }

    #[must_use]
    pub fn of(&self, r: EnrolRefusal) -> u64 {
        self.0.get(&r).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn total(&self) -> u64 {
        self.0.values().sum()
    }
}

/// One certificate the authority device issued, kept while it is valid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Issued {
    device: DeviceId,
    group: [u8; 32],
    key_hash: [u8; 32],
    day: u32,
    /// From the pool: unused, or started by the device as this kind.
    pool: Option<PoolUse>,
    /// The contact key that signed it, when known.
    contact_key: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum PoolUse {
    Unused,
    OneToOne,
    Group,
}

const UNUSED: Option<PoolUse> = Some(PoolUse::Unused);

/// What [`Issuer::records`] persists. No secret: contact keys are kept by
/// the caller, or derived again from `IK`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Records {
    issued: Vec<Issued>,
    /// `(device, conversation)` served on `served_day`.
    served: Vec<(DeviceId, [u8; 32])>,
    served_day: u32,
    /// Removed devices and the day of their removal.
    revoked: Vec<(DeviceId, u32)>,
}

/// What removing a device means in the user's conversations: the leaf to
/// remove in each (by the hash of its signature key), and the pool
/// conversations it never started, whose contact keys are dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Revocation {
    pub leaves: Vec<(GroupId, [u8; 32])>,
    pub unused_pool: Vec<GroupId>,
}

/// The authority device's side: the contact keys of its conversations
/// and what it certified.
pub struct Issuer {
    contact_keys: HashMap<GroupId, (IdentityKey, Roster)>,
    records: Records,
    refusals: Refusals,
}

impl Issuer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            contact_keys: HashMap::new(),
            records: Records::default(),
            refusals: Refusals::default(),
        }
    }

    /// Continues from [`Issuer::records`] saved earlier.
    pub fn from_records(bytes: &[u8]) -> Result<Self> {
        let (&version, body) = bytes.split_first().ok_or(CoreError::Invalid)?;
        if version != RECORDS_VERSION {
            return Err(CoreError::Invalid);
        }
        let records = postcard::from_bytes(body).map_err(|_| CoreError::Serialization)?;
        Ok(Self {
            contact_keys: HashMap::new(),
            records,
            refusals: Refusals::default(),
        })
    }

    /// Replay records to persist after each change (a restart must not
    /// let a replayed request get a second certificate).
    pub fn records(&self) -> Result<Vec<u8>> {
        let mut out = vec![RECORDS_VERSION];
        out.extend_from_slice(&postcard::to_allocvec(&self.records).map_err(|_| CoreError::Serialization)?);
        Ok(out)
    }

    /// Holds again, after a restart, the contact keys of the pool
    /// conversations in the records (derived from `ik`); returns how many.
    pub fn hold_pool(&mut self, ik: &IdentityKey) -> Result<usize> {
        let mut held = 0;
        for i in &self.records.issued {
            let roster = match i.pool {
                None => continue,
                Some(PoolUse::Group) => Roster::Group,
                Some(PoolUse::Unused | PoolUse::OneToOne) => Roster::OneToOne,
            };
            let g = GroupId(i.group);
            self.contact_keys.insert(g, (contact_key_for(ik, &g)?, roster));
            held += 1;
        }
        Ok(held)
    }

    pub fn hold(&mut self, group_id: GroupId, roster: Roster, contact_key: IdentityKey) {
        self.contact_keys.insert(group_id, (contact_key, roster));
    }

    #[must_use]
    pub fn refusals(&self) -> &Refusals {
        &self.refusals
    }

    fn is_revoked(&self, device: DeviceId) -> bool {
        self.records.revoked.iter().any(|(d, _)| *d == device)
    }

    fn knows_key(&self, hash: &[u8; 32]) -> bool {
        self.records.issued.iter().any(|i| i.key_hash == *hash)
    }

    /// The conversations offered to a new device, in batches.
    #[must_use]
    pub fn conversations(&self) -> Vec<Payload> {
        let mut all: Vec<ConversationEntry> = self
            .contact_keys
            .iter()
            .filter(|(g, _)| !self.records.issued.iter().any(|i| i.group == g.0 && i.pool == UNUSED))
            .map(|(g, (ck, roster))| ConversationEntry { group_id: *g, contact_key: ck.public(), roster: *roster })
            .collect();
        all.sort_unstable_by_key(|e| e.group_id.0);
        all.chunks(MAX_BATCH).map(|c| Payload::Conversations(c.to_vec())).collect()
    }

    /// Certifies the keys a household device asked for. One bad entry
    /// refuses the whole request: an honest device never sends one, so the
    /// request is either forged or replayed.
    ///
    /// `requester` is the household device the request came from, as MLS
    /// authenticated it; `today` bounds the certificates' validity.
    pub fn certify(&mut self, requester: DeviceId, payload: &Payload, today: u32) -> std::result::Result<Payload, CertifyError> {
        let Payload::KeyRequest(entries) = payload else {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::WrongStep)));
        };
        self.forget_before(today);
        if self.is_revoked(requester) {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::Revoked)));
        }
        let mut seen = HashSet::new();
        for e in entries {
            if !self.contact_keys.contains_key(&e.group_id) {
                return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::UnknownConversation)));
            }
            if !seen.insert(e.group_id) {
                return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::DuplicateConversation)));
            }
            if self.knows_key(&kdf::sha256(&[e.device_key.as_slice()])) {
                return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::ReplayedKey)));
            }
            if self.records.served.contains(&(requester, e.group_id.0)) {
                return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::DailyBudget)));
            }
        }
        self.grant(requester, entries, today)
    }

    /// Signs one certificate per entry under the conversation's current
    /// contact key and records it.
    fn grant(&mut self, requester: DeviceId, entries: &[KeyEntry], today: u32) -> std::result::Result<Payload, CertifyError> {
        let mut jobs = Vec::with_capacity(entries.len());
        for e in entries {
            let (ck, _) = self
                .contact_keys
                .get(&e.group_id)
                .ok_or(CertifyError::Refused(EnrolRefusal::UnknownConversation))?;
            jobs.push((ck, e.group_id, e.device_key.as_slice()));
        }
        let certs = sign_all(&jobs, today).map_err(CertifyError::Core)?;
        for (e, (ck, _, _)) in entries.iter().zip(&jobs) {
            self.records.issued.push(Issued {
                device: requester,
                group: e.group_id.0,
                key_hash: kdf::sha256(&[e.device_key.as_slice()]),
                day: today,
                pool: None,
                contact_key: Some(ck.public()),
            });
            self.records.served.push((requester, e.group_id.0));
        }
        Ok(Payload::Certificates(certs.into_iter().map(|(group_id, credential)| CertEntry { group_id, credential }).collect()))
    }

    /// Certifies again, under the conversation's current contact key, leaf
    /// keys this authority device certified for `requester` under a key
    /// rotated since: the sibling keeps its leaf key, conversation and
    /// role, and its certificate no longer depends on the old key. Once
    /// per rotation, which bounds it without the daily budget (a sibling
    /// certified today must follow a rotation made today); otherwise the
    /// checks of [`Self::certify`] apply, and one bad entry refuses the
    /// whole request.
    pub fn recertify(&mut self, requester: DeviceId, payload: &Payload, today: u32) -> std::result::Result<Payload, CertifyError> {
        let Payload::Recertify(entries) = payload else {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::WrongStep)));
        };
        self.forget_before(today);
        if self.is_revoked(requester) {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::Revoked)));
        }
        let mut seen = HashSet::new();
        for e in entries {
            let Some((ck, _)) = self.contact_keys.get(&e.group_id) else {
                return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::UnknownConversation)));
            };
            if !seen.insert(e.group_id) {
                return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::DuplicateConversation)));
            }
            let current = ck.public();
            let hash = kdf::sha256(&[e.device_key.as_slice()]);
            let mut rotated = false;
            for i in self.records.issued.iter().filter(|i| i.device == requester && i.group == e.group_id.0 && i.key_hash == hash) {
                match i.contact_key {
                    Some(k) if kdf::ct_eq(&k, &current) => {
                        return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::ReplayedKey)));
                    }
                    Some(_) => rotated = true,
                    // Version 1 records do not say which key signed it.
                    None => {}
                }
            }
            if !rotated {
                return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::UnknownKey)));
            }
        }
        self.grant(requester, entries, today)
    }

    /// Certifies pool keys of a household device: each under a new
    /// conversation id and a contact key derived from `ik` for it (so a
    /// restore from the 24 words finds the same key).
    pub fn fill_pool(&mut self, ik: &IdentityKey, requester: DeviceId, payload: &Payload, today: u32) -> std::result::Result<Payload, CertifyError> {
        let Payload::PoolRequest(keys) = payload else {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::WrongStep)));
        };
        self.forget_before(today);
        if self.is_revoked(requester) {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::Revoked)));
        }
        let mut hashes = HashSet::new();
        for key in keys {
            let hash = kdf::sha256(&[key.as_slice()]);
            if self.knows_key(&hash) || !hashes.insert(hash) {
                return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::ReplayedKey)));
            }
        }
        let unused = self.records.issued.iter().filter(|i| i.device == requester && i.pool == UNUSED).count();
        if unused + keys.len() > POOL_SIZE {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::PoolFull)));
        }
        let mut drawn = Vec::with_capacity(keys.len());
        for _ in keys {
            let secret: [u8; 32] = kdf::random().map_err(CertifyError::Core)?;
            let group_id = GroupId(crate::envelope::invite_keys(&secret).map_err(CertifyError::Core)?.group_id);
            let ck = contact_key_for(ik, &group_id).map_err(CertifyError::Core)?;
            drawn.push((secret, group_id, ck));
        }
        let jobs: Vec<(&IdentityKey, GroupId, &[u8])> = drawn.iter().zip(keys).map(|((_, g, ck), key)| (ck, *g, key.as_slice())).collect();
        let certs = sign_all(&jobs, today).map_err(CertifyError::Core)?;
        let mut grant = Vec::with_capacity(keys.len());
        for (((secret, group_id, ck), key), (_, credential)) in drawn.into_iter().zip(keys).zip(certs) {
            self.records.issued.push(Issued {
                device: requester,
                group: group_id.0,
                key_hash: kdf::sha256(&[key.as_slice()]),
                day: today,
                pool: UNUSED,
                contact_key: Some(ck.public()),
            });
            // A pool conversation is 1:1 or a group; its kind is learnt
            // when another device of the user is enrolled into it.
            self.contact_keys.insert(group_id, (ck, Roster::OneToOne));
            grant.push(PoolEntry { secret, credential });
        }
        Ok(Payload::PoolGrant(grant))
    }

    /// Marks pool conversations as started by `requester`; their kind is
    /// `roster`. An id it was not granted is refused.
    pub fn pool_used(&mut self, requester: DeviceId, payload: &Payload, roster: Roster) -> std::result::Result<usize, EnrolRefusal> {
        let Payload::PoolUsed(ids) = payload else {
            return Err(self.refusals.count(EnrolRefusal::WrongStep));
        };
        if self.is_revoked(requester) {
            return Err(self.refusals.count(EnrolRefusal::Revoked));
        }
        let mut marked = 0;
        for g in ids {
            match self.records.issued.iter_mut().find(|i| i.device == requester && i.group == g.0 && i.pool == UNUSED) {
                Some(i) => {
                    i.pool = Some(if roster == Roster::Group { PoolUse::Group } else { PoolUse::OneToOne });
                    if let Some(entry) = self.contact_keys.get_mut(g) {
                        entry.1 = roster;
                    }
                    marked += 1;
                }
                None => {
                    self.refusals.count(EnrolRefusal::Unrequested);
                }
            }
        }
        Ok(marked)
    }

    /// Removes a household device: what it holds in each conversation,
    /// and the pool conversations it never started (their contact keys
    /// are dropped here, so nobody can be certified into them).
    pub fn revoke(&mut self, device: DeviceId, today: u32) -> Revocation {
        if !self.is_revoked(device) {
            self.records.revoked.push((device, today));
        }
        let mut out = Revocation::default();
        for i in self.records.issued.iter().filter(|i| i.device == device) {
            if i.pool == UNUSED {
                out.unused_pool.push(GroupId(i.group));
            } else {
                out.leaves.push((GroupId(i.group), i.key_hash));
            }
        }
        for g in &out.unused_pool {
            self.contact_keys.remove(g);
        }
        self.records.issued.retain(|i| !(i.device == device && i.pool == UNUSED));
        out.leaves.sort_unstable_by_key(|(g, _)| g.0);
        out
    }

    /// Keeps the records bounded: the daily budget only for today, a
    /// certified key and a revocation only while a certificate issued
    /// before it can still be presented.
    fn forget_before(&mut self, today: u32) {
        if today > self.records.served_day {
            self.records.served.clear();
            self.records.served_day = today;
        }
        self.records.issued.retain(|i| i.day.saturating_add(CERT_VALIDITY_DAYS) >= today);
        self.records.revoked.retain(|(_, day)| day.saturating_add(CERT_VALIDITY_DAYS) >= today);
    }
}

impl Default for Issuer {
    fn default() -> Self {
        Self::new()
    }
}

/// Signs one certificate per `(contact key, conversation, device key)`.
/// SLH-DSA-SHA2-128s signing is the slow step (hundreds of ms each), and
/// each conversation has its own contact key, so the signatures cannot be
/// batched under one; native builds spread them over the cores.
fn sign_all(jobs: &[(&IdentityKey, GroupId, &[u8])], today: u32) -> Result<Vec<(GroupId, Vec<u8>)>> {
    let sign = |(ck, g, key): &(&IdentityKey, GroupId, &[u8])| -> Result<(GroupId, Vec<u8>)> {
        let cert = DeviceConvCert::issue(ck, g.0, key, DeviceRole::Ordinary, today)?;
        Ok((*g, super::cert::member_credential(&ck.public(), &cert)))
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        if threads > 1 && jobs.len() > 1 {
            let per = jobs.len().div_ceil(threads);
            return std::thread::scope(|scope| {
                let handles: Vec<_> = jobs.chunks(per).map(|chunk| scope.spawn(move || chunk.iter().map(sign).collect::<Result<Vec<_>>>())).collect();
                let mut out = Vec::with_capacity(jobs.len());
                for h in handles {
                    out.extend(h.join().map_err(|_| CoreError::State("signing thread panicked"))??);
                }
                Ok(out)
            });
        }
    }
    jobs.iter().map(sign).collect()
}

struct Wanted {
    contact_key: [u8; SLHDSA_PK_LEN],
    roster: Roster,
    key: LeafKey,
}

/// What [`Enrollee::record`] persists: per conversation, the key drawn
/// for it (its signer stays in the MLS storage) and, once certified, its
/// credential. No secret.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolleeRecord {
    entries: Vec<EnrolleeEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct EnrolleeEntry {
    group_id: GroupId,
    contact_key: [u8; SLHDSA_PK_LEN],
    kind: u8,
    signature_public: Vec<u8>,
    credential: Option<Vec<u8>>,
}

/// A conversation the new device joined, with its leaf in it.
pub type Joined = (DeviceGroup, DeviceLeaf);

/// The new device's side.
pub struct Enrollee {
    wanted: HashMap<GroupId, Wanted>,
    leaves: HashMap<GroupId, (DeviceLeaf, Roster)>,
    refusals: Refusals,
}

impl Enrollee {
    /// Draws a fresh signature key per offered conversation (never one key
    /// for two conversations: members of both could link the device).
    pub fn request(offers: &[Payload]) -> Result<(Self, Vec<Payload>)> {
        let mut wanted = HashMap::new();
        for offer in offers {
            let Payload::Conversations(entries) = offer else {
                return Err(CoreError::Invalid);
            };
            for e in entries {
                if wanted.contains_key(&e.group_id) {
                    return Err(CoreError::Invalid);
                }
                wanted.insert(e.group_id, Wanted { contact_key: e.contact_key, roster: e.roster, key: LeafKey::generate()? });
            }
        }
        let mut keys: Vec<KeyEntry> = wanted
            .iter()
            .map(|(g, w)| KeyEntry { group_id: *g, device_key: w.key.public().to_vec() })
            .collect();
        keys.sort_unstable_by_key(|e| e.group_id.0);
        let requests = keys.chunks(MAX_BATCH).map(|c| Payload::KeyRequest(c.to_vec())).collect();
        Ok((
            Self {
                wanted,
                leaves: HashMap::new(),
                refusals: Refusals::default(),
            },
            requests,
        ))
    }

    #[must_use]
    pub fn refusals(&self) -> &Refusals {
        &self.refusals
    }

    /// Conversations still waiting for a certificate.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.wanted.len()
    }

    /// Nothing waits for a certificate or a Welcome.
    #[must_use]
    pub fn idle(&self) -> bool {
        self.wanted.is_empty() && self.leaves.is_empty()
    }

    /// Takes the certificates that match a request: the conversation, the
    /// key drawn for it and the contact key it was offered with. Each bad
    /// entry is refused and counted on its own; the good ones are kept.
    pub fn accept(&mut self, payload: &Payload, today: u32) -> std::result::Result<usize, EnrolRefusal> {
        let Payload::Certificates(entries) = payload else {
            return Err(self.refusals.count(EnrolRefusal::WrongStep));
        };
        let mut accepted = 0;
        for e in entries {
            let Some(w) = self.wanted.get(&e.group_id) else {
                self.refusals.count(EnrolRefusal::Unrequested);
                continue;
            };
            match verify_member_credential(&e.credential, w.key.public(), &e.group_id.0, today) {
                Ok(m) if m.contact_key == w.contact_key && m.role == DeviceRole::Ordinary => {}
                Ok(_) => {
                    self.refusals.count(EnrolRefusal::BadCertificate(CertFault::ForeignIdentity));
                    continue;
                }
                Err(f) => {
                    self.refusals.count(EnrolRefusal::BadCertificate(f));
                    continue;
                }
            }
            if let Some(w) = self.wanted.remove(&e.group_id) {
                self.leaves.insert(e.group_id, (w.key.certify(e.credential.clone()), w.roster));
                accepted += 1;
            }
        }
        Ok(accepted)
    }

    /// One fresh KeyPackage per certified conversation, in batches.
    pub fn key_packages(&self, provider: &Provider) -> Result<Vec<Payload>> {
        let mut entries = Vec::with_capacity(self.leaves.len());
        for (g, (leaf, roster)) in &self.leaves {
            entries.push(KeyPackageEntry { group_id: *g, key_package: leaf.key_package_for(provider, *roster)? });
        }
        entries.sort_unstable_by_key(|e| e.group_id.0);
        Ok(entries.chunks(MAX_BATCH).map(|c| Payload::KeyPackages(c.to_vec())).collect())
    }

    /// Keeps every drawn key's signer in the MLS storage and returns what
    /// [`Self::from_record`] needs to continue after a restart.
    pub fn record(&self, provider: &Provider) -> Result<EnrolleeRecord> {
        let mut entries = Vec::with_capacity(self.wanted.len() + self.leaves.len());
        for (g, w) in &self.wanted {
            w.key.store(provider)?;
            entries.push(EnrolleeEntry { group_id: *g, contact_key: w.contact_key, kind: kind_code(w.roster)?, signature_public: w.key.public().to_vec(), credential: None });
        }
        for (g, (leaf, roster)) in &self.leaves {
            leaf.store(provider)?;
            let contact_key = leaf.identity().get(..SLHDSA_PK_LEN).and_then(|k| k.try_into().ok()).ok_or(CoreError::Invalid)?;
            entries.push(EnrolleeEntry {
                group_id: *g,
                contact_key,
                kind: kind_code(*roster)?,
                signature_public: leaf.signature_public().to_vec(),
                credential: Some(leaf.identity().to_vec()),
            });
        }
        entries.sort_unstable_by_key(|e| e.group_id.0);
        Ok(EnrolleeRecord { entries })
    }

    /// Continues an enrolment from [`Self::record`].
    pub fn from_record(provider: &Provider, record: &EnrolleeRecord) -> Result<Self> {
        let mut wanted = HashMap::new();
        let mut leaves = HashMap::new();
        for e in &record.entries {
            let roster = kind_of(e.kind)?;
            match &e.credential {
                None => {
                    wanted.insert(e.group_id, Wanted { contact_key: e.contact_key, roster, key: LeafKey::load(provider, &e.signature_public)? });
                }
                Some(credential) => {
                    leaves.insert(e.group_id, (DeviceLeaf::restore(provider, &e.signature_public, credential.clone())?, roster));
                }
            }
        }
        Ok(Self { wanted, leaves, refusals: Refusals::default() })
    }

    /// Deletes the signers of the keys not taken yet (an enrolment given
    /// up or replaced).
    pub fn forget(self, provider: &Provider) -> Result<()> {
        for (_, w) in self.wanted {
            w.key.forget(provider)?;
        }
        for (_, (leaf, _)) in self.leaves {
            leaf.forget(provider)?;
        }
        Ok(())
    }

    /// The certified leaf of a conversation, still waiting to join.
    #[must_use]
    pub fn leaf(&self, group_id: &GroupId) -> Option<&DeviceLeaf> {
        self.leaves.get(group_id).map(|(leaf, _)| leaf)
    }

    /// Takes the certified leaf of a conversation, to join it by other
    /// means than [`Self::join`] (a client's own 1:1 groups).
    pub fn take_leaf(&mut self, group_id: &GroupId) -> Option<DeviceLeaf> {
        self.leaves.remove(group_id).map(|(leaf, _)| leaf)
    }

    /// Joins the conversations whose Welcome arrived (`welcomes` holds the
    /// fetched bytes of each [`WelcomeEntry`]). A Welcome for a
    /// conversation never asked for, or into another group, is refused.
    pub fn join(
        &mut self,
        provider: &Provider,
        welcomes: &[(GroupId, Vec<u8>)],
        today: u32,
    ) -> Vec<(GroupId, std::result::Result<Joined, EnrolRefusal>)> {
        let mut out = Vec::with_capacity(welcomes.len());
        for (g, bytes) in welcomes {
            let Some(&(_, roster)) = self.leaves.get(g) else {
                out.push((*g, Err(self.refusals.count(EnrolRefusal::Unrequested))));
                continue;
            };
            let joined = match DeviceGroup::join(provider, bytes, roster, today) {
                Ok(group) if group.id() == g.0 => Ok(group),
                Ok(_) => Err(EnrolRefusal::Unrequested),
                Err(e) => Err(refusal_of(e)),
            };
            match joined {
                Ok(group) => match self.leaves.remove(g) {
                    Some((leaf, _)) => out.push((*g, Ok((group, leaf)))),
                    None => out.push((*g, Err(self.refusals.count(EnrolRefusal::Unrequested)))),
                },
                Err(r) => out.push((*g, Err(self.refusals.count(r)))),
            }
        }
        out
    }
}

/// A conversation an ordinary device can start from the pool.
pub struct PoolSlot {
    /// Invitation secret; the conversation id derives from it.
    pub secret: [u8; 32],
    pub group_id: GroupId,
    pub contact_key: [u8; SLHDSA_PK_LEN],
    pub leaf: DeviceLeaf,
}

/// The pool on an ordinary device: keys waiting for certificates, then
/// slots ready to start a conversation.
pub struct Pool {
    waiting: Vec<LeafKey>,
    ready: Vec<PoolSlot>,
    refusals: Refusals,
}

impl Pool {
    #[must_use]
    pub fn new() -> Self {
        Self { waiting: Vec::new(), ready: Vec::new(), refusals: Refusals::default() }
    }

    #[must_use]
    pub fn refusals(&self) -> &Refusals {
        &self.refusals
    }

    #[must_use]
    pub fn ready(&self) -> usize {
        self.ready.len()
    }

    /// Fresh keys up to [`POOL_SIZE`] slots, or `None` when the pool is
    /// full.
    pub fn request(&mut self) -> Result<Option<Payload>> {
        let room = POOL_SIZE.saturating_sub(self.ready.len() + self.waiting.len());
        if room == 0 {
            return Ok(None);
        }
        let mut keys = Vec::with_capacity(room);
        for _ in 0..room {
            let key = LeafKey::generate()?;
            keys.push(key.public().to_vec());
            self.waiting.push(key);
        }
        Ok(Some(Payload::PoolRequest(keys)))
    }

    /// Takes the certificates that match a waiting key and the conversation
    /// id of their secret; each bad entry is refused and counted.
    pub fn accept(&mut self, payload: &Payload, today: u32) -> std::result::Result<usize, EnrolRefusal> {
        let Payload::PoolGrant(entries) = payload else {
            return Err(self.refusals.count(EnrolRefusal::WrongStep));
        };
        let mut accepted = 0;
        for e in entries {
            let Ok(keys) = crate::envelope::invite_keys(&e.secret) else {
                self.refusals.count(EnrolRefusal::Malformed);
                continue;
            };
            let found = self.waiting.iter().position(|k| {
                verify_member_credential(&e.credential, k.public(), &keys.group_id, today).is_ok_and(|m| m.role == DeviceRole::Ordinary)
            });
            let Some(at) = found else {
                self.refusals.count(EnrolRefusal::BadCertificate(CertFault::WrongKey));
                continue;
            };
            let key = self.waiting.swap_remove(at);
            let mut contact_key = [0u8; SLHDSA_PK_LEN];
            contact_key.copy_from_slice(&e.credential[..SLHDSA_PK_LEN]);
            self.ready.push(PoolSlot {
                secret: e.secret,
                group_id: GroupId(keys.group_id),
                contact_key,
                leaf: key.certify(e.credential.clone()),
            });
            accepted += 1;
        }
        Ok(accepted)
    }

    /// A slot for a new conversation; the caller tells the authority
    /// device with [`Payload::PoolUsed`].
    pub fn take(&mut self) -> Option<PoolSlot> {
        self.ready.pop()
    }
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

/// When a sponsor commits an Add.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Urgency {
    /// The user asked for the device in every conversation at once, and
    /// was told that contacts can then match the add times.
    Now,
    /// Uniform within [`ADD_JITTER_MS`].
    Spread,
}

/// The time at which to commit an Add received at `now_ms`.
pub fn add_time(now_ms: u64, urgency: Urgency) -> Result<u64> {
    match urgency {
        Urgency::Now => Ok(now_ms),
        Urgency::Spread => Ok(now_ms.saturating_add(kdf::random_below(ADD_JITTER_MS)?)),
    }
}

/// What a sponsor sends: the Add proposal and the commit that references
/// it, into the conversation, and the Welcome for the new device.
pub struct SponsoredAdd {
    pub proposal: Vec<u8>,
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
}

/// A device of the user already in the conversation.
pub struct Sponsor {
    refusals: Refusals,
}

impl Sponsor {
    #[must_use]
    pub fn new() -> Self {
        Self { refusals: Refusals::default() }
    }

    #[must_use]
    pub fn refusals(&self) -> &Refusals {
        &self.refusals
    }

    /// Checks an offered KeyPackage for `group`: valid for this
    /// conversation today, certified by our own contact key, and not a
    /// leaf the group already has.
    pub fn check(
        &mut self,
        provider: &Provider,
        group: &DeviceGroup,
        own_contact_key: &[u8; SLHDSA_PK_LEN],
        offer: &KeyPackageEntry,
        today: u32,
    ) -> std::result::Result<KeyPackage, EnrolRefusal> {
        if group.id() != offer.group_id.0 {
            return Err(self.refusals.count(EnrolRefusal::Unrequested));
        }
        let (kp, seen) = match validate_key_package(provider, &offer.key_package, group.roster(), &offer.group_id.0, today) {
            Ok(v) => v,
            Err(e) => return Err(self.refusals.count(refusal_of(e))),
        };
        if seen.owner != *own_contact_key {
            return Err(self.refusals.count(EnrolRefusal::ForeignDevice));
        }
        if group.has_signature_key(kp.leaf_node().signature_key().as_slice()) {
            return Err(self.refusals.count(EnrolRefusal::AlreadyMember));
        }
        Ok(kp)
    }

    /// Proposes the Add and commits it: the commit carries only a
    /// reference to the proposal. Both stay pending until the feed orders
    /// them.
    pub fn add(&mut self, provider: &Provider, group: &mut DeviceGroup, leaf: &DeviceLeaf, kp: &KeyPackage) -> Result<SponsoredAdd> {
        let proposal = group.propose_add(provider, leaf, kp)?;
        let (commit, welcome) = group.commit_proposals(provider, leaf)?;
        Ok(SponsoredAdd {
            proposal,
            commit,
            welcome: welcome.ok_or(CoreError::Mls("add without welcome"))?,
        })
    }
}

impl Default for Sponsor {
    fn default() -> Self {
        Self::new()
    }
}

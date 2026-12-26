//! Delegated acceptance: an ordinary device accepts someone else's
//! invitation while no authority device is online.
//!
//! The pool ([`super::enrol::Pool`]) only covers conversations the user
//! starts, because a pool certificate binds a conversation id fixed in
//! advance. An invitation from someone else carries its own id, so the
//! authority device hands each ordinary device a short-lived capability
//! instead: an `IK`-signed statement "device D may accept up to `uses`
//! invitations until `expires_day`", plus the contact keys it may use,
//! derived from `IK` and the capability (so the authority device, or a
//! restore from the 24 words, derives them again).
//!
//! ```text
//! E -> D  Grant       capability and its `uses` contact keys
//! D -> *  Used        per acceptance: capability, index, conversation,
//!                     the device's leaf key and the certificate it minted
//! E -> D  Withdrawn   the capability may no longer be used
//! D -> E  Queued      acceptances waiting for an authority device
//! E -> D  Certificates (enrolment payload) for the queued ones
//! ```
//!
//! Each contact key mints one certificate and is dropped. A capability
//! that is exhausted, expired or withdrawn queues the acceptance until an
//! authority device answers.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::cert::{member_credential, verify_member_credential, DeviceConvCert, DeviceRole, CERT_VALIDITY_DAYS, MEMBER_CREDENTIAL_LEN};
use super::enrol::{kind_code, kind_of, CertifyError, DeviceId, EnrolRefusal, GroupId, Issuer, KeyEntry, Payload, Reader, Refusals, MAX_BATCH};
use super::group::{DeviceLeaf, LeafKey, Roster};
use super::restore::contact_key_for;
use crate::translog::{sign_contact_key_revocation, KeyRevocation};
use crate::sig::{verify_identity, IdentityKey, MLDSA44_PK_LEN, SLHDSA_PK_LEN, SLHDSA_SIG_LEN};
use crate::{kdf, CoreError, Result};

/// Most acceptances one capability allows.
pub const MAX_ACCEPTANCES: u8 = 16;
/// Longest capability lifetime.
pub const CAPABILITY_DAYS: u32 = 30;

const CAPABILITY_CONTEXT: &[u8] = b"qxp/acceptance-capability/v1";
/// FIPS 205 context string.
const CAPABILITY_SIG_CONTEXT: &[u8] = b"qxp.2 acceptance capability";
const DELEGATED_KEY_DOMAIN: &[u8] = b"qxp/delegated-contact-key/v1";
const CAPABILITY_VERSION: u8 = 1;
const BODY_LEN: usize = 1 + 16 + 32 + 1 + 4 + 4;
pub const CAPABILITY_LEN: usize = BODY_LEN + SLHDSA_SIG_LEN;
/// Encoded SLH-DSA-SHA2-128s secret key.
const CONTACT_SECRET_LEN: usize = 64;
const USE_LEN: usize = 16 + 1 + 32 + 1 + MLDSA44_PK_LEN + MEMBER_CREDENTIAL_LEN;
const QUEUED_LEN: usize = 32 + 1 + MLDSA44_PK_LEN;
const RECORDS_VERSION: u8 = 1;

/// Household payload tags; the enrolment ones stay below 16.
const PAYLOAD_VERSION: u8 = 1;
const TAG_GRANT: u8 = 16;
const TAG_USED: u8 = 17;
const TAG_WITHDRAWN: u8 = 18;
const TAG_QUEUED: u8 = 19;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CapabilityId([u8; 16]);

impl CapabilityId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// `IK`-signed: `device` may accept `uses` invitations, minting each
/// certificate on a day in `issued_day..=expires_day`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub id: CapabilityId,
    pub device: DeviceId,
    pub uses: u8,
    pub issued_day: u32,
    pub expires_day: u32,
    signature: Vec<u8>,
}

impl Capability {
    fn body(&self) -> [u8; BODY_LEN] {
        let mut out = [0u8; BODY_LEN];
        out[0] = CAPABILITY_VERSION;
        out[1..17].copy_from_slice(&self.id.0);
        out[17..49].copy_from_slice(self.device.as_bytes());
        out[49] = self.uses;
        out[50..54].copy_from_slice(&self.issued_day.to_be_bytes());
        out[54..58].copy_from_slice(&self.expires_day.to_be_bytes());
        out
    }

    fn signed_message(&self) -> Vec<u8> {
        [CAPABILITY_CONTEXT, &self.body()].concat()
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&self.body()[..], &self.signature].concat()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CAPABILITY_LEN || bytes[0] != CAPABILITY_VERSION {
            return Err(CoreError::Invalid);
        }
        let day = |at: usize| u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        Ok(Self {
            id: CapabilityId(bytes[1..17].try_into().map_err(|_| CoreError::Invalid)?),
            device: DeviceId::from_bytes(bytes[17..49].try_into().map_err(|_| CoreError::Invalid)?),
            uses: bytes[49],
            issued_day: day(50),
            expires_day: day(54),
            signature: bytes[BODY_LEN..].to_vec(),
        })
    }

    /// Signed by `ik`, within the bounds, and not expired on `today`.
    pub fn verify(&self, ik_public: &[u8], today: u32) -> std::result::Result<(), EnrolRefusal> {
        if self.uses == 0
            || self.uses > MAX_ACCEPTANCES
            || self.expires_day < self.issued_day
            || self.expires_day - self.issued_day > CAPABILITY_DAYS
        {
            return Err(EnrolRefusal::BadCapability);
        }
        verify_identity(ik_public, &self.signed_message(), CAPABILITY_SIG_CONTEXT, &self.signature).map_err(|_| EnrolRefusal::BadCapability)?;
        if today > self.expires_day {
            return Err(EnrolRefusal::CapabilityExpired);
        }
        Ok(())
    }
}

/// Contact key number `index` of capability `id`.
pub fn delegated_contact_key(ik: &IdentityKey, id: &CapabilityId, index: u8) -> Result<IdentityKey> {
    ik.derive_child(DELEGATED_KEY_DOMAIN, &[&id.0[..], &[index]].concat())
}

/// One acceptance made under a capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UseEntry {
    pub capability: CapabilityId,
    pub index: u8,
    pub group_id: GroupId,
    pub roster: Roster,
    pub device_key: Vec<u8>,
    /// Leaf credential identity: `CK_pub ‖ certificate`.
    pub credential: Vec<u8>,
}

/// An acceptance waiting for an authority device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedEntry {
    pub group_id: GroupId,
    pub roster: Roster,
    pub device_key: Vec<u8>,
}

/// Household messages of the delegation.
pub enum Delegation {
    /// The secrets are contact keys: sent only inside the household.
    Grant { capability: Capability, contact_keys: Vec<IdentityKey> },
    Used(Vec<UseEntry>),
    Withdrawn(CapabilityId),
    Queued(Vec<QueuedEntry>),
}

impl Delegation {
    /// `version ‖ tag ‖ body`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![PAYLOAD_VERSION];
        match self {
            Self::Grant { capability, contact_keys } => {
                if contact_keys.len() != usize::from(capability.uses) {
                    return Err(CoreError::Invalid);
                }
                out.push(TAG_GRANT);
                out.extend_from_slice(&capability.encode());
                for key in contact_keys {
                    out.extend_from_slice(&key.to_bytes());
                }
            }
            Self::Used(entries) => {
                count(&mut out, TAG_USED, entries.len())?;
                for e in entries {
                    if e.device_key.len() != MLDSA44_PK_LEN || e.credential.len() != MEMBER_CREDENTIAL_LEN {
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(&e.capability.0);
                    out.push(e.index);
                    out.extend_from_slice(e.group_id.as_bytes());
                    out.push(kind_code(e.roster)?);
                    out.extend_from_slice(&e.device_key);
                    out.extend_from_slice(&e.credential);
                }
            }
            Self::Withdrawn(id) => {
                out.push(TAG_WITHDRAWN);
                out.extend_from_slice(&id.0);
            }
            Self::Queued(entries) => {
                count(&mut out, TAG_QUEUED, entries.len())?;
                for e in entries {
                    if e.device_key.len() != MLDSA44_PK_LEN {
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(e.group_id.as_bytes());
                    out.push(kind_code(e.roster)?);
                    out.extend_from_slice(&e.device_key);
                }
            }
        }
        Ok(out)
    }

    /// Strict decoder: known version and tag, fixed sizes, nothing left
    /// over. The capability's signature is checked by [`Delegate::take_grant`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { rest: bytes };
        let head = r.take(2)?;
        if head[0] != PAYLOAD_VERSION {
            return Err(CoreError::Invalid);
        }
        let out = match head[1] {
            TAG_GRANT => {
                let capability = Capability::decode(r.take(CAPABILITY_LEN)?)?;
                let uses = usize::from(capability.uses);
                if uses == 0 || uses > usize::from(MAX_ACCEPTANCES) || r.rest.len() != uses * CONTACT_SECRET_LEN {
                    return Err(CoreError::Invalid);
                }
                let mut contact_keys = Vec::with_capacity(uses);
                for _ in 0..uses {
                    contact_keys.push(IdentityKey::from_bytes(r.take(CONTACT_SECRET_LEN)?)?);
                }
                Self::Grant { capability, contact_keys }
            }
            TAG_USED => {
                let n = entries(&mut r, USE_LEN)?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    let capability = CapabilityId(r.take(16)?.try_into().map_err(|_| CoreError::Invalid)?);
                    let index = r.take(1)?[0];
                    let group_id = r.group_id()?;
                    let roster = kind_of(r.take(1)?[0])?;
                    let device_key = r.take(MLDSA44_PK_LEN)?.to_vec();
                    let credential = r.take(MEMBER_CREDENTIAL_LEN)?.to_vec();
                    v.push(UseEntry { capability, index, group_id, roster, device_key, credential });
                }
                Self::Used(v)
            }
            TAG_WITHDRAWN => Self::Withdrawn(CapabilityId(r.take(16)?.try_into().map_err(|_| CoreError::Invalid)?)),
            TAG_QUEUED => {
                let n = entries(&mut r, QUEUED_LEN)?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    let group_id = r.group_id()?;
                    let roster = kind_of(r.take(1)?[0])?;
                    v.push(QueuedEntry { group_id, roster, device_key: r.take(MLDSA44_PK_LEN)?.to_vec() });
                }
                Self::Queued(v)
            }
            _ => return Err(CoreError::Invalid),
        };
        if !r.rest.is_empty() {
            return Err(CoreError::Invalid);
        }
        Ok(out)
    }
}

fn count(out: &mut Vec<u8>, tag: u8, n: usize) -> Result<()> {
    if n == 0 || n > MAX_BATCH {
        return Err(CoreError::Invalid);
    }
    out.push(tag);
    out.extend_from_slice(&u16::try_from(n).map_err(|_| CoreError::Invalid)?.to_be_bytes());
    Ok(())
}

fn entries(r: &mut Reader<'_>, len: usize) -> Result<usize> {
    let head = r.take(2)?;
    let n = usize::from(u16::from_be_bytes([head[0], head[1]]));
    if n == 0 || n > MAX_BATCH || r.rest.len() != n * len {
        return Err(CoreError::Invalid);
    }
    Ok(n)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Granted {
    id: CapabilityId,
    device: DeviceId,
    uses: u8,
    expires_day: u32,
    issued_day: u32,
    used: Vec<u8>,
    withdrawn: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Accepted {
    capability: CapabilityId,
    index: u8,
    device: DeviceId,
    group: [u8; 32],
    group_kind: u8,
    key_hash: [u8; 32],
    day: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct DelegationRecords {
    granted: Vec<Granted>,
    accepted: Vec<Accepted>,
    revoked: Vec<(DeviceId, u32)>,
}

/// What a report of uses gave: conversations to hold (their contact key
/// re-derived here, for [`Issuer::hold`]) and refused uses, each with the
/// leaf the device put in that conversation (the user is told; the
/// conversation is not the household's).
#[derive(Default)]
pub struct UseOutcome {
    pub held: Vec<(GroupId, Roster, IdentityKey)>,
    pub refused: Vec<(GroupId, [u8; 32], EnrolRefusal)>,
}

/// The authority device's side of the delegation.
pub struct Delegator {
    records: DelegationRecords,
    refusals: Refusals,
}

impl Delegator {
    #[must_use]
    pub fn new() -> Self {
        Self { records: DelegationRecords::default(), refusals: Refusals::default() }
    }

    pub fn from_records(bytes: &[u8]) -> Result<Self> {
        let (&version, body) = bytes.split_first().ok_or(CoreError::Invalid)?;
        if version != RECORDS_VERSION {
            return Err(CoreError::Invalid);
        }
        Ok(Self { records: postcard::from_bytes(body).map_err(|_| CoreError::Serialization)?, refusals: Refusals::default() })
    }

    /// To persist after each change: a restart must not let a replayed use
    /// through or a withdrawn capability back.
    pub fn records(&self) -> Result<Vec<u8>> {
        let mut out = vec![RECORDS_VERSION];
        out.extend_from_slice(&postcard::to_allocvec(&self.records).map_err(|_| CoreError::Serialization)?);
        Ok(out)
    }

    #[must_use]
    pub fn refusals(&self) -> &Refusals {
        &self.refusals
    }

    fn is_revoked(&self, device: DeviceId) -> bool {
        self.records.revoked.iter().any(|(d, _)| *d == device)
    }

    fn forget_before(&mut self, today: u32) {
        let keep = |day: u32| day.saturating_add(CERT_VALIDITY_DAYS) >= today;
        self.records.granted.retain(|g| keep(g.expires_day));
        self.records.accepted.retain(|a| keep(a.day));
        self.records.revoked.retain(|(_, day)| keep(*day));
    }

    /// A capability of `uses` acceptances for `device`, valid
    /// [`CAPABILITY_DAYS`] from `today`. It replaces the device's previous
    /// one on the device; here the previous one still takes the uses the
    /// device made offline before it got this one, until the first use of
    /// this one is reported or it expires.
    pub fn grant(&mut self, ik: &IdentityKey, device: DeviceId, uses: u8, today: u32) -> std::result::Result<Delegation, CertifyError> {
        self.forget_before(today);
        if self.is_revoked(device) {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::Revoked)));
        }
        if uses == 0 || uses > MAX_ACCEPTANCES {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::BadCapability)));
        }
        let mut capability = Capability {
            id: CapabilityId(kdf::random().map_err(CertifyError::Core)?),
            device,
            uses,
            issued_day: today,
            expires_day: today.saturating_add(CAPABILITY_DAYS),
            signature: Vec::new(),
        };
        capability.signature = ik.sign(&capability.signed_message(), CAPABILITY_SIG_CONTEXT).map_err(CertifyError::Core)?;
        let contact_keys = (0..uses)
            .map(|i| delegated_contact_key(ik, &capability.id, i))
            .collect::<Result<Vec<_>>>()
            .map_err(CertifyError::Core)?;
        self.records.granted.push(Granted {
            id: capability.id,
            device,
            uses,
            expires_day: capability.expires_day,
            issued_day: today,
            used: Vec::new(),
            withdrawn: false,
        });
        Ok(Delegation::Grant { capability, contact_keys })
    }

    /// Stops a capability; the message tells its device.
    pub fn withdraw(&mut self, id: CapabilityId) -> Option<Delegation> {
        let g = self.records.granted.iter_mut().find(|g| g.id == id)?;
        g.withdrawn = true;
        Some(Delegation::Withdrawn(id))
    }

    fn check_use(&self, ik: &IdentityKey, requester: DeviceId, e: &UseEntry, today: u32) -> std::result::Result<IdentityKey, EnrolRefusal> {
        let g = self.records.granted.iter().find(|g| g.id == e.capability).ok_or(EnrolRefusal::Unrequested)?;
        if g.device != requester {
            return Err(EnrolRefusal::ForeignDevice);
        }
        if self.is_revoked(requester) {
            return Err(EnrolRefusal::Revoked);
        }
        if g.withdrawn {
            return Err(EnrolRefusal::Withdrawn);
        }
        if e.index >= g.uses {
            return Err(EnrolRefusal::Exhausted);
        }
        if g.used.contains(&e.index) {
            return Err(EnrolRefusal::ReplayedUse);
        }
        let ck = delegated_contact_key(ik, &e.capability, e.index).map_err(|_| EnrolRefusal::Malformed)?;
        if e.credential.get(..SLHDSA_PK_LEN) != Some(&ck.public()[..]) {
            return Err(EnrolRefusal::BadCertificate(super::cert::CertFault::ForeignIdentity));
        }
        // The certificate runs 90 days from the day it was minted, which
        // must fall inside the capability.
        let m = verify_member_credential(&e.credential, &e.device_key, e.group_id.as_bytes(), today).map_err(EnrolRefusal::BadCertificate)?;
        let minted = m.expires_day.saturating_sub(CERT_VALIDITY_DAYS);
        if minted < g.issued_day || minted > g.expires_day {
            return Err(EnrolRefusal::CapabilityExpired);
        }
        if m.role != DeviceRole::Ordinary {
            return Err(EnrolRefusal::BadCertificate(super::cert::CertFault::ForeignIdentity));
        }
        Ok(ck)
    }

    /// Checks each reported use on its own: refused ones are counted and
    /// returned with the leaf they put in a conversation.
    pub fn record_use(&mut self, ik: &IdentityKey, requester: DeviceId, msg: &Delegation, today: u32) -> std::result::Result<UseOutcome, EnrolRefusal> {
        let Delegation::Used(entries) = msg else {
            return Err(self.refusals.count(EnrolRefusal::WrongStep));
        };
        self.forget_before(today);
        let mut out = UseOutcome::default();
        for e in entries {
            let key_hash = kdf::sha256(&[e.device_key.as_slice()]);
            match self.check_use(ik, requester, e, today) {
                Ok(ck) => {
                    // The device reports its uses in the order it made
                    // them and switches capability on a grant: a use of
                    // this one means the older ones are drained.
                    if let Some(at) = self.records.granted.iter().position(|g| g.id == e.capability) {
                        self.records.granted[at].used.push(e.index);
                        for g in self.records.granted[..at].iter_mut().filter(|g| g.device == requester) {
                            g.withdrawn = true;
                        }
                    }
                    self.records.accepted.push(Accepted {
                        capability: e.capability,
                        index: e.index,
                        device: requester,
                        group: *e.group_id.as_bytes(),
                        group_kind: kind_code(e.roster).map_err(|_| EnrolRefusal::Malformed)?,
                        key_hash,
                        day: today,
                    });
                    out.held.push((e.group_id, e.roster, ck));
                }
                Err(r) => out.refused.push((e.group_id, key_hash, self.refusals.count(r))),
            }
        }
        Ok(out)
    }

    /// Removes a device: its capabilities stop, and the leaves it put in
    /// conversations it accepted are returned for removal.
    pub fn revoke_device(&mut self, device: DeviceId, today: u32) -> Vec<(GroupId, [u8; 32])> {
        if !self.is_revoked(device) {
            self.records.revoked.push((device, today));
        }
        for g in self.records.granted.iter_mut().filter(|g| g.device == device) {
            g.withdrawn = true;
        }
        let mut leaves: Vec<_> = self
            .records
            .accepted
            .iter()
            .filter(|a| a.device == device)
            .map(|a| (GroupId::from_bytes(a.group), a.key_hash))
            .collect();
        leaves.sort_unstable_by_key(|(g, _)| *g.as_bytes());
        leaves
    }

    /// Once `device` is revoked: every contact key of every capability it
    /// was granted that is still on record, used or not, each signed over
    /// its own revocation for the transparency log. The thief holds the
    /// unused ones, and can mint under a used one he kept; contacts refuse
    /// a revoked key, so the conversations the device accepted end too.
    pub fn revocations(&self, ik: &IdentityKey, device: DeviceId) -> Result<Vec<KeyRevocation>> {
        if !self.is_revoked(device) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for g in self.records.granted.iter().filter(|g| g.device == device) {
            for index in 0..g.uses {
                out.push(sign_contact_key_revocation(&delegated_contact_key(ik, &g.id, index)?)?);
            }
        }
        Ok(out)
    }

    /// The contact keys of the accepted conversations, derived again from
    /// `ik` after a restart. Not those of a removed device: their keys are
    /// revoked, and only the thief may still hold them.
    pub fn hold_all(&self, ik: &IdentityKey) -> Result<Vec<(GroupId, Roster, IdentityKey)>> {
        self.records
            .accepted
            .iter()
            .filter(|a| !self.is_revoked(a.device))
            .map(|a| Ok((GroupId::from_bytes(a.group), kind_of(a.group_kind)?, delegated_contact_key(ik, &a.capability, a.index)?)))
            .collect()
    }

    /// Certifies queued acceptances as the enrolment does: the contact key
    /// is the usual one of the conversation (derived from `ik` and its id),
    /// and the issuer's replay and daily checks apply.
    pub fn serve_queued(
        &mut self,
        ik: &IdentityKey,
        issuer: &mut Issuer,
        requester: DeviceId,
        msg: &Delegation,
        today: u32,
    ) -> std::result::Result<Payload, CertifyError> {
        let Delegation::Queued(entries) = msg else {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::WrongStep)));
        };
        if self.is_revoked(requester) {
            return Err(CertifyError::Refused(self.refusals.count(EnrolRefusal::Revoked)));
        }
        for e in entries {
            issuer.hold(e.group_id, e.roster, contact_key_for(ik, &e.group_id).map_err(CertifyError::Core)?);
        }
        let request = Payload::KeyRequest(entries.iter().map(|e| KeyEntry { group_id: e.group_id, device_key: e.device_key.clone() }).collect());
        issuer.certify(requester, &request, today)
    }
}

impl Default for Delegator {
    fn default() -> Self {
        Self::new()
    }
}

/// Why an acceptance waits for an authority device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueReason {
    NoCapability,
    Exhausted,
    Expired,
}

/// A conversation the device accepted on its own.
pub struct Minted {
    pub group_id: GroupId,
    pub leaf: DeviceLeaf,
    pub contact_key: [u8; SLHDSA_PK_LEN],
    /// Kept with the conversation: a restore from the words derives the
    /// contact key from them.
    pub capability: CapabilityId,
    pub index: u8,
}

pub enum Acceptance {
    Minted(Minted),
    Queued(QueueReason),
}

struct Live {
    capability: Capability,
    /// Index → contact key, taken when used.
    keys: Vec<Option<IdentityKey>>,
}

struct Waiting {
    group_id: GroupId,
    roster: Roster,
    key: LeafKey,
}

/// The ordinary device's side.
pub struct Delegate {
    own: DeviceId,
    ik_public: [u8; SLHDSA_PK_LEN],
    live: Option<Live>,
    reports: Vec<UseEntry>,
    queue: Vec<Waiting>,
    refusals: Refusals,
}

impl Delegate {
    /// `own` is this device in the household, `ik_public` the user's
    /// identity key from the household credentials.
    #[must_use]
    pub fn new(own: DeviceId, ik_public: [u8; SLHDSA_PK_LEN]) -> Self {
        Self { own, ik_public, live: None, reports: Vec::new(), queue: Vec::new(), refusals: Refusals::default() }
    }

    #[must_use]
    pub fn refusals(&self) -> &Refusals {
        &self.refusals
    }

    /// Acceptances left under the capability on `today`.
    #[must_use]
    pub fn left(&self, today: u32) -> usize {
        self.live
            .as_ref()
            .filter(|l| today <= l.capability.expires_day)
            .map_or(0, |l| l.keys.iter().filter(|k| k.is_some()).count())
    }

    #[must_use]
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Keeps a capability signed by `IK` for this device, replacing the
    /// previous one.
    pub fn take_grant(&mut self, msg: Delegation, today: u32) -> std::result::Result<(), EnrolRefusal> {
        let Delegation::Grant { capability, contact_keys } = msg else {
            return Err(self.refusals.count(EnrolRefusal::WrongStep));
        };
        if capability.device != self.own || contact_keys.len() != usize::from(capability.uses) {
            return Err(self.refusals.count(EnrolRefusal::BadCapability));
        }
        if let Err(r) = capability.verify(&self.ik_public, today) {
            return Err(self.refusals.count(r));
        }
        self.live = Some(Live { capability, keys: contact_keys.into_iter().map(Some).collect() });
        Ok(())
    }

    /// Drops the capability the authority device withdrew.
    pub fn withdrawn(&mut self, msg: &Delegation) -> std::result::Result<(), EnrolRefusal> {
        let Delegation::Withdrawn(id) = msg else {
            return Err(self.refusals.count(EnrolRefusal::WrongStep));
        };
        match &self.live {
            Some(l) if l.capability.id == *id => {
                self.live = None;
                Ok(())
            }
            _ => Err(self.refusals.count(EnrolRefusal::Unrequested)),
        }
    }

    /// Accepts the invitation into `group_id`: mints a certificate under
    /// the next contact key of the capability, or queues the acceptance.
    pub fn accept(&mut self, group_id: GroupId, roster: Roster, today: u32) -> Result<Acceptance> {
        let reason = match &self.live {
            None => Some(QueueReason::NoCapability),
            Some(l) if today > l.capability.expires_day || today < l.capability.issued_day => Some(QueueReason::Expired),
            Some(l) if l.keys.iter().all(Option::is_none) => Some(QueueReason::Exhausted),
            Some(_) => None,
        };
        let key = LeafKey::generate()?;
        if let Some(reason) = reason {
            if reason == QueueReason::Expired {
                self.live = None;
            }
            self.queue.push(Waiting { group_id, roster, key });
            return Ok(Acceptance::Queued(reason));
        }
        let live = self.live.as_mut().ok_or(CoreError::State("no capability"))?;
        let (index, slot) = live.keys.iter_mut().enumerate().find(|(_, k)| k.is_some()).ok_or(CoreError::State("exhausted"))?;
        let ck = slot.take().ok_or(CoreError::State("exhausted"))?;
        let cert = DeviceConvCert::issue(&ck, *group_id.as_bytes(), key.public(), DeviceRole::Ordinary, today)?;
        let credential = member_credential(&ck.public(), &cert);
        let index = u8::try_from(index).map_err(|_| CoreError::Invalid)?;
        self.reports.push(UseEntry {
            capability: live.capability.id,
            index,
            group_id,
            roster,
            device_key: key.public().to_vec(),
            credential: credential.clone(),
        });
        Ok(Acceptance::Minted(Minted { group_id, leaf: key.certify(credential), contact_key: ck.public(), capability: live.capability.id, index }))
    }

    /// The uses not reported yet, in batches.
    pub fn reports(&mut self) -> Vec<Delegation> {
        let all = std::mem::take(&mut self.reports);
        all.chunks(MAX_BATCH).map(|c| Delegation::Used(c.to_vec())).collect()
    }

    /// The queued acceptances, for an authority device that is online.
    #[must_use]
    pub fn queued_requests(&self) -> Vec<Delegation> {
        let all: Vec<QueuedEntry> = self
            .queue
            .iter()
            .map(|w| QueuedEntry { group_id: w.group_id, roster: w.roster, device_key: w.key.public().to_vec() })
            .collect();
        all.chunks(MAX_BATCH).map(|c| Delegation::Queued(c.to_vec())).collect()
    }

    /// Takes the authority device's certificates for queued acceptances;
    /// each bad entry is refused and counted, the good ones leave the
    /// queue as leaves ready to join.
    pub fn take_certificates(&mut self, payload: &Payload, today: u32) -> std::result::Result<Vec<(GroupId, Roster, DeviceLeaf)>, EnrolRefusal> {
        let Payload::Certificates(entries) = payload else {
            return Err(self.refusals.count(EnrolRefusal::WrongStep));
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for e in entries {
            let Some(at) = self.queue.iter().position(|w| w.group_id == e.group_id) else {
                self.refusals.count(EnrolRefusal::Unrequested);
                continue;
            };
            match verify_member_credential(&e.credential, self.queue[at].key.public(), e.group_id.as_bytes(), today) {
                Ok(m) if m.role == DeviceRole::Ordinary && seen.insert(e.group_id) => {
                    let w = self.queue.swap_remove(at);
                    out.push((w.group_id, w.roster, w.key.certify(e.credential.clone())));
                }
                Ok(_) => {
                    self.refusals.count(EnrolRefusal::BadCertificate(super::cert::CertFault::ForeignIdentity));
                }
                Err(f) => {
                    self.refusals.count(EnrolRefusal::BadCertificate(f));
                }
            }
        }
        Ok(out)
    }
}

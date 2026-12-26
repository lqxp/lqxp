//! MLS facade (RFC 9420, OpenMLS 0.9) with the post-quantum suite of doc
//! `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`
//! (provisional code 0x0052 in OpenMLS).
//!
//! - 1:1 conversations are groups of two.
//! - Content is `PrivateMessage` only; commits and proposals are
//!   encrypted too (pure ciphertext wire format).
//! - Every leaf credential carries a device certificate signed by the
//!   identity key and is validated before anything is accepted: a Welcome or
//!   a commit introducing an uncertified leaf is refused.
//! - The exporter is used only for capability labels and envelope keys,
//!   with the sender leaf in the derivation,
//!   and for call SFrame base keys (`call::keys`), each under its own label.
//!
//! Contact keys: every
//! conversation gets its own *persona*, a fresh SLH-DSA contact key that
//! plays the identity role in the leaf credential, with its own ML-DSA-44
//! MLS signer. Two contacts therefore see unrelated keys and cannot link
//! their conversations; the identity key `IK` never leaves the household.
//! `IK` signs a binding of each contact key ([`contact_key_binding`]), kept
//! locally for the other devices of the household (Concordia).
//!
//! One device = one leaf. Virtual clients have no
//! reviewed implementation and are not activated.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use zeroize::Zeroizing;

use crate::identity::{credential_identity, verify_credential, DeviceCertificate, VerifiedIdentity, ROLE_AUTHORITY};
use crate::household::cert::{admitted_contact_key, member_credential_expiry, verify_member_credential, CertFault, MEMBER_CREDENTIAL_LEN};
use crate::sig::{IdentityKey, SLHDSA_PK_LEN};
use crate::label::{self, Class, EpochKeys};
use crate::kdf::SecretBuf;
use crate::{kdf, CoreError, Result};

mod crypto;
mod cbor;
mod storage;
pub use crypto::{SignatureKeyPair, SuiteCrypto};
pub use storage::MlsStorage;

/// The protocol ciphersuite.
pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

/// Past epochs whose secrets are kept for late messages (bounded forward
/// secrecy exposure, documented).
pub const MAX_PAST_EPOCHS: usize = 2;

/// Messages of a sender that may arrive after later ones: a sender deposits
/// in creation order, but a retried deposit can land after later ones.
pub const OUT_OF_ORDER_TOLERANCE: u32 = 32;
/// Furthest generation ahead accepted (MLS default).
pub const MAX_FORWARD_DISTANCE: u32 = 1_000;

pub(crate) fn ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(OUT_OF_ORDER_TOLERANCE, MAX_FORWARD_DISTANCE)
}

/// Crypto provider + persistent storage of MLS state, with the groups
/// decoded lately.
#[derive(Default)]
pub struct Provider {
    crypto: SuiteCrypto,
    storage: MlsStorage,
    cache: Mutex<GroupCache>,
}

/// Groups handed back by [`Provider::keep`], most recently used last, each
/// with the storage stamp it matches. Decoding a group parses its whole
/// ratchet tree (tens of milliseconds for a hundred devices); the stamp
/// check makes a cached group used only while it is the stored one. An
/// evicted group is dropped, and OpenMLS wipes its secrets on drop
/// (`SecretVLBytes` is `ZeroizeOnDrop`).
struct GroupCache {
    capacity: usize,
    groups: Vec<CachedGroup>,
    /// Groups decoded from the storage (cache misses).
    decodes: u64,
}

struct CachedGroup {
    id: Vec<u8>,
    stamp: u64,
    group: MlsGroup,
}

// linear scan; a map if many more groups are ever kept.
/// Groups kept decoded: the conversations in use at once.
const GROUP_CACHE: usize = 8;

impl Default for GroupCache {
    fn default() -> Self {
        Self {
            capacity: GROUP_CACHE,
            groups: Vec::new(),
            decodes: 0,
        }
    }
}

/// Stamp of a group whose state may differ from the stored one.
const STALE: u64 = u64::MAX;

impl OpenMlsProvider for Provider {
    type CryptoProvider = SuiteCrypto;
    type RandProvider = SuiteCrypto;
    type StorageProvider = MlsStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

impl Provider {
    fn new(storage: MlsStorage) -> Self {
        Self {
            crypto: SuiteCrypto,
            storage,
            cache: Mutex::default(),
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, GroupCache> {
        self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Hands a group back for the next [`Group::load`], unless something
    /// it did not do itself changed its stored state.
    pub fn keep(&self, group: Group) {
        if group.seen == STALE || self.storage.stamp(&group.key) != group.seen {
            return;
        }
        let id = group.group.group_id().as_slice().to_vec();
        let mut cache = self.cache();
        cache.groups.retain(|c| c.id != id);
        cache.groups.push(CachedGroup {
            id,
            stamp: group.seen,
            group: group.group,
        });
        let excess = cache.groups.len().saturating_sub(cache.capacity);
        cache.groups.drain(..excess);
    }

    fn take_cached(&self, id: &[u8], stamp: u64) -> Option<MlsGroup> {
        let mut cache = self.cache();
        let pos = cache.groups.iter().position(|c| c.id == id)?;
        let cached = cache.groups.remove(pos);
        (cached.stamp == stamp).then_some(cached.group)
    }

    /// Groups decoded from the storage since this provider was made.
    #[must_use]
    pub fn group_decodes(&self) -> u64 {
        self.cache().decodes
    }

    /// Changes how many groups stay decoded (0: none).
    pub fn set_group_cache(&self, capacity: usize) {
        let mut cache = self.cache();
        cache.capacity = capacity;
        let excess = cache.groups.len().saturating_sub(capacity);
        cache.groups.drain(..excess);
    }

    /// The whole MLS storage (encrypted by the caller's vault):
    /// `postcard(Vec<(key, value)>)`, sorted for a deterministic output,
    /// written into one allocation of the exact size.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let values = self.storage.map();
        let mut entries: Vec<(&Vec<u8>, &[u8])> = values.iter().map(|(k, v)| (k, v.as_slice())).collect();
        entries.sort_unstable();
        let size = varint_len(entries.len())
            + entries
                .iter()
                .map(|(k, v)| varint_len(k.len()) + k.len() + varint_len(v.len()) + v.len())
                .sum::<usize>();
        let out = postcard::to_extend(&entries, SecretBuf::with_capacity(size)).map_err(|_| CoreError::Serialization)?;
        debug_assert_eq!(out.len(), size);
        Ok(out.into_zeroizing())
    }

    /// Takes the groups `other` stores too: a client of several tests.
    #[cfg(test)]
    pub(crate) fn absorb(&mut self, other: &Self) {
        let mut values: storage::Values = self.storage.map().clone();
        values.extend(other.storage.map().iter().map(|(k, v)| (k.clone(), v.clone())));
        *self = Self::new(MlsStorage::from_values(values));
    }

    /// Reads [`Self::to_bytes`]. A value malformed in its encoding refuses
    /// the storage before any read.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let entries: Vec<(Vec<u8>, Vec<u8>)> = postcard::from_bytes(bytes).map_err(|_| CoreError::Serialization)?;
        let values: storage::Values = entries.into_iter().map(|(key, value)| (key, Zeroizing::new(value))).collect();
        if !values.values().all(|value| storage::well_formed(value)) {
            return Err(CoreError::Serialization);
        }
        Ok(Self::new(MlsStorage::from_values(values)))
    }
}

/// Bytes of the postcard (LEB128) length prefix of `n`.
fn varint_len(n: usize) -> usize {
    let bits = usize::BITS - n.leading_zeros();
    bits.div_ceil(7).max(1) as usize
}

pub(crate) fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(ratchet())
        .build()
}

pub(crate) fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(ratchet())
        .build()
}

/// Persistent description of the local device.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: [u8; 16],
    /// Encoded SLH-DSA identity secret key (authority device only).
    pub identity_secret: Vec<u8>,
    pub identity_public: [u8; 32],
    pub certificate: DeviceCertificate,
    /// Public MLS signature key (the secret lives in the MLS storage).
    pub signature_public: Vec<u8>,
}

impl Drop for DeviceRecord {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.identity_secret.zeroize();
    }
}

/// The local device: identity key, certified MLS signer.
pub struct Device {
    pub record: DeviceRecord,
    signer: SignatureKeyPair,
}

impl Device {
    /// First device of an identity: draws `IK` and certifies a fresh MLS
    /// signature key (role: authority).
    pub fn create(provider: &Provider, today: u32) -> Result<Self> {
        Self::create_with_identity(provider, today, &IdentityKey::generate()?)
    }

    /// Authority device of an existing identity (restored from a backup):
    /// a fresh MLS signature key certified by `ik`.
    pub fn create_with_identity(provider: &Provider, today: u32, ik: &IdentityKey) -> Result<Self> {
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(|_| CoreError::Mls("signer"))?;
        signer.store(provider.storage()).map_err(|_| CoreError::Mls("store signer"))?;
        let device_id = kdf::random::<16>()?;
        let certificate = DeviceCertificate::issue(ik, device_id, signer.public(), ROLE_AUTHORITY, today, 1)?;
        Ok(Self {
            record: DeviceRecord {
                device_id,
                identity_secret: ik.to_bytes().to_vec(),
                identity_public: ik.public(),
                certificate,
                signature_public: signer.public().to_vec(),
            },
            signer,
        })
    }

    /// A per-conversation persona: a fresh contact key with
    /// a certified fresh MLS signer, and the binding of that contact key
    /// signed by this device's identity key. Never derived from `IK`, so
    /// nothing links two personas without the binding.
    pub fn create_persona(&self, provider: &Provider, today: u32) -> Result<(Self, Vec<u8>)> {
        if self.record.identity_secret.is_empty() {
            return Err(CoreError::State("no identity key on this device"));
        }
        let ik = IdentityKey::from_bytes(&self.record.identity_secret)?;
        let persona = Self::create(provider, today)?;
        let binding = ik.sign(&contact_key_message(&persona.record.identity_public), CONTACT_KEY_SIG_CONTEXT)?;
        Ok((persona, binding))
    }

    /// Restores the device from its record and the MLS storage.
    pub fn restore(provider: &Provider, record: DeviceRecord) -> Result<Self> {
        // Missing or unreadable: the state was damaged.
        let signer = SignatureKeyPair::read(provider.storage(), &record.signature_public, SUITE.signature_algorithm())
            .ok_or(CoreError::StateCorrupted)?;
        Ok(Self { record, signer })
    }

    /// Deletes the MLS signer of a persona that signs nothing any more;
    /// the storage wipes its private key.
    pub fn forget(self, provider: &Provider) -> Result<()> {
        SignatureKeyPair::delete(provider.storage(), &self.record.signature_public, SUITE.signature_algorithm())
            .map_err(|_| CoreError::Mls("delete signer"))
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(credential_identity(&self.record.identity_public, &self.record.certificate))
                .into(),
            signature_key: self.signer.public().into(),
        }
    }

    /// A fresh single-use KeyPackage (TLS-serialized).
    pub fn key_package(&self, provider: &Provider) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .build(SUITE, provider, &self.signer, self.credential())
            .map_err(|_| CoreError::Mls("key package"))?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| CoreError::Serialization)
    }

    /// Identity public key (safety number input).
    #[must_use]
    pub fn identity_public(&self) -> [u8; 32] {
        self.record.identity_public
    }

    /// Signs `message` with the leaf key, as OpenMLS does: ML-DSA-44 with an
    /// empty FIPS 204 context. Callers put their own domain prefix first.
    pub(crate) fn sign_with_leaf_key(&self, message: &[u8]) -> Result<Vec<u8>> {
        openmls_traits::signatures::Signer::sign(&self.signer, message).map_err(|_| CoreError::Mls("sign"))
    }
}

/// What signs our leaf in a group: a device, whose credential carries
/// its device certificate, or a household leaf certified for one
/// conversation by the contact key.
pub trait LeafSigner {
    fn signer(&self) -> &SignatureKeyPair;
    fn credential(&self) -> CredentialWithKey;
}

impl LeafSigner for Device {
    fn signer(&self) -> &SignatureKeyPair {
        &self.signer
    }

    fn credential(&self) -> CredentialWithKey {
        Self::credential(self)
    }
}

/// Domain separation of the `IK` → contact key binding.
pub const CONTACT_KEY_CONTEXT: &[u8] = b"qxp/contact-key/v1";
/// FIPS 205 context string of that binding.
pub const CONTACT_KEY_SIG_CONTEXT: &[u8] = b"qxp.2 contact key";

fn contact_key_message(contact_key: &[u8; 32]) -> Vec<u8> {
    let mut msg = CONTACT_KEY_CONTEXT.to_vec();
    msg.extend_from_slice(contact_key);
    msg
}

/// Checks the binding of a contact key by an identity key (household
/// devices only: contacts never receive `IK`).
pub fn contact_key_binding(ik_public: &[u8], contact_key: &[u8; 32], binding: &[u8]) -> Result<()> {
    crate::sig::verify_identity(ik_public, &contact_key_message(contact_key), CONTACT_KEY_SIG_CONTEXT, binding)
}

/// Validates a credential presented by a leaf (certificate + key binding).
pub fn validate_credential(credential: &Credential, signature_key: &[u8]) -> Result<VerifiedIdentity> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(|_| CoreError::UntrustedKey)?;
    verify_credential(basic.identity(), signature_key)
}

/// Contact key of a leaf of a one-to-one group: its device certificate
/// (`CK ‖ DeviceCertificate`, the devices that started the conversation),
/// or a certificate of the contact key for this group only, valid on
/// `today` (devices paired later). `today: None` skips the expiry check,
/// for a leaf already admitted.
fn pair_leaf_owner(credential: &Credential, signature_key: &[u8], group_id: &[u8], today: Option<u32>) -> std::result::Result<[u8; 32], CommitRefusal> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(|_| CommitRefusal::ForeignIdentity)?;
    let identity = basic.identity();
    if identity.len() == MEMBER_CREDENTIAL_LEN {
        let checked = match today {
            Some(day) => verify_member_credential(identity, signature_key, group_id, day).map(|m| m.contact_key),
            None => admitted_contact_key(identity, signature_key, group_id),
        };
        return checked.map_err(CommitRefusal::Certificate);
    }
    // A certificate neither contact key signed is as foreign as one of
    // another identity.
    verify_credential(identity, signature_key).map(|id| id.ik_public).map_err(|_| CommitRefusal::ForeignIdentity)
}

fn is_member_credential(credential: &Credential) -> bool {
    BasicCredential::try_from(credential.clone()).is_ok_and(|b| b.identity().len() == MEMBER_CREDENTIAL_LEN)
}

/// A per-conversation certificate replaced by one that differs only in its
/// expiry (and signature): same contact key, group, leaf key and role.
fn is_renewal(old: &Credential, new: &Credential) -> bool {
    let same_until = SLHDSA_PK_LEN + 66;
    match (BasicCredential::try_from(old.clone()), BasicCredential::try_from(new.clone())) {
        (Ok(old), Ok(new)) => {
            let (old, new) = (old.identity(), new.identity());
            old.len() == MEMBER_CREDENTIAL_LEN && new.len() == MEMBER_CREDENTIAL_LEN && old[..same_until] == new[..same_until]
        }
        _ => false,
    }
}

/// A per-conversation certificate under a contact key its side rotated
/// out, replaced by one under that side's current key for the same group,
/// leaf key and role. The new credential is checked like any other the
/// commit introduces (current key, valid today).
fn is_recertification(old: &Credential, new: &Credential, keys: &PairKeys<'_>) -> bool {
    let same_from = SLHDSA_PK_LEN;
    let same_until = SLHDSA_PK_LEN + 66;
    let (Ok(old), Ok(new)) = (BasicCredential::try_from(old.clone()), BasicCredential::try_from(new.clone())) else {
        return false;
    };
    let (old, new) = (old.identity(), new.identity());
    if old.len() != MEMBER_CREDENTIAL_LEN || new.len() != MEMBER_CREDENTIAL_LEN || old[same_from..same_until] != new[same_from..same_until] {
        return false;
    }
    let listed = |list: &[[u8; 32]]| list.iter().any(|k| k[..] == old[..SLHDSA_PK_LEN]);
    listed(keys.peer_before) || listed(keys.own_before)
}

/// Parses and validates a received KeyPackage (signature, lifetime,
/// suite, certificate). Returns the package and the identity it carries.
pub fn validate_key_package(provider: &Provider, bytes: &[u8]) -> Result<(KeyPackage, VerifiedIdentity)> {
    let kp_in = KeyPackageIn::tls_deserialize_exact(bytes).map_err(|_| CoreError::Invalid)?;
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|_| CoreError::Mls("invalid key package"))?;
    if kp.ciphersuite() != SUITE {
        return Err(CoreError::Mls("wrong ciphersuite"));
    }
    let leaf = kp.leaf_node();
    let identity = validate_credential(leaf.credential(), leaf.signature_key().as_slice())?;
    Ok((kp, identity))
}

/// What processing an incoming MLS message produced.
#[derive(Debug)]
pub enum Incoming {
    /// Application data from a validated member. `side`: whose device wrote
    /// it, in a one-to-one group ([`Members::Pair`]), by the credential of
    /// the message's own epoch: `sender_leaf` may have another holder
    /// today. `None` for a device that is not in the conversation any more,
    /// or of neither side: nobody's message.
    Application { sender_leaf: u32, side: Option<PairSide>, data: Vec<u8> },
    /// A commit from another member was validated and merged; the epoch
    /// changed. `removed_self` is true if we were removed; `contact_key`
    /// is the contact's new key when the commit rotated it, `own_key` ours
    /// when another device of our side, holding our contact key, did.
    CommitMerged {
        sender_leaf: u32,
        removed_self: bool,
        contact_key: Option<[u8; 32]>,
        own_key: Option<[u8; 32]>,
    },
    /// A commit of our side's key holder replacing every leaf of the
    /// contact by one leaf of a new contact key (the contact restored from
    /// its words), not merged: the caller merges it with
    /// [`Group::merge_restore`] once key transparency shows `contact_key`
    /// as the contact's next generation, or drops it.
    RestorePending { sender_leaf: u32, contact_key: [u8; 32], staged: Box<StagedCommit> },
    /// A standalone proposal (not used by this version; ignored).
    Ignored,
    /// A commit refused before anything was merged: the epoch is unchanged.
    CommitRefused { sender_leaf: u32, reason: CommitRefusal },
}

/// Who may hold a leaf of a group, besides the certificate every
/// credential needs.
#[derive(Debug, Clone, Copy)]
pub enum Members<'a> {
    /// A one-to-one group: only devices certified by our contact key or by
    /// the contact's pinned one; a per-conversation certificate must be
    /// valid on the day given.
    Pair(PairKeys<'a>),
    /// Any certified device (groups of more than two).
    Certified,
}

/// The side of a one-to-one group a leaf belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairSide {
    /// Another of our devices, certified by our contact key.
    Own,
    /// A device of the contact, certified by its pinned contact key.
    Peer,
}

/// The contact keys of a one-to-one group.
#[derive(Debug, Clone, Copy)]
pub struct PairKeys<'a> {
    /// The contact's pinned key.
    pub peer: &'a [u8; 32],
    /// Our current contact key, when it is not the one of our own leaf:
    /// another device of our side rotated it and ours is still certified
    /// by the previous one.
    pub own: Option<&'a [u8; 32]>,
    /// Keys the contact rotated out, each replaced by a commit signed by
    /// it, and ours. A device still certified by one of them for this
    /// conversation alone keeps its side until its certificate expires
    /// (at most 90 days) or it is certified again under the current key:
    /// the rotating device cannot rotate its siblings' leaves.
    pub peer_before: &'a [[u8; 32]],
    pub own_before: &'a [[u8; 32]],
    /// Index in `peer_before` from which the contact replaced its keys by
    /// a rotation. The keys before it are of devices a restore from the
    /// words put out: nothing their first device wrote counts any more.
    /// Our side needs no such index, as a restore of ours removes every
    /// device we had.
    pub peer_since: usize,
    pub today: u32,
}

impl<'a> PairKeys<'a> {
    /// A pair whose keys never rotated.
    #[must_use]
    pub const fn new(peer: &'a [u8; 32], today: u32) -> Self {
        Self { peer, own: None, peer_before: &[], own_before: &[], peer_since: usize::MAX, today }
    }
}

/// Why a commit of a one-to-one group was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitRefusal {
    /// A leaf added or updated under a contact key that is neither ours
    /// nor the contact's: its messages would be credited to the contact.
    ForeignIdentity,
    /// A device of the other side added or removed: each side changes its
    /// own devices only.
    OtherSide,
    /// A device added or removed by one that does not hold the contact key
    /// of its side: a stolen linked device would put the others out.
    NotKeyHolder,
    /// A proposal a one-to-one group never needs (group context
    /// extensions, pre-shared keys, reinitialisation).
    ForbiddenProposal,
    /// A per-conversation certificate that does not hold: another group,
    /// another leaf key, expired, or forged.
    Certificate(CertFault),
}

/// An MLS group plus the epoch-derived capabilities. Hand it back with
/// [`Provider::keep`] when done, so that the next load skips decoding it.
pub struct Group {
    group: MlsGroup,
    /// JSON of the group id: the storage key of its stamp.
    key: Vec<u8>,
    /// Storage stamp this state matches, or [`STALE`].
    seen: u64,
}

fn stamp_key(group_id: &GroupId) -> Result<Vec<u8>> {
    serde_json::to_vec(group_id).map_err(|_| CoreError::Serialization)
}

impl Group {
    fn fresh(provider: &Provider, group: MlsGroup) -> Result<Self> {
        let key = stamp_key(group.group_id())?;
        let seen = provider.storage.stamp(&key);
        Ok(Self { group, key, seen })
    }

    /// Creates a group with a random group id.
    pub fn create(provider: &Provider, device: &Device) -> Result<Self> {
        let group_id = GroupId::from_slice(&kdf::random::<32>()?);
        let group = MlsGroup::new_with_group_id(provider, &device.signer, &create_config(), group_id, device.credential())
            .map_err(|_| CoreError::Mls("create group"))?;
        Self::fresh(provider, group)
    }

    /// Loads a persisted group: the one last kept if the storage did not
    /// change since, else decoded.
    pub fn load(provider: &Provider, group_id: &[u8]) -> Result<Self> {
        let id = GroupId::from_slice(group_id);
        let key = stamp_key(&id)?;
        let seen = provider.storage.stamp(&key);
        if let Some(group) = provider.take_cached(group_id, seen) {
            return Ok(Self { group, key, seen });
        }
        provider.cache().decodes += 1;
        // The storage fails only on values it cannot read back.
        let group = MlsGroup::load(provider.storage(), &id)
            .map_err(|_| CoreError::StateCorrupted)?
            .ok_or(CoreError::NotFound)?;
        Ok(Self { group, key, seen })
    }

    /// Runs an operation that writes the group's state. The state in
    /// memory still matches the stored one afterwards only if it did
    /// before and the operation succeeded (a failed one may have written
    /// part of its state).
    fn write<T>(&mut self, provider: &Provider, op: impl FnOnce(&mut MlsGroup) -> Result<T>) -> Result<T> {
        let matched = provider.storage.stamp(&self.key) == self.seen;
        let outcome = op(&mut self.group);
        self.seen = if matched && outcome.is_ok() {
            provider.storage.stamp(&self.key)
        } else {
            STALE
        };
        outcome
    }

    #[must_use]
    pub fn id(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    #[must_use]
    pub fn own_leaf(&self) -> u32 {
        self.group.own_leaf_index().u32()
    }

    /// Leaves currently in the group.
    #[must_use]
    pub fn leaves(&self) -> Vec<u32> {
        self.group.members().map(|m| m.index.u32()).collect()
    }

    /// Encoded ML-DSA-44 signature key of `leaf` in the current epoch.
    #[must_use]
    pub fn leaf_signature_key(&self, leaf: u32) -> Option<Vec<u8>> {
        self.group.members().find(|m| m.index.u32() == leaf).map(|m| m.signature_key)
    }

    /// Validated identities of all members.
    pub fn identities(&self) -> Result<Vec<(u32, VerifiedIdentity)>> {
        self.group
            .members()
            .map(|m| Ok((m.index.u32(), validate_credential(&m.credential, &m.signature_key)?)))
            .collect()
    }

    /// Adds a validated KeyPackage: returns `(commit, welcome)`. The commit
    /// stays pending until it is ordered by the feed.
    pub fn add(&mut self, provider: &Provider, device: &dyn LeafSigner, key_package: KeyPackage) -> Result<(Vec<u8>, Vec<u8>)> {
        let (commit, welcome, _) = self.write(provider, |g| {
            g.add_members(provider, device.signer(), &[key_package]).map_err(|_| CoreError::Mls("add"))
        })?;
        Ok((
            commit.tls_serialize_detached().map_err(|_| CoreError::Serialization)?,
            welcome.tls_serialize_detached().map_err(|_| CoreError::Serialization)?,
        ))
    }

    /// Self update (post-compromise security): returns the
    /// pending commit.
    pub fn self_update(&mut self, provider: &Provider, device: &dyn LeafSigner) -> Result<Vec<u8>> {
        let bundle = self.write(provider, |g| {
            g.self_update(provider, device.signer(), LeafNodeParameters::default())
                .map_err(|_| CoreError::Mls("self update"))
        })?;
        let (commit, _, _) = bundle.into_contents();
        commit.tls_serialize_detached().map_err(|_| CoreError::Serialization)
    }

    /// Self update whose leaf takes the signer's credential, same key (a
    /// renewed or recertified certificate). Returns the pending commit.
    pub fn recertify(&mut self, provider: &Provider, leaf: &dyn LeafSigner) -> Result<Vec<u8>> {
        let params = LeafNodeParameters::builder().with_credential_with_key(leaf.credential()).build();
        let bundle = self
            .group
            .self_update(provider, leaf.signer(), params)
            .map_err(|_| CoreError::Mls("recertify"))?;
        let (commit, _, _) = bundle.into_contents();
        commit.tls_serialize_detached().map_err(|_| CoreError::Serialization)
    }

    /// Contact-key rotation: a self update whose new leaf carries `next`'s
    /// credential and signature key. The commit is signed by `current`, so
    /// members accept the new key only from the holder of the old one.
    /// Returns the pending commit.
    pub fn rotate(&mut self, provider: &Provider, current: &dyn LeafSigner, next: &Device) -> Result<Vec<u8>> {
        let bundle = self
            .group
            .self_update_with_new_signer(
                provider,
                current.signer(),
                NewSignerBundle {
                    signer: &next.signer,
                    credential_with_key: next.credential(),
                },
                LeafNodeParameters::default(),
            )
            .map_err(|_| CoreError::Mls("rotate"))?;
        let (commit, _, _) = bundle.into_contents();
        commit.tls_serialize_detached().map_err(|_| CoreError::Serialization)
    }

    /// Removes `leaves` and adds a validated KeyPackage in one commit (a
    /// side restored from the words replaces every lost leaf): returns
    /// `(commit, welcome)`, the commit pending.
    pub fn replace(&mut self, provider: &Provider, device: &dyn LeafSigner, leaves: &[u32], key_package: KeyPackage) -> Result<(Vec<u8>, Vec<u8>)> {
        let bundle = self
            .group
            .commit_builder()
            .propose_removals(leaves.iter().map(|&l| LeafNodeIndex::new(l)))
            .propose_adds([key_package])
            .load_psks(provider.storage())
            .map_err(|_| CoreError::Mls("replace"))?
            .build(provider.rand(), provider.crypto(), device.signer(), |_| true)
            .map_err(|_| CoreError::Mls("replace"))?
            .stage_commit(provider)
            .map_err(|_| CoreError::Mls("replace"))?;
        let (commit, welcome, _) = bundle.into_messages();
        let welcome = welcome.ok_or(CoreError::Mls("replace without welcome"))?;
        Ok((
            commit.tls_serialize_detached().map_err(|_| CoreError::Serialization)?,
            welcome.tls_serialize_detached().map_err(|_| CoreError::Serialization)?,
        ))
    }

    /// Removes members: returns the pending commit.
    pub fn remove(&mut self, provider: &Provider, device: &dyn LeafSigner, leaves: &[u32]) -> Result<Vec<u8>> {
        let indices: Vec<LeafNodeIndex> = leaves.iter().map(|&l| LeafNodeIndex::new(l)).collect();
        let (commit, _, _) = self.write(provider, |g| {
            g.remove_members(provider, device.signer(), &indices).map_err(|_| CoreError::Mls("remove"))
        })?;
        commit.tls_serialize_detached().map_err(|_| CoreError::Serialization)
    }

    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.group.pending_commit().is_some()
    }

    /// Our pending commit won the ordering: apply it.
    pub fn merge_pending(&mut self, provider: &Provider) -> Result<()> {
        self.write(provider, |g| g.merge_pending_commit(provider).map_err(|_| CoreError::Mls("merge")))
    }

    /// Another commit won: drop ours.
    pub fn clear_pending(&mut self, provider: &Provider) -> Result<()> {
        self.write(provider, |g| {
            g.clear_pending_commit(provider.storage())
                .map_err(|_| CoreError::Mls("clear pending"))
        })
    }

    /// Encrypts application data (PrivateMessage).
    pub fn encrypt(&mut self, provider: &Provider, device: &dyn LeafSigner, data: &[u8]) -> Result<Vec<u8>> {
        let msg = self.write(provider, |g| g.create_message(provider, device.signer(), data).map_err(|_| CoreError::Mls("encrypt")))?;
        msg.tls_serialize_detached().map_err(|_| CoreError::Serialization)
    }

    /// Contact key of `leaf` (the identity in its credential, checked when
    /// the leaf joined).
    #[must_use]
    pub fn leaf_identity(&self, leaf: u32) -> Option<[u8; 32]> {
        let member = self.group.member_at(LeafNodeIndex::new(leaf))?;
        pair_leaf_owner(&member.credential, &member.signature_key, self.group.group_id().as_slice(), None).ok()
    }

    /// SHA-256 of the member credential of every leaf whose
    /// per-conversation certificate the contact key `owner` signed (the
    /// devices of that side paired after the conversation started).
    #[must_use]
    pub fn paired_credentials(&self, owner: &[u8; 32]) -> Vec<[u8; 32]> {
        let group_id = self.group.group_id().as_slice();
        self.group
            .members()
            .filter_map(|m| {
                let basic = BasicCredential::try_from(m.credential).ok()?;
                let identity = basic.identity();
                let signed_by_owner = identity.len() == MEMBER_CREDENTIAL_LEN
                    && admitted_contact_key(identity, &m.signature_key, group_id).is_ok_and(|ck| kdf::ct_eq(&ck, owner));
                signed_by_owner.then(|| kdf::sha256(&[identity]))
            })
            .collect()
    }

    /// The per-conversation certificate of `leaf` expired before `today`;
    /// false for a device certificate, which does not expire.
    fn leaf_expired(&self, leaf: u32, today: u32) -> bool {
        self.group.member_at(LeafNodeIndex::new(leaf)).is_some_and(|m| {
            BasicCredential::try_from(m.credential).is_ok_and(|basic| member_credential_expiry(basic.identity()).is_some_and(|day| day < today))
        })
    }

    /// Side of the device holding `leaf` today in a one-to-one group with
    /// these keys; `None` for a leaf of any other identity. Who wrote a
    /// message is [`Incoming::Application::side`], not this.
    #[must_use]
    pub fn pair_side(&self, leaf: u32, keys: &PairKeys<'_>) -> Option<PairSide> {
        let key = self.leaf_identity(leaf)?;
        if kdf::ct_eq(&key, keys.peer) {
            return Some(PairSide::Peer);
        }
        let own = match keys.own {
            Some(own) => *own,
            None => self.leaf_identity(self.own_leaf())?,
        };
        if leaf == self.own_leaf() {
            return None;
        }
        if kdf::ct_eq(&key, &own) {
            return Some(PairSide::Own);
        }
        // A sibling of a device that rotated: only under a certificate for
        // this conversation that still holds today.
        let current = self.group.member_at(LeafNodeIndex::new(leaf)).and_then(|m| {
            let basic = BasicCredential::try_from(m.credential).ok()?;
            member_credential_expiry(basic.identity()).filter(|&day| day >= keys.today)
        });
        current?;
        let listed = |list: &[[u8; 32]]| list.iter().any(|k| kdf::ct_eq(k, &key));
        if listed(keys.peer_before) {
            Some(PairSide::Peer)
        } else if listed(keys.own_before) {
            Some(PairSide::Own)
        } else {
            None
        }
    }

    /// Side of the device that wrote a message from `leaf` with
    /// `credential`, the one MLS checked it against, of the message's own
    /// epoch. That device must still be in the group: a removed one keeps
    /// the keys of its old epochs, and another device, of either side, may
    /// hold its leaf by now.
    fn author_side(&self, leaf: u32, credential: &Credential, keys: &PairKeys<'_>) -> Option<PairSide> {
        let side = self.pair_side(leaf, keys)?;
        let now = self.group.member_at(LeafNodeIndex::new(leaf))?;
        // The same device: its credential, renewed or certified again since
        // or not, certifies the signature key the leaf has today.
        if now.credential == *credential || pair_leaf_owner(credential, &now.signature_key, self.group.group_id().as_slice(), None).is_ok() {
            return Some(side);
        }
        // The device holding the contact key of that side rotated it: its
        // signature key changed too. A restore from the words looks the
        // same here: only the stored index tells them apart.
        let before = match side {
            PairSide::Peer => keys.peer_before.get(keys.peer_since..).unwrap_or_default(),
            PairSide::Own => keys.own_before,
        };
        let basic = BasicCredential::try_from(credential.clone()).ok()?;
        let rotated = !is_member_credential(credential)
            && !is_member_credential(&now.credential)
            && before.iter().any(|k| basic.identity().starts_with(k));
        rotated.then_some(side)
    }

    /// Processes a message of this group. Commits are validated before
    /// being merged: every new credential must carry a valid certificate,
    /// and in a one-to-one group ([`Members::Pair`]) a commit adds and
    /// removes only devices of its author's side, certified by the contact
    /// key of that side; nothing changes state if validation fails. In a
    /// one-to-one group a device whose certificate expired renews it before
    /// it sends again: its messages and commits are refused.
    pub fn process(&mut self, provider: &Provider, bytes: &[u8], members: Members<'_>) -> Result<Incoming> {
        let matched = provider.storage.stamp(&self.key) == self.seen;
        let outcome = self.process_unstamped(provider, bytes, members);
        self.seen = if matched && outcome.is_ok() { provider.storage.stamp(&self.key) } else { STALE };
        outcome
    }

    fn process_unstamped(&mut self, provider: &Provider, bytes: &[u8], members: Members<'_>) -> Result<Incoming> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| CoreError::Invalid)?;
        let protocol = msg.try_into_protocol_message().map_err(|_| CoreError::Invalid)?;
        if protocol.group_id() != self.group.group_id() {
            return Err(CoreError::Mls("other group"));
        }
        let processed = self
            .group
            .process_message(provider, protocol)
            .map_err(|_| CoreError::Mls("process"))?;
        let sender_leaf = match processed.sender() {
            Sender::Member(leaf) => leaf.u32(),
            _ => return Err(CoreError::Mls("non-member sender")),
        };
        let credential = processed.credential().clone();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let side = match members {
                    Members::Pair(keys) => {
                        if self.leaf_expired(sender_leaf, keys.today) {
                            return Err(CoreError::UntrustedKey);
                        }
                        self.author_side(sender_leaf, &credential, &keys)
                    }
                    Members::Certified => None,
                };
                Ok(Incoming::Application {
                    sender_leaf,
                    side,
                    data: app.into_bytes(),
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let refused = |reason| Ok(Incoming::CommitRefused { sender_leaf, reason });
                let pair = match members {
                    Members::Pair(keys) => {
                        if self.leaf_expired(sender_leaf, keys.today) {
                            return refused(CommitRefusal::Certificate(CertFault::Expired));
                        }
                        let own = match keys.own {
                            Some(own) => *own,
                            None => self.leaf_identity(self.own_leaf()).ok_or(CoreError::Mls("own leaf"))?,
                        };
                        let Some(side) = self.pair_side(sender_leaf, &keys) else {
                            return refused(CommitRefusal::ForeignIdentity);
                        };
                        Some((*keys.peer, own, keys.today, side))
                    }
                    Members::Certified => None,
                };
                let forbidden = staged.queued_proposals().any(|q| {
                    matches!(q.proposal(), Proposal::GroupContextExtensions(_) | Proposal::PreSharedKey(_) | Proposal::ReInit(_))
                });
                if pair.is_some() && forbidden {
                    return refused(CommitRefusal::ForbiddenProposal);
                }
                let group_id = self.group.group_id().as_slice();
                // Validate every credential the commit introduces.
                let admitted = |leaf: &LeafNode| -> Result<std::result::Result<(), CommitRefusal>> {
                    let Some((peer, own, today, side)) = pair else {
                        return validate_credential(leaf.credential(), leaf.signature_key().as_slice()).map(|_| Ok(()));
                    };
                    Ok(pair_leaf_owner(leaf.credential(), leaf.signature_key().as_slice(), group_id, Some(today)).and_then(|key| {
                        let (theirs, other) = match side {
                            PairSide::Peer => (&peer, &own),
                            PairSide::Own => (&own, &peer),
                        };
                        if kdf::ct_eq(&key, theirs) {
                            Ok(())
                        } else if kdf::ct_eq(&key, other) {
                            Err(CommitRefusal::OtherSide)
                        } else {
                            Err(CommitRefusal::ForeignIdentity)
                        }
                    }))
                };
                // A rotation: the sender's leaf takes a new signature key
                // and a new contact key together, in a commit signed by the
                // old key. Its new credential is checked below, not against
                // the two contact keys the pair had so far.
                let rotating = staged.update_path_leaf_node().is_some_and(|leaf| {
                    self.group
                        .member_at(LeafNodeIndex::new(sender_leaf))
                        .is_some_and(|old| old.signature_key != leaf.signature_key().as_slice())
                });
                // A sibling of a rotated device updates its leaf without
                // changing its credential: admitted when it was added, and
                // its side still holds.
                let unchanged_sibling = pair.is_some()
                    && staged.update_path_leaf_node().is_some_and(|leaf| {
                        self.group.member_at(LeafNodeIndex::new(sender_leaf)).is_some_and(|old| old.credential == *leaf.credential())
                    });
                let leaves = staged
                    .add_proposals()
                    .map(|a| a.add_proposal().key_package().leaf_node().clone())
                    .chain(staged.update_proposals().map(|u| u.update_proposal().leaf_node().clone()))
                    .chain(staged.update_path_leaf_node().filter(|_| !rotating && !unchanged_sibling).cloned())
                    .collect::<Vec<_>>();
                for leaf in leaves {
                    if let Err(reason) = admitted(&leaf)? {
                        if let (Members::Pair(keys), CommitRefusal::ForeignIdentity) = (members, reason) {
                            if let Some(contact_key) = self.restore_of(&staged, sender_leaf, &keys) {
                                return Ok(Incoming::RestorePending { sender_leaf, contact_key, staged });
                            }
                        }
                        return refused(reason);
                    }
                }
                // A restore, the one commit that removes devices of the
                // other side, was returned above.
                if let (Members::Pair(keys), Some((.., side))) = (members, pair) {
                    // A device whose certificate expired is still its side's
                    // to remove.
                    let keys = PairKeys { today: 0, ..keys };
                    let own_leaf = self.own_leaf();
                    let side_of = |leaf: u32| if leaf == own_leaf { Some(PairSide::Own) } else { self.pair_side(leaf, &keys) };
                    if staged.remove_proposals().any(|r| side_of(r.remove_proposal().removed().u32()) != Some(side)) {
                        return refused(CommitRefusal::OtherSide);
                    }
                    let changes_devices = staged.add_proposals().next().is_some() || staged.remove_proposals().next().is_some();
                    if changes_devices && !self.holds_contact_key(sender_leaf) {
                        return refused(CommitRefusal::NotKeyHolder);
                    }
                }
                let mut contact_key = None;
                let mut own_key = None;
                if let Some(leaf) = staged.update_path_leaf_node() {
                    // A device may not change its signature key without a
                    // removal and a new pairing, unless its
                    // contact key changes with it: a rotation, signed by
                    // the old key, that key transparency then logs. Its
                    // credential may otherwise change only by renewal.
                    if let Some(old) = self.group.member_at(LeafNodeIndex::new(sender_leaf)) {
                        if rotating {
                            let identity = validate_credential(leaf.credential(), leaf.signature_key().as_slice())?;
                            let before = self.leaf_identity(sender_leaf).ok_or(CoreError::UntrustedKey)?;
                            if before == identity.ik_public {
                                return Err(CoreError::UntrustedKey);
                            }
                            match pair {
                                None => contact_key = Some(identity.ik_public),
                                // The reported key replaces the contact's
                                // pinned one. Only the device holding that
                                // key signs it: a device certified for this
                                // conversation alone could otherwise take
                                // the contact's side, and key transparency
                                // would only catch it afterwards.
                                Some((peer, ..)) if kdf::ct_eq(&before, &peer) && !is_member_credential(&old.credential) => {
                                    contact_key = Some(identity.ik_public);
                                }
                                // Our own key, rotated by the device that
                                // holds it (its leaf carries the key's own
                                // certificate). Only a device certified for
                                // this conversation by that key takes it: the
                                // holder itself never sees its key rotated by
                                // someone else.
                                Some((_, own, ..))
                                    if kdf::ct_eq(&before, &own)
                                        && !is_member_credential(&old.credential)
                                        && self.group.own_leaf().is_some_and(|l| is_member_credential(l.credential())) =>
                                {
                                    own_key = Some(identity.ik_public);
                                }
                                Some(_) => return Err(CoreError::UntrustedKey),
                            }
                        } else if old.credential != *leaf.credential()
                            && !is_renewal(&old.credential, leaf.credential())
                            && !matches!(members, Members::Pair(keys) if is_recertification(&old.credential, leaf.credential(), &keys))
                        {
                            return Err(CoreError::UntrustedKey);
                        }
                    }
                }
                let removed_self = staged.self_removed();
                self.yield_pending(provider)?;
                self.group
                    .merge_staged_commit(provider, *staged)
                    .map_err(|_| CoreError::Mls("merge staged"))?;
                Ok(Incoming::CommitMerged {
                    sender_leaf,
                    removed_self,
                    contact_key,
                    own_key,
                })
            }
            _ => Ok(Incoming::Ignored),
        }
    }

    /// The new contact key when `staged` has the shape of a restore of the
    /// contact's side: sent by the device holding our contact key (its
    /// leaf carries the key's own certificate), it removes every leaf of
    /// the contact and adds one authority leaf of another key, nothing
    /// else.
    fn restore_of(&self, staged: &StagedCommit, sender_leaf: u32, keys: &PairKeys<'_>) -> Option<[u8; 32]> {
        if self.pair_side(sender_leaf, keys) != Some(PairSide::Own) || !self.holds_contact_key(sender_leaf) {
            return None;
        }
        let mut adds = staged.add_proposals();
        let leaf = adds.next()?.add_proposal().key_package().leaf_node().clone();
        if adds.next().is_some() || staged.update_proposals().next().is_some() {
            return None;
        }
        let removed: Vec<u32> = staged.remove_proposals().map(|r| r.remove_proposal().removed().u32()).collect();
        let peer_leaves = self.peer_leaves(keys);
        let mut sorted = removed.clone();
        sorted.sort_unstable();
        if peer_leaves.is_empty() || sorted != peer_leaves {
            return None;
        }
        let identity = validate_credential(leaf.credential(), leaf.signature_key().as_slice()).ok()?;
        (identity.role == ROLE_AUTHORITY && !kdf::ct_eq(&identity.ik_public, keys.peer)).then_some(identity.ik_public)
    }

    /// Every leaf of the contact, those whose certificate expired too: a
    /// restore that left one out would keep a silent reader.
    #[must_use]
    pub fn peer_leaves(&self, keys: &PairKeys<'_>) -> Vec<u32> {
        let keys = PairKeys { today: 0, ..*keys };
        self.leaves().into_iter().filter(|&l| self.pair_side(l, &keys) == Some(PairSide::Peer)).collect()
    }

    /// The device at `leaf` holds the contact key itself: its leaf carries
    /// the key's own certificate, not one for this conversation alone.
    fn holds_contact_key(&self, leaf: u32) -> bool {
        self.group.member_at(LeafNodeIndex::new(leaf)).is_some_and(|m| !is_member_credential(&m.credential))
    }

    /// Gives up our pending commit for a peer's that passed every check
    /// and is merged next: a refused one must not cancel ours.
    fn yield_pending(&mut self, provider: &Provider) -> Result<()> {
        if self.has_pending_commit() {
            self.group.clear_pending_commit(provider.storage()).map_err(|_| CoreError::Mls("clear pending"))?;
        }
        Ok(())
    }

    /// Merges a restore [`Incoming::RestorePending`] reported.
    pub fn merge_restore(&mut self, provider: &Provider, staged: StagedCommit) -> Result<()> {
        self.yield_pending(provider)?;
        self.group.merge_staged_commit(provider, staged).map_err(|_| CoreError::Mls("merge staged"))
    }

    /// Exporter secret of the current epoch over `context_hash || suffix`.
    pub(crate) fn export_with(&self, provider: &Provider, label: &str, suffix: &[u8]) -> Result<[u8; 32]> {
        export_with_suffix(&self.group, provider, label, suffix)
    }

    /// Label keys of the current epoch (`label.rs`); the class counts the
    /// leaves of this epoch, which every member sees alike.
    pub fn epoch_keys(&self, provider: &Provider, large_above: usize) -> Result<EpochKeys> {
        epoch_keys_of(&self.group, provider, large_above)
    }
}

/// Writes `epoch` in the header of an MLS message, which no key protects
/// from the one who sends it (tests).
#[cfg(feature = "hostile")]
pub fn name_epoch(mls: &mut [u8], epoch: u64) {
    // Version and wire format (2 bytes each), the group id behind its
    // one-byte length, then the epoch.
    let at = 5 + usize::from(mls[4]);
    mls[at..at + 8].copy_from_slice(&epoch.to_be_bytes());
}

/// Label keys of the current epoch of any group type (`crate::label`).
pub(crate) fn epoch_keys_of(group: &MlsGroup, provider: &Provider, large_above: usize) -> Result<EpochKeys> {
    let context = context_hash(group)?;
    let export = |label: &str| -> Result<[u8; 32]> {
        let secret = group
            .export_secret(provider.crypto(), label, &context, 32)
            .map_err(|_| CoreError::Mls("export"))?;
        secret.as_slice().try_into().map_err(|_| CoreError::Mls("export length"))
    };
    Ok(EpochKeys::from_secrets(
        group.epoch().as_u64(),
        Class::of(group.members().count(), large_above),
        export(label::EXPORT_BUCKET)?,
        export(label::EXPORT_MAC)?,
        export(label::EXPORT_ENVELOPE)?,
    ))
}

pub(crate) fn export_with_suffix(group: &MlsGroup, provider: &Provider, label: &str, suffix: &[u8]) -> Result<[u8; 32]> {
    export_with_context(group, provider, &context_hash(group)?, label, suffix)
}

fn export_with_context(group: &MlsGroup, provider: &Provider, context_hash: &[u8; 32], label: &str, suffix: &[u8]) -> Result<[u8; 32]> {
    let mut context = context_hash.to_vec();
    context.extend_from_slice(suffix);
    let secret = group
        .export_secret(provider.crypto(), label, &context, 32)
        .map_err(|_| CoreError::Mls("export"))?;
    secret.as_slice().try_into().map_err(|_| CoreError::Mls("export length"))
}

fn context_hash(group: &MlsGroup) -> Result<[u8; 32]> {
    let ctx = group
        .public_group()
        .group_context()
        .tls_serialize_detached()
        .map_err(|_| CoreError::Serialization)?;
    Ok(kdf::sha256(&[&ctx]))
}

/// A Welcome checked before joining: every member is certified.
pub struct CheckedWelcome {
    staged: StagedWelcome,
    /// Devices certified by their identity key (`CK ‖ DeviceCertificate`).
    pub members: Vec<(u32, VerifiedIdentity)>,
    /// Devices certified for this group alone, valid today, by the contact
    /// key of one of `members`: leaf and contact key.
    pub paired: Vec<(u32, [u8; 32])>,
    pub sender_leaf: u32,
}

impl CheckedWelcome {
    /// Parses and validates a Welcome (with ratchet tree extension).
    pub fn new(provider: &Provider, bytes: &[u8], today: u32) -> Result<Self> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| CoreError::Invalid)?;
        let welcome = match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(CoreError::Invalid),
        };
        if welcome.ciphersuite() != SUITE {
            return Err(CoreError::Mls("wrong ciphersuite"));
        }
        let staged = StagedWelcome::new_from_welcome(provider, &join_config(), welcome, None)
            .map_err(|_| CoreError::Mls("welcome"))?;
        let group_id = staged.group_context().group_id().as_slice().to_vec();
        let mut members = Vec::new();
        let mut paired = Vec::new();
        for m in staged.members() {
            let basic = BasicCredential::try_from(m.credential.clone()).map_err(|_| CoreError::UntrustedKey)?;
            if basic.identity().len() == MEMBER_CREDENTIAL_LEN {
                let seen = verify_member_credential(basic.identity(), &m.signature_key, &group_id, today).map_err(|_| CoreError::UntrustedKey)?;
                paired.push((m.index.u32(), seen.contact_key));
            } else {
                members.push((m.index.u32(), validate_credential(&m.credential, &m.signature_key)?));
            }
        }
        // A paired device belongs to one of the identities in the group.
        if !paired.iter().all(|(_, ck)| members.iter().any(|(_, id)| kdf::ct_eq(&id.ik_public, ck))) {
            return Err(CoreError::UntrustedKey);
        }
        let sender_leaf = staged.welcome_sender_index().u32();
        Ok(Self {
            staged,
            members,
            paired,
            sender_leaf,
        })
    }

    #[must_use]
    pub fn group_id(&self) -> Vec<u8> {
        self.staged.group_context().group_id().as_slice().to_vec()
    }

    /// Joins the group.
    pub fn join(self, provider: &Provider) -> Result<Group> {
        let group = self.staged.into_group(provider).map_err(|_| CoreError::Mls("join"))?;
        Group::fresh(provider, group)
    }
}

impl crate::call::CallGroup for Group {
    fn epoch(&self) -> u64 {
        Group::epoch(self)
    }

    fn own_leaf(&self) -> u32 {
        Group::own_leaf(self)
    }

    fn export_with(&self, provider: &Provider, label: &str, suffix: &[u8]) -> Result<[u8; 32]> {
        Group::export_with(self, provider, label, suffix)
    }

    fn leaf_signature_key(&self, leaf: u32) -> Option<Vec<u8>> {
        Group::leaf_signature_key(self, leaf)
    }
}

impl crate::call::LeafSigner for Device {
    fn sign_with_leaf_key(&self, message: &[u8]) -> Result<Vec<u8>> {
        Device::sign_with_leaf_key(self, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::household::cert::{member_credential, DeviceConvCert, DeviceRole, CERT_VALIDITY_DAYS};
    use crate::household::group::{DeviceLeaf, LeafKey};

    fn pair() -> (Provider, Device, Provider, Device) {
        let pa = Provider::default();
        let a = Device::create(&pa, 20_000).unwrap();
        let pb = Provider::default();
        let b = Device::create(&pb, 20_000).unwrap();
        (pa, a, pb, b)
    }

    fn one_to_one() -> (Provider, Device, Group, Provider, Device, Group) {
        let (pa, a, pb, b) = pair();
        let kp = b.key_package(&pb).unwrap();
        let (kp, id) = validate_key_package(&pa, &kp).unwrap();
        assert_eq!(id.ik_public, b.identity_public());
        let mut ga = Group::create(&pa, &a).unwrap();
        let (_commit, welcome) = ga.add(&pa, &a, kp).unwrap();
        ga.merge_pending(&pa).unwrap();
        let checked = CheckedWelcome::new(&pb, &welcome, TODAY).unwrap();
        assert!(checked.members.iter().any(|(_, m)| m.ik_public == a.identity_public()));
        let gb = checked.join(&pb).unwrap();
        (pa, a, ga, pb, b, gb)
    }

    #[test]
    fn personas_are_unlinkable_and_bound_to_the_identity_key() {
        let p = Provider::default();
        let device = Device::create(&p, 20_000).unwrap();
        let (one, b1) = device.create_persona(&p, 20_000).unwrap();
        let (two, b2) = device.create_persona(&p, 20_000).unwrap();
        // Two conversations: no common key in what the contacts see.
        let ids = [device.identity_public(), one.identity_public(), two.identity_public()];
        assert_ne!(ids[0], ids[1]);
        assert_ne!(ids[1], ids[2]);
        assert_ne!(one.record.signature_public, two.record.signature_public);
        assert_ne!(one.record.signature_public, device.record.signature_public);
        let (_, seen) = validate_key_package(&p, &one.key_package(&p).unwrap()).unwrap();
        assert_eq!(seen.ik_public, one.identity_public());
        // The household can check the binding; it fails for another key.
        contact_key_binding(&ids[0], &ids[1], &b1).unwrap();
        contact_key_binding(&ids[0], &ids[2], &b2).unwrap();
        assert!(contact_key_binding(&ids[0], &ids[2], &b1).is_err());
        assert!(contact_key_binding(&ids[1], &ids[1], &b1).is_err());
        // Restorable from its record and the MLS storage.
        let restored = Device::restore(&Provider::from_bytes(&p.to_bytes().unwrap()).unwrap(), one.record.clone()).unwrap();
        assert_eq!(restored.identity_public(), one.identity_public());
    }

    /// A keeps its MLS signer but presents another contact key with a valid
    /// certificate of that signer.
    fn contact_key_change(pa: &Provider, a: &Device, ga: &mut Group) -> Vec<u8> {
        let other = IdentityKey::generate().unwrap();
        let cert = DeviceCertificate::issue(&other, a.record.device_id, a.signer.public(), ROLE_AUTHORITY, 1, 1).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(credential_identity(&other.public(), &cert)).into(),
            signature_key: a.signer.public().into(),
        };
        let params = LeafNodeParameters::builder().with_credential_with_key(cred).build();
        let bundle = ga.group.self_update(pa, &a.signer, params).unwrap();
        let (commit, _, _) = bundle.into_contents();
        commit.tls_serialize_detached().unwrap()
    }

    #[test]
    fn a_forgotten_persona_leaves_no_signer_in_the_storage() {
        let p = Provider::default();
        let device = Device::create(&p, 20_000).unwrap();
        let (persona, _) = device.create_persona(&p, 20_000).unwrap();
        let (kept, _) = device.create_persona(&p, 20_000).unwrap();
        let record = persona.record.clone();
        let signers = |p: &Provider| p.storage.map().keys().filter(|k| k.starts_with(b"SignatureKeyPair")).count();
        assert_eq!(signers(&p), 3);
        persona.forget(&p).unwrap();
        assert_eq!(signers(&p), 2);
        assert!(matches!(Device::restore(&p, record), Err(CoreError::StateCorrupted)));
        assert!(Device::restore(&p, kept.record.clone()).is_ok());
    }

    #[test]
    fn a_contact_key_change_inside_a_conversation_is_refused() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let commit = contact_key_change(&pa, &a, &mut ga);
        let epoch = gb.epoch();
        let refused = gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap();
        assert!(matches!(refused, Incoming::CommitRefused { reason: CommitRefusal::ForeignIdentity, .. }), "{refused:?}");
        assert_eq!(gb.epoch(), epoch, "nothing merged");
    }

    /// In a group of more than two the other key is certified too, but a
    /// contact key never changes inside a conversation.
    #[test]
    fn a_contact_key_change_is_refused_in_any_group() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let commit = contact_key_change(&pa, &a, &mut ga);
        let epoch = gb.epoch();
        assert_eq!(gb.process(&pb, &commit, Members::Certified).unwrap_err(), CoreError::UntrustedKey);
        assert_eq!(gb.epoch(), epoch, "nothing merged");
    }

    /// In a one-to-one group a commit may only add or update leaves of the
    /// two contact keys: a third identity added by the peer would have its
    /// messages credited to the contact.
    #[test]
    fn a_commit_adding_another_identity_to_a_one_to_one_group_is_refused() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let pm = Provider::default();
        let mallory = Device::create(&pm, 20_000).unwrap();
        let (kp, _) = validate_key_package(&pa, &mallory.key_package(&pm).unwrap()).unwrap();
        let (commit, _) = ga.add(&pa, &a, kp).unwrap();
        let epoch = gb.epoch();
        let refused = gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap();
        assert!(matches!(refused, Incoming::CommitRefused { reason: CommitRefusal::ForeignIdentity, .. }), "{refused:?}");
        assert_eq!(gb.epoch(), epoch, "nothing merged");
        assert_eq!(gb.leaves().len(), 2);
        ga.clear_pending(&pa).unwrap();

        // Another device certified by the same contact key joins.
        let pa2 = Provider::default();
        let ik = IdentityKey::from_bytes(&a.record.identity_secret).unwrap();
        let a2 = Device::create_with_identity(&pa2, 20_000, &ik).unwrap();
        let (kp, _) = validate_key_package(&pa, &a2.key_package(&pa2).unwrap()).unwrap();
        let (commit, _) = ga.add(&pa, &a, kp).unwrap();
        ga.merge_pending(&pa).unwrap();
        assert!(matches!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap(), Incoming::CommitMerged { .. }));
        assert_eq!(gb.leaves().len(), 3);
        let added = *gb.leaves().iter().max().unwrap();
        assert_eq!(gb.leaf_identity(added), Some(a.identity_public()));
    }

    /// A second device of `owner`'s side joins: `owner` adds it, the other
    /// side (`po`, `go`) merges the commit, the new device joins from the
    /// Welcome.
    fn add_second_device(p: &Provider, owner: &Device, g: &mut Group, po: &Provider, go: &mut Group) -> (Provider, Device, Group) {
        let p2 = Provider::default();
        let ik = IdentityKey::from_bytes(&owner.record.identity_secret).unwrap();
        let d2 = Device::create_with_identity(&p2, 20_000, &ik).unwrap();
        let (kp, _) = validate_key_package(p, &d2.key_package(&p2).unwrap()).unwrap();
        let (commit, welcome) = g.add(p, owner, kp).unwrap();
        g.merge_pending(p).unwrap();
        let merged = go.process(po, &commit, Members::Pair(PairKeys::new(&owner.identity_public(), TODAY))).unwrap();
        assert!(matches!(merged, Incoming::CommitMerged { .. }), "{merged:?}");
        let g2 = CheckedWelcome::new(&p2, &welcome, TODAY).unwrap().join(&p2).unwrap();
        (p2, d2, g2)
    }

    #[test]
    fn a_message_from_our_other_device_is_ours() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pb2, b2, mut gb2) = add_second_device(&pb, &b, &mut gb, &pa, &mut ga);
        let ct = gb2.encrypt(&pb2, &b2, b"from my laptop").unwrap();
        let Incoming::Application { sender_leaf, data, .. } = gb.process(&pb, &ct, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(data, b"from my laptop");
        assert_eq!(gb.pair_side(sender_leaf, &PairKeys::new(&a.identity_public(), TODAY)), Some(PairSide::Own));
        assert_eq!(gb.pair_side(gb.own_leaf(), &PairKeys::new(&a.identity_public(), TODAY)), None);
        // The contact credits the same message to us.
        let Incoming::Application { sender_leaf, .. } = ga.process(&pa, &ct, Members::Pair(PairKeys::new(&b.identity_public(), TODAY))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(ga.pair_side(sender_leaf, &PairKeys::new(&b.identity_public(), TODAY)), Some(PairSide::Peer));
    }

    #[test]
    fn a_message_from_the_contacts_other_device_is_the_contacts() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let (pa2, a2, mut ga2) = add_second_device(&pa, &a, &mut ga, &pb, &mut gb);
        let ct = ga2.encrypt(&pa2, &a2, b"from her phone").unwrap();
        let Incoming::Application { sender_leaf, data, .. } = gb.process(&pb, &ct, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(data, b"from her phone");
        assert_ne!(sender_leaf, ga.own_leaf());
        assert_eq!(gb.pair_side(sender_leaf, &PairKeys::new(&a.identity_public(), TODAY)), Some(PairSide::Peer));
    }

    /// A leaf of a third identity (admitted only where any certified
    /// device may join) is neither side of a pair.
    #[test]
    fn a_leaf_of_another_identity_is_neither_side() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let pm = Provider::default();
        let mallory = Device::create(&pm, 20_000).unwrap();
        let (kp, _) = validate_key_package(&pa, &mallory.key_package(&pm).unwrap()).unwrap();
        let (commit, _) = ga.add(&pa, &a, kp).unwrap();
        assert!(matches!(gb.process(&pb, &commit, Members::Certified).unwrap(), Incoming::CommitMerged { .. }));
        let leaf = gb.leaves().into_iter().find(|l| gb.leaf_identity(*l) == Some(mallory.identity_public())).unwrap();
        assert_eq!(gb.pair_side(leaf, &PairKeys::new(&a.identity_public(), TODAY)), None);
    }

    /// The contact adds a leaf that claims our contact key, with a
    /// certificate we never signed: refused as a foreign member.
    #[test]
    fn a_forged_device_certificate_is_refused_in_a_one_to_one_group() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let pf = Provider::default();
        // Certificate signed by another key, and our genuine certificate
        // over another signature key.
        let mut signed_by_other = Device::create(&pf, 20_000).unwrap();
        signed_by_other.record.identity_public = b.identity_public();
        let mut stolen = Device::create(&pf, 20_000).unwrap();
        stolen.record.identity_public = b.identity_public();
        stolen.record.certificate = b.record.certificate.clone();
        for forged in [signed_by_other, stolen] {
            let bytes = forged.key_package(&pf).unwrap();
            assert!(validate_key_package(&pa, &bytes).is_err());
            let kp = KeyPackageIn::tls_deserialize_exact(&bytes)
                .unwrap()
                .validate(pa.crypto(), ProtocolVersion::Mls10)
                .unwrap();
            let (commit, _) = ga.add(&pa, &a, kp).unwrap();
            let epoch = gb.epoch();
            let refused = gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap();
            assert!(matches!(refused, Incoming::CommitRefused { reason: CommitRefusal::ForeignIdentity, .. }), "{refused:?}");
            assert_eq!(gb.epoch(), epoch, "nothing merged");
            assert_eq!(gb.leaves().len(), 2);
            ga.clear_pending(&pa).unwrap();
        }
    }

    #[test]
    fn group_context_extensions_are_refused_in_a_one_to_one_group() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let (commit, _, _) = ga.group.update_group_context_extensions(&pa, Extensions::empty(), &a.signer).unwrap();
        let commit = commit.tls_serialize_detached().unwrap();
        let epoch = gb.epoch();
        let refused = gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap();
        assert!(matches!(refused, Incoming::CommitRefused { reason: CommitRefusal::ForbiddenProposal, .. }), "{refused:?}");
        assert_eq!(gb.epoch(), epoch);
    }

    const TODAY: u32 = 20_000;

    /// A device paired after the conversation started: a fresh signer
    /// certified by `owner`'s contact key for `group` only, from `day`.
    fn conv_device(owner: &Device, group: &[u8], day: u32) -> (Provider, DeviceLeaf, KeyPackage) {
        let p = Provider::default();
        let ck = IdentityKey::from_bytes(&owner.record.identity_secret).unwrap();
        let key = LeafKey::generate().unwrap();
        let cert = DeviceConvCert::issue(&ck, group.try_into().unwrap(), key.public(), DeviceRole::Ordinary, day).unwrap();
        let leaf = key.certify(member_credential(&ck.public(), &cert));
        let kp = KeyPackageIn::tls_deserialize_exact(leaf.key_package(&p).unwrap())
            .unwrap()
            .validate(p.crypto(), ProtocolVersion::Mls10)
            .unwrap();
        (p, leaf, kp)
    }

    /// `owner` adds a device certified for this conversation; the other
    /// side merges the commit and the device joins from the Welcome.
    fn add_conv_device(p: &Provider, owner: &Device, g: &mut Group, po: &Provider, go: &mut Group) -> (Provider, DeviceLeaf, Group) {
        let (p2, leaf, kp) = conv_device(owner, &g.id(), TODAY);
        let (commit, welcome) = g.add(p, owner, kp).unwrap();
        g.merge_pending(p).unwrap();
        let merged = go.process(po, &commit, Members::Pair(PairKeys::new(&owner.identity_public(), TODAY))).unwrap();
        assert!(matches!(merged, Incoming::CommitMerged { .. }), "{merged:?}");
        let checked = CheckedWelcome::new(&p2, &welcome, TODAY).unwrap();
        assert_eq!(checked.members.len(), 2);
        assert!(checked.paired.iter().any(|(_, ck)| *ck == owner.identity_public()));
        let group = checked.join(&p2).unwrap();
        (p2, leaf, group)
    }

    fn send_as(p: &Provider, leaf: &DeviceLeaf, g: &mut Group, data: &[u8]) -> Vec<u8> {
        g.group.create_message(p, leaf.signer(), data).unwrap().tls_serialize_detached().unwrap()
    }

    #[test]
    fn our_device_with_a_conversation_certificate_is_ours() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pb2, b2, mut gb2) = add_conv_device(&pb, &b, &mut gb, &pa, &mut ga);
        let ct = send_as(&pb2, &b2, &mut gb2, b"from my laptop");
        let Incoming::Application { sender_leaf, data, .. } = gb.process(&pb, &ct, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(data, b"from my laptop");
        assert_eq!(gb.pair_side(sender_leaf, &PairKeys::new(&a.identity_public(), TODAY)), Some(PairSide::Own));
        let Incoming::Application { sender_leaf, .. } = ga.process(&pa, &ct, Members::Pair(PairKeys::new(&b.identity_public(), TODAY))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(ga.pair_side(sender_leaf, &PairKeys::new(&b.identity_public(), TODAY)), Some(PairSide::Peer));
        // The new device tells the contact from its sibling.
        let ct = ga.encrypt(&pa, &a, b"bonjour").unwrap();
        let Incoming::Application { sender_leaf, .. } = gb2.process(&pb2, &ct, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(gb2.pair_side(sender_leaf, &PairKeys::new(&a.identity_public(), TODAY)), Some(PairSide::Peer));
        assert_eq!(gb2.pair_side(gb.own_leaf(), &PairKeys::new(&a.identity_public(), TODAY)), Some(PairSide::Own));
    }

    #[test]
    fn the_contacts_device_with_a_conversation_certificate_is_the_contacts() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let (pa2, a2, mut ga2) = add_conv_device(&pa, &a, &mut ga, &pb, &mut gb);
        let ct = send_as(&pa2, &a2, &mut ga2, b"from her phone");
        let Incoming::Application { sender_leaf, data, .. } = gb.process(&pb, &ct, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(data, b"from her phone");
        assert_ne!(sender_leaf, ga.own_leaf());
        assert_eq!(gb.pair_side(sender_leaf, &PairKeys::new(&a.identity_public(), TODAY)), Some(PairSide::Peer));
        assert_eq!(gb.leaf_identity(sender_leaf), Some(a.identity_public()));
    }

    #[test]
    fn an_expired_conversation_certificate_is_refused() {
        let (pa, _a, mut ga, pb, b, mut gb) = one_to_one();
        // Issued 91 days ago: expired yesterday.
        let (_, _, kp) = conv_device(&b, &gb.id(), TODAY - 91);
        let (commit, _) = gb.add(&pb, &b, kp).unwrap();
        let epoch = ga.epoch();
        let refused = ga.process(&pa, &commit, Members::Pair(PairKeys::new(&b.identity_public(), TODAY))).unwrap();
        assert!(matches!(refused, Incoming::CommitRefused { reason: CommitRefusal::Certificate(CertFault::Expired), .. }), "{refused:?}");
        assert_eq!(ga.epoch(), epoch, "nothing merged");
        assert_eq!(ga.leaves().len(), 2);
    }

    #[test]
    fn a_conversation_certificate_of_another_group_is_refused() {
        let (pa, _a, mut ga, pb, b, mut gb) = one_to_one();
        let (_, _, kp) = conv_device(&b, &[7; 32], TODAY);
        let (commit, _) = gb.add(&pb, &b, kp).unwrap();
        let epoch = ga.epoch();
        let refused = ga.process(&pa, &commit, Members::Pair(PairKeys::new(&b.identity_public(), TODAY))).unwrap();
        assert!(matches!(refused, Incoming::CommitRefused { reason: CommitRefusal::Certificate(CertFault::WrongGroup), .. }), "{refused:?}");
        assert_eq!(ga.epoch(), epoch, "nothing merged");
    }

    /// Past its expiry a device is refused until it renews; the renewal
    /// keeps the signature key and the role and changes only the expiry.
    #[test]
    fn a_device_renews_its_conversation_certificate_before_it_sends_again() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pb2, b2, mut gb2) = add_conv_device(&pb, &b, &mut gb, &pa, &mut ga);
        let late = TODAY + CERT_VALIDITY_DAYS + 1;
        let stale = send_as(&pb2, &b2, &mut gb2, b"late");
        assert_eq!(ga.process(&pa, &stale, Members::Pair(PairKeys::new(&b.identity_public(), late))).unwrap_err(), CoreError::UntrustedKey);

        let renew = |role, day| {
            let ck = IdentityKey::from_bytes(&b.record.identity_secret).unwrap();
            let cert = DeviceConvCert::issue(&ck, gb.id().as_slice().try_into().unwrap(), b2.signature_public(), role, day).unwrap();
            CredentialWithKey {
                credential: BasicCredential::new(member_credential(&ck.public(), &cert)).into(),
                signature_key: b2.signature_public().into(),
            }
        };
        let update = |g: &mut Group, cred| {
            let params = LeafNodeParameters::builder().with_credential_with_key(cred).build();
            let (commit, _, _) = g.group.self_update(&pb2, b2.signer(), params).unwrap().into_contents();
            commit.tls_serialize_detached().unwrap()
        };
        let day = TODAY + CERT_VALIDITY_DAYS;
        let promoted = update(&mut gb2, renew(DeviceRole::Authority, day));
        let epoch = ga.epoch();
        assert_eq!(ga.process(&pa, &promoted, Members::Pair(PairKeys::new(&b.identity_public(), day))).unwrap_err(), CoreError::UntrustedKey);
        assert_eq!(ga.epoch(), epoch, "nothing merged");
        gb2.clear_pending(&pb2).unwrap();

        let renewed = update(&mut gb2, renew(DeviceRole::Ordinary, day));
        gb2.merge_pending(&pb2).unwrap();
        for (p, g, peer) in [(&pa, &mut ga, b.identity_public()), (&pb, &mut gb, a.identity_public())] {
            let merged = g.process(p, &renewed, Members::Pair(PairKeys::new(&peer, day))).unwrap();
            assert!(matches!(merged, Incoming::CommitMerged { .. }), "{merged:?}");
        }
        let ct = send_as(&pb2, &b2, &mut gb2, b"renewed");
        let Incoming::Application { sender_leaf, .. } = ga.process(&pa, &ct, Members::Pair(PairKeys::new(&b.identity_public(), late))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(ga.pair_side(sender_leaf, &PairKeys::new(&b.identity_public(), TODAY)), Some(PairSide::Peer));
    }

    /// The contact rotates its contact key on one device: its sibling,
    /// certified by the old key for this conversation, keeps its side until
    /// that certificate expires or it is certified again under the new key.
    #[test]
    fn a_sibling_of_a_rotated_device_keeps_its_side_until_recertified() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let (pa2, a2, mut ga2) = add_conv_device(&pa, &a, &mut ga, &pb, &mut gb);
        let old = a.identity_public();
        let (next, _) = a.create_persona(&pa, TODAY).unwrap();
        let new = next.identity_public();
        let commit = ga.rotate(&pa, &a, &next).unwrap();
        ga.merge_pending(&pa).unwrap();
        let merged = gb.process(&pb, &commit, Members::Pair(PairKeys::new(&old, TODAY))).unwrap();
        assert!(matches!(merged, Incoming::CommitMerged { contact_key: Some(k), .. } if k == new), "{merged:?}");
        // The sibling's own policy is its household's; here it only follows.
        assert!(matches!(ga2.process(&pa2, &commit, Members::Certified).unwrap(), Incoming::CommitMerged { .. }));

        let rotated = PairKeys { peer: &new, own: None, peer_before: &[old], own_before: &[], peer_since: 0, today: TODAY };
        let ct = send_as(&pa2, &a2, &mut ga2, b"from her phone");
        let Incoming::Application { sender_leaf, data, .. } = gb.process(&pb, &ct, Members::Pair(rotated)).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(data, b"from her phone");
        assert_eq!(gb.pair_side(sender_leaf, &rotated), Some(PairSide::Peer));
        // Without the rotated-out key the sibling belongs to nobody, and
        // past its certificate's expiry the grace is over.
        assert_eq!(gb.pair_side(sender_leaf, &PairKeys::new(&new, TODAY)), None);
        let late = PairKeys { today: TODAY + CERT_VALIDITY_DAYS + 1, ..rotated };
        assert_eq!(gb.pair_side(sender_leaf, &late), None);
        let stale = send_as(&pa2, &a2, &mut ga2, b"late");
        assert_eq!(gb.process(&pb, &stale, Members::Pair(late)).unwrap_err(), CoreError::UntrustedKey);

        // Certified again under the new key: same leaf key, group and role.
        let ck = IdentityKey::from_bytes(&next.record.identity_secret).unwrap();
        let cert = DeviceConvCert::issue(&ck, gb.id().as_slice().try_into().unwrap(), a2.signature_public(), DeviceRole::Ordinary, TODAY).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(member_credential(&ck.public(), &cert)).into(),
            signature_key: a2.signature_public().into(),
        };
        let params = LeafNodeParameters::builder().with_credential_with_key(cred).build();
        let (recert, _, _) = ga2.group.self_update(&pa2, a2.signer(), params).unwrap().into_contents();
        ga2.merge_pending(&pa2).unwrap();
        let merged = gb.process(&pb, &recert.tls_serialize_detached().unwrap(), Members::Pair(rotated)).unwrap();
        assert!(matches!(merged, Incoming::CommitMerged { .. }), "{merged:?}");
        let ct = send_as(&pa2, &a2, &mut ga2, b"recertified");
        let Incoming::Application { sender_leaf, .. } = gb.process(&pb, &ct, Members::Pair(PairKeys::new(&new, TODAY))).unwrap() else {
            panic!("not an application message");
        };
        assert_eq!(gb.pair_side(sender_leaf, &PairKeys::new(&new, TODAY + CERT_VALIDITY_DAYS)), Some(PairSide::Peer));
    }

    fn side_of(p: &Provider, g: &mut Group, ct: &[u8], keys: PairKeys<'_>) -> Option<PairSide> {
        match g.process(p, ct, Members::Pair(keys)).unwrap() {
            Incoming::Application { side, .. } => side,
            other => panic!("not an application message: {other:?}"),
        }
    }

    fn follow(p: &Provider, g: &mut Group, commit: &[u8], keys: PairKeys<'_>) {
        let merged = g.process(p, commit, Members::Pair(keys)).unwrap();
        assert!(matches!(merged, Incoming::CommitMerged { .. }), "{merged:?}");
    }

    /// A device removed since is nobody, whether its leaf is empty, held by
    /// the other side's new device or by its own side's; one that stays is
    /// still read in the epoch the others left.
    #[test]
    fn a_late_message_belongs_to_the_device_that_wrote_it() {
        for next in [None, Some(PairSide::Own), Some(PairSide::Peer)] {
            let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
            let (ka, kb) = (a.identity_public(), b.identity_public());
            let (p2, d2, mut g2) = add_conv_device(&pb, &b, &mut gb, &pa, &mut ga);
            let leaf = g2.own_leaf();
            let gone = send_as(&p2, &d2, &mut g2, b"from the removed laptop");
            let stays = gb.encrypt(&pb, &b, b"from the phone").unwrap();
            let removal = gb.remove(&pb, &b, &[leaf]).unwrap();
            gb.merge_pending(&pb).unwrap();
            follow(&pa, &mut ga, &removal, PairKeys::new(&kb, TODAY));
            let new = match next {
                None => None,
                Some(PairSide::Own) => Some(add_conv_device(&pa, &a, &mut ga, &pb, &mut gb)),
                Some(PairSide::Peer) => Some(add_conv_device(&pb, &b, &mut gb, &pa, &mut ga)),
            };
            assert!(new.as_ref().is_none_or(|(_, _, g)| g.own_leaf() == leaf), "the leaf is taken again");
            assert_eq!(side_of(&pa, &mut ga, &gone, PairKeys::new(&kb, TODAY)), None, "{next:?}");
            assert_eq!(side_of(&pa, &mut ga, &stays, PairKeys::new(&kb, TODAY)), Some(PairSide::Peer), "{next:?}");
            // On the other side's phone too, where the leaf is its own.
            assert_eq!(side_of(&pb, &mut gb, &gone, PairKeys::new(&ka, TODAY)), None, "{next:?}");
            if let (Some((p, d, mut g)), Some(side)) = (new, next) {
                let ct = send_as(&p, &d, &mut g, b"from the new one");
                assert_eq!(side_of(&pa, &mut ga, &ct, PairKeys::new(&kb, TODAY)), Some(side));
            }
        }
    }

    /// Messages of the epoch before a contact key rotation, read after it:
    /// the rotated device's (its signature key changed) and its sibling's,
    /// for the contact and for the sibling itself.
    #[test]
    fn a_late_message_across_a_rotation_keeps_its_side() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pa2, a2, mut ga2) = add_conv_device(&pa, &a, &mut ga, &pb, &mut gb);
        let (old, kb) = (a.identity_public(), b.identity_public());
        let from_phone = ga.encrypt(&pa, &a, b"from the phone").unwrap();
        let from_laptop = send_as(&pa2, &a2, &mut ga2, b"from the laptop");
        let (next, _) = a.create_persona(&pa, TODAY).unwrap();
        let new = next.identity_public();
        let commit = ga.rotate(&pa, &a, &next).unwrap();
        ga.merge_pending(&pa).unwrap();
        follow(&pb, &mut gb, &commit, PairKeys::new(&old, TODAY));
        follow(&pa2, &mut ga2, &commit, PairKeys { own: Some(&old), ..PairKeys::new(&kb, TODAY) });

        let on_b = PairKeys { peer_before: &[old], peer_since: 0, ..PairKeys::new(&new, TODAY) };
        assert_eq!(side_of(&pb, &mut gb, &from_phone, on_b), Some(PairSide::Peer));
        assert_eq!(side_of(&pb, &mut gb, &from_laptop, on_b), Some(PairSide::Peer));
        let on_laptop = PairKeys { own: Some(&new), own_before: &[old], ..PairKeys::new(&kb, TODAY) };
        assert_eq!(side_of(&pa2, &mut ga2, &from_phone, on_laptop), Some(PairSide::Own));
    }

    /// The device lost before a restore from the words.
    #[test]
    fn review_a_lost_first_device_is_nobody_after_a_restore() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let old = a.identity_public();
        let fresh = Provider::default();
        let back = Device::create(&fresh, TODAY).unwrap();
        let (kp, _) = validate_key_package(&pb, &back.key_package(&fresh).unwrap()).unwrap();
        gb.replace(&pb, &b, &[ga.own_leaf()], kp).unwrap();
        gb.merge_pending(&pb).unwrap();
        let thief = ga.encrypt(&pa, &a, b"written after the restore").unwrap();
        let new = back.identity_public();
        assert_eq!(side_of(&pb, &mut gb, &thief, PairKeys { peer_before: &[old], ..PairKeys::new(&new, TODAY) }), None);
    }

    /// The contact restores (K0), then rotates (K1): what the
    /// lost device writes under K0 is nobody's, what the restored one
    /// wrote under K1 is still the contact's. Without a usable index, or
    /// with one beyond the list, neither counts.
    #[test]
    fn a_rotation_after_a_restore_brings_no_lost_device_back() {
        for (since, k1_counts) in [(1, true), (2, false), (64, false), (usize::MAX, false)] {
            let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
            let fresh = Provider::default();
            let back = Device::create(&fresh, TODAY).unwrap();
            let (kp, _) = validate_key_package(&pb, &back.key_package(&fresh).unwrap()).unwrap();
            let (_, welcome) = gb.replace(&pb, &b, &[ga.own_leaf()], kp).unwrap();
            gb.merge_pending(&pb).unwrap();
            let mut gf = CheckedWelcome::new(&fresh, &welcome, TODAY).unwrap().join(&fresh).unwrap();
            let thief = ga.encrypt(&pa, &a, b"written after the restore").unwrap();
            let late = gf.encrypt(&fresh, &back, b"before the rotation").unwrap();
            let (k0, k1) = (a.identity_public(), back.identity_public());
            let (next, _) = back.create_persona(&fresh, TODAY).unwrap();
            let commit = gf.rotate(&fresh, &back, &next).unwrap();
            gf.merge_pending(&fresh).unwrap();
            follow(&pb, &mut gb, &commit, PairKeys { peer_before: &[k0], peer_since: 1, ..PairKeys::new(&k1, TODAY) });
            let k2 = next.identity_public();
            let keys = PairKeys { peer_before: &[k0, k1], peer_since: since, ..PairKeys::new(&k2, TODAY) };
            assert_eq!(side_of(&pb, &mut gb, &thief, keys), None, "{since}");
            assert_eq!(side_of(&pb, &mut gb, &late, keys), k1_counts.then_some(PairSide::Peer), "{since}");
        }
    }

    /// A linked device, which a thief may hold, neither removes the device
    /// holding the contact key or a sibling nor puts one back; it still
    /// updates its own leaf.
    #[test]
    fn only_the_key_holder_changes_the_devices_of_its_side() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pa2, a2, mut ga2) = add_conv_device(&pa, &a, &mut ga, &pb, &mut gb);
        let (_, _, revoked) = conv_device(&a, &ga.id(), TODAY);
        let phone = ga.own_leaf();
        let hostile = [ga2.remove(&pa2, &a2, &[phone]).unwrap(), {
            ga2.clear_pending(&pa2).unwrap();
            ga2.add(&pa2, &a2, revoked).unwrap().0
        }];
        ga2.clear_pending(&pa2).unwrap();
        let (ka, kb) = (a.identity_public(), b.identity_public());
        for (i, commit) in hostile.iter().enumerate() {
            for (p, g, peer) in [(&pb, &mut gb, &ka), (&pa, &mut ga, &kb)] {
                let epoch = g.epoch();
                let refused = g.process(p, commit, Members::Pair(PairKeys::new(peer, TODAY))).unwrap();
                assert!(matches!(refused, Incoming::CommitRefused { reason: CommitRefusal::NotKeyHolder, .. }), "{i}: {refused:?}");
                assert_eq!((g.epoch(), g.leaves().len()), (epoch, 3), "{i}: nothing merged");
            }
        }
        let update = ga2.self_update(&pa2, &a2).unwrap();
        ga2.merge_pending(&pa2).unwrap();
        follow(&pb, &mut gb, &update, PairKeys::new(&ka, TODAY));
        follow(&pa, &mut ga, &update, PairKeys::new(&kb, TODAY));
    }

    /// Our pending commit outlives a peer's that is refused, unreadable or
    /// a restore not proven yet, and is given up for one that is merged.
    #[test]
    fn only_a_merged_commit_of_a_peer_cancels_ours() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pb2, b2, mut gb2) = add_conv_device(&pb, &b, &mut gb, &pa, &mut ga);
        let ka = a.identity_public();
        let keys = || Members::Pair(PairKeys::new(&ka, TODAY));
        gb2.self_update(&pb2, &b2).unwrap();
        assert!(gb2.process(&pb2, b"garbage", keys()).is_err());
        let bad = ga.remove(&pa, &a, &[gb.own_leaf()]).unwrap();
        ga.clear_pending(&pa).unwrap();
        assert!(matches!(gb2.process(&pb2, &bad, keys()).unwrap(), Incoming::CommitRefused { .. }));
        assert!(gb2.has_pending_commit(), "kept after a refusal");

        let fresh = Provider::default();
        let back = Device::create(&fresh, TODAY).unwrap();
        let (kp, _) = validate_key_package(&pb, &back.key_package(&fresh).unwrap()).unwrap();
        let (restore, _) = gb.replace(&pb, &b, &[ga.own_leaf()], kp).unwrap();
        let Incoming::RestorePending { staged, .. } = gb2.process(&pb2, &restore, keys()).unwrap() else { panic!("not a restore") };
        assert!(gb2.has_pending_commit(), "kept until the restore is proven");
        let epoch = gb2.epoch();
        gb2.merge_restore(&pb2, *staged).unwrap();
        assert!(!gb2.has_pending_commit() && gb2.epoch() == epoch + 1);

        gb.clear_pending(&pb).unwrap();
        gb.self_update(&pb, &b).unwrap();
        let update = ga.self_update(&pa, &a).unwrap();
        follow(&pb, &mut gb, &update, PairKeys::new(&ka, TODAY));
        assert!(!gb.has_pending_commit());
    }

    /// A restore takes the contact's device with an expired certificate
    /// out too, and our other device follows it.
    #[test]
    fn a_restore_leaves_no_expired_device_behind() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pb2, _, mut gb2) = add_conv_device(&pb, &b, &mut gb, &pa, &mut ga);
        let (_, _, kp) = conv_device(&a, &ga.id(), TODAY - 2);
        let (add, _) = ga.add(&pa, &a, kp).unwrap();
        ga.merge_pending(&pa).unwrap();
        let ka = a.identity_public();
        follow(&pb, &mut gb, &add, PairKeys::new(&ka, TODAY));
        follow(&pb2, &mut gb2, &add, PairKeys::new(&ka, TODAY));
        // Alice rotated: the laptop's certificate is of the old key.
        let (next, _) = a.create_persona(&pa, TODAY).unwrap();
        let rotation = ga.rotate(&pa, &a, &next).unwrap();
        ga.merge_pending(&pa).unwrap();
        follow(&pb, &mut gb, &rotation, PairKeys::new(&ka, TODAY));
        follow(&pb2, &mut gb2, &rotation, PairKeys::new(&ka, TODAY));
        let new = next.identity_public();
        // Its certificate expired, not our laptop's.
        let keys = PairKeys { peer_before: &[ka], ..PairKeys::new(&new, TODAY + CERT_VALIDITY_DAYS - 1) };
        let lost = gb.peer_leaves(&keys);
        assert_eq!(lost.len(), 2, "both devices of Alice");
        assert_eq!(lost.iter().filter(|&&l| gb.pair_side(l, &keys).is_none()).count(), 1, "one is no longer heard");
        let fresh = Provider::default();
        let back = Device::create(&fresh, TODAY).unwrap();
        let (kp, _) = validate_key_package(&pb, &back.key_package(&fresh).unwrap()).unwrap();
        let (restore, _) = gb.replace(&pb, &b, &lost, kp).unwrap();
        let followed = gb2.process(&pb2, &restore, Members::Pair(keys)).unwrap();
        assert!(matches!(followed, Incoming::RestorePending { .. }), "{followed:?}");
    }

    /// A key that never was the contact's is not taken for one it rotated
    /// out.
    #[test]
    fn a_late_message_under_an_unknown_key_is_nobodys() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let late = ga.encrypt(&pa, &a, b"late").unwrap();
        let old = a.identity_public();
        let (next, _) = a.create_persona(&pa, TODAY).unwrap();
        let commit = ga.rotate(&pa, &a, &next).unwrap();
        ga.merge_pending(&pa).unwrap();
        follow(&pb, &mut gb, &commit, PairKeys::new(&old, TODAY));
        assert_eq!(side_of(&pb, &mut gb, &late, PairKeys { peer_before: &[[7; 32]], peer_since: 0, ..PairKeys::new(&next.identity_public(), TODAY) }), None);
    }

    /// Each side changes its own devices only: the contact neither removes
    /// one of ours nor adds one with a genuine certificate of ours, on any
    /// of our devices.
    #[test]
    fn a_commit_changes_the_devices_of_its_own_side_only() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pb2, _, mut gb2) = add_conv_device(&pb, &b, &mut gb, &pa, &mut ga);
        let (ka, phone, laptop) = (a.identity_public(), gb.own_leaf(), gb2.own_leaf());
        let (_, _, ours) = conv_device(&b, &gb.id(), TODAY);
        let hostile = [
            ga.remove(&pa, &a, &[laptop]).unwrap(),
            { ga.clear_pending(&pa).unwrap(); ga.remove(&pa, &a, &[phone]).unwrap() },
            { ga.clear_pending(&pa).unwrap(); ga.remove(&pa, &a, &[phone, laptop]).unwrap() },
            { ga.clear_pending(&pa).unwrap(); ga.add(&pa, &a, ours).unwrap().0 },
        ];
        ga.clear_pending(&pa).unwrap();
        for (i, commit) in hostile.iter().enumerate() {
            for (p, g) in [(&pb, &mut gb), (&pb2, &mut gb2)] {
                let epoch = g.epoch();
                let refused = g.process(p, commit, Members::Pair(PairKeys::new(&ka, TODAY))).unwrap();
                assert!(matches!(refused, Incoming::CommitRefused { reason: CommitRefusal::OtherSide, .. }), "{i}: {refused:?}");
                assert_eq!((g.epoch(), g.leaves().len()), (epoch, 3), "{i}: nothing merged");
            }
        }
        // Our phone removes our laptop: the contact and the laptop follow.
        let removal = gb.remove(&pb, &b, &[laptop]).unwrap();
        gb.merge_pending(&pb).unwrap();
        follow(&pa, &mut ga, &removal, PairKeys::new(&b.identity_public(), TODAY));
        let left = gb2.process(&pb2, &removal, Members::Pair(PairKeys::new(&ka, TODAY))).unwrap();
        assert!(matches!(left, Incoming::CommitMerged { removed_self: true, .. }), "{left:?}");
    }

    /// The contact removes a device of its own whose certificate is of a
    /// key rotated out and has expired: still its own to remove.
    #[test]
    fn a_side_removes_its_device_with_an_expired_certificate() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let (_, _, ga2) = add_conv_device(&pa, &a, &mut ga, &pb, &mut gb);
        let old = a.identity_public();
        let (next, _) = a.create_persona(&pa, TODAY).unwrap();
        let new = next.identity_public();
        let commit = ga.rotate(&pa, &a, &next).unwrap();
        ga.merge_pending(&pa).unwrap();
        follow(&pb, &mut gb, &commit, PairKeys::new(&old, TODAY));
        let late = PairKeys { peer_before: &[old], ..PairKeys::new(&new, TODAY + CERT_VALIDITY_DAYS + 1) };
        assert_eq!(gb.pair_side(ga2.own_leaf(), &late), None, "no longer heard");
        let removal = ga.remove(&pa, &next, &[ga2.own_leaf()]).unwrap();
        follow(&pb, &mut gb, &removal, late);
        assert_eq!(gb.leaves().len(), 2);
    }

    /// A device certified for the conversation by a key that is neither
    /// side's makes the Welcome refused.
    #[test]
    fn a_welcome_with_a_foreign_conversation_certificate_is_refused() {
        let (pa, a, mut ga, ..) = one_to_one();
        let mallory = Device::create(&Provider::default(), TODAY).unwrap();
        let (p2, _, kp) = conv_device(&mallory, &ga.id(), TODAY);
        // Built without the pair checks, as a hostile member would.
        let (_, welcome) = ga.add(&pa, &a, kp).unwrap();
        ga.merge_pending(&pa).unwrap();
        assert_eq!(CheckedWelcome::new(&p2, &welcome, TODAY).err(), Some(CoreError::UntrustedKey));
    }

    #[test]
    fn a_storage_with_a_corrupted_value_is_refused() {
        let p = Provider::default();
        let device = Device::create(&p, 20_000).unwrap();
        let group = Group::create(&p, &device).unwrap();
        let id = group.group.group_id().as_slice().to_vec();
        let mut entries: Vec<(Vec<u8>, Vec<u8>)> = postcard::from_bytes(&p.to_bytes().unwrap()).unwrap();
        // Half of every value, the ratchet tree among them.
        for (_, value) in &mut entries {
            value.truncate(value.len() / 2);
        }
        let bad = postcard::to_allocvec(&entries).unwrap();
        match Provider::from_bytes(&bad) {
            Err(e) => assert_eq!(e, CoreError::Serialization),
            Ok(restored) => {
                let loaded = Group::load(&restored, &id);
                panic!("corrupted storage accepted: {:?}", loaded.err());
            }
        }
    }

    #[test]
    fn wrong_shaped_storage_values_are_refused_without_panic() {
        let (pa, a, mut ga, _pb, _b, _gb) = one_to_one();
        ga.group.propose_self_update(&pa, &a.signer, LeafNodeParameters::default()).unwrap();
        let id = ga.id();
        let bytes = pa.to_bytes().unwrap();
        let restored = Provider::from_bytes(&bytes).unwrap();
        assert_eq!(Group::load(&restored, &id).unwrap().group.pending_proposals().count(), 1);

        let entries: Vec<(Vec<u8>, Vec<u8>)> = postcard::from_bytes(&bytes).unwrap();
        let mut refused = std::collections::BTreeSet::new();
        for i in 0..entries.len() {
            for shape in [
                // CBOR: 605, null, [], {}, [[]].
                &b"\x00\x19\x02\x5d"[..],
                b"\x00\xf6",
                b"\x00\x80",
                b"\x00\xa0",
                b"\x00\x81\x80",
            ] {
                let mut damaged = entries.clone();
                damaged[i].1 = shape.to_vec();
                let p = Provider::from_bytes(&postcard::to_allocvec(&damaged).unwrap()).unwrap();
                let outcome = Device::restore(&p, a.record.clone()).and_then(|_| Group::load(&p, &id));
                match outcome {
                    Ok(_) | Err(CoreError::NotFound) => {}
                    Err(CoreError::StateCorrupted) => {
                        let label: String = entries[i].0.iter().map(|&b| char::from(b)).take_while(char::is_ascii_alphabetic).collect();
                        refused.insert(label);
                    }
                    Err(e) => panic!("entry {i} as {shape:?}: {e:?}"),
                }
            }
        }
        for label in [
            "Tree",
            "GroupContext",
            "InterimTranscriptHash",
            "ConfirmationTag",
            "SignatureKeyPair",
            "ProposalQueueRefs",
            "QueuedProposal",
            "OwnLeafNodes",
            "GroupState",
            "EpochSecrets",
            "MessageSecrets",
        ] {
            assert!(refused.contains(label), "{label} not read back or not refused: {refused:?}");
        }
    }

    #[test]
    fn suite_is_the_pq_suite() {
        assert_eq!(u16::from(SUITE), 0x0052);
    }

    #[test]
    fn one_to_one_messages_labels_and_persistence() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        assert_eq!(ga.epoch(), gb.epoch());

        let ct = ga.encrypt(&pa, &a, b"bonjour").unwrap();
        assert!(ct.len() <= crate::envelope::ENVELOPE_PAYLOAD_MAX);
        match gb.process(&pb, &ct, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap() {
            Incoming::Application { sender_leaf, data, .. } => {
                assert_eq!(sender_leaf, ga.own_leaf());
                assert_eq!(data, b"bonjour");
            }
            other => panic!("{other:?}"),
        }
        // Replay of the same ciphertext is refused by MLS.
        assert!(gb.process(&pb, &ct, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).is_err());

        // Persist and restore B's whole state.
        let bytes = pb.to_bytes().unwrap();
        let pb2 = Provider::from_bytes(&bytes).unwrap();
        let mut gb2 = Group::load(&pb2, &gb.id()).unwrap();
        let ct2 = ga.encrypt(&pa, &a, b"encore").unwrap();
        assert!(matches!(gb2.process(&pb2, &ct2, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap(), Incoming::Application { .. }));
    }

    #[test]
    fn self_update_moves_epoch_and_its_label_keys() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let old = gb.epoch_keys(&pb, 32).unwrap();
        let commit = ga.self_update(&pa, &a).unwrap();
        ga.merge_pending(&pa).unwrap();
        assert!(matches!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap(), Incoming::CommitMerged { .. }));
        assert_eq!(ga.epoch(), gb.epoch());
        assert_ne!(old.entry(5, 24).unwrap(), gb.epoch_keys(&pb, 32).unwrap().entry(5, 24).unwrap());
    }

    #[test]
    fn a_contact_key_rotation_is_signed_by_the_old_key_and_reported() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let (next, _) = a.create_persona(&pa, 20_000).unwrap();
        let commit = ga.rotate(&pa, &a, &next).unwrap();
        ga.merge_pending(&pa).unwrap();
        match gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap() {
            Incoming::CommitMerged { sender_leaf, contact_key, .. } => {
                assert_eq!(sender_leaf, ga.own_leaf());
                assert_eq!(contact_key, Some(next.identity_public()));
            }
            other => panic!("{other:?}"),
        }
        let keys: Vec<[u8; 32]> = gb.identities().unwrap().into_iter().map(|(_, id)| id.ik_public).collect();
        assert!(keys.contains(&next.identity_public()) && !keys.contains(&a.identity_public()));
        // The new key signs from now on; the old one no longer does.
        let ct = ga.encrypt(&pa, &next, b"rotated").unwrap();
        assert!(matches!(gb.process(&pb, &ct, Members::Pair(PairKeys::new(&next.identity_public(), TODAY))).unwrap(), Incoming::Application { .. }));
        // A plain update reports no new key.
        let commit = ga.self_update(&pa, &next).unwrap();
        ga.merge_pending(&pa).unwrap();
        assert!(matches!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&next.identity_public(), TODAY))).unwrap(), Incoming::CommitMerged { contact_key: None, .. }));
    }

    /// The reported key would replace the contact's pinned key: in a pair
    /// a rotation by another device of our own is refused.
    #[test]
    fn a_rotation_by_our_other_device_is_refused_in_a_pair() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pb2, b2, mut gb2) = add_second_device(&pb, &b, &mut gb, &pa, &mut ga);
        let (next, _) = b2.create_persona(&pb2, TODAY).unwrap();
        let commit = gb2.rotate(&pb2, &b2, &next).unwrap();
        let epoch = gb.epoch();
        assert_eq!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).err(), Some(CoreError::UntrustedKey));
        assert_eq!(gb.epoch(), epoch, "nothing merged");
    }

    /// A device of the contact holding only a certificate for this
    /// conversation does not hold the contact key: a rotation it signs
    /// would let it take the contact's side, so it is refused.
    #[test]
    fn a_rotation_by_the_contacts_paired_device_is_refused() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let (pa2, a2, mut ga2) = add_conv_device(&pa, &a, &mut ga, &pb, &mut gb);
        let (next, _) = a.create_persona(&pa2, TODAY).unwrap();
        let commit = ga2.rotate(&pa2, &a2, &next).unwrap();
        let epoch = gb.epoch();
        assert_eq!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).err(), Some(CoreError::UntrustedKey));
        assert_eq!(gb.epoch(), epoch, "nothing merged");
    }

    #[test]
    fn a_rotation_to_an_uncertified_key_is_refused() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
        signer.store(pa.storage()).unwrap();
        let bundle = ga
            .group
            .self_update_with_new_signer(
                &pa,
                &a.signer,
                NewSignerBundle {
                    signer: &signer,
                    credential_with_key: CredentialWithKey {
                        credential: BasicCredential::new(b"mallory".to_vec()).into(),
                        signature_key: signer.public().into(),
                    },
                },
                LeafNodeParameters::default(),
            )
            .unwrap();
        let commit = bundle.into_contents().0.tls_serialize_detached().unwrap();
        let epoch = gb.epoch();
        assert_eq!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).err(), Some(CoreError::UntrustedKey));
        assert_eq!(gb.epoch(), epoch);
        // Nor a certified signature key of the same contact key: a device
        // keeps its key for the life of its leaf.
        let mut ga2 = Group::load(&pa, &ga.id()).unwrap();
        ga2.clear_pending(&pa).unwrap();
        let ik = IdentityKey::from_bytes(&a.record.identity_secret).unwrap();
        let same = Device::create_with_identity(&pa, 20_000, &ik).unwrap();
        let commit = ga2.rotate(&pa, &a, &same).unwrap();
        assert_eq!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).err(), Some(CoreError::UntrustedKey));
    }

    #[test]
    fn epoch_keys_agree_between_members_and_change_with_the_epoch() {
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let ka = ga.epoch_keys(&pa, 32).unwrap();
        let kb = gb.epoch_keys(&pb, 32).unwrap();
        assert_eq!((ka.epoch, ka.class), (gb.epoch(), Class::Small));
        assert_eq!(gb.epoch_keys(&pb, 1).unwrap().class, Class::Large);
        let label = ka.make_label(9, 14).unwrap();
        assert!(kb.matches(&label));
        assert_eq!(ka.entry(9, 14).unwrap(), kb.entry(9, 14).unwrap());
        assert_eq!(*ka.envelope_key(&label).unwrap(), *kb.envelope_key(&label).unwrap());

        let commit = ga.self_update(&pa, &a).unwrap();
        ga.merge_pending(&pa).unwrap();
        assert!(matches!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap(), Incoming::CommitMerged { .. }));
        let next = gb.epoch_keys(&pb, 32).unwrap();
        assert_eq!(next.epoch, ka.epoch + 1);
        assert!(!next.matches(&label));
        assert_ne!(next.tag(9, 30).unwrap(), ka.tag(9, 30).unwrap());
        // The old epoch's keys still work for its late items.
        assert!(ka.matches(&label));
    }

    #[test]
    fn signal_keys_are_shared_per_label_and_die_with_the_epoch() {
        use crate::signal::{self, SignalKind, WINDOW_MS};
        let (pa, a, mut ga, pb, _b, mut gb) = one_to_one();
        let now = 77 * WINDOW_MS + 1_234;
        let w = signal::window_of(now);
        let (ka, kb) = (ga.epoch_keys(&pa, 32).unwrap(), gb.epoch_keys(&pb, 32).unwrap());
        let label = ka.make_label(9, 14).unwrap();
        let key = ka.signal_key(&label).unwrap();
        assert_eq!(*key, *kb.signal_key(&label).unwrap());
        // Distinct from the envelope key of the same label and from the
        // key of another label.
        assert_ne!(*key, *ka.envelope_key(&label).unwrap());
        assert_ne!(*key, *ka.signal_key(&ka.make_label(9, 14).unwrap()).unwrap());
        let sealed = signal::seal(&key, &label, SignalKind::Typing(crate::translog::KtRole::Inviter), now).unwrap();
        assert_eq!(signal::open(&kb.signal_key(&label).unwrap(), &label, w, &sealed).unwrap().sent_ms(), now);

        let commit = ga.self_update(&pa, &a).unwrap();
        ga.merge_pending(&pa).unwrap();
        assert!(matches!(gb.process(&pb, &commit, Members::Pair(PairKeys::new(&a.identity_public(), TODAY))).unwrap(), Incoming::CommitMerged { .. }));
        let next = gb.epoch_keys(&pb, 32).unwrap();
        let new_label = next.make_label(9, 14).unwrap();
        assert!(!next.matches(&label));
        // A signal of the old epoch replayed under the new label.
        assert_eq!(signal::open(&next.signal_key(&new_label).unwrap(), &new_label, w, &sealed), Err(CoreError::AuthFailed));
    }

    #[test]
    fn removed_member_can_no_longer_read() {
        let (pa, a, mut ga, pb, b, mut gb) = one_to_one();
        let (pa2, _, mut ga2) = add_conv_device(&pa, &a, &mut ga, &pb, &mut gb);
        let (ours, theirs) = (a.identity_public(), b.identity_public());
        let keys = || Members::Pair(PairKeys { own: Some(&ours), ..PairKeys::new(&theirs, TODAY) });
        let before = ga.encrypt(&pa, &a, b"before").unwrap();
        assert!(matches!(ga2.process(&pa2, &before, keys()).unwrap(), Incoming::Application { .. }));
        let commit = ga.remove(&pa, &a, &[ga2.own_leaf()]).unwrap();
        ga.merge_pending(&pa).unwrap();
        match ga2.process(&pa2, &commit, keys()).unwrap() {
            Incoming::CommitMerged { removed_self, .. } => assert!(removed_self),
            other => panic!("{other:?}"),
        }
        let after = ga.encrypt(&pa, &a, b"secret").unwrap();
        assert!(ga2.process(&pa2, &after, keys()).is_err());
    }

    #[test]
    fn uncertified_key_package_is_refused() {
        let pa = Provider::default();
        // A KeyPackage whose credential is not a certificate.
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
        signer.store(pa.storage()).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(b"mallory".to_vec()).into(),
            signature_key: signer.public().into(),
        };
        let kp = KeyPackage::builder().build(SUITE, &pa, &signer, cred).unwrap();
        let bytes = kp.key_package().tls_serialize_detached().unwrap();
        assert_eq!(validate_key_package(&pa, &bytes).err(), Some(CoreError::UntrustedKey));

        // A certificate of another device key replayed on a new key.
        let (pv, victim, _, _) = pair();
        let mut identity = credential_identity(&victim.record.identity_public, &victim.record.certificate);
        identity.truncate(identity.len());
        let cred = CredentialWithKey {
            credential: BasicCredential::new(identity).into(),
            signature_key: signer.public().into(),
        };
        let kp = KeyPackage::builder().build(SUITE, &pa, &signer, cred).unwrap();
        let bytes = kp.key_package().tls_serialize_detached().unwrap();
        assert!(validate_key_package(&pv, &bytes).is_err());
    }

    #[test]
    fn welcome_with_uncertified_member_is_refused() {
        // Mallory (uncertified) creates a group and invites a certified device.
        let pm = Provider::default();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
        signer.store(pm.storage()).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(b"mallory".to_vec()).into(),
            signature_key: signer.public().into(),
        };
        let mut gm = MlsGroup::new(&pm, &signer, &create_config(), cred).unwrap();
        let pb = Provider::default();
        let b = Device::create(&pb, 1).unwrap();
        let kp = b.key_package(&pb).unwrap();
        let kp = KeyPackageIn::tls_deserialize_exact(&kp).unwrap().validate(pm.crypto(), ProtocolVersion::Mls10).unwrap();
        let (_c, welcome, _) = gm.add_members(&pm, &signer, &[kp]).unwrap();
        let bytes = welcome.tls_serialize_detached().unwrap();
        assert!(CheckedWelcome::new(&pb, &bytes, TODAY).is_err());
    }


    /// The stored values decoded, `SystemTime`s (secret tree timestamps)
    /// replaced by null.
    fn timeless_values(p: &Provider) -> Vec<(Vec<u8>, ciborium::Value)> {
        fn strip(value: ciborium::Value) -> ciborium::Value {
            use ciborium::Value;
            match value {
                Value::Map(entries) if entries.iter().any(|(k, _)| k.as_text() == Some("secs_since_epoch")) => Value::Null,
                Value::Map(entries) => Value::Map(entries.into_iter().map(|(k, v)| (k, strip(v))).collect()),
                Value::Array(items) => Value::Array(items.into_iter().map(strip).collect()),
                other => other,
            }
        }
        let entries: Vec<(Vec<u8>, Vec<u8>)> = postcard::from_bytes(&p.to_bytes().unwrap()).unwrap();
        entries.into_iter().map(|(k, v)| (k, strip(storage::decode(&v).unwrap()))).collect()
    }

    /// One received message as a device sees it: the outcome, then the
    /// epoch and a label of the group afterwards.
    fn receive(p: &Provider, id: &[u8], bytes: &[u8]) -> String {
        let mut group = match Group::load(p, id) {
            Ok(group) => group,
            Err(e) => return format!("load: {e:?}"),
        };
        let outcome = group.process(p, bytes, Members::Certified);
        let label = group.epoch_keys(p, usize::MAX).and_then(|k| k.make_label_with_fill(1, 14, [7; 16]));
        let after = format!("{outcome:?} {} {label:?}", group.epoch());
        p.keep(group);
        after
    }

    /// Group cache over 10 000 random steps (release builds) of two groups
    /// seen by one device B: the reference decodes the group for every
    /// message; B with the cache, B without it and B restored from the
    /// cached B's storage must give the same output for every message,
    /// replays and garbage included.
    #[test]
    fn the_group_cache_gives_the_outputs_of_the_storage() {
        // Debug builds decode OpenMLS types unoptimized (30 minutes for
        // 10 000 steps): the release suite runs them all.
        let steps = if cfg!(debug_assertions) { 1_000 } else { 10_000 };
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let (pa, a, _, _) = pair();
        let pb = Provider::default();
        let b = Device::create(&pb, 20_000).unwrap();
        let pc = Provider::default();
        let c = Device::create(&pc, 20_000).unwrap();
        pb.set_group_cache(0);
        let kp = |p: &Provider, d: &Device| validate_key_package(&pa, &d.key_package(p).unwrap()).unwrap().0;

        // Group 1: A, C, B; group 2: A, B.
        let mut g1a = Group::create(&pa, &a).unwrap();
        let (_, welcome_c) = g1a.add(&pa, &a, kp(&pc, &c)).unwrap();
        g1a.merge_pending(&pa).unwrap();
        let mut g1c = CheckedWelcome::new(&pc, &welcome_c, 20_000).unwrap().join(&pc).unwrap();
        let (commit, welcome) = g1a.add(&pa, &a, kp(&pb, &b)).unwrap();
        g1a.merge_pending(&pa).unwrap();
        g1c.process(&pc, &commit, Members::Certified).unwrap();
        CheckedWelcome::new(&pb, &welcome, 20_000).unwrap().join(&pb).unwrap();
        let mut g2a = Group::create(&pa, &a).unwrap();
        let (_, welcome) = g2a.add(&pa, &a, kp(&pb, &b)).unwrap();
        g2a.merge_pending(&pa).unwrap();
        CheckedWelcome::new(&pb, &welcome, 20_000).unwrap().join(&pb).unwrap();
        let ids = [g1a.id(), g2a.id()];

        let start = pb.to_bytes().unwrap();
        let cached = Provider::from_bytes(&start).unwrap();
        cached.set_group_cache(2);
        let plain = Provider::from_bytes(&start).unwrap();
        plain.set_group_cache(0);

        let mut sent: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut held: std::collections::VecDeque<(usize, Vec<u8>)> = std::collections::VecDeque::new();
        let mut kinds = [0usize; 6];
        for step in 0..steps {
            let g = rand(2);
            let from_c = g == 0 && rand(2) == 1;
            let action = rand(100);
            macro_rules! encrypt {
                ($text:expr) => {
                    match (g, from_c) {
                        (0, true) => g1c.encrypt(&pc, &c, $text.as_bytes()).unwrap(),
                        (0, false) => g1a.encrypt(&pa, &a, $text.as_bytes()).unwrap(),
                        _ => g2a.encrypt(&pa, &a, $text.as_bytes()).unwrap(),
                    }
                };
            }
            let (g, bytes) = if action < 70 || (action >= 95 && held.is_empty()) || (action >= 76 && sent.is_empty()) {
                kinds[0] += 1;
                (g, encrypt!(format!("message {step}")))
            } else if action < 76 {
                kinds[1] += 1;
                let commit = match (g, from_c) {
                    (0, true) => {
                        let commit = g1c.self_update(&pc, &c).unwrap();
                        g1c.merge_pending(&pc).unwrap();
                        g1a.process(&pa, &commit, Members::Certified).unwrap();
                        commit
                    }
                    (0, false) => {
                        let commit = g1a.self_update(&pa, &a).unwrap();
                        g1a.merge_pending(&pa).unwrap();
                        g1c.process(&pc, &commit, Members::Certified).unwrap();
                        commit
                    }
                    _ => {
                        let commit = g2a.self_update(&pa, &a).unwrap();
                        g2a.merge_pending(&pa).unwrap();
                        commit
                    }
                };
                (g, commit)
            } else if action < 86 {
                kinds[2] += 1;
                sent[rand(sent.len())].clone()
            } else if action < 90 {
                kinds[3] += 1;
                let (g, mut bytes) = sent[rand(sent.len())].clone();
                bytes.truncate(rand(bytes.len()));
                (g, bytes)
            } else if action < 95 {
                kinds[4] += 1;
                held.push_back((g, encrypt!(format!("late {step}"))));
                continue;
            } else {
                kinds[5] += 1;
                held.pop_front().unwrap()
            };
            let reloaded = (step % 8 == 0).then(|| Provider::from_bytes(&cached.to_bytes().unwrap()).unwrap());
            let id = &ids[g];
            let reference = receive(&pb, id, &bytes);
            assert_eq!(receive(&cached, id, &bytes), reference, "cached, step {step}");
            assert_eq!(receive(&plain, id, &bytes), reference, "uncached, step {step}");
            if let Some(reloaded) = reloaded {
                assert_eq!(receive(&reloaded, id, &bytes), reference, "restored, step {step}");
            }
            sent.push((g, bytes));
            if sent.len() > 64 {
                sent.remove(0);
            }
        }
        assert!(kinds.iter().all(|&k| k * 200 > steps), "{kinds:?}");
        // Same writes in the same order: the same stored values, but for
        // the wall-clock times OpenMLS keeps in the message secrets.
        assert_eq!(timeless_values(&cached), timeless_values(&plain));
        let (hits, decodes) = (plain.group_decodes(), cached.group_decodes());
        assert!(decodes * 4 < hits, "decoded {decodes} times with the cache, {hits} without");
    }

    /// The cache never hands out a group that something else wrote since,
    /// nor one whose operation failed.
    #[test]
    fn a_cached_group_is_dropped_once_the_storage_moved_on() {
        let (pa, a, ga, pb, _b, gb) = one_to_one();
        let id = gb.id();
        pb.keep(gb);
        pa.keep(ga);
        let decodes = pb.group_decodes();
        // Two handles: the second one writes, the first is stale.
        let first = Group::load(&pb, &id).unwrap();
        assert_eq!(pb.group_decodes(), decodes, "taken from the cache");
        let mut second = Group::load(&pb, &id).unwrap();
        assert_eq!(pb.group_decodes(), decodes + 1);
        let mut ga = Group::load(&pa, &id).unwrap();
        second.process(&pb, &ga.encrypt(&pa, &a, b"one").unwrap(), Members::Certified).unwrap();
        pb.keep(second);
        pb.keep(first);
        let mut again = Group::load(&pb, &id).unwrap();
        assert_eq!(pb.group_decodes(), decodes + 1, "the writer was kept, not the stale one");
        // A failed operation makes the state stale.
        assert!(again.process(&pb, b"garbage", Members::Certified).is_err());
        pb.keep(again);
        let last = Group::load(&pb, &id).unwrap();
        assert_eq!(pb.group_decodes(), decodes + 2);
        // A full cache drops the oldest group.
        pb.set_group_cache(0);
        pb.keep(last);
        Group::load(&pb, &id).unwrap();
        assert_eq!(pb.group_decodes(), decodes + 3);
    }

    /// Storage of a device that created a group with one other device.
    fn storage_bytes() -> Zeroizing<Vec<u8>> {
        let (_, _, pb, b) = pair();
        let pa = Provider::default();
        let a = Device::create(&pa, 20_000).unwrap();
        let kp = validate_key_package(&pa, &b.key_package(&pb).unwrap()).unwrap().0;
        let mut group = Group::create(&pa, &a).unwrap();
        group.add(&pa, &a, kp).unwrap();
        group.merge_pending(&pa).unwrap();
        pa.to_bytes().unwrap()
    }

    #[test]
    fn damaged_storage_values_are_refused() {
        let cbor = storage_bytes();
        assert!(Provider::from_bytes(&cbor).is_ok());

        let entries: Vec<(Vec<u8>, Vec<u8>)> = postcard::from_bytes(&cbor).unwrap();
        let (_, tree) = entries.iter().find(|(k, _)| k.starts_with(b"Tree")).unwrap();
        assert_eq!(tree[0], 0);
        assert!(storage::well_formed(tree));
        let mut trailing = tree.clone();
        trailing.push(0);
        for damaged in [&tree[..1], &tree[..tree.len() / 2], &tree[..tree.len() - 1], &trailing[..]] {
            assert!(!storage::well_formed(damaged));
        }
    }
}

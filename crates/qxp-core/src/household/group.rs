//! MLS groups with one leaf per device: the household (the devices of one
//! user, credentials certified by `IK`), 1:1 conversations and groups
//! (credentials certified by each member's contact key `CK_c`).
//!
//! Every member checks each commit and proposal before it is merged or
//! queued (RFC 9420 §12.4 leaves this to the application):
//!
//! | Roster | Add | Remove | Update path |
//! |---|---|---|---|
//! | household | proposer and committer are authority devices; at most 3 authorities | authority device, or the leaf itself | same signature key, same identity, same role |
//! | 1:1 | the new leaf has the proposer's contact key | a leaf of the proposer's contact key, by an authority device of that key, or the leaf itself | same signature key, same contact key, same role (certificate renewal allowed) |
//! | group | by reference: an Add proposal of a member device, committed by a member device; at most [`MAX_GROUP_DEVICES`] leaves; the leaf supports the group policy extension | by value in a commit of any member device, or by reference to the leaf's own Remove proposal (leave) | as in 1:1 |
//!
//! Adds go by reference so that a commit carries 32-byte references and
//! not each 16.6 KB KeyPackage. The only other standalone proposal of a
//! group is a device's Remove of its own leaf (leave), which any member
//! commits. Groups keep the ratchet tree out of the Welcome: joiners fetch
//! it apart ([`DeviceGroup::export_tree`], [`DeviceGroup::join_with_tree`]).
//!
//! In a group, the application policy (roles, bans) sees every Add proposal
//! and every staged commit before it is queued or merged
//! ([`DeviceGroup::process_with`]).
//!
//! Restore: in a conversation, any member may commit, in one commit, the
//! Remove of every leaf of one contact key and the Add of a new authority
//! leaf certified by that same key, issued no earlier than the removed
//! leaves' certificates. Only the holder of `CK_c` can issue that
//! certificate, so this is the person coming back from the 24 words with
//! the same safety number.
//!
//! A message of an epoch ahead of ours means a commit was held back from
//! us: it is refused and counted, and this device sends nothing until it
//! has caught up. Outside groups, a message of an epoch we left is refused
//! too; a group keeps the labels of past epochs for late messages, except
//! from a device a later commit removed once the feed ordered the message
//! after that commit (the thief of a removed device still holds the keys
//! of the epochs it was in).
//!
//! A refused message changes nothing and is counted ([`DeviceGroup::refused`]).

use std::collections::HashMap;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

use super::cert::{verify_member_credential, CertFault, DeviceRole};
use crate::group::policy::{PolicyRule, POLICY_EXTENSION_TYPE};
use crate::group::tree::TreeShape;
use crate::identity::{verify_credential, ROLE_AUTHORITY, ROLE_ORDINARY};
use crate::kdf;
use crate::mls::{create_config, epoch_keys_of, export_with_suffix, join_config, Provider, SignatureKeyPair, SUITE};
use crate::model::{ContactKeyId, Epoch};
use crate::seams::{ContextChange, PolicyViolation, StagedCommitView};
use crate::sig::SLHDSA_PK_LEN;
use crate::{CoreError, Result};

/// Devices of one group: 128 people with one device each, 64 with two, 42
/// with three. Set when every peer device had a window of 32 labels in the
/// watch set (4 096); the keys remembered per
/// group ([`MAX_REMOVED_KEYS`]) grow with it: more needs a limit of its own
/// there.
pub const MAX_GROUP_DEVICES: usize = 128;

/// Authority devices of one household (least privilege).
pub const MAX_AUTHORITY_DEVICES: usize = 3;
/// People in a 1:1 conversation.
const ONE_TO_ONE_PEOPLE: usize = 2;
/// Removed signature keys a group remembers; past this, the one whose
/// certificate expires first is forgotten (and counted).
pub const MAX_REMOVED_KEYS: usize = 32 * MAX_GROUP_DEVICES;
/// Removals kept: those of the epochs whose late messages MLS still opens.
pub const MAX_REMOVALS: usize = (crate::mls::MAX_PAST_EPOCHS + 1) * MAX_GROUP_DEVICES;

/// A leaf removed by the commit that closed `epoch`, and the feed position
/// of that commit when known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Removal {
    pub epoch: u64,
    pub leaf: u32,
    pub seq: Option<u64>,
}

/// Which certificates a group accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Roster {
    /// Devices certified by this identity key.
    Household { identity_key: [u8; SLHDSA_PK_LEN] },
    /// Devices certified by one of two contact keys, for this group only.
    OneToOne,
    /// Devices certified by the contact key of any member, for this group
    /// only.
    Group,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyFault {
    NotAuthority,
    /// Adds or removes a device of another person.
    ForeignDevice,
    TooManyAuthorities,
    /// A third contact key in a 1:1 conversation.
    TooManyPeople,
    /// An update changes the signature key, the owner or the role.
    LeafChanged,
    UnsupportedProposal,
    NonMemberSender,
    /// The group would hold more than [`MAX_GROUP_DEVICES`] leaves.
    DeviceCap,
    /// The application policy refused the commit.
    CommitRefused,
    /// A rule of the group policy refused the commit or the proposal.
    Rule(PolicyRule),
    /// A commit references a proposal this device never received, or
    /// refused.
    MissingProposal,
    /// A group Add carried in the commit instead of by reference.
    AddByValue,
    /// The new leaf does not support the group policy extension.
    MissingCapability,
    /// Adds a signature key this group removed before (a stolen device).
    RemovedDevice,
}

/// Why a group message or a Welcome was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    Cert(CertFault),
    Policy(PolicyFault),
    /// Names an epoch ahead of ours, which nothing proves.
    NewerEpoch,
    /// Of an epoch we left: from a removed device, or from a member a
    /// commit was withheld from (it still writes where the removed device
    /// reads).
    OlderEpoch,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HouseholdError {
    Core(CoreError),
    Refused(Refusal),
}

impl From<CoreError> for HouseholdError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<CertFault> for HouseholdError {
    fn from(f: CertFault) -> Self {
        Self::Refused(Refusal::Cert(f))
    }
}

fn policy_fault(v: PolicyViolation) -> PolicyFault {
    match v {
        PolicyViolation::Rule(rule) => PolicyFault::Rule(rule),
        PolicyViolation::NotAllowed | PolicyViolation::Banned(_) => PolicyFault::CommitRefused,
    }
}

impl From<PolicyFault> for HouseholdError {
    fn from(f: PolicyFault) -> Self {
        Self::Refused(Refusal::Policy(f))
    }
}

impl From<Refusal> for HouseholdError {
    fn from(r: Refusal) -> Self {
        Self::Refused(r)
    }
}

pub type HouseholdResult<T> = std::result::Result<T, HouseholdError>;

/// A device leaf as the policy sees it: the key that certified it (`IK` in
/// the household, `CK_c` in a conversation) and its role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafView {
    pub owner: [u8; SLHDSA_PK_LEN],
    pub role: DeviceRole,
}

fn household_view(identity_key: &[u8; SLHDSA_PK_LEN], identity: &[u8], signature_key: &[u8]) -> std::result::Result<LeafView, CertFault> {
    if identity.len() < SLHDSA_PK_LEN {
        return Err(CertFault::Malformed);
    }
    if identity[..SLHDSA_PK_LEN] != identity_key[..] {
        return Err(CertFault::ForeignIdentity);
    }
    let verified = verify_credential(identity, signature_key).map_err(|e| match e {
        CoreError::BadSignature => CertFault::BadSignature,
        _ => CertFault::Malformed,
    })?;
    let role = match verified.role {
        ROLE_AUTHORITY => DeviceRole::Authority,
        ROLE_ORDINARY => DeviceRole::Ordinary,
        _ => return Err(CertFault::Malformed),
    };
    Ok(LeafView {
        owner: verified.ik_public,
        role,
    })
}

fn view(roster: Roster, credential: &Credential, signature_key: &[u8], group_id: &[u8], today: u32) -> std::result::Result<LeafView, CertFault> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(|_| CertFault::Malformed)?;
    match roster {
        Roster::Household { identity_key } => household_view(&identity_key, basic.identity(), signature_key),
        Roster::OneToOne | Roster::Group => verify_member_credential(basic.identity(), signature_key, group_id, today).map(|m| LeafView {
            owner: m.contact_key,
            role: m.role,
        }),
    }
}

/// Owner of an already admitted leaf, read without the expiry check: an
/// expired device must stay removable.
pub(super) fn admitted_owner(credential: &Credential) -> std::result::Result<[u8; SLHDSA_PK_LEN], CertFault> {
    // A basic credential's content is its identity.
    if credential.credential_type() != CredentialType::Basic {
        return Err(CertFault::Malformed);
    }
    credential
        .serialized_content()
        .get(..SLHDSA_PK_LEN)
        .and_then(|b| b.try_into().ok())
        .ok_or(CertFault::Malformed)
}

/// Expiry day of an admitted conversation leaf, read without the checks.
fn admitted_expiry(credential: &Credential) -> Option<u32> {
    let basic = BasicCredential::try_from(credential.clone()).ok()?;
    let at = SLHDSA_PK_LEN + 66;
    basic.identity().get(at..at + 4)?.try_into().ok().map(u32::from_be_bytes)
}

fn seen_expiry(leaf: &LeafNode) -> Option<u32> {
    admitted_expiry(leaf.credential())
}

/// A fresh ML-DSA-44 signature key waiting for its certificate.
pub struct LeafKey {
    signer: SignatureKeyPair,
}

impl LeafKey {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            signer: SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(|_| CoreError::Mls("signer"))?,
        })
    }

    #[must_use]
    pub fn public(&self) -> &[u8] {
        self.signer.public()
    }

    /// Keeps the signer in the MLS storage, where [`Self::load`] reads it
    /// back.
    pub fn store(&self, provider: &Provider) -> Result<()> {
        self.signer.store(provider.storage()).map_err(|_| CoreError::Mls("store signer"))
    }

    /// The key whose signer [`Self::store`] kept.
    pub fn load(provider: &Provider, public: &[u8]) -> Result<Self> {
        let signer = SignatureKeyPair::read(provider.storage(), public, SUITE.signature_algorithm()).ok_or(CoreError::StateCorrupted)?;
        Ok(Self { signer })
    }

    /// Deletes the stored signer; the storage wipes its private key.
    pub fn forget(self, provider: &Provider) -> Result<()> {
        SignatureKeyPair::delete(provider.storage(), self.signer.public(), SUITE.signature_algorithm()).map_err(|_| CoreError::Mls("delete signer"))
    }

    /// Attaches the credential identity that certifies this key.
    #[must_use]
    pub fn certify(self, identity: Vec<u8>) -> DeviceLeaf {
        DeviceLeaf {
            signer: self.signer,
            identity,
        }
    }
}

/// One device in one group: its signer and its certified credential.
pub struct DeviceLeaf {
    signer: SignatureKeyPair,
    identity: Vec<u8>,
}

impl DeviceLeaf {
    /// Keeps the signer in the MLS storage, which the caller persists.
    pub fn store(&self, provider: &Provider) -> Result<()> {
        self.signer.store(provider.storage()).map_err(|_| CoreError::Mls("store signer"))
    }

    /// Deletes the signer from the MLS storage (a removed device).
    pub fn erase(&self, provider: &Provider) -> Result<()> {
        SignatureKeyPair::delete(provider.storage(), self.signer.public(), SUITE.signature_algorithm()).map_err(|_| CoreError::Mls("delete signer"))
    }

    /// The leaf whose signer [`Self::store`] kept.
    pub fn restore(provider: &Provider, signature_public: &[u8], identity: Vec<u8>) -> Result<Self> {
        let signer = SignatureKeyPair::read(provider.storage(), signature_public, SUITE.signature_algorithm())
            .ok_or(CoreError::StateCorrupted)?;
        Ok(Self { signer, identity })
    }

    #[must_use]
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: self.signer.public().into(),
        }
    }

    #[must_use]
    pub fn signature_public(&self) -> &[u8] {
        self.signer.public()
    }

    #[cfg(test)]
    pub(crate) fn signer(&self) -> &SignatureKeyPair {
        &self.signer
    }

    /// Replaces the certificate (renewal before expiry); the signature key
    /// stays, as the other members require.
    pub fn recertify(&mut self, identity: Vec<u8>) {
        self.identity = identity;
    }

    /// A fresh single-use KeyPackage (TLS-serialized).
    pub fn key_package(&self, provider: &Provider) -> Result<Vec<u8>> {
        self.key_package_with(provider, Capabilities::default(), Extensions::empty())
    }

    /// A KeyPackage for a group: its leaf supports the policy extension
    /// and carries the name its member chose for the group (none if
    /// empty).
    pub fn group_key_package(&self, provider: &Provider, name: &str) -> Result<Vec<u8>> {
        self.key_package_with(provider, group_capabilities(), name_extension(name)?)
    }

    /// A KeyPackage for a conversation of `roster`; in a group, the leaf
    /// carries no name (the member's other leaves show theirs).
    pub fn key_package_for(&self, provider: &Provider, roster: Roster) -> Result<Vec<u8>> {
        match roster {
            Roster::Group => self.group_key_package(provider, ""),
            Roster::Household { .. } | Roster::OneToOne => self.key_package(provider),
        }
    }

    fn key_package_with(&self, provider: &Provider, capabilities: Capabilities, extensions: Extensions<LeafNode>) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities)
            .leaf_node_extensions(extensions)
            .build(SUITE, provider, &self.signer, self.credential())
            .map_err(|_| CoreError::Mls("key package"))?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| CoreError::Serialization)
    }

    /// Deletes the stored signer; the storage wipes its private key.
    pub fn forget(self, provider: &Provider) -> Result<()> {
        SignatureKeyPair::delete(provider.storage(), self.signer.public(), SUITE.signature_algorithm()).map_err(|_| CoreError::Mls("delete signer"))
    }
}

impl crate::mls::LeafSigner for DeviceLeaf {
    fn signer(&self) -> &SignatureKeyPair {
        &self.signer
    }

    fn credential(&self) -> CredentialWithKey {
        Self::credential(self)
    }
}

/// Leaf extension of a group leaf: the name its member chose for the
/// group, UTF-8. It travels in the ratchet tree, so only members read it.
pub const NAME_EXTENSION_TYPE: u16 = 0xF0A2;

/// Capabilities of a group leaf: the defaults plus the policy and name
/// extensions.
#[must_use]
pub fn group_capabilities() -> Capabilities {
    Capabilities::new(
        None,
        None,
        Some(&[ExtensionType::Unknown(POLICY_EXTENSION_TYPE), ExtensionType::Unknown(NAME_EXTENSION_TYPE)]),
        None,
        None,
    )
}

fn name_extension(name: &str) -> Result<Extensions<LeafNode>> {
    if name.is_empty() {
        return Ok(Extensions::empty());
    }
    Extensions::single(Extension::Unknown(NAME_EXTENSION_TYPE, UnknownExtension(name.as_bytes().to_vec())))
        .map_err(|_| CoreError::Mls("leaf extensions"))
}

fn supports_policy(leaf: &LeafNode) -> bool {
    leaf.capabilities().extensions().contains(&ExtensionType::Unknown(POLICY_EXTENSION_TYPE))
}

/// Group context extensions of a group: the policy, and the requirement
/// that every leaf supports it (RFC 9420 §11.1).
pub fn group_context_extensions(policy: Vec<u8>) -> Result<Extensions<GroupContext>> {
    let required = RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(POLICY_EXTENSION_TYPE)], &[], &[]);
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(required),
        Extension::Unknown(POLICY_EXTENSION_TYPE, UnknownExtension(policy)),
    ])
    .map_err(|_| CoreError::Mls("group context extensions"))
}

/// The policy bytes of `extensions` if they hold exactly the two group
/// extensions.
fn policy_of(extensions: &Extensions<GroupContext>) -> std::result::Result<Vec<u8>, PolicyRule> {
    let mut policy = None;
    for e in extensions.iter() {
        match e {
            Extension::Unknown(POLICY_EXTENSION_TYPE, UnknownExtension(bytes)) => policy = Some(bytes.clone()),
            Extension::RequiredCapabilities(r)
                if r.extension_types() == [ExtensionType::Unknown(POLICY_EXTENSION_TYPE)]
                    && r.proposal_types().is_empty()
                    && r.credential_types().is_empty() => {}
            _ => return Err(PolicyRule::ForeignExtension),
        }
    }
    policy.ok_or(PolicyRule::NoPolicy)
}

/// Parses and validates a KeyPackage for `roster` in `group_id`.
pub fn validate_key_package(
    provider: &Provider,
    bytes: &[u8],
    roster: Roster,
    group_id: &[u8],
    today: u32,
) -> HouseholdResult<(KeyPackage, LeafView)> {
    let kp_in = KeyPackageIn::tls_deserialize_exact(bytes).map_err(|_| CoreError::Invalid)?;
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|_| CoreError::Mls("invalid key package"))?;
    if kp.ciphersuite() != SUITE {
        return Err(CoreError::Mls("wrong ciphersuite").into());
    }
    let leaf = kp.leaf_node();
    let seen = view(roster, leaf.credential(), leaf.signature_key().as_slice(), group_id, today)?;
    if roster == Roster::Group && !supports_policy(leaf) {
        return Err(PolicyFault::MissingCapability.into());
    }
    Ok((kp, seen))
}

/// What processing one group message produced.
#[derive(Debug, PartialEq, Eq)]
pub enum GroupEvent {
    /// `owner`: the key that certified the sender's leaf in the epoch the
    /// message was written in (`IK` in the household, `CK_c` in a
    /// conversation).
    Application { sender_leaf: u32, owner: [u8; SLHDSA_PK_LEN], data: Vec<u8> },
    /// A proposal passed the policy and waits for a commit.
    ProposalQueued { sender_leaf: u32 },
    /// `restored`: contact keys whose every leaf this commit replaced by a
    /// new authority leaf (a person back from the recovery words).
    CommitMerged { sender_leaf: u32, removed_self: bool, restored: Vec<[u8; SLHDSA_PK_LEN]> },
}

/// Whether `bytes` is an MLS commit (the content type of a private message
/// is in the clear), checked before a path that must never merge one.
pub fn is_commit(bytes: &[u8]) -> Result<bool> {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| CoreError::Invalid)?;
    let protocol = msg.try_into_protocol_message().map_err(|_| CoreError::Invalid)?;
    Ok(protocol.content_type() == ContentType::Commit)
}

fn group_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(false)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(crate::mls::MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(crate::mls::ratchet())
        .build()
}

fn serialize(msg: &MlsMessageOut) -> Result<Vec<u8>> {
    msg.tls_serialize_detached().map_err(|_| CoreError::Serialization)
}

pub struct DeviceGroup {
    group: MlsGroup,
    roster: Roster,
    refusals: HashMap<Refusal, u64>,
    /// Signature keys of removed leaves, with the expiry day of their
    /// certificate: a KeyPackage of a stolen device must not come back,
    /// even as the "new person" its owner becomes once no device of theirs
    /// is left in the group.
    removed: Vec<(Vec<u8>, u32)>,
    removals: Vec<Removal>,
    forgotten_removed: u64,
}

impl DeviceGroup {
    /// Creates a group whose id was fixed beforehand: conversation
    /// certificates are bound to it.
    pub fn create(provider: &Provider, leaf: &DeviceLeaf, roster: Roster, group_id: [u8; 32]) -> Result<Self> {
        Self::create_with(provider, leaf, roster, group_id, None)
    }

    /// Creates a group conversation with `policy` in its group context and
    /// the creator's `name` in its leaf.
    pub fn create_group(provider: &Provider, leaf: &DeviceLeaf, group_id: [u8; 32], policy: Vec<u8>, name: &str) -> Result<Self> {
        Self::create_with(provider, leaf, Roster::Group, group_id, Some((policy, name)))
    }

    fn create_with(provider: &Provider, leaf: &DeviceLeaf, roster: Roster, group_id: [u8; 32], policy: Option<(Vec<u8>, &str)>) -> Result<Self> {
        let config = match policy {
            Some((policy, name)) => MlsGroupCreateConfig::builder()
                .ciphersuite(SUITE)
                .use_ratchet_tree_extension(false)
                .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
                .max_past_epochs(crate::mls::MAX_PAST_EPOCHS)
                .sender_ratchet_configuration(crate::mls::ratchet())
                .capabilities(group_capabilities())
                .with_group_context_extensions(group_context_extensions(policy)?)
                .with_leaf_node_extensions(name_extension(name)?)
                .map_err(|_| CoreError::Mls("leaf extensions"))?
                .build(),
            None => create_config(),
        };
        let group = MlsGroup::new_with_group_id(provider, &leaf.signer, &config, GroupId::from_slice(&group_id), leaf.credential())
            .map_err(|_| CoreError::Mls("create group"))?;
        Ok(Self {
            group,
            roster,
            refusals: HashMap::new(),
            removed: Vec::new(),
            removals: Vec::new(),
            forgotten_removed: 0,
        })
    }

    /// Joins from a Welcome after checking every member of the tree.
    pub fn join(provider: &Provider, welcome: &[u8], roster: Roster, today: u32) -> HouseholdResult<Self> {
        Self::join_with_tree(provider, welcome, None, roster, today)
    }

    /// Joins from a Welcome and the ratchet tree sent apart (`None`: the
    /// tree is inside the Welcome). OpenMLS checks the tree against the
    /// tree hash the Welcome's signed GroupInfo carries, so a tree of
    /// another epoch or group is refused.
    pub fn join_with_tree(provider: &Provider, welcome: &[u8], tree: Option<&[u8]>, roster: Roster, today: u32) -> HouseholdResult<Self> {
        let tree = tree.map(RatchetTreeIn::tls_deserialize_exact).transpose().map_err(|_| CoreError::Invalid)?;
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|_| CoreError::Invalid)?;
        let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else {
            return Err(CoreError::Invalid.into());
        };
        if welcome.ciphersuite() != SUITE {
            return Err(CoreError::Mls("wrong ciphersuite").into());
        }
        // A group keeps the tree out of its Welcomes whoever adds next,
        // even for a joiner its household gave the tree inside one.
        let config = if roster == Roster::Group { group_join_config() } else { join_config() };
        let staged = StagedWelcome::new_from_welcome(provider, &config, welcome, tree)
            .map_err(|_| CoreError::Mls("welcome"))?;
        let group_id = staged.group_context().group_id().as_slice().to_vec();
        if roster == Roster::Group {
            let policy = policy_of(staged.group_context().extensions()).map_err(PolicyFault::Rule)?;
            crate::group::policy::Policy::decode(&policy).map_err(PolicyFault::Rule)?;
        }
        let mut owners: Vec<[u8; SLHDSA_PK_LEN]> = Vec::new();
        let mut authorities = 0;
        for m in staged.members() {
            let seen = view(roster, &m.credential, &m.signature_key, &group_id, today)?;
            if !owners.contains(&seen.owner) {
                owners.push(seen.owner);
            }
            authorities += usize::from(seen.role == DeviceRole::Authority);
        }
        match roster {
            Roster::OneToOne if owners.len() > ONE_TO_ONE_PEOPLE => return Err(PolicyFault::TooManyPeople.into()),
            Roster::Household { .. } if authorities > MAX_AUTHORITY_DEVICES => return Err(PolicyFault::TooManyAuthorities.into()),
            Roster::Group if staged.members().count() > MAX_GROUP_DEVICES => return Err(PolicyFault::DeviceCap.into()),
            _ => {}
        }
        let group = staged.into_group(provider).map_err(|_| CoreError::Mls("join"))?;
        Ok(Self {
            group,
            roster,
            refusals: HashMap::new(),
            removed: Vec::new(),
            removals: Vec::new(),
            forgotten_removed: 0,
        })
    }

    /// Deletes every secret of this group, past epochs included, from
    /// memory and from the MLS storage: what a removed device keeps could
    /// otherwise open the items it had not read yet.
    pub fn erase(&mut self, provider: &Provider) -> Result<()> {
        use openmls_traits::storage::StorageProvider as _;
        let failed = |_| CoreError::Mls("erase group");
        self.forget_past_epochs(provider)?;
        let epoch = self.group.epoch().as_u64();
        let own = self.group.own_leaf_index().u32();
        for e in [epoch, epoch.saturating_sub(1)] {
            provider.storage().delete_encryption_epoch_key_pairs(self.group.group_id(), &GroupEpoch::from(e), own).map_err(failed)?;
        }
        self.group.delete(provider.storage()).map_err(failed)
    }

    /// Deletes the message secrets of every epoch but the current one.
    pub fn forget_past_epochs(&mut self, provider: &Provider) -> Result<()> {
        self.group.delete_past_epoch_secrets(provider, PastEpochDeletion::delete_all()).map_err(|_| CoreError::Mls("forget past epochs"))
    }

    /// A group kept in the MLS storage of `provider`, with the removed
    /// keys and removals saved next to it ([`Self::removed_keys`],
    /// [`Self::removals`]).
    pub fn load(provider: &Provider, group_id: &[u8], roster: Roster, removed: Vec<(Vec<u8>, u32)>, removals: Vec<Removal>) -> Result<Self> {
        if removed.len() > MAX_REMOVED_KEYS || removals.len() > MAX_REMOVALS {
            return Err(CoreError::Serialization);
        }
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
            .map_err(|_| CoreError::StateCorrupted)?
            .ok_or(CoreError::NotFound)?;
        Ok(Self {
            group,
            roster,
            refusals: HashMap::new(),
            removed,
            removals,
            forgotten_removed: 0,
        })
    }

    /// Signature keys of removed leaves with their certificate's expiry
    /// day, to save with the group.
    #[must_use]
    pub fn removed_keys(&self) -> &[(Vec<u8>, u32)] {
        &self.removed
    }

    /// Recent removals, to save with the group.
    #[must_use]
    pub fn removals(&self) -> &[Removal] {
        &self.removals
    }

    #[must_use]
    pub fn id(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Label keys of the current epoch (`crate::label`).
    pub fn epoch_keys(&self, provider: &Provider, large_above: usize) -> Result<crate::label::EpochKeys> {
        epoch_keys_of(&self.group, provider, large_above)
    }

    #[must_use]
    pub fn roster(&self) -> Roster {
        self.roster
    }

    #[must_use]
    pub fn own_leaf(&self) -> u32 {
        self.group.own_leaf_index().u32()
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.group.is_active()
    }

    #[must_use]
    pub fn leaves(&self) -> Vec<u32> {
        self.group.members().map(|m| m.index.u32()).collect()
    }

    /// The policy bytes of the group context (groups only).
    pub fn policy(&self) -> std::result::Result<Vec<u8>, PolicyRule> {
        policy_of(self.group.extensions())
    }

    /// Proposals queued and not yet committed.
    #[must_use]
    pub fn pending_proposals(&self) -> usize {
        self.group.pending_proposals().count()
    }

    /// Leaves whose own Remove proposal (a leave) is queued.
    #[must_use]
    pub fn pending_leaves(&self) -> Vec<u32> {
        self.group
            .pending_proposals()
            .filter_map(|q| match (q.proposal(), q.sender()) {
                (Proposal::Remove(r), Sender::Member(s)) if r.removed() == *s => Some(s.u32()),
                _ => None,
            })
            .collect()
    }

    /// Drops the queued proposals (their commit was refused or never came).
    pub fn clear_pending_proposals(&mut self, provider: &Provider) -> Result<()> {
        self.group.clear_pending_proposals(provider.storage()).map_err(|_| CoreError::Mls("clear proposals"))
    }

    /// How many messages were refused for `reason`.
    #[must_use]
    pub fn refused(&self, reason: Refusal) -> u64 {
        self.refusals.get(&reason).copied().unwrap_or(0)
    }

    /// Counts a refusal decided by the caller.
    pub fn refuse(&mut self, reason: Refusal) -> Refusal {
        *self.refusals.entry(reason).or_insert(0) += 1;
        reason
    }

    /// Leaves certified by `owner`.
    #[must_use]
    pub fn leaves_of(&self, owner: &[u8; SLHDSA_PK_LEN]) -> Vec<u32> {
        self.group
            .members()
            .filter(|m| admitted_owner(&m.credential).is_ok_and(|o| o == *owner))
            .map(|m| m.index.u32())
            .collect()
    }

    /// Whether `leaf` holds a member now (a leaf index is reused only by a
    /// later Add).
    #[must_use]
    pub fn is_member(&self, leaf: u32) -> bool {
        self.group.members().any(|m| m.index.u32() == leaf)
    }

    /// Whether a leaf of the group has this signature key.
    #[must_use]
    pub fn has_signature_key(&self, key: &[u8]) -> bool {
        self.group.members().any(|m| m.signature_key == key)
    }

    #[must_use]
    pub fn signature_key_at(&self, leaf: u32) -> Option<Vec<u8>> {
        self.group.member_at(LeafNodeIndex::new(leaf)).map(|m| m.signature_key)
    }

    /// Whether `leaf` is an authority device of this household group.
    #[must_use]
    pub fn is_authority(&self, leaf: u32) -> bool {
        let Roster::Household { identity_key } = &self.roster else {
            return false;
        };
        self.group.member_at(LeafNodeIndex::new(leaf)).is_some_and(|m| {
            BasicCredential::try_from(m.credential)
                .ok()
                .and_then(|b| household_view(identity_key, b.identity(), &m.signature_key).ok())
                .is_some_and(|v| v.role == DeviceRole::Authority)
        })
    }

    /// The leaf whose signature key hashes to `hash` (SHA-256).
    #[must_use]
    pub fn leaf_with_key_hash(&self, hash: &[u8; 32]) -> Option<u32> {
        self.group
            .members()
            .find(|m| crate::kdf::ct_eq(&crate::kdf::sha256(&[m.signature_key.as_slice()]), hash))
            .map(|m| m.index.u32())
    }

    /// Credential identity and signature key of every leaf (what a joiner
    /// sees in the ratchet tree).
    #[must_use]
    pub fn leaf_material(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.group
            .members()
            .filter_map(|m| {
                let key = m.signature_key.clone();
                BasicCredential::try_from(m.credential).ok().map(|b| (b.identity().to_vec(), key))
            })
            .collect()
    }

    /// Serialized ratchet tree (what a joiner downloads with the Welcome).
    pub fn ratchet_tree_len(&self) -> Result<usize> {
        self.export_tree().map(|t| t.len())
    }

    /// The ratchet tree of the current epoch, TLS-encoded, for joiners of a
    /// group whose Welcomes leave it out.
    pub fn export_tree(&self) -> Result<Vec<u8>> {
        RatchetTreeIn::from(self.group.export_ratchet_tree()).tls_serialize_detached().map_err(|_| CoreError::Serialization)
    }

    /// Where the tree makes commits large: see [`TreeShape`].
    pub fn tree_shape(&self) -> Result<TreeShape> {
        let tree = RatchetTreeIn::from(self.group.export_ratchet_tree());
        TreeShape::of(&tree)
    }

    /// A Remove proposal of our own leaf, as a ciphertext: another member
    /// commits it. It stays queued here until then.
    pub fn leave(&mut self, provider: &Provider, leaf: &DeviceLeaf) -> Result<Vec<u8>> {
        let proposal = self.group.leave_group(provider, &leaf.signer).map_err(|_| CoreError::Mls("leave"))?;
        serialize(&proposal)
    }

    /// Inline Add: `(commit, welcome)`, pending until ordered by the feed.
    pub fn add(&mut self, provider: &Provider, leaf: &DeviceLeaf, key_packages: &[KeyPackage]) -> Result<(Vec<u8>, Vec<u8>)> {
        self.with_tree_in_welcome(provider, |g| {
            let (commit, welcome, _) = g.group.add_members(provider, &leaf.signer, key_packages).map_err(|_| CoreError::Mls("add"))?;
            Ok((serialize(&commit)?, serialize(&welcome)?))
        })
    }

    /// Runs `commit` with the ratchet tree inside the Welcome it makes. A
    /// group sends its tree apart, but a device its own household adds
    /// (enrolment, restore from the words) is given only the Welcome.
    fn with_tree_in_welcome<T>(&mut self, provider: &Provider, commit: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.roster != Roster::Group {
            return commit(self);
        }
        let set = |g: &mut MlsGroup, config: &MlsGroupJoinConfig| g.set_configuration(provider.storage(), config).map_err(|_| CoreError::Mls("join config"));
        set(&mut self.group, &join_config())?;
        let out = commit(self);
        set(&mut self.group, &group_join_config())?;
        out
    }

    /// Add proposal sent on its own (Add by reference).
    pub fn propose_add(&mut self, provider: &Provider, leaf: &DeviceLeaf, key_package: &KeyPackage) -> Result<Vec<u8>> {
        let (proposal, _) = self
            .group
            .propose_add_member(provider, &leaf.signer, key_package)
            .map_err(|_| CoreError::Mls("propose add"))?;
        serialize(&proposal)
    }

    /// Commits every queued proposal: `(commit, welcome if a leaf was added)`.
    pub fn commit_proposals(&mut self, provider: &Provider, leaf: &DeviceLeaf) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.with_tree_in_welcome(provider, |g| {
            let (commit, welcome, _) = g.group.commit_to_pending_proposals(provider, &leaf.signer).map_err(|_| CoreError::Mls("commit proposals"))?;
            Ok((serialize(&commit)?, welcome.as_ref().map(serialize).transpose()?))
        })
    }

    /// One commit of the queued proposals (our Add proposals), removing
    /// `leaves` and replacing the group context extensions with
    /// `extensions`: `(commit, welcome if a leaf was added)`, pending until
    /// ordered by the feed. The proposal store is emptied afterwards: the
    /// pending commit holds what it needs, and messages (the commit's
    /// pointer) can be sent again.
    pub fn commit_by_reference(
        &mut self,
        provider: &Provider,
        leaf: &DeviceLeaf,
        leaves: &[u32],
        extensions: Option<Extensions<GroupContext>>,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.commit_by_reference_with(provider, leaf, leaves, extensions, false)
    }

    /// [`Self::commit_by_reference`]; `with_path` adds an update path
    /// even when no proposal needs one (a self update, or the first add of
    /// a group whose creator is alone, where the path costs no encryption
    /// and gives the joiners the keys of the creator's direct path).
    pub fn commit_by_reference_with(
        &mut self,
        provider: &Provider,
        leaf: &DeviceLeaf,
        leaves: &[u32],
        extensions: Option<Extensions<GroupContext>>,
        with_path: bool,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let mut builder = self
            .group
            .commit_builder()
            .consume_proposal_store(true)
            .force_self_update(with_path)
            .propose_removals(leaves.iter().map(|&l| LeafNodeIndex::new(l)));
        if let Some(extensions) = extensions {
            builder = builder.propose_group_context_extensions(extensions).map_err(|_| CoreError::Mls("commit extensions"))?;
        }
        let bundle = builder
            .load_psks(provider.storage())
            .map_err(|_| CoreError::Mls("commit psks"))?
            .build(provider.rand(), provider.crypto(), &leaf.signer, |_| true)
            .map_err(|_| CoreError::Mls("commit"))?
            .stage_commit(provider)
            .map_err(|_| CoreError::Mls("stage commit"))?;
        let welcome = bundle.to_welcome_msg();
        let out = (serialize(bundle.commit())?, welcome.as_ref().map(serialize).transpose()?);
        self.clear_pending_proposals(provider)?;
        Ok(out)
    }

    /// Authenticated data of our next commit or message; OpenMLS clears it
    /// once one is made, not when making it fails.
    pub fn set_aad(&mut self, aad: Vec<u8>) {
        self.group.set_aad(aad);
    }

    /// One commit adding `key_packages` and removing `leaves`: `(commit,
    /// welcome if a leaf was added)`, pending until ordered by the feed.
    pub fn commit(
        &mut self,
        provider: &Provider,
        leaf: &DeviceLeaf,
        key_packages: Vec<KeyPackage>,
        leaves: &[u32],
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let bundle = self
            .group
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds(key_packages)
            .propose_removals(leaves.iter().map(|&l| LeafNodeIndex::new(l)))
            .load_psks(provider.storage())
            .map_err(|_| CoreError::Mls("commit psks"))?
            .build(provider.rand(), provider.crypto(), &leaf.signer, |_| true)
            .map_err(|_| CoreError::Mls("commit"))?
            .stage_commit(provider)
            .map_err(|_| CoreError::Mls("stage commit"))?;
        let welcome = bundle.to_welcome_msg();
        Ok((serialize(bundle.commit())?, welcome.as_ref().map(serialize).transpose()?))
    }

    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.group.pending_commit().is_some()
    }

    /// The epoch authenticator (RFC 9420 §8.7): equal on two members only
    /// if they are in the same epoch of the same group.
    #[must_use]
    pub fn epoch_authenticator(&self) -> Vec<u8> {
        self.group.epoch_authenticator().as_slice().to_vec()
    }

    /// Owner (contact key or identity key) of each current leaf.
    #[must_use]
    pub fn owners(&self) -> Vec<(u32, [u8; SLHDSA_PK_LEN])> {
        self.group
            .members()
            .filter_map(|m| admitted_owner(&m.credential).ok().map(|o| (m.index.u32(), o)))
            .collect()
    }

    /// Owner and signature key of each current leaf, for the member-list
    /// fingerprint.
    #[must_use]
    pub fn leaf_keys(&self) -> Vec<([u8; SLHDSA_PK_LEN], Vec<u8>)> {
        self.group
            .members()
            .filter_map(|m| admitted_owner(&m.credential).ok().map(|o| (o, m.signature_key)))
            .collect()
    }

    /// The name extension of `leaf`, as its member wrote it.
    #[must_use]
    pub fn leaf_name(&self, leaf: u32) -> Option<&[u8]> {
        let node = self.group.public_group().leaf(LeafNodeIndex::new(leaf))?;
        node.extensions().unknown(NAME_EXTENSION_TYPE).map(|e| e.0.as_slice())
    }

    /// One Remove commit for `leaves`.
    pub fn remove(&mut self, provider: &Provider, leaf: &DeviceLeaf, leaves: &[u32]) -> Result<Vec<u8>> {
        let indices: Vec<LeafNodeIndex> = leaves.iter().map(|&l| LeafNodeIndex::new(l)).collect();
        let (commit, _, _) = self
            .group
            .remove_members(provider, &leaf.signer, &indices)
            .map_err(|_| CoreError::Mls("remove"))?;
        serialize(&commit)
    }

    /// One commit that removes `leaves` and adds `key_package`, inline (the
    /// restore of a person's devices): `(commit, welcome)`.
    pub fn replace(&mut self, provider: &Provider, leaf: &DeviceLeaf, leaves: &[u32], key_package: KeyPackage) -> Result<(Vec<u8>, Vec<u8>)> {
        self.with_tree_in_welcome(provider, |g| {
            let bundle = g
                .group
                .commit_builder()
                .propose_removals(leaves.iter().map(|&l| LeafNodeIndex::new(l)))
                .propose_adds([key_package])
                .load_psks(provider.storage())
                .map_err(|_| CoreError::Mls("replace"))?
                .build(provider.rand(), provider.crypto(), &leaf.signer, |_| true)
                .map_err(|_| CoreError::Mls("replace"))?
                .stage_commit(provider)
                .map_err(|_| CoreError::Mls("replace"))?;
            let (commit, welcome, _) = bundle.into_messages();
            Ok((serialize(&commit)?, serialize(&welcome.ok_or(CoreError::Mls("replace without welcome"))?)?))
        })
    }

    /// Self update with an optional new credential (certificate renewal).
    pub fn self_update(&mut self, provider: &Provider, leaf: &DeviceLeaf) -> Result<Vec<u8>> {
        let params = LeafNodeParameters::builder()
            .with_credential_with_key(leaf.credential())
            .build();
        let bundle = self
            .group
            .self_update(provider, &leaf.signer, params)
            .map_err(|_| CoreError::Mls("self update"))?;
        let (commit, _, _) = bundle.into_contents();
        serialize(&commit)
    }

    /// Another commit won the ordering: drop ours.
    pub fn clear_pending(&mut self, provider: &Provider) -> Result<()> {
        self.group
            .clear_pending_commit(provider.storage())
            .map_err(|_| CoreError::Mls("clear pending"))
    }

    /// Drops our pending commit, which lost to a peer commit ordered
    /// first. The proposals it took by reference go back to the store: the
    /// winning commit may reference them too.
    pub fn yield_pending(&mut self, provider: &Provider) -> Result<()> {
        let taken = self.taken_proposals();
        self.clear_pending(provider)?;
        for proposal in taken {
            self.group.store_pending_proposal(provider.storage(), proposal).map_err(|_| CoreError::Mls("store proposal"))?;
        }
        Ok(())
    }

    /// The proposals our pending commit took by reference that are not in
    /// the store any more.
    fn taken_proposals(&self) -> Vec<QueuedProposal> {
        let Some(commit) = self.group.pending_commit() else { return Vec::new() };
        let stored: Vec<_> = self.group.pending_proposals().map(QueuedProposal::proposal_reference_ref).collect();
        commit
            .queued_proposals()
            .filter(|p| p.proposal_or_ref_type() == ProposalOrRefType::Reference && !stored.contains(&p.proposal_reference_ref()))
            .cloned()
            .collect()
    }

    pub fn merge_pending(&mut self, provider: &Provider) -> Result<()> {
        self.merge_pending_at(provider, None)
    }

    /// [`Self::merge_pending`] for a commit the feed put at `seq`.
    pub fn merge_pending_at(&mut self, provider: &Provider, seq: Option<u64>) -> Result<()> {
        let removed: Vec<LeafNodeIndex> = self
            .group
            .pending_commit()
            .map(|staged| staged.remove_proposals().map(|r| r.remove_proposal().removed()).collect())
            .unwrap_or_default();
        self.remember_removed(&removed, seq);
        self.group.merge_pending_commit(provider).map_err(|_| CoreError::Mls("merge"))
    }

    /// Removed keys forgotten because the group already held
    /// `MAX_REMOVED_KEYS` of them.
    #[must_use]
    pub fn forgotten_removed(&self) -> u64 {
        self.forgotten_removed
    }

    fn is_removed_key(&self, key: &[u8]) -> bool {
        self.removed.iter().any(|(k, _)| k.as_slice() == key)
    }

    /// Whether the device at `leaf` in `epoch` was removed by a later
    /// commit the feed ordered before the message at `seq`. Without both
    /// positions it counts as removed: a thief's message and an honest late
    /// one cannot be told apart.
    fn removed_before(&self, epoch: u64, leaf: u32, seq: Option<u64>) -> bool {
        // The first removal of this leaf index from `epoch` on is that of
        // the device that wrote then; a later one is of another device.
        self.removals
            .iter()
            .filter(|r| r.leaf == leaf && r.epoch >= epoch)
            .min_by_key(|r| r.epoch)
            .is_some_and(|r| !matches!((seq, r.seq), (Some(message), Some(commit)) if message < commit))
    }

    /// Called before the commit removing `leaves` is merged.
    fn remember_removed(&mut self, leaves: &[LeafNodeIndex], seq: Option<u64>) {
        let epoch = self.epoch();
        self.removals.retain(|r| r.epoch + crate::mls::MAX_PAST_EPOCHS as u64 >= epoch);
        self.removals.extend(leaves.iter().map(|leaf| Removal { epoch, leaf: leaf.u32(), seq }));
        for leaf in leaves {
            let Some(m) = self.group.member_at(*leaf) else { continue };
            // A household leaf has no expiry: kept until the cap.
            let expires = admitted_expiry(&m.credential).unwrap_or(u32::MAX);
            if !self.removed.iter().any(|(k, _)| *k == m.signature_key) {
                self.removed.push((m.signature_key, expires));
            }
        }
        // linear scan; a sorted set if groups ever remove far more.
        while self.removed.len() > MAX_REMOVED_KEYS {
            if let Some(at) = self.removed.iter().enumerate().min_by_key(|(_, (_, e))| *e).map(|(i, _)| i) {
                self.removed.swap_remove(at);
                self.forgotten_removed += 1;
            }
        }
    }

    pub fn encrypt(&mut self, provider: &Provider, leaf: &DeviceLeaf, data: &[u8]) -> Result<Vec<u8>> {
        let msg = self
            .group
            .create_message(provider, &leaf.signer, data)
            .map_err(|_| CoreError::Mls("encrypt"))?;
        serialize(&msg)
    }

    /// Processes one message of this group; refusals are counted.
    pub fn process(&mut self, provider: &Provider, bytes: &[u8], today: u32) -> HouseholdResult<GroupEvent> {
        self.process_with(provider, bytes, None, today, &|_| Ok(()))
    }

    /// [`Self::process`] with the application policy, which sees every
    /// commit that passed the roster checks before it is merged, and the
    /// feed position of the message when known.
    pub fn process_with(
        &mut self,
        provider: &Provider,
        bytes: &[u8],
        seq: Option<u64>,
        today: u32,
        policy: &dyn Fn(&StagedCommitView) -> std::result::Result<(), PolicyViolation>,
    ) -> HouseholdResult<GroupEvent> {
        // A peer commit may reference the proposals our pending commit took:
        // they are back in the store while it is judged, and leave it again
        // unless that commit is merged (ours then lost).
        let restored = self.taken_proposals();
        for proposal in &restored {
            self.group.store_pending_proposal(provider.storage(), proposal.clone()).map_err(|_| CoreError::Mls("store proposal"))?;
        }
        // A commit refused only because this device has not read its Kêr
        // state log that far, or needs an update to, is judged again once
        // it can: its decryption, which spent its key, is undone.
        let secrets = provider.storage().message_secrets_bytes(self.group.group_id()).map_err(|_| CoreError::StateCorrupted)?;
        let outcome = self.process_checked(provider, bytes, seq, today, policy);
        if matches!(outcome, Err(HouseholdError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::PinUnread | PolicyRule::PinUnknown))))) {
            provider.storage().put_message_secrets_bytes(self.group.group_id(), secrets).map_err(|_| CoreError::StateCorrupted)?;
            self.group = MlsGroup::load(provider.storage(), self.group.group_id()).map_err(|_| CoreError::StateCorrupted)?.ok_or(CoreError::NotFound)?;
        }
        if !matches!(outcome, Ok(GroupEvent::CommitMerged { .. })) {
            for proposal in &restored {
                self.group
                    .remove_pending_proposal(provider.storage(), proposal.proposal_reference_ref())
                    .map_err(|_| CoreError::Mls("remove proposal"))?;
            }
        }
        if let Err(HouseholdError::Refused(reason)) = &outcome {
            *self.refusals.entry(*reason).or_insert(0) += 1;
        }
        outcome
    }

    fn process_checked(
        &mut self,
        provider: &Provider,
        bytes: &[u8],
        seq: Option<u64>,
        today: u32,
        policy: &dyn Fn(&StagedCommitView) -> std::result::Result<(), PolicyViolation>,
    ) -> HouseholdResult<GroupEvent> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| CoreError::Invalid)?;
        let protocol = msg.try_into_protocol_message().map_err(|_| CoreError::Invalid)?;
        if protocol.group_id() != self.group.group_id() {
            return Err(CoreError::Mls("other group").into());
        }
        let epoch = protocol.epoch().as_u64();
        // A number any sender writes, not yet checked: it changes nothing
        // here. A device really behind never sees the newer epoch, whose
        // labels it does not know; it follows the commit it reads.
        if epoch > self.epoch() {
            return Err(Refusal::NewerEpoch.into());
        }
        if epoch < self.epoch() && self.roster != Roster::Group {
            return Err(Refusal::OlderEpoch.into());
        }
        let processed = self.group.process_message(provider, protocol).map_err(|e| match e {
            ProcessMessageError::InvalidCommit(StageCommitError::MissingProposal) => {
                HouseholdError::Refused(Refusal::Policy(PolicyFault::MissingProposal))
            }
            _ => HouseholdError::Core(CoreError::Mls("process")),
        })?;
        let Sender::Member(sender) = *processed.sender() else {
            return Err(PolicyFault::NonMemberSender.into());
        };
        let sender_leaf = sender.u32();
        let current_epoch = processed.epoch() == self.group.epoch();
        let aad = processed.aad().to_vec();
        let owner = admitted_owner(processed.credential());
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                // A device whose certificate expired renews it before it
                // sends again, as for its commits. A late message of a past
                // epoch (MLS authenticated it there) may come from a leaf
                // that is gone now: only the current epoch is checked, and
                // a removed device only up to its removal.
                if current_epoch {
                    self.actor(sender, today)?;
                } else if self.removed_before(epoch, sender_leaf, seq) {
                    return Err(Refusal::OlderEpoch.into());
                }
                Ok(GroupEvent::Application {
                    sender_leaf,
                    owner: owner?,
                    data: app.into_bytes(),
                })
            }
            ProcessedMessageContent::ProposalMessage(queued) if self.roster == Roster::Group => {
                self.check_group_proposal(&queued, sender, today, policy)?;
                self.group
                    .store_pending_proposal(provider.storage(), *queued)
                    .map_err(|_| CoreError::Mls("store proposal"))?;
                Ok(GroupEvent::ProposalQueued { sender_leaf })
            }
            ProcessedMessageContent::ProposalMessage(queued) => {
                self.check_proposal(queued.proposal(), queued.sender(), None, false, &[], today)?;
                self.group
                    .store_pending_proposal(provider.storage(), *queued)
                    .map_err(|_| CoreError::Mls("store proposal"))?;
                Ok(GroupEvent::ProposalQueued { sender_leaf })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let committer = self.actor(sender, today)?;
                let restoring = self.restoring(&staged, today);
                for queued in staged.queued_proposals() {
                    let by_value = queued.proposal_or_ref_type() == ProposalOrRefType::Proposal;
                    self.check_proposal(queued.proposal(), queued.sender(), Some(committer), by_value, &restoring, today)?;
                }
                if self.roster == Roster::Group {
                    self.check_group_commit(&staged, sender, committer, &aad, policy)?;
                }
                if let Some(new) = staged.update_path_leaf_node() {
                    let seen = view(self.roster, new.credential(), new.signature_key().as_slice(), self.group.group_id().as_slice(), today)?;
                    let old = self.group.member_at(sender).ok_or(PolicyFault::NonMemberSender)?;
                    if old.signature_key != new.signature_key().as_slice() || seen.owner != committer.owner || seen.role != committer.role {
                        return Err(PolicyFault::LeafChanged.into());
                    }
                }
                let removed: Vec<LeafNodeIndex> = staged.remove_proposals().map(|r| r.remove_proposal().removed()).collect();
                // A key whose certificate expired can no longer join anyway.
                self.removed.retain(|(_, expires)| *expires >= today);
                self.remember_removed(&removed, seq);
                let removed_self = staged.self_removed();
                // Checked: only now does a pending commit of ours lose (its
                // proposals are already back in the store).
                if self.has_pending_commit() {
                    self.clear_pending(provider)?;
                }
                self.group
                    .merge_staged_commit(provider, *staged)
                    .map_err(|_| CoreError::Mls("merge staged"))?;
                Ok(GroupEvent::CommitMerged { sender_leaf, removed_self, restored: restoring })
            }
            _ => Err(PolicyFault::UnsupportedProposal.into()),
        }
    }

    /// An Add proposal of a member device: a certified leaf for this group
    /// that supports the policy, allowed by the application policy as a
    /// commit of the proposer adding that one device. The device cap is
    /// checked on the commit, which may also remove devices; here it only
    /// bounds the queue.
    fn check_group_proposal(
        &self,
        queued: &QueuedProposal,
        proposer_leaf: LeafNodeIndex,
        today: u32,
        policy: &dyn Fn(&StagedCommitView) -> std::result::Result<(), PolicyViolation>,
    ) -> HouseholdResult<()> {
        let member = |owner: &[u8; SLHDSA_PK_LEN]| ContactKeyId::from_bytes(kdf::sha256(&[owner.as_slice()]));
        let proposer = self.actor(proposer_leaf, today)?;
        let add = match queued.proposal() {
            Proposal::Add(add) => add,
            // A leave: judged as the commit of the leaving device removing
            // itself (an owner may not leave without a successor).
            Proposal::Remove(remove) if remove.removed() == proposer_leaf => {
                let view = StagedCommitView {
                    epoch: Epoch(self.group.epoch().as_u64()),
                    added: Vec::new(),
                    removed: Vec::new(),
                    left: vec![member(&proposer.owner)],
                    committer: member(&proposer.owner),
                    committer_leaf: proposer_leaf.u32(),
                    context_change: None,
                    aad: Vec::new(),
                    proposal: true,
                };
                return policy(&view).map_err(|v| policy_fault(v).into());
            }
            _ => return Err(PolicyFault::UnsupportedProposal.into()),
        };
        let leaf = add.key_package().leaf_node();
        let added = view(self.roster, leaf.credential(), leaf.signature_key().as_slice(), self.group.group_id().as_slice(), today)?;
        if self.is_removed_key(leaf.signature_key().as_slice()) {
            return Err(PolicyFault::RemovedDevice.into());
        }
        if !supports_policy(leaf) {
            return Err(PolicyFault::MissingCapability.into());
        }
        if self.foreign_device(&added.owner, &proposer.owner) {
            return Err(PolicyFault::ForeignDevice.into());
        }
        let queued_adds = self.group.pending_proposals().filter(|p| matches!(p.proposal(), Proposal::Add(_))).count();
        if queued_adds + 1 > MAX_GROUP_DEVICES {
            return Err(PolicyFault::DeviceCap.into());
        }
        let view = StagedCommitView {
            epoch: Epoch(self.group.epoch().as_u64()),
            added: vec![member(&added.owner)],
            removed: Vec::new(),
            left: Vec::new(),
            committer: member(&proposer.owner),
            committer_leaf: proposer_leaf.u32(),
            context_change: None,
            aad: Vec::new(),
            proposal: true,
        };
        policy(&view).map_err(policy_fault)?;
        Ok(())
    }

    /// Device cap and application policy of a group commit.
    fn check_group_commit(
        &self,
        staged: &StagedCommit,
        committer_leaf: LeafNodeIndex,
        committer: LeafView,
        aad: &[u8],
        policy: &dyn Fn(&StagedCommitView) -> std::result::Result<(), PolicyViolation>,
    ) -> HouseholdResult<()> {
        let member = |owner: &[u8; SLHDSA_PK_LEN]| ContactKeyId::from_bytes(kdf::sha256(&[owner.as_slice()]));
        let mut added = Vec::new();
        for add in staged.add_proposals() {
            added.push(member(&admitted_owner(add.add_proposal().key_package().leaf_node().credential())?));
        }
        let mut removed = Vec::new();
        let mut left = Vec::new();
        for remove in staged.remove_proposals() {
            let target_leaf = remove.remove_proposal().removed();
            let target = self.group.member_at(target_leaf).ok_or(PolicyFault::NonMemberSender)?;
            let owner = member(&admitted_owner(&target.credential)?);
            match remove.sender() {
                Sender::Member(s) if *s == target_leaf => left.push(owner),
                _ => removed.push(owner),
            }
        }
        let leaves = (self.group.members().count() + added.len()).saturating_sub(removed.len() + left.len());
        if leaves > MAX_GROUP_DEVICES {
            return Err(PolicyFault::DeviceCap.into());
        }
        let changes_context = staged
            .queued_proposals()
            .any(|q| matches!(q.proposal(), Proposal::GroupContextExtensions(_)));
        let context_change = if changes_context {
            match policy_of(staged.group_context().extensions()) {
                Ok(policy) => Some(ContextChange { policy }),
                Err(rule) => return Err(PolicyFault::Rule(rule).into()),
            }
        } else {
            None
        };
        let view = StagedCommitView {
            epoch: Epoch(self.group.epoch().as_u64()),
            added,
            removed,
            left,
            committer: member(&committer.owner),
            committer_leaf: committer_leaf.u32(),
            context_change,
            aad: aad.to_vec(),
            proposal: false,
        };
        policy(&view).map_err(|v| policy_fault(v).into())
    }

    /// A current member acting now: its certificate must still be valid.
    fn actor(&self, leaf: LeafNodeIndex, today: u32) -> HouseholdResult<LeafView> {
        let m = self.group.member_at(leaf).ok_or(PolicyFault::NonMemberSender)?;
        Ok(view(self.roster, &m.credential, &m.signature_key, self.group.group_id().as_slice(), today)?)
    }

    /// A device of a person already in the group added by someone else.
    /// A new person may be invited by any member the policy allows, but a
    /// member's further devices come only from that member: otherwise a
    /// device the member removed (stolen) could be brought back under
    /// their name.
    fn foreign_device(&self, added: &[u8; SLHDSA_PK_LEN], proposer: &[u8; SLHDSA_PK_LEN]) -> bool {
        added != proposer && self.group.members().any(|m| admitted_owner(&m.credential).is_ok_and(|o| o == *added))
    }

    fn household_authorities(&self, identity_key: &[u8; SLHDSA_PK_LEN]) -> usize {
        self.group
            .members()
            .filter_map(|m| {
                let basic = BasicCredential::try_from(m.credential).ok()?;
                household_view(identity_key, basic.identity(), &m.signature_key).ok()
            })
            .filter(|v| v.role == DeviceRole::Authority)
            .count()
    }

    /// Contact keys whose leaves this commit replaces by a new authority
    /// leaf (the restore rule of the module documentation). Only inline
    /// proposals of the commit count.
    fn restoring(&self, staged: &StagedCommit, today: u32) -> Vec<[u8; SLHDSA_PK_LEN]> {
        if matches!(self.roster, Roster::Household { .. }) {
            return Vec::new();
        }
        let removed: Vec<u32> = staged.remove_proposals().map(|r| r.remove_proposal().removed().u32()).collect();
        let mut out = Vec::new();
        for add in staged.add_proposals() {
            let leaf = add.add_proposal().key_package().leaf_node();
            let Ok(seen) = view(self.roster, leaf.credential(), leaf.signature_key().as_slice(), self.group.group_id().as_slice(), today) else {
                continue;
            };
            let old = self.leaves_of(&seen.owner);
            let newest_old = self
                .group
                .members()
                .filter(|m| old.contains(&m.index.u32()))
                .filter_map(|m| admitted_expiry(&m.credential))
                .max();
            let replaces_all = !old.is_empty() && old.iter().all(|l| removed.contains(l));
            if seen.role == DeviceRole::Authority && replaces_all && newest_old.is_some_and(|d| seen_expiry(leaf) >= Some(d)) {
                out.push(seen.owner);
            }
        }
        out
    }

    fn check_proposal(
        &self,
        proposal: &Proposal,
        sender: &Sender,
        committer: Option<LeafView>,
        by_value: bool,
        restoring: &[[u8; SLHDSA_PK_LEN]],
        today: u32,
    ) -> HouseholdResult<()> {
        let Sender::Member(proposer_leaf) = *sender else {
            return Err(PolicyFault::NonMemberSender.into());
        };
        let proposer = self.actor(proposer_leaf, today)?;
        // In a group, adds come by reference and removes by value, both in
        // a member's commit; the policy hook decides who may (roles).
        let group_commit = self.roster == Roster::Group;
        if group_commit {
            if committer.is_none() {
                return Err(PolicyFault::UnsupportedProposal.into());
            }
            match proposal {
                // By reference, only a leave: the proposer's own leaf.
                Proposal::Remove(r) if !by_value && r.removed() != proposer_leaf => return Err(PolicyFault::UnsupportedProposal.into()),
                Proposal::GroupContextExtensions(_) if by_value => return Ok(()),
                _ => {}
            }
        }
        match proposal {
            Proposal::Add(add) => {
                let leaf = add.key_package().leaf_node();
                let added = view(self.roster, leaf.credential(), leaf.signature_key().as_slice(), self.group.group_id().as_slice(), today)?;
                if self.is_removed_key(leaf.signature_key().as_slice()) {
                    return Err(PolicyFault::RemovedDevice.into());
                }
                if restoring.contains(&added.owner) {
                    return Ok(());
                }
                if group_commit {
                    if by_value {
                        return Err(PolicyFault::AddByValue.into());
                    }
                    return if self.foreign_device(&added.owner, &proposer.owner) { Err(PolicyFault::ForeignDevice.into()) } else { Ok(()) };
                }
                match self.roster {
                    Roster::Household { identity_key } => {
                        let committer_ok = committer.is_none_or(|c| c.role == DeviceRole::Authority);
                        if proposer.role != DeviceRole::Authority || !committer_ok {
                            return Err(PolicyFault::NotAuthority.into());
                        }
                        if added.role == DeviceRole::Authority && self.household_authorities(&identity_key) >= MAX_AUTHORITY_DEVICES {
                            return Err(PolicyFault::TooManyAuthorities.into());
                        }
                    }
                    Roster::OneToOne | Roster::Group => {
                        if added.owner != proposer.owner {
                            return Err(PolicyFault::ForeignDevice.into());
                        }
                    }
                }
                Ok(())
            }
            Proposal::Remove(remove) => {
                if remove.removed() == proposer_leaf {
                    return Ok(());
                }
                let target = self.group.member_at(remove.removed()).ok_or(PolicyFault::NonMemberSender)?;
                if group_commit {
                    return Ok(());
                }
                if let Roster::OneToOne = self.roster {
                    let owner = admitted_owner(&target.credential)?;
                    if restoring.contains(&owner) {
                        return Ok(());
                    }
                    if owner != proposer.owner {
                        return Err(PolicyFault::ForeignDevice.into());
                    }
                }
                if proposer.role != DeviceRole::Authority {
                    return Err(PolicyFault::NotAuthority.into());
                }
                Ok(())
            }
            _ => Err(PolicyFault::UnsupportedProposal.into()),
        }
    }
}

impl crate::call::CallGroup for DeviceGroup {
    fn epoch(&self) -> u64 {
        DeviceGroup::epoch(self)
    }

    fn own_leaf(&self) -> u32 {
        DeviceGroup::own_leaf(self)
    }

    fn export_with(&self, provider: &Provider, label: &str, suffix: &[u8]) -> Result<[u8; 32]> {
        export_with_suffix(&self.group, provider, label, suffix)
    }

    fn leaf_signature_key(&self, leaf: u32) -> Option<Vec<u8>> {
        self.group.members().find(|m| m.index.u32() == leaf).map(|m| m.signature_key)
    }
}

impl crate::call::LeafSigner for DeviceLeaf {
    fn sign_with_leaf_key(&self, message: &[u8]) -> Result<Vec<u8>> {
        openmls_traits::signatures::Signer::sign(&self.signer, message).map_err(|_| CoreError::Mls("sign"))
    }
}

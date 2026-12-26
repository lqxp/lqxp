//! Coming back from the 24 words.
//!
//! The contact key of each conversation derives from `IK` and the
//! conversation id, so a device restored from the backup (which holds
//! `IK`) signs with the same `CK_c`: contacts keep the same safety number.
//! The restored device certifies a fresh leaf as authority and asks any
//! member to commit, in one commit, the Remove of every old leaf of that
//! contact key and the Add of the new one ([`super::group`] accepts it
//! from a member of another person only in that form).
//!
//! The restored device is in no group yet, so it cannot use the group's
//! labels. The request rides a feed deposit under a label derived from the
//! conversation id, the side of the 1:1 it is for and the day (members and
//! the restored device know the id; the server never sees it), carrying the pointer to the KeyPackage
//! bundle; the member answers under a label derived from the KeyPackage
//! with the pointer to the Welcome.

use openmls::prelude::KeyPackage;

use super::cert::{member_credential, DeviceConvCert, DeviceRole};
use super::delegate::{delegated_contact_key, CapabilityId};
use super::enrol::{EnrolRefusal, GroupId, Refusals};
use super::group::{validate_key_package, DeviceGroup, DeviceLeaf, HouseholdError, LeafKey, PolicyFault, Refusal};
use crate::label::{Class, EpochKeys};
use crate::mls::Provider;
use crate::sig::{IdentityKey, SLHDSA_PK_LEN};
use crate::translog::KtRole;
use crate::Result;

const CONTACT_KEY_DOMAIN: &[u8] = b"qxp/contact-key/v1";
const DROP_DOMAIN: &[u8] = b"qxp/restore/v1";

/// Keys of a drop: the bucket from `group_id` and `what` alone, so that
/// the drops of every `tail` of one conversation share a watch entry per
/// slot; MAC and envelope keys from `tail` too.
fn drop_point(group_id: &GroupId, what: &[u8], tail: &[u8]) -> Result<EpochKeys> {
    let derive = |purpose: &[u8], tail: &[u8]| crate::kdf::hkdf::<32>(group_id.as_bytes(), DROP_DOMAIN, &[what, purpose, tail].concat());
    Ok(EpochKeys::from_secrets(0, Class::Small, derive(b"bucket", &[])?, derive(b"mac", tail)?, derive(b"key", tail)?))
}

/// Label keys of the restore requests to side `to` of the 1:1 `group_id`
/// on `day`. Each side watches its own (today's and yesterday's, in one
/// entry per slot), and who comes back writes to the other's: watching one
/// drop on both sides, on top of the epoch they share, would name them as
/// contacts to the server. The side and not the contact key: a key
/// changes at each rotation, and an old backup would write where nobody
/// reads.
///
/// The side enters the MAC and envelope keys too: the tags are short, so
/// the two buckets of a conversation can be the same in a slot, and who
/// asked would then take their own request for the contact's.
pub fn request_drop_to(group_id: &GroupId, to: KtRole, day: u32) -> Result<EpochKeys> {
    drop_point(group_id, &[b"request".as_slice(), &[to.code()]].concat(), &day.to_be_bytes())
}

/// Label keys of the restore requests of `group_id` on `day`, in one drop
/// for every member: for a conversation without sides only. The client
/// never watches it; in a 1:1 it would name the two contacts to the server
/// ([`request_drop_to`]).
pub fn request_drop(group_id: &GroupId, day: u32) -> Result<EpochKeys> {
    drop_point(group_id, b"request", &day.to_be_bytes())
}

/// Label keys of the answer to one restore KeyPackage.
pub fn reply_drop(group_id: &GroupId, key_package: &[u8]) -> Result<EpochKeys> {
    drop_point(group_id, b"reply", &crate::kdf::sha256(&[key_package]))
}

/// The contact key of conversation `group_id`.
pub fn contact_key_for(ik: &IdentityKey, group_id: &GroupId) -> Result<IdentityKey> {
    ik.derive_child(CONTACT_KEY_DOMAIN, group_id.as_bytes())
}

/// A restored device's new leaf in `group_id`: an authority certificate
/// under the derived contact key. A conversation an ordinary device
/// accepted under a capability uses the key that capability delegated, so
/// the backup keeps the capability id and index with that conversation.
pub fn restored_leaf(ik: &IdentityKey, group_id: &GroupId, delegated: Option<(CapabilityId, u8)>, today: u32) -> Result<(DeviceLeaf, [u8; SLHDSA_PK_LEN])> {
    let ck = match delegated {
        None => contact_key_for(ik, group_id)?,
        Some((id, index)) => delegated_contact_key(ik, &id, index)?,
    };
    let key = LeafKey::generate()?;
    let cert = DeviceConvCert::issue(&ck, *group_id.as_bytes(), key.public(), DeviceRole::Authority, today)?;
    Ok((key.certify(member_credential(&ck.public(), &cert)), ck.public()))
}

/// A member's side: checks a restore KeyPackage and commits the
/// replacement.
pub struct Restorer {
    refusals: Refusals,
}

/// What a member commits for a restore.
pub struct Replacement {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
    /// Leaves removed (the person's lost devices).
    pub removed: Vec<u32>,
    /// The contact key that came back.
    pub contact_key: [u8; SLHDSA_PK_LEN],
}

impl Restorer {
    #[must_use]
    pub fn new() -> Self {
        Self { refusals: Refusals::default() }
    }

    #[must_use]
    pub fn refusals(&self) -> &Refusals {
        &self.refusals
    }

    /// The KeyPackage must be valid for this conversation today, carry an
    /// authority certificate, and come from a contact key already in the
    /// conversation (same safety number); its key must be new.
    pub fn check(&mut self, provider: &Provider, group: &DeviceGroup, key_package: &[u8], today: u32) -> std::result::Result<(KeyPackage, Vec<u32>), EnrolRefusal> {
        let (kp, seen) = match validate_key_package(provider, key_package, group.roster(), &group.id(), today) {
            Ok(v) => v,
            Err(HouseholdError::Refused(r)) => return Err(self.refusals.count(EnrolRefusal::Refused(r))),
            Err(HouseholdError::Core(_)) => return Err(self.refusals.count(EnrolRefusal::Malformed)),
        };
        if seen.role != DeviceRole::Authority {
            return Err(self.refusals.count(EnrolRefusal::Refused(Refusal::Policy(PolicyFault::NotAuthority))));
        }
        let old = group.leaves_of(&seen.owner);
        if old.is_empty() {
            return Err(self.refusals.count(EnrolRefusal::ForeignDevice));
        }
        if group.has_signature_key(kp.leaf_node().signature_key().as_slice()) {
            return Err(self.refusals.count(EnrolRefusal::AlreadyMember));
        }
        Ok((kp, old))
    }

    pub fn replace(&mut self, provider: &Provider, group: &mut DeviceGroup, leaf: &DeviceLeaf, kp: KeyPackage, old: Vec<u32>) -> Result<Replacement> {
        let contact_key = super::group::admitted_owner(kp.leaf_node().credential()).map_err(|_| crate::CoreError::Invalid)?;
        let (commit, welcome) = group.replace(provider, leaf, &old, kp)?;
        Ok(Replacement { commit, welcome, removed: old, contact_key })
    }
}

impl Default for Restorer {
    fn default() -> Self {
        Self::new()
    }
}

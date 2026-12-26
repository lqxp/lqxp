//! A web device as the first device of a household:
//! it holds `IK` and the contact
//! keys as a reduced "web authority" until a native authority device
//! joins, then is demoted.
//!
//! ```text
//! E -> W  DemoteRequest     (household message from the native authority)
//! W       draws a new household key, certifies it as ordinary with IK,
//!         erases IK and its issuer
//! W -> E  KeyPackage        of the new ordinary leaf
//! E       one commit: Remove(W's authority leaf) + Add(new leaf)
//! ```
//!
//! A leaf's role cannot change in place (the group refuses a self update
//! that changes it), so the authority leaf leaves with its certificate:
//! an old authority certificate W kept binds a key no longer in the group.
//! Demotion relies on W erasing `IK`; a web device compromised before it
//! keeps `IK`, and only an identity rotation from the 24 words removes it.

use openmls::prelude::KeyPackage;

use super::cert::DeviceRole;
use super::enrol::{EnrolRefusal, Issuer};
use super::group::{validate_key_package, DeviceGroup, DeviceLeaf, HouseholdError, LeafKey, PolicyFault, Refusal, Roster};
use crate::identity::{credential_identity, verify_credential, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use crate::mls::Provider;
use crate::sig::{IdentityKey, SLHDSA_PK_LEN};
use crate::{CoreError, Result};

const DEMOTE_REQUEST: [u8; 2] = [1, 24];

/// The household message that asks a web authority to step down.
#[must_use]
pub fn demote_request() -> Vec<u8> {
    DEMOTE_REQUEST.to_vec()
}

#[must_use]
pub fn is_demote_request(bytes: &[u8]) -> bool {
    bytes == DEMOTE_REQUEST
}

/// What the web device sends back, and its new leaf (it joins with the
/// Welcome of the replacing commit).
pub struct Demoted {
    pub leaf: DeviceLeaf,
    pub key_package: Vec<u8>,
}

/// A web device that holds `IK`.
pub struct WebAuthority {
    ik: Option<IdentityKey>,
    issuer: Option<Issuer>,
    device_id: [u8; 16],
    serial: u32,
}

impl WebAuthority {
    /// `device_id` and `serial` are those of its household certificate.
    #[must_use]
    pub fn new(ik: IdentityKey, issuer: Issuer, device_id: [u8; 16], serial: u32) -> Self {
        Self { ik: Some(ik), issuer: Some(issuer), device_id, serial }
    }

    /// While true the UI shows "web authority (reduced)".
    #[must_use]
    pub fn holds_identity(&self) -> bool {
        self.ik.is_some()
    }

    pub fn identity(&self) -> Option<&IdentityKey> {
        self.ik.as_ref()
    }

    pub fn issuer(&mut self) -> Option<&mut Issuer> {
        self.issuer.as_mut()
    }

    /// Steps down at the request of household leaf `requester`, which must
    /// be another authority device. `IK` and the issuer (with its contact
    /// keys) are dropped before the new KeyPackage leaves the device.
    /// `provider` keeps the new leaf's keys: a storage without the old
    /// leaf's group, which has the same group id.
    pub fn demote(&mut self, provider: &Provider, household: &DeviceGroup, requester: u32, today: u32) -> std::result::Result<Demoted, HouseholdError> {
        if requester == household.own_leaf() || household_role(household, requester) != Some(ROLE_AUTHORITY) {
            return Err(PolicyFault::NotAuthority.into());
        }
        let ik = self.ik.take().ok_or(CoreError::State("already demoted"))?;
        self.issuer = None;
        let key = LeafKey::generate()?;
        let cert = DeviceCertificate::issue(&ik, self.device_id, key.public(), ROLE_ORDINARY, today, self.serial.saturating_add(1))?;
        let leaf = key.certify(credential_identity(&ik_public(household)?, &cert));
        let key_package = leaf.key_package(provider)?;
        Ok(Demoted { leaf, key_package })
    }
}

fn ik_public(household: &DeviceGroup) -> Result<[u8; SLHDSA_PK_LEN]> {
    match household.roster() {
        Roster::Household { identity_key } => Ok(identity_key),
        _ => Err(CoreError::Invalid),
    }
}

fn household_identity(household: &DeviceGroup, leaf: u32) -> Option<crate::identity::VerifiedIdentity> {
    let key = household.signature_key_at(leaf)?;
    let (identity, _) = household.leaf_material().into_iter().find(|(_, k)| *k == key)?;
    verify_credential(&identity, &key).ok()
}

fn household_role(household: &DeviceGroup, leaf: u32) -> Option<u8> {
    household_identity(household, leaf).map(|v| v.role)
}

/// The native authority device's side: the KeyPackage must be an ordinary
/// leaf of the same device (same device id) as the web authority leaf it
/// replaces. The caller then commits [`DeviceGroup::replace`].
pub fn check_demotion(provider: &Provider, household: &DeviceGroup, web_leaf: u32, key_package: &[u8], today: u32) -> std::result::Result<KeyPackage, EnrolRefusal> {
    let roster = household.roster();
    let old = household_identity(household, web_leaf).ok_or(EnrolRefusal::Unrequested)?;
    if old.role != ROLE_AUTHORITY {
        return Err(EnrolRefusal::Refused(Refusal::Policy(PolicyFault::NotAuthority)));
    }
    let (kp, seen) = validate_key_package(provider, key_package, roster, &[], today).map_err(|e| match e {
        HouseholdError::Refused(r) => EnrolRefusal::Refused(r),
        HouseholdError::Core(_) => EnrolRefusal::Malformed,
    })?;
    if seen.role != DeviceRole::Ordinary {
        return Err(EnrolRefusal::Refused(Refusal::Policy(PolicyFault::NotAuthority)));
    }
    let leaf = kp.leaf_node();
    let basic = openmls::prelude::BasicCredential::try_from(leaf.credential().clone()).map_err(|_| EnrolRefusal::Malformed)?;
    let new = verify_credential(basic.identity(), leaf.signature_key().as_slice()).map_err(|_| EnrolRefusal::Malformed)?;
    if new.device_id != old.device_id {
        return Err(EnrolRefusal::ForeignDevice);
    }
    if household.has_signature_key(leaf.signature_key().as_slice()) {
        return Err(EnrolRefusal::AlreadyMember);
    }
    Ok(kp)
}

//! Per-conversation device certificate: the contact key `CK_c` of one
//! conversation certifies a device's fresh ML-DSA-44 signature key for that
//! conversation only, for at most 90 days.
//!
//! Leaf credential identity: `CK_pub ‖ body ‖ SLH-DSA signature`, where the
//! body is `version ‖ group_id ‖ SHA-256(device key) ‖ role ‖ expires_day`.
//! The group id in the body keeps a certificate from being replayed into
//! another conversation; the device key hash binds it to the leaf.

use crate::sig::{verify_identity, IdentityKey, SLHDSA_PK_LEN, SLHDSA_SIG_LEN};
use crate::{kdf, Result};

pub const DEVICE_CONV_CERT_CONTEXT: &[u8] = b"qxp/device-conv-cert/v1";
/// FIPS 205 context string.
pub const DEVICE_CONV_CERT_SIG_CONTEXT: &[u8] = b"qxp.2 device conversation certificate";
/// Longest validity; renewal is a normal leaf update.
pub const CERT_VALIDITY_DAYS: u32 = 90;

const VERSION: u8 = 1;
const BODY_LEN: usize = 1 + 32 + 32 + 1 + 4;
pub const MEMBER_CREDENTIAL_LEN: usize = SLHDSA_PK_LEN + BODY_LEN + SLHDSA_SIG_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceRole {
    /// Holds `CK_c`: may certify and remove the user's other devices.
    Authority,
    Ordinary,
}

impl DeviceRole {
    fn code(self) -> u8 {
        match self {
            Self::Authority => crate::identity::ROLE_AUTHORITY,
            Self::Ordinary => crate::identity::ROLE_ORDINARY,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            crate::identity::ROLE_AUTHORITY => Some(Self::Authority),
            crate::identity::ROLE_ORDINARY => Some(Self::Ordinary),
            _ => None,
        }
    }
}

/// Why a leaf credential is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CertFault {
    Malformed,
    /// Issued for another conversation.
    WrongGroup,
    /// Certifies another signature key than the leaf's.
    WrongKey,
    BadSignature,
    Expired,
    /// Expires further than [`CERT_VALIDITY_DAYS`] from today.
    TooLong,
    /// Signed by an identity this group does not accept.
    ForeignIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceConvCert {
    pub group_id: [u8; 32],
    pub device_key_hash: [u8; 32],
    pub role: DeviceRole,
    pub expires_day: u32,
    pub signature: Vec<u8>,
}

impl DeviceConvCert {
    fn body(&self) -> [u8; BODY_LEN] {
        let mut out = [0u8; BODY_LEN];
        out[0] = VERSION;
        out[1..33].copy_from_slice(&self.group_id);
        out[33..65].copy_from_slice(&self.device_key_hash);
        out[65] = self.role.code();
        out[66..70].copy_from_slice(&self.expires_day.to_be_bytes());
        out
    }

    fn signed_message(&self) -> Vec<u8> {
        let mut msg = DEVICE_CONV_CERT_CONTEXT.to_vec();
        msg.extend_from_slice(&self.body());
        msg
    }

    /// Certifies `device_public_key` in `group_id` until `today + 90`.
    pub fn issue(
        contact_key: &IdentityKey,
        group_id: [u8; 32],
        device_public_key: &[u8],
        role: DeviceRole,
        today: u32,
    ) -> Result<Self> {
        let mut cert = Self {
            group_id,
            device_key_hash: kdf::sha256(&[device_public_key]),
            role,
            expires_day: today.saturating_add(CERT_VALIDITY_DAYS),
            signature: Vec::new(),
        };
        cert.signature = contact_key.sign(&cert.signed_message(), DEVICE_CONV_CERT_SIG_CONTEXT)?;
        Ok(cert)
    }
}

/// Leaf credential identity `CK_pub ‖ certificate`.
#[must_use]
pub fn member_credential(contact_key: &[u8; SLHDSA_PK_LEN], cert: &DeviceConvCert) -> Vec<u8> {
    let mut out = Vec::with_capacity(MEMBER_CREDENTIAL_LEN);
    out.extend_from_slice(contact_key);
    out.extend_from_slice(&cert.body());
    out.extend_from_slice(&cert.signature);
    out
}

/// What a verified leaf credential says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedMember {
    pub contact_key: [u8; SLHDSA_PK_LEN],
    pub role: DeviceRole,
    pub expires_day: u32,
}

/// Checks a leaf credential against the leaf signature key, the group and
/// the day. Every check runs before the signature, which is the slow one.
pub fn verify_member_credential(
    identity: &[u8],
    leaf_signature_key: &[u8],
    group_id: &[u8],
    today: u32,
) -> std::result::Result<VerifiedMember, CertFault> {
    if identity.len() != MEMBER_CREDENTIAL_LEN {
        return Err(CertFault::Malformed);
    }
    let (contact_key, rest) = identity.split_at(SLHDSA_PK_LEN);
    let (body, signature) = rest.split_at(BODY_LEN);
    if body[0] != VERSION {
        return Err(CertFault::Malformed);
    }
    let role = DeviceRole::from_code(body[65]).ok_or(CertFault::Malformed)?;
    if !kdf::ct_eq(&body[1..33], group_id) {
        return Err(CertFault::WrongGroup);
    }
    if !kdf::ct_eq(&body[33..65], &kdf::sha256(&[leaf_signature_key])) {
        return Err(CertFault::WrongKey);
    }
    let expires_day = u32::from_be_bytes([body[66], body[67], body[68], body[69]]);
    if expires_day < today {
        return Err(CertFault::Expired);
    }
    if expires_day > today.saturating_add(CERT_VALIDITY_DAYS) {
        return Err(CertFault::TooLong);
    }
    let mut msg = DEVICE_CONV_CERT_CONTEXT.to_vec();
    msg.extend_from_slice(body);
    verify_identity(contact_key, &msg, DEVICE_CONV_CERT_SIG_CONTEXT, signature).map_err(|_| CertFault::BadSignature)?;
    let mut ck = [0u8; SLHDSA_PK_LEN];
    ck.copy_from_slice(contact_key);
    Ok(VerifiedMember {
        contact_key: ck,
        role,
        expires_day,
    })
}

/// Contact key of a credential already admitted to `group_id`, checked as
/// [`verify_member_credential`] does except for the day: a device whose
/// certificate expired stays a known member until it is renewed or removed.
pub fn admitted_contact_key(identity: &[u8], leaf_signature_key: &[u8], group_id: &[u8]) -> std::result::Result<[u8; SLHDSA_PK_LEN], CertFault> {
    let expires_day = member_credential_expiry(identity).ok_or(CertFault::Malformed)?;
    verify_member_credential(identity, leaf_signature_key, group_id, expires_day).map(|m| m.contact_key)
}

/// Expiry day written in a member credential, unchecked: for a leaf the
/// group already admitted.
#[must_use]
pub fn member_credential_expiry(identity: &[u8]) -> Option<u32> {
    if identity.len() != MEMBER_CREDENTIAL_LEN {
        return None;
    }
    let at = SLHDSA_PK_LEN + 66;
    Some(u32::from_be_bytes([identity[at], identity[at + 1], identity[at + 2], identity[at + 3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::MlDsa44Key;

    const TODAY: u32 = 20_400;

    #[test]
    fn certificate_binds_contact_key_group_device_key_and_validity() {
        let ck = IdentityKey::generate().unwrap();
        let device = MlDsa44Key::generate().unwrap();
        let group = [7u8; 32];
        let cert = DeviceConvCert::issue(&ck, group, &device.public(), DeviceRole::Ordinary, TODAY).unwrap();
        let identity = member_credential(&ck.public(), &cert);
        assert_eq!(identity.len(), MEMBER_CREDENTIAL_LEN);
        let ok = verify_member_credential(&identity, &device.public(), &group, TODAY).unwrap();
        assert_eq!(ok.contact_key, ck.public());
        assert_eq!(ok.role, DeviceRole::Ordinary);
        assert_eq!(ok.expires_day, TODAY + 90);
        // Valid through its last day, refused the day after.
        verify_member_credential(&identity, &device.public(), &group, TODAY + 90).unwrap();
        assert_eq!(verify_member_credential(&identity, &device.public(), &group, TODAY + 91), Err(CertFault::Expired));
        // Presented with a clock 1 day behind the issuer: longer than 90 days from there.
        assert_eq!(verify_member_credential(&identity, &device.public(), &group, TODAY - 1), Err(CertFault::TooLong));

        let other = MlDsa44Key::generate().unwrap();
        assert_eq!(verify_member_credential(&identity, &other.public(), &group, TODAY), Err(CertFault::WrongKey));
        assert_eq!(verify_member_credential(&identity, &device.public(), &[8u8; 32], TODAY), Err(CertFault::WrongGroup));
    }

    #[test]
    fn forged_and_mangled_certificates_are_refused() {
        let ck = IdentityKey::generate().unwrap();
        let device = MlDsa44Key::generate().unwrap();
        let group = [7u8; 32];
        let cert = DeviceConvCert::issue(&ck, group, &device.public(), DeviceRole::Ordinary, TODAY).unwrap();
        let identity = member_credential(&ck.public(), &cert);

        // A thief's own contact key in front of a stolen certificate.
        let thief = IdentityKey::generate().unwrap();
        let mut swapped = identity.clone();
        swapped[..32].copy_from_slice(&thief.public());
        assert_eq!(verify_member_credential(&swapped, &device.public(), &group, TODAY), Err(CertFault::BadSignature));

        // Promotion to authority by flipping the role byte.
        let mut promoted = identity.clone();
        promoted[32 + 65] = crate::identity::ROLE_AUTHORITY;
        assert_eq!(verify_member_credential(&promoted, &device.public(), &group, TODAY), Err(CertFault::BadSignature));

        // Extended expiry, inside the 90-day window of a later "today".
        let mut extended = identity.clone();
        extended[32 + 66..32 + 70].copy_from_slice(&(TODAY + 95).to_be_bytes());
        assert_eq!(verify_member_credential(&extended, &device.public(), &group, TODAY + 10), Err(CertFault::BadSignature));

        let mut role = identity.clone();
        role[32 + 65] = 9;
        assert_eq!(verify_member_credential(&role, &device.public(), &group, TODAY), Err(CertFault::Malformed));
        let mut version = identity.clone();
        version[32] = 2;
        assert_eq!(verify_member_credential(&version, &device.public(), &group, TODAY), Err(CertFault::Malformed));
        let mut sig = identity.clone();
        let last = sig.len() - 1;
        sig[last] ^= 1;
        assert_eq!(verify_member_credential(&sig, &device.public(), &group, TODAY), Err(CertFault::BadSignature));
        for len in [0, 32, MEMBER_CREDENTIAL_LEN - 1, MEMBER_CREDENTIAL_LEN + 1] {
            let mut cut = identity.clone();
            cut.resize(len, 0);
            assert_eq!(verify_member_credential(&cut, &device.public(), &group, TODAY), Err(CertFault::Malformed));
        }
        // The household credential (IK certificate) is not a conversation credential.
        let household = crate::identity::DeviceCertificate::issue(&ck, [1; 16], &device.public(), 1, TODAY, 1).unwrap();
        let household = crate::identity::credential_identity(&ck.public(), &household);
        assert_eq!(verify_member_credential(&household, &device.public(), &group, TODAY), Err(CertFault::Malformed));
    }
}

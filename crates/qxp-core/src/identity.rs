//! Identity and device certificates.
//!
//! The identity key `IK` (SLH-DSA-SHA2-128s) is drawn on the first device,
//! never derived from recovery words and never seen by the server. It
//! certifies each device's MLS signature key (ML-DSA-44). The certificate is
//! carried by the MLS credential of the device leaf, so every member can
//! validate a leaf from the tree alone. The safety number depends on `IK`
//! only.
//!
//! The certificate commits to
//! `SHA-256(device key)` instead of embedding the 1 312-byte key, which the
//! leaf node already carries; the binding is checked against the leaf.

use serde::{Deserialize, Serialize};

use crate::sig::{verify_identity, IdentityKey, SLHDSA_PK_LEN, SLHDSA_SIG_LEN};
use crate::{kdf, CoreError, Result};

/// Domain separation of device certificates.
pub const CERT_CONTEXT: &[u8] = b"qxp/concordia/certificat/v1";
/// FIPS 205 context string.
pub const CERT_SIG_CONTEXT: &[u8] = b"qxp.2 device certificate";

pub const ROLE_AUTHORITY: u8 = 1;
pub const ROLE_ORDINARY: u8 = 2;

const CERT_BODY_LEN: usize = 1 + 32 + 16 + 32 + 1 + 4 + 4;
/// Encoded certificate length.
pub const CERT_LEN: usize = CERT_BODY_LEN + SLHDSA_SIG_LEN;
/// MLS credential identity: `IK_pub ‖ certificate`.
pub const CREDENTIAL_LEN: usize = SLHDSA_PK_LEN + CERT_LEN;

/// Device certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    pub version: u8,
    /// `SHA-256(IK_pub)`.
    pub ik_hash: [u8; 32],
    pub device_id: [u8; 16],
    /// `SHA-256(encoded ML-DSA-44 verifying key)` of the device.
    pub device_key_hash: [u8; 32],
    pub role: u8,
    pub issued_day: u32,
    pub serial: u32,
    pub signature: Vec<u8>,
}

impl DeviceCertificate {
    fn body(&self) -> [u8; CERT_BODY_LEN] {
        let mut out = [0u8; CERT_BODY_LEN];
        out[0] = self.version;
        out[1..33].copy_from_slice(&self.ik_hash);
        out[33..49].copy_from_slice(&self.device_id);
        out[49..81].copy_from_slice(&self.device_key_hash);
        out[81] = self.role;
        out[82..86].copy_from_slice(&self.issued_day.to_be_bytes());
        out[86..90].copy_from_slice(&self.serial.to_be_bytes());
        out
    }

    fn signed_message(&self) -> Vec<u8> {
        let mut msg = CERT_CONTEXT.to_vec();
        msg.extend_from_slice(&self.body());
        msg
    }

    /// Issues a certificate for a device signature key.
    pub fn issue(
        ik: &IdentityKey,
        device_id: [u8; 16],
        device_public_key: &[u8],
        role: u8,
        issued_day: u32,
        serial: u32,
    ) -> Result<Self> {
        if role != ROLE_AUTHORITY && role != ROLE_ORDINARY {
            return Err(CoreError::Invalid);
        }
        let mut cert = Self {
            version: 1,
            ik_hash: kdf::sha256(&[&ik.public()]),
            device_id,
            device_key_hash: kdf::sha256(&[device_public_key]),
            role,
            issued_day,
            serial,
            signature: Vec::new(),
        };
        cert.signature = ik.sign(&cert.signed_message(), CERT_SIG_CONTEXT)?;
        Ok(cert)
    }

    /// Verifies the certificate against `IK_pub` and the device key.
    pub fn verify(&self, ik_public: &[u8], device_public_key: &[u8]) -> Result<()> {
        if self.version != 1 || (self.role != ROLE_AUTHORITY && self.role != ROLE_ORDINARY) {
            return Err(CoreError::Invalid);
        }
        if !kdf::ct_eq(&self.ik_hash, &kdf::sha256(&[ik_public])) {
            return Err(CoreError::UntrustedKey);
        }
        if !kdf::ct_eq(&self.device_key_hash, &kdf::sha256(&[device_public_key])) {
            return Err(CoreError::UntrustedKey);
        }
        verify_identity(ik_public, &self.signed_message(), CERT_SIG_CONTEXT, &self.signature)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body().to_vec();
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CERT_LEN {
            return Err(CoreError::Invalid);
        }
        let mut ik_hash = [0u8; 32];
        ik_hash.copy_from_slice(&bytes[1..33]);
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(&bytes[33..49]);
        let mut device_key_hash = [0u8; 32];
        device_key_hash.copy_from_slice(&bytes[49..81]);
        Ok(Self {
            version: bytes[0],
            ik_hash,
            device_id,
            device_key_hash,
            role: bytes[81],
            issued_day: u32::from_be_bytes([bytes[82], bytes[83], bytes[84], bytes[85]]),
            serial: u32::from_be_bytes([bytes[86], bytes[87], bytes[88], bytes[89]]),
            signature: bytes[CERT_BODY_LEN..].to_vec(),
        })
    }
}

/// Builds the MLS credential identity `IK_pub ‖ certificate`.
#[must_use]
pub fn credential_identity(ik_public: &[u8; SLHDSA_PK_LEN], cert: &DeviceCertificate) -> Vec<u8> {
    let mut out = ik_public.to_vec();
    out.extend_from_slice(&cert.encode());
    out
}

/// A verified remote identity extracted from an MLS leaf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedIdentity {
    pub ik_public: [u8; SLHDSA_PK_LEN],
    pub device_id: [u8; 16],
    pub role: u8,
}

/// Validates a credential identity against the leaf signature key.
pub fn verify_credential(identity: &[u8], leaf_signature_key: &[u8]) -> Result<VerifiedIdentity> {
    if identity.len() != CREDENTIAL_LEN {
        return Err(CoreError::UntrustedKey);
    }
    let mut ik_public = [0u8; SLHDSA_PK_LEN];
    ik_public.copy_from_slice(&identity[..SLHDSA_PK_LEN]);
    let cert = DeviceCertificate::decode(&identity[SLHDSA_PK_LEN..])?;
    cert.verify(&ik_public, leaf_signature_key)?;
    Ok(VerifiedIdentity {
        ik_public,
        device_id: cert.device_id,
        role: cert.role,
    })
}

/// 30-digit fingerprint of one identity key.
#[must_use]
pub fn fingerprint(ik_public: &[u8]) -> String {
    let digest = kdf::sha256(&[b"qxp/safety-number/v1", ik_public]);
    let mut out = String::with_capacity(30);
    for chunk in digest.chunks(5).take(6) {
        let mut value = 0u64;
        for &b in chunk {
            value = (value << 8) | u64::from(b);
        }
        out.push_str(&format!("{:05}", value % 100_000));
    }
    out
}

/// 60-digit safety number of two identities (order independent).
#[must_use]
pub fn safety_number(a: &[u8], b: &[u8]) -> String {
    let (fa, fb) = (fingerprint(a), fingerprint(b));
    if fa <= fb {
        format!("{fa}{fb}")
    } else {
        format!("{fb}{fa}")
    }
}

/// The EFF large wordlist (Bonneau, 2016; CC BY 3.0 US), byte for byte as
/// published at https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt:
/// 7 776 lines of `<five dice digits>\t<word>`.
const EFF_LARGE_WORDLIST: &str = include_str!("data/eff_large_wordlist.txt");
pub const SAFETY_WORDLIST_LEN: u128 = 7_776;
/// Words per identity: 4 × log2(7 776) = 51.7 bits of its fingerprint.
pub const SAFETY_WORDS_PER_KEY: usize = 4;

/// Four words of one identity, read from the same digest as its
/// [`fingerprint`]: its first 128 bits as base-7 776 digits, lowest first.
/// 7 776^4 is below 2^52, so the bias of the 128-bit reduction is under
/// 2^-76.
fn key_words(ik_public: &[u8]) -> [&'static str; SAFETY_WORDS_PER_KEY] {
    digest_words(&kdf::sha256(&[b"qxp/safety-number/v1", ik_public]))
}

/// `N` words (at most 9: 7 776^9 < 2^128) read from the first 128 bits
/// of `digest` as base-7 776 digits, lowest first.
#[must_use]
pub fn digest_words<const N: usize>(digest: &[u8; 32]) -> [&'static str; N] {
    let mut head = [0u8; 16];
    head.copy_from_slice(&digest[..16]);
    let mut value = u128::from_be_bytes(head);
    core::array::from_fn(|_| {
        let index = usize::try_from(value % SAFETY_WORDLIST_LEN).unwrap_or(0);
        value /= SAFETY_WORDLIST_LEN;
        EFF_LARGE_WORDLIST.lines().nth(index).and_then(|l| l.split('\t').nth(1)).unwrap_or_default()
    })
}

/// The safety number as 8 words, 4 per identity, in the order of
/// [`safety_number`]: both devices show the same 8 words in the same
/// order, whatever their language.
#[must_use]
pub fn safety_words(a: &[u8], b: &[u8]) -> [&'static str; 2 * SAFETY_WORDS_PER_KEY] {
    let (first, second) = if fingerprint(a) <= fingerprint(b) { (a, b) } else { (b, a) };
    let (first, second) = (key_words(first), key_words(second));
    core::array::from_fn(|i| if i < SAFETY_WORDS_PER_KEY { first[i] } else { second[i - SAFETY_WORDS_PER_KEY] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::MlDsa44Key;

    #[test]
    fn certificate_binds_identity_and_device_key() {
        let ik = IdentityKey::generate().unwrap();
        let device = MlDsa44Key::generate().unwrap();
        let cert = DeviceCertificate::issue(&ik, [1; 16], &device.public(), ROLE_AUTHORITY, 20_000, 1).unwrap();
        let identity = credential_identity(&ik.public(), &cert);
        assert_eq!(identity.len(), CREDENTIAL_LEN);
        let verified = verify_credential(&identity, &device.public()).unwrap();
        assert_eq!(verified.ik_public, ik.public());

        // Another device key presented with the same certificate: refused.
        let other = MlDsa44Key::generate().unwrap();
        assert!(verify_credential(&identity, &other.public()).is_err());
        // Certificate signed by another identity: refused.
        let ik2 = IdentityKey::generate().unwrap();
        let mut forged = identity.clone();
        forged[..32].copy_from_slice(&ik2.public());
        assert!(verify_credential(&forged, &device.public()).is_err());
        // Tampered serial: refused.
        let mut tampered = identity.clone();
        tampered[32 + 89] ^= 1;
        assert!(verify_credential(&tampered, &device.public()).is_err());
        // Truncated: refused.
        assert!(verify_credential(&identity[..100], &device.public()).is_err());
    }

    #[test]
    fn safety_number_is_symmetric_and_60_digits() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let n = safety_number(&a, &b);
        assert_eq!(n.len(), 60);
        assert!(n.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(n, safety_number(&b, &a));
        assert_ne!(n, safety_number(&a, &[3u8; 32]));
    }

    #[test]
    fn wordlist_is_the_published_file() {
        assert_eq!(
            hex::encode(kdf::sha256(&[EFF_LARGE_WORDLIST.as_bytes()])),
            "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
        );
        let words: Vec<&str> = EFF_LARGE_WORDLIST.lines().filter_map(|l| l.split('\t').nth(1)).collect();
        assert_eq!(words.len() as u128, SAFETY_WORDLIST_LEN);
        let mut unique = words.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), words.len());
    }

    #[test]
    fn safety_words_known_answer() {
        // Computed from the published file by an independent script
        // (Python hashlib, the same digest and base-7 776 digits).
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let expected = ["handprint", "unsworn", "amnesty", "giver", "carpool", "irregular", "chuck", "handheld"];
        assert_eq!(safety_words(&a, &b), expected);
        assert_eq!(safety_words(&b, &a), expected);
        assert_ne!(safety_words(&a, &[3u8; 32]), expected);
        // Same order as the digits: the lower fingerprint comes first.
        assert!(safety_number(&a, &b).starts_with(&fingerprint(&a)));
    }
}

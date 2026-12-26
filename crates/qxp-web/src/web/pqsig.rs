//! Post-quantum release signatures (SLH-DSA for
//! releases).
//!
//! A web release carries two detached signatures over the same archive:
//! the minisign one (Ed25519, kept for existing tooling) and an
//! SLH-DSA-SHA2-128s one (FIPS 205, hash-based). Both must verify: the
//! release stays authentic if either scheme is broken.
//!
//! Signature file `<archive>.slhsig`, one line:
//! `qxp-slhdsa-sha2-128s:<base64 of the 7 856-byte signature>`, over
//! `"qxp/web-release/v1" ‖ SHA-256(archive)` with the FIPS 205 context
//! `"qxp.2 web release"`. Public key: base64 of its 32 bytes in
//! `[web].slhPublicKey`; its key id (logged with `qxp log-release`)
//! is the SHA-256 of those bytes.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sha2::{Digest, Sha256};
use slh_dsa::Sha2_128s;
use zeroize::Zeroizing;

/// Domain separation of the signed message.
pub const RELEASE_CONTEXT: &[u8] = b"qxp/web-release/v1";
/// FIPS 205 context string.
pub const RELEASE_SIG_CONTEXT: &[u8] = b"qxp.2 web release";
/// Prefix of a signature file line.
pub const SIGNATURE_PREFIX: &str = "qxp-slhdsa-sha2-128s:";
/// Prefix of a secret key file line.
pub const SECRET_PREFIX: &str = "qxp-slhdsa-sha2-128s-secret:";
pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 7856;
const SECRET_KEY_LEN: usize = 64;

/// Why a post-quantum signature or key was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSigError {
    MalformedKey,
    MalformedSignature,
    BadSignature,
    Random,
}

impl std::error::Error for PqSigError {}

impl std::fmt::Display for PqSigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MalformedKey => "malformed SLH-DSA key",
            Self::MalformedSignature => "malformed SLH-DSA signature",
            Self::BadSignature => "SLH-DSA signature rejected",
            Self::Random => "operating system random generator failed",
        })
    }
}

fn message(archive: &[u8]) -> Vec<u8> {
    let mut msg = RELEASE_CONTEXT.to_vec();
    msg.extend_from_slice(&Sha256::digest(archive));
    msg
}

/// Decodes `[web].slhPublicKey` (base64 of 32 bytes).
pub fn parse_public_key(text: &str) -> Result<[u8; PUBLIC_KEY_LEN], PqSigError> {
    let bytes = STANDARD.decode(text.trim()).map_err(|_| PqSigError::MalformedKey)?;
    let key: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| PqSigError::MalformedKey)?;
    slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&key[..]).map_err(|_| PqSigError::MalformedKey)?;
    Ok(key)
}

/// Key id: SHA-256 of the public key (the value logged in the
/// transparency log entry of the release).
#[must_use]
pub fn key_id(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

/// Verifies the content of a `.slhsig` file over an archive.
pub fn verify(archive: &[u8], signature_text: &str, public_key: &[u8; PUBLIC_KEY_LEN]) -> Result<(), PqSigError> {
    let encoded = signature_text
        .trim()
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or(PqSigError::MalformedSignature)?;
    let bytes = STANDARD.decode(encoded).map_err(|_| PqSigError::MalformedSignature)?;
    if bytes.len() != SIGNATURE_LEN {
        return Err(PqSigError::MalformedSignature);
    }
    let key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&public_key[..]).map_err(|_| PqSigError::MalformedKey)?;
    let sig = slh_dsa::Signature::<Sha2_128s>::try_from(&bytes[..]).map_err(|_| PqSigError::MalformedSignature)?;
    key.try_verify_with_context(&message(archive), RELEASE_SIG_CONTEXT, &sig)
        .map_err(|_| PqSigError::BadSignature)
}

/// A release signing key (operator machine only, never on the server).
pub struct ReleaseSigningKey {
    key: slh_dsa::SigningKey<Sha2_128s>,
}

impl ReleaseSigningKey {
    /// Fresh key: FIPS 205 `slh_keygen` with seeds from the OS generator.
    pub fn generate() -> Result<Self, PqSigError> {
        let mut seeds = Zeroizing::new([0u8; 48]);
        getrandom::getrandom(&mut seeds[..]).map_err(|_| PqSigError::Random)?;
        Ok(Self {
            key: slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&seeds[..16], &seeds[16..32], &seeds[32..]),
        })
    }

    /// Reads a secret key file line.
    pub fn from_text(text: &str) -> Result<Self, PqSigError> {
        let encoded = text.trim().strip_prefix(SECRET_PREFIX).ok_or(PqSigError::MalformedKey)?;
        let bytes = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| PqSigError::MalformedKey)?);
        if bytes.len() != SECRET_KEY_LEN {
            return Err(PqSigError::MalformedKey);
        }
        Ok(Self {
            key: slh_dsa::SigningKey::<Sha2_128s>::try_from(&bytes[..]).map_err(|_| PqSigError::MalformedKey)?,
        })
    }

    /// Secret key file line (write it with mode 0600).
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        let bytes = Zeroizing::new(self.key.to_vec());
        Zeroizing::new(format!("{SECRET_PREFIX}{}\n", STANDARD.encode(&bytes[..])))
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out.copy_from_slice(&self.key.as_ref().to_vec());
        out
    }

    /// `.slhsig` file content for an archive.
    pub fn sign(&self, archive: &[u8]) -> Result<String, PqSigError> {
        let sig = self
            .key
            .try_sign_with_context(&message(archive), RELEASE_SIG_CONTEXT, None)
            .map_err(|_| PqSigError::BadSignature)?;
        Ok(format!("{SIGNATURE_PREFIX}{}\n", STANDARD.encode(sig.to_vec())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject_tampering() {
        let key = ReleaseSigningKey::generate().unwrap();
        let public = key.public_key();
        let sig = key.sign(b"archive").unwrap();
        verify(b"archive", &sig, &public).unwrap();
        assert_eq!(verify(b"archivE", &sig, &public), Err(PqSigError::BadSignature));
        let other = ReleaseSigningKey::generate().unwrap();
        assert_eq!(verify(b"archive", &sig, &other.public_key()), Err(PqSigError::BadSignature));
        assert_eq!(verify(b"archive", "garbage", &public), Err(PqSigError::MalformedSignature));
        let truncated = &sig[..sig.len() - 10];
        assert_eq!(verify(b"archive", truncated, &public), Err(PqSigError::MalformedSignature));
        // Round trip of the key files.
        let restored = ReleaseSigningKey::from_text(&key.to_text()).unwrap();
        assert_eq!(restored.public_key(), public);
        verify(b"x", &restored.sign(b"x").unwrap(), &public).unwrap();
        assert_eq!(parse_public_key(&STANDARD.encode(public)).unwrap(), public);
        assert!(parse_public_key("AAAA").is_err());
        assert_eq!(key_id(&public), <[u8; 32]>::from(Sha256::digest(public)));
    }
}

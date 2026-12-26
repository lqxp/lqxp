//! Post-quantum signatures: ML-DSA-44 (device and session
//! keys), ML-DSA-65 (feed checkpoints), SLH-DSA-SHA2-128s (long-term
//! identity). Thin wrappers over RustCrypto `ml-dsa` (the
//! implementation OpenMLS already uses) and `slh-dsa`.
//!
//! ML-DSA signs in hedged mode (FIPS 204 `ML-DSA.Sign` with a fresh random
//! `rnd`), the mode the CFRG ML-DSA security considerations recommend over
//! the deterministic one (draft-connolly-cfrg-ml-dsa-security-considerations,
//! section 3.2.1): with a fixed `rnd` per message, a fault injected into a
//! second signature of that message can leak the key. The verification side
//! is the same in both modes, so this changes no format. SLH-DSA keeps its
//! deterministic variant (FIPS 205).

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, Signature, SigningKey, VerifyingKey};
use slh_dsa::Sha2_128s;
use zeroize::Zeroizing;

use crate::{kdf, CoreError, Result};

pub const MLDSA44_PK_LEN: usize = 1312;
pub const MLDSA44_SIG_LEN: usize = 2420;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const SLHDSA_PK_LEN: usize = 32;
pub const SLHDSA_SIG_LEN: usize = 7856;

macro_rules! ml_dsa_keys {
    ($name:ident, $vname:ident, $params:ty, $pk:expr, $sig:expr) => {
        /// ML-DSA signing key kept as its 32-byte seed (FIPS 204 KeyGen_internal).
        pub struct $name {
            seed: Zeroizing<[u8; 32]>,
            key: SigningKey<$params>,
        }

        impl $name {
            /// Fresh key from the OS CSPRNG.
            pub fn generate() -> Result<Self> {
                Ok(Self::from_seed(&kdf::random::<32>()?))
            }

            /// Deterministic key from a 32-byte seed.
            #[must_use]
            pub fn from_seed(seed: &[u8; 32]) -> Self {
                let key = SigningKey::<$params>::from_seed(&(*seed).into());
                Self {
                    seed: Zeroizing::new(*seed),
                    key,
                }
            }

            /// The seed, for encrypted persistence only.
            #[must_use]
            pub fn seed(&self) -> &[u8; 32] {
                &self.seed
            }

            /// Encoded verifying key.
            #[must_use]
            pub fn public(&self) -> [u8; $pk] {
                let encoded = self.key.expanded_key().verifying_key().encode();
                let mut out = [0u8; $pk];
                out.copy_from_slice(encoded.as_slice());
                out
            }

            /// SHA-256 of the encoded verifying key.
            #[must_use]
            pub fn key_id(&self) -> [u8; 32] {
                kdf::sha256(&[&self.public()])
            }

            /// Hedged FIPS 204 signature with a context string: the
            /// library's randomized signing draws a fresh secret `rnd` from
            /// the OS CSPRNG (`getrandom::SysRng`) for every signature. Two
            /// signatures of the same message differ and both verify;
            /// nothing in the protocol compares signature bytes. The
            /// library's error is opaque, so a CSPRNG failure is reported
            /// as `Invalid`, like a signing failure.
            pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<[u8; $sig]> {
                let signature = self
                    .key
                    .expanded_key()
                    .sign_randomized(message, context, &mut getrandom04::SysRng)
                    .map_err(|_| CoreError::Invalid)?;
                let encoded = signature.encode();
                let mut out = [0u8; $sig];
                out.copy_from_slice(encoded.as_slice());
                Ok(out)
            }
        }

        /// ML-DSA verifying key.
        #[derive(Clone)]
        pub struct $vname {
            key: VerifyingKey<$params>,
            encoded: [u8; $pk],
        }

        impl $vname {
            /// Parses an encoded verifying key.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                let encoded: [u8; $pk] = bytes.try_into().map_err(|_| CoreError::Invalid)?;
                let arr: &EncodedVerifyingKey<$params> =
                    (&encoded[..]).try_into().map_err(|_| CoreError::Invalid)?;
                Ok(Self {
                    key: VerifyingKey::<$params>::decode(arr),
                    encoded,
                })
            }

            #[must_use]
            pub fn bytes(&self) -> &[u8; $pk] {
                &self.encoded
            }

            /// SHA-256 of the encoded verifying key.
            #[must_use]
            pub fn key_id(&self) -> [u8; 32] {
                kdf::sha256(&[&self.encoded])
            }

            /// Verifies a signature with a context string.
            pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<()> {
                let arr: &EncodedSignature<$params> =
                    signature.try_into().map_err(|_| CoreError::BadSignature)?;
                let sig = Signature::<$params>::decode(arr).ok_or(CoreError::BadSignature)?;
                if self.key.verify_with_context(message, context, &sig) {
                    Ok(())
                } else {
                    Err(CoreError::BadSignature)
                }
            }
        }
    };
}

ml_dsa_keys!(MlDsa44Key, MlDsa44Public, MlDsa44, MLDSA44_PK_LEN, MLDSA44_SIG_LEN);
ml_dsa_keys!(MlDsa65Key, MlDsa65Public, MlDsa65, MLDSA65_PK_LEN, MLDSA65_SIG_LEN);

/// SLH-DSA-SHA2-128s identity key (rare signatures: device certificates).
pub struct IdentityKey {
    key: slh_dsa::SigningKey<Sha2_128s>,
}

impl IdentityKey {
    /// Fresh identity key, drawn on the first device (never
    /// derived from recovery words). FIPS 205 `slh_keygen` = random seeds
    /// from an approved generator fed to `slh_keygen_internal`; drawing the
    /// seeds ourselves keeps OS RNG failures as errors instead of panics.
    pub fn generate() -> Result<Self> {
        let sk_seed = Zeroizing::new(kdf::random::<16>()?);
        let sk_prf = Zeroizing::new(kdf::random::<16>()?);
        let pk_seed = kdf::random::<16>()?;
        Ok(Self {
            key: slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
                sk_seed.as_slice(),
                sk_prf.as_slice(),
                &pk_seed,
            ),
        })
    }

    /// A key derived from this one's secret: HKDF-SHA-256 under `domain`
    /// and `info` gives the three FIPS 205 seeds. Whoever holds the parent
    /// (restored from the 24 words) derives the same child again; the
    /// public keys of two children say nothing about each other.
    pub fn derive_child(&self, domain: &[u8], info: &[u8]) -> Result<Self> {
        let parent = self.to_bytes();
        let seeds = Zeroizing::new(kdf::hkdf::<48>(&parent, domain, info)?);
        Ok(Self {
            key: slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&seeds[..16], &seeds[16..32], &seeds[32..]),
        })
    }

    /// Restores from the encoded secret key (encrypted storage only).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            key: slh_dsa::SigningKey::<Sha2_128s>::try_from(bytes).map_err(|_| CoreError::Invalid)?,
        })
    }

    /// Encoded secret key, for encrypted persistence only.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.to_vec())
    }

    #[must_use]
    pub fn public(&self) -> [u8; SLHDSA_PK_LEN] {
        let bytes = self.key.as_ref().to_vec();
        let mut out = [0u8; SLHDSA_PK_LEN];
        out.copy_from_slice(&bytes);
        out
    }

    /// FIPS 205 signature (deterministic variant) with a context string.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .key
            .try_sign_with_context(message, context, None)
            .map_err(|_| CoreError::Invalid)?;
        Ok(slh_dsa::signature::SignatureEncoding::to_vec(&sig))
    }
}

/// Verifies an SLH-DSA-SHA2-128s signature.
pub fn verify_identity(public: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> Result<()> {
    let key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(public).map_err(|_| CoreError::Invalid)?;
    let sig = slh_dsa::Signature::<Sha2_128s>::try_from(signature).map_err(|_| CoreError::BadSignature)?;
    key.try_verify_with_context(message, context, &sig)
        .map_err(|_| CoreError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_sign_verify_and_reject_tampering() {
        let key = MlDsa65Key::generate().unwrap();
        let public = MlDsa65Public::from_bytes(&key.public()).unwrap();
        let sig = key.sign(b"checkpoint", b"ctx").unwrap();
        public.verify(b"checkpoint", b"ctx", &sig).unwrap();
        assert!(public.verify(b"checkpoinT", b"ctx", &sig).is_err());
        assert!(public.verify(b"checkpoint", b"other", &sig).is_err());
        let mut bad = sig;
        bad[100] ^= 0x01;
        assert!(public.verify(b"checkpoint", b"ctx", &bad).is_err());
        assert!(public.verify(b"checkpoint", b"ctx", &sig[..10]).is_err());
        // Same seed, same key.
        let again = MlDsa65Key::from_seed(key.seed());
        assert_eq!(again.public(), key.public());
        assert_eq!(public.key_id(), key.key_id());
    }

    #[test]
    fn ml_dsa_44_sizes() {
        let key = MlDsa44Key::generate().unwrap();
        let sig = key.sign(b"m", b"").unwrap();
        assert_eq!(sig.len(), MLDSA44_SIG_LEN);
        MlDsa44Public::from_bytes(&key.public())
            .unwrap()
            .verify(b"m", b"", &sig)
            .unwrap();
    }

    #[test]
    fn ml_dsa_signing_is_hedged() {
        // Hedged mode (FIPS 204 `ML-DSA.Sign`, CFRG ML-DSA security
        // considerations §3.2.1): the same message signed twice by the same
        // key gives two different signatures, and both verify. Deterministic
        // signing would give the same bytes twice.
        let key = MlDsa44Key::generate().unwrap();
        let public = MlDsa44Public::from_bytes(&key.public()).unwrap();
        let (first, second) = (key.sign(b"same message", b"ctx").unwrap(), key.sign(b"same message", b"ctx").unwrap());
        assert_ne!(first, second, "ML-DSA-44 signs the same bytes twice");
        public.verify(b"same message", b"ctx", &first).unwrap();
        public.verify(b"same message", b"ctx", &second).unwrap();

        let key = MlDsa65Key::generate().unwrap();
        let public = MlDsa65Public::from_bytes(&key.public()).unwrap();
        let (first, second) = (key.sign(b"same message", b"ctx").unwrap(), key.sign(b"same message", b"ctx").unwrap());
        assert_ne!(first, second, "ML-DSA-65 signs the same bytes twice");
        public.verify(b"same message", b"ctx", &first).unwrap();
        public.verify(b"same message", b"ctx", &second).unwrap();
    }

    #[test]
    fn slh_dsa_identity_round_trip() {
        let ik = IdentityKey::generate().unwrap();
        let sig = ik.sign(b"device certificate", b"qxp").unwrap();
        assert_eq!(sig.len(), SLHDSA_SIG_LEN);
        verify_identity(&ik.public(), b"device certificate", b"qxp", &sig).unwrap();
        assert!(verify_identity(&ik.public(), b"device certificatE", b"qxp", &sig).is_err());
        let restored = IdentityKey::from_bytes(&ik.to_bytes()).unwrap();
        assert_eq!(restored.public(), ik.public());
    }
}

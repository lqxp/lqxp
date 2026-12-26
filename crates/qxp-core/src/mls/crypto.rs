//! OpenMLS crypto provider for the one suite in use, [`SUITE`]: HKDF/HMAC
//! SHA-384, ChaCha20-Poly1305, ML-DSA-44, and HPKE (hpke-rs) with X-Wing,
//! HKDF-SHA384 and ChaCha20-Poly1305.
//!
//! Only glue: every primitive comes from the crate and call that
//! `openmls_rust_crypto` 0.6.0 and `hpke-rs-rust-crypto` 0.7.0 use for the
//! same suite, so outputs are byte for byte those of the generic provider,
//! except ML-DSA signatures: they are hedged, for the reason in `crate::sig`,
//! and any FIPS 204 verifier accepts them.
//! The generic provider dispatches on algorithm ids at run time and so links
//! every curve it knows (P-256, P-384, secp256k1, Ed25519); here any other
//! algorithm is refused, so no classical-only signature or KEM is reachable.

use std::convert::Infallible;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use hpke_rs::{Hpke, HpkeError};
use hpke_rs_crypto::error::Error as HpkeCryptoError;
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_crypto::{HpkeCrypto, HpkeTestRng};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, SigningKey, VerifyingKey};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::storage::{self, StorageProvider, CURRENT_VERSION};
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeAeadType, HpkeCiphertext, HpkeConfig,
    HpkeKdfType, HpkeKemType, HpkeKeyPair, SignatureScheme,
};
use rand_core_010::{TryCryptoRng, TryRng, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use openmls::prelude::tls_codec::SecretVLBytes;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::SUITE;

/// The crypto and randomness of [`super::Provider`].
#[derive(Debug, Default)]
pub struct SuiteCrypto;

fn sha384(hash: HashType) -> Result<(), CryptoError> {
    match hash {
        HashType::Sha2_384 => Ok(()),
        _ => Err(CryptoError::UnsupportedHashAlgorithm),
    }
}

fn mldsa44(alg: SignatureScheme) -> Result<(), CryptoError> {
    match alg {
        SignatureScheme::MLDSA44 => Ok(()),
        _ => Err(CryptoError::UnsupportedSignatureScheme),
    }
}

fn chacha(key: &[u8], alg: AeadType) -> Result<ChaCha20Poly1305, CryptoError> {
    match alg {
        AeadType::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::CryptoLibraryError),
        _ => Err(CryptoError::UnsupportedAeadAlgorithm),
    }
}

fn hpke(config: &HpkeConfig) -> Result<Hpke<SuiteHpke>, CryptoError> {
    match config {
        HpkeConfig(HpkeKemType::XWingKemDraft6, HpkeKdfType::HkdfSha384, HpkeAeadType::ChaCha20Poly1305) => Ok(
            Hpke::new(hpke_rs::Mode::Base, KemAlgorithm::XWingDraft06, KdfAlgorithm::HkdfSha384, AeadAlgorithm::ChaCha20Poly1305),
        ),
        _ => Err(CryptoError::UnsupportedCiphersuite),
    }
}

fn mldsa44_key(seed: &[u8]) -> Option<SigningKey<MlDsa44>> {
    let seed: &ml_dsa::Seed = seed.try_into().ok()?;
    Some(SigningKey::<MlDsa44>::from_seed(seed))
}

/// Fresh ML-DSA-44 key from the OS CSPRNG: (seed, encoded verifying key).
fn mldsa44_generate() -> Result<(SecretVLBytes, Vec<u8>), CryptoError> {
    let mut seed = crate::kdf::random::<32>().map_err(|_| CryptoError::InsufficientRandomness)?;
    let key = SigningKey::<MlDsa44>::from_seed(&seed.into());
    let public = key.expanded_key().verifying_key().encode().to_vec();
    let private = SecretVLBytes::from(seed.as_slice());
    seed.zeroize();
    Ok((private, public))
}

fn mldsa44_sign(seed: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let signature = mldsa44_key(seed)
        .ok_or(CryptoError::InvalidLength)?
        .expanded_key()
        .sign_randomized(data, b"", &mut getrandom04::SysRng)
        .map_err(|_| CryptoError::InsufficientRandomness)?;
    Ok(signature.encode().to_vec())
}

impl OpenMlsCrypto for SuiteCrypto {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        if ciphersuite == SUITE {
            Ok(())
        } else {
            Err(CryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        vec![SUITE]
    }

    fn hkdf_extract(&self, hash_type: HashType, salt: &[u8], ikm: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        sha384(hash_type)?;
        Ok(Hkdf::<Sha384>::extract(Some(salt), ikm).0.as_slice().into())
    }

    fn hmac(&self, hash_type: HashType, key: &[u8], message: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        sha384(hash_type)?;
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
        mac.update(message);
        Ok(mac.finalize().into_bytes().as_slice().into())
    }

    fn hkdf_expand(&self, hash_type: HashType, prk: &[u8], info: &[u8], okm_len: usize) -> Result<SecretVLBytes, CryptoError> {
        sha384(hash_type)?;
        let hkdf = Hkdf::<Sha384>::from_prk(prk).map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
        let mut okm = vec![0u8; okm_len];
        hkdf.expand(info, &mut okm).map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
        Ok(okm.into())
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        sha384(hash_type)?;
        Ok(Sha384::digest(data).to_vec())
    }

    fn aead_encrypt(&self, alg: AeadType, key: &[u8], data: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != 12 {
            return Err(CryptoError::InvalidLength);
        }
        chacha(key, alg)?
            .encrypt(nonce.into(), Payload { msg: data, aad })
            .map_err(|_| CryptoError::CryptoLibraryError)
    }

    fn aead_decrypt(&self, alg: AeadType, key: &[u8], ct_tag: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != 12 {
            return Err(CryptoError::InvalidLength);
        }
        chacha(key, alg)?
            .decrypt(nonce.into(), Payload { msg: ct_tag, aad })
            .map_err(|_| CryptoError::AeadDecryptionError)
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        mldsa44(alg)?;
        let (private, public) = mldsa44_generate()?;
        Ok((private.as_slice().to_vec(), public))
    }

    fn verify_signature(&self, alg: SignatureScheme, data: &[u8], pk: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        use ml_dsa::Verifier as _;
        mldsa44(alg)?;
        let key: &EncodedVerifyingKey<MlDsa44> = pk.try_into().map_err(|_| CryptoError::InvalidLength)?;
        let signature: &EncodedSignature<MlDsa44> = signature.try_into().map_err(|_| CryptoError::InvalidLength)?;
        let signature = ml_dsa::Signature::<MlDsa44>::decode(signature).ok_or(CryptoError::InvalidSignature)?;
        VerifyingKey::<MlDsa44>::decode(key)
            .verify(data, &signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        mldsa44(alg)?;
        mldsa44_sign(key, data)
    }

    fn hpke_seal(&self, config: HpkeConfig, pk_r: &[u8], info: &[u8], aad: &[u8], ptxt: &[u8]) -> Result<HpkeCiphertext, CryptoError> {
        let (kem_output, ciphertext) = hpke(&config)?
            .seal(&pk_r.into(), info, aad, ptxt, None, None, None)
            .map_err(|e| match e {
                HpkeError::InvalidInput => CryptoError::InvalidLength,
                _ => CryptoError::CryptoLibraryError,
            })?;
        Ok(HpkeCiphertext {
            kem_output: kem_output.into(),
            ciphertext: ciphertext.into(),
        })
    }

    fn hpke_open(&self, config: HpkeConfig, input: &HpkeCiphertext, sk_r: &[u8], info: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        hpke(&config)?
            .open(input.kem_output.as_slice(), &sk_r.into(), info, aad, input.ciphertext.as_slice(), None, None, None)
            .map_err(|_| CryptoError::HpkeDecryptionError)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(Vec<u8>, ExporterSecret), CryptoError> {
        let (kem_output, context) = hpke(&config)?
            .setup_sender(&pk_r.into(), info, None, None, None)
            .map_err(|_| CryptoError::SenderSetupError)?;
        let exported = context
            .export(exporter_context, exporter_length)
            .map_err(|_| CryptoError::ExporterError)?;
        Ok((kem_output, exported.into()))
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        let context = hpke(&config)?
            .setup_receiver(enc, &sk_r.into(), info, None, None, None)
            .map_err(|_| CryptoError::ReceiverSetupError)?;
        let exported = context
            .export(exporter_context, exporter_length)
            .map_err(|_| CryptoError::ExporterError)?;
        Ok(exported.into())
    }

    fn derive_hpke_keypair(&self, config: HpkeConfig, ikm: &[u8]) -> Result<HpkeKeyPair, CryptoError> {
        let (private, public) = hpke(&config)?
            .derive_key_pair(ikm)
            .map_err(|e| match e {
                HpkeError::InvalidInput => CryptoError::InvalidLength,
                _ => CryptoError::CryptoLibraryError,
            })?
            .into_keys();
        Ok(HpkeKeyPair {
            private: private.as_slice().into(),
            public: public.as_slice().into(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the OS random generator failed")]
pub struct RandError;

impl OpenMlsRand for SuiteCrypto {
    type Error = RandError;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        crate::kdf::random::<N>().map_err(|_| RandError)
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        use rand_core::RngCore as _;
        let mut out = vec![0u8; len];
        rand_core::OsRng.try_fill_bytes(&mut out).map_err(|_| RandError)?;
        Ok(out)
    }
}

/// The HPKE backend of [`SuiteCrypto`]: X-Wing, HKDF-SHA384 and
/// ChaCha20-Poly1305 only.
#[derive(Debug)]
pub struct SuiteHpke;

/// The OS CSPRNG (a failure aborts, as in `hpke-rs-rust-crypto`).
pub struct HpkeRng(UnwrapErr<getrandom04::SysRng>);

impl TryRng for HpkeRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.0.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.try_fill_bytes(dst)
    }
}

impl TryCryptoRng for HpkeRng {}

/// Holds no state.
impl Zeroize for HpkeRng {
    fn zeroize(&mut self) {}
}

/// hpke-rs only calls this with its `hpke-test-prng` feature, which stays off.
impl HpkeTestRng for HpkeRng {
    type Error = Infallible;

    fn try_fill_test_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        self.0.try_fill_bytes(dest)
    }

    fn seed(&mut self, _: &[u8]) {}
}

fn x_wing(alg: KemAlgorithm) -> Result<(), HpkeCryptoError> {
    match alg {
        KemAlgorithm::XWingDraft06 => Ok(()),
        _ => Err(HpkeCryptoError::UnsupportedKemOperation),
    }
}

fn hkdf_sha384(alg: KdfAlgorithm) -> Result<(), HpkeCryptoError> {
    match alg {
        KdfAlgorithm::HkdfSha384 => Ok(()),
        _ => Err(HpkeCryptoError::UnknownKdfAlgorithm),
    }
}

fn hpke_chacha(alg: AeadAlgorithm, key: &[u8], nonce: &[u8]) -> Result<ChaCha20Poly1305, HpkeCryptoError> {
    if alg != AeadAlgorithm::ChaCha20Poly1305 {
        return Err(HpkeCryptoError::UnknownAeadAlgorithm);
    }
    if nonce.len() != 12 {
        return Err(HpkeCryptoError::AeadInvalidNonce);
    }
    ChaCha20Poly1305::new_from_slice(key).map_err(|_| HpkeCryptoError::CryptoLibraryError("AEAD key".into()))
}

fn x_wing_key(sk: &[u8]) -> Result<x_wing::DecapsulationKey, HpkeCryptoError> {
    let seed: [u8; 32] = sk.try_into().map_err(|_| HpkeCryptoError::KemInvalidSecretKey)?;
    Ok(x_wing::DecapsulationKey::from(seed))
}

impl HpkeCrypto for SuiteHpke {
    type HpkePrng = HpkeRng;

    fn name() -> String {
        "qxp suite".into()
    }

    fn supports_kdf(alg: KdfAlgorithm) -> Result<(), HpkeCryptoError> {
        hkdf_sha384(alg)
    }

    fn supports_kem(alg: KemAlgorithm) -> Result<(), HpkeCryptoError> {
        x_wing(alg)
    }

    fn supports_aead(alg: AeadAlgorithm) -> Result<(), HpkeCryptoError> {
        match alg {
            AeadAlgorithm::ChaCha20Poly1305 | AeadAlgorithm::HpkeExport => Ok(()),
            _ => Err(HpkeCryptoError::UnknownAeadAlgorithm),
        }
    }

    fn prng() -> HpkeRng {
        HpkeRng(UnwrapErr(getrandom04::SysRng))
    }

    fn kdf_extract(alg: KdfAlgorithm, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, HpkeCryptoError> {
        hkdf_sha384(alg)?;
        Ok(Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec())
    }

    fn kdf_expand(alg: KdfAlgorithm, prk: &[u8], info: &[u8], output_size: usize) -> Result<Vec<u8>, HpkeCryptoError> {
        hkdf_sha384(alg)?;
        let hkdf = Hkdf::<Sha384>::from_prk(prk).map_err(|_| HpkeCryptoError::HpkeInvalidOutputLength)?;
        let mut okm = vec![0u8; output_size];
        hkdf.expand(info, &mut okm).map_err(|_| HpkeCryptoError::HpkeInvalidOutputLength)?;
        Ok(okm)
    }

    fn dh(_: KemAlgorithm, _: &[u8], _: &[u8]) -> Result<Vec<u8>, HpkeCryptoError> {
        Err(HpkeCryptoError::UnsupportedKemOperation)
    }

    fn secret_to_public(_: KemAlgorithm, _: &[u8]) -> Result<Vec<u8>, HpkeCryptoError> {
        Err(HpkeCryptoError::UnsupportedKemOperation)
    }

    fn dh_validate_sk(_: KemAlgorithm, _: &[u8]) -> Result<Vec<u8>, HpkeCryptoError> {
        Err(HpkeCryptoError::UnsupportedKemOperation)
    }

    fn kem_key_gen(alg: KemAlgorithm, prng: &mut HpkeRng) -> Result<(Vec<u8>, Vec<u8>), HpkeCryptoError> {
        use x_wing::{Decapsulator as _, Generate as _, KeyExport as _};
        x_wing(alg)?;
        let dk = x_wing::DecapsulationKey::generate_from_rng(prng);
        Ok((dk.encapsulation_key().to_bytes().to_vec(), dk.as_bytes().to_vec()))
    }

    fn kem_key_gen_derand(alg: KemAlgorithm, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), HpkeCryptoError> {
        use x_wing::{Decapsulator as _, KeyExport as _};
        x_wing(alg)?;
        let dk = x_wing_key(seed)?;
        Ok((dk.encapsulation_key().to_bytes().to_vec(), dk.as_bytes().to_vec()))
    }

    fn kem_encaps(alg: KemAlgorithm, pk_r: &[u8], prng: &mut HpkeRng) -> Result<(Vec<u8>, Vec<u8>), HpkeCryptoError> {
        use x_wing::{Encapsulate as _, TryKeyInit as _};
        x_wing(alg)?;
        let ek = x_wing::EncapsulationKey::new_from_slice(pk_r).map_err(|_| HpkeCryptoError::KemInvalidPublicKey)?;
        let (ct, ss) = ek.encapsulate_with_rng(prng);
        Ok((ss.to_vec(), ct.to_vec()))
    }

    fn kem_decaps(alg: KemAlgorithm, ct: &[u8], sk_r: &[u8]) -> Result<Vec<u8>, HpkeCryptoError> {
        use x_wing::Decapsulate as _;
        x_wing(alg)?;
        let ct = x_wing::Ciphertext::try_from(ct).map_err(|_| HpkeCryptoError::KemInvalidCiphertext)?;
        Ok(x_wing_key(sk_r)?.decapsulate(&ct).to_vec())
    }

    fn aead_seal(alg: AeadAlgorithm, key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, HpkeCryptoError> {
        hpke_chacha(alg, key, nonce)?
            .encrypt(nonce.into(), Payload { msg, aad })
            .map_err(|_| HpkeCryptoError::CryptoLibraryError("AEAD seal".into()))
    }

    fn aead_open(alg: AeadAlgorithm, key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, HpkeCryptoError> {
        let cipher = hpke_chacha(alg, key, nonce)?;
        if msg.len() < 16 {
            return Err(HpkeCryptoError::AeadInvalidCiphertext);
        }
        cipher
            .decrypt(nonce.into(), Payload { msg, aad })
            .map_err(|_| HpkeCryptoError::AeadOpenError)
    }
}

/// An ML-DSA-44 MLS signature key. Its JSON form and storage id are those
/// of `openmls_basic_credential::SignatureKeyPair` 0.6.0, so keys stored
/// before this type existed are read back unchanged.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SignatureKeyPair {
    private: Vec<u8>,
    #[zeroize(skip)]
    public: Vec<u8>,
    #[zeroize(skip)]
    signature_scheme: SignatureScheme,
}

#[derive(Serialize, Deserialize)]
struct StorageId {
    value: Vec<u8>,
}

impl storage::Key<CURRENT_VERSION> for StorageId {}
impl storage::traits::SignaturePublicKey<CURRENT_VERSION> for StorageId {}
impl storage::Entity<CURRENT_VERSION> for SignatureKeyPair {}
impl storage::traits::SignatureKeyPair<CURRENT_VERSION> for SignatureKeyPair {}

fn storage_id(public: &[u8], scheme: SignatureScheme) -> StorageId {
    let mut value = public.to_vec();
    value.extend_from_slice(b"RustCryptoSignatureKey");
    value.extend_from_slice(&(scheme as u16).to_be_bytes());
    StorageId { value }
}

impl SignatureKeyPair {
    /// A fresh key; any scheme but ML-DSA-44 is refused.
    pub fn new(signature_scheme: SignatureScheme) -> Result<Self, CryptoError> {
        mldsa44(signature_scheme)?;
        let (private, public) = mldsa44_generate()?;
        Ok(Self {
            private: private.as_slice().to_vec(),
            public,
            signature_scheme,
        })
    }

    pub fn store<T: StorageProvider<CURRENT_VERSION>>(&self, store: &T) -> Result<(), T::Error> {
        store.write_signature_key_pair(&storage_id(&self.public, self.signature_scheme), self)
    }

    pub fn read(store: &impl StorageProvider<CURRENT_VERSION>, public: &[u8], signature_scheme: SignatureScheme) -> Option<Self> {
        store
            .signature_key_pair(&storage_id(public, signature_scheme))
            .ok()
            .flatten()
    }

    pub fn delete<T: StorageProvider<CURRENT_VERSION>>(store: &T, public: &[u8], signature_scheme: SignatureScheme) -> Result<(), T::Error> {
        store.delete_signature_key_pair(&storage_id(public, signature_scheme))
    }

    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }
}

impl Signer for SignatureKeyPair {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        mldsa44(self.signature_scheme).map_err(SignerError::CryptoError)?;
        mldsa44_sign(&self.private, payload).map_err(SignerError::CryptoError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        self.signature_scheme
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn other_suites_and_algorithms_are_refused() {
        let c = SuiteCrypto;
        assert_eq!(c.supported_ciphersuites(), [SUITE]);
        assert!(c.supports(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519).is_err());
        assert!(c.hash(HashType::Sha2_256, b"x").is_err());
        assert!(c.aead_encrypt(AeadType::Aes128Gcm, &[0; 16], b"x", &[0; 12], b"").is_err());
        for scheme in [SignatureScheme::ED25519, SignatureScheme::ECDSA_SECP256R1_SHA256, SignatureScheme::MLDSA65] {
            assert!(c.signature_key_gen(scheme).is_err());
            assert!(SignatureKeyPair::new(scheme).is_err());
        }
        let classical = HpkeConfig(HpkeKemType::DhKem25519, HpkeKdfType::HkdfSha256, HpkeAeadType::ChaCha20Poly1305);
        assert!(c.derive_hpke_keypair(classical, &[0; 32]).is_err());
    }

    #[test]
    fn hpke_and_signatures_round_trip() {
        let c = SuiteCrypto;
        let kp = c.derive_hpke_keypair(SUITE.hpke_config(), &[9; 32]).unwrap();
        let ct = c.hpke_seal(SUITE.hpke_config(), &kp.public, b"info", b"aad", b"secret").unwrap();
        assert_eq!(c.hpke_open(SUITE.hpke_config(), &ct, &kp.private, b"info", b"aad").unwrap(), b"secret");
        assert!(c.hpke_open(SUITE.hpke_config(), &ct, &kp.private, b"info", b"other").is_err());
        let signer = SignatureKeyPair::new(SignatureScheme::MLDSA44).unwrap();
        let sig = signer.sign(b"payload").unwrap();
        c.verify_signature(SignatureScheme::MLDSA44, b"payload", signer.public(), &sig).unwrap();
        assert!(c.verify_signature(SignatureScheme::MLDSA44, b"payloaD", signer.public(), &sig).is_err());
    }

    /// Hedged like `crate::sig`: both signing paths give a new signature
    /// each time, and every one verifies.
    #[test]
    fn group_signatures_are_hedged() {
        let c = SuiteCrypto;
        let signer = SignatureKeyPair::new(SignatureScheme::MLDSA44).unwrap();
        let sigs = [
            signer.sign(b"payload").unwrap(),
            signer.sign(b"payload").unwrap(),
            c.sign(SignatureScheme::MLDSA44, b"payload", &signer.private).unwrap(),
            c.sign(SignatureScheme::MLDSA44, b"payload", &signer.private).unwrap(),
        ];
        for (i, sig) in sigs.iter().enumerate() {
            c.verify_signature(SignatureScheme::MLDSA44, b"payload", signer.public(), sig).unwrap();
            assert!(!sigs[..i].contains(sig), "ML-DSA-44 signs the same bytes twice");
        }
    }

    /// hpke-rs draws the ephemeral X-Wing secret through
    /// `HpkeCrypto::prng`, the OS CSPRNG here: the same seal twice gives
    /// two ciphertexts, and fresh keys differ. `HpkeTestRng` is only a
    /// trait hpke-rs requires of that generator (its `hpke-test-prng`
    /// feature is off); its fill is the OS generator too, and a seed
    /// changes nothing.
    #[test]
    fn seals_and_keys_draw_from_the_os_generator() {
        let c = SuiteCrypto;
        let kp = c.derive_hpke_keypair(SUITE.hpke_config(), &[9; 32]).unwrap();
        let seal = || c.hpke_seal(SUITE.hpke_config(), &kp.public, b"info", b"aad", b"same plaintext").unwrap();
        let (a, b) = (seal(), seal());
        assert_ne!(a.kem_output, b.kem_output);
        assert_ne!(a.ciphertext, b.ciphertext);
        for ct in [&a, &b] {
            assert_eq!(c.hpke_open(SUITE.hpke_config(), ct, &kp.private, b"info", b"aad").unwrap(), b"same plaintext");
        }

        let (mut x, mut y) = (SuiteHpke::prng(), SuiteHpke::prng());
        x.seed(&[0; 32]);
        y.seed(&[0; 32]);
        let (mut p, mut q) = ([0u8; 32], [0u8; 32]);
        x.try_fill_test_bytes(&mut p).unwrap();
        y.try_fill_test_bytes(&mut q).unwrap();
        assert_ne!(p, q);

        let kem_key = || SuiteHpke::kem_key_gen(KemAlgorithm::XWingDraft06, &mut SuiteHpke::prng()).unwrap();
        assert_ne!(kem_key().1, kem_key().1);
        let sig_key = || c.signature_key_gen(SignatureScheme::MLDSA44).unwrap();
        assert_ne!(sig_key().0, sig_key().0);
    }

    /// Published known answers for the primitives the provider wires:
    /// Wycheproof (HMAC-SHA384, HKDF-SHA384, ChaCha20-Poly1305 with the
    /// RFC 7539 case, ML-DSA-44 verification) and the X-Wing case of
    /// draft-ietf-hpke-pq; sources and commits in the file's `source`
    /// field. No published vector covers HPKE with X-Wing, HKDF-SHA384 and
    /// ChaCha20-Poly1305 together; the open of a ciphertext sealed by the
    /// generic provider is in qxp-vectors (`hpke.open` of fixture.json).
    const KAT: &str = include_str!("../../tests/data/mls-suite-kat.json");

    fn kat(name: &str) -> Vec<serde_json::Value> {
        let all: serde_json::Value = serde_json::from_str(KAT).unwrap();
        all[name].as_array().unwrap().clone()
    }

    fn hx(t: &serde_json::Value, key: &str) -> Vec<u8> {
        hex::decode(t[key].as_str().unwrap()).unwrap()
    }

    /// FIPS 180-2 appendix D.1.
    #[test]
    fn sha384_of_abc_is_the_published_digest() {
        let digest = SuiteCrypto.hash(HashType::Sha2_384, b"abc").unwrap();
        assert_eq!(hex::encode(digest), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    }

    /// HKDF-Extract(salt, IKM) is HMAC(salt, IKM) (RFC 5869 section 2.2),
    /// so the HMAC answers check the extract step as well.
    #[test]
    fn hmac_and_hkdf_extract_match_wycheproof() {
        let cases = kat("hmac_sha384");
        assert_eq!(cases.len(), 40);
        for t in cases {
            let (key, msg, tag) = (hx(&t, "key"), hx(&t, "msg"), hx(&t, "tag"));
            let valid = t["result"] == "valid";
            let mac = SuiteCrypto.hmac(HashType::Sha2_384, &key, &msg).unwrap();
            assert_eq!(mac.as_slice() == tag.as_slice(), valid, "hmac case {}", t["tcId"]);
            let prk = SuiteCrypto.hkdf_extract(HashType::Sha2_384, &key, &msg).unwrap();
            assert_eq!(prk.as_slice(), mac.as_slice(), "extract case {}", t["tcId"]);
        }
    }

    #[test]
    fn hkdf_matches_wycheproof() {
        let cases = kat("hkdf_sha384");
        assert_eq!(cases.len(), 40);
        for t in cases {
            let size = usize::try_from(t["size"].as_u64().unwrap()).unwrap();
            let prk = SuiteCrypto.hkdf_extract(HashType::Sha2_384, &hx(&t, "salt"), &hx(&t, "ikm")).unwrap();
            let okm = SuiteCrypto.hkdf_expand(HashType::Sha2_384, prk.as_slice(), &hx(&t, "info"), size);
            if t["result"] == "valid" {
                assert_eq!(okm.unwrap().as_slice(), hx(&t, "okm").as_slice(), "case {}", t["tcId"]);
            } else {
                assert!(okm.is_err(), "case {}", t["tcId"]);
            }
        }
    }

    /// The key schedule helpers of RFC 9420 section 5 over this
    /// provider's KDF and hash, against the MLS interop vectors of
    /// suite 7, the only published suite on HKDF-SHA384 and SHA-384. No
    /// vector covers our suite as a whole.
    #[test]
    fn mls_key_schedule_helpers_match_the_rfc_9420_vectors() {
        fn vl(b: &[u8]) -> Vec<u8> {
            let n = u16::try_from(b.len()).unwrap();
            let mut out = if n < 64 { vec![n as u8] } else { (0x4000 | n).to_be_bytes().to_vec() };
            out.extend_from_slice(b);
            out
        }
        fn expand_with_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
            let info = [&u16::try_from(len).unwrap().to_be_bytes()[..], &vl(format!("MLS 1.0 {label}").as_bytes()), &vl(context)].concat();
            SuiteCrypto.hkdf_expand(HashType::Sha2_384, secret, &info, len).unwrap().as_slice().to_vec()
        }
        let all: serde_json::Value = serde_json::from_str(KAT).unwrap();
        let v = &all["rfc9420_suite7"];
        let len = |t: &serde_json::Value| usize::try_from(t["length"].as_u64().unwrap()).unwrap();
        let label = |t: &serde_json::Value| t["label"].as_str().unwrap().to_owned();

        let t = &v["expand_with_label"];
        assert_eq!(expand_with_label(&hx(t, "secret"), &label(t), &hx(t, "context"), len(t)), hx(t, "out"));
        let t = &v["derive_secret"];
        assert_eq!(expand_with_label(&hx(t, "secret"), &label(t), &[], 48), hx(t, "out"));
        let t = &v["derive_tree_secret"];
        let generation = u32::try_from(t["generation"].as_u64().unwrap()).unwrap();
        assert_eq!(expand_with_label(&hx(t, "secret"), &label(t), &generation.to_be_bytes(), len(t)), hx(t, "out"));
        let t = &v["ref_hash"];
        let input = [vl(label(t).as_bytes()), vl(&hx(t, "value"))].concat();
        assert_eq!(SuiteCrypto.hash(HashType::Sha2_384, &input).unwrap(), hx(t, "out"));
    }

    #[test]
    fn chacha20_poly1305_matches_wycheproof() {
        let cases = kat("chacha20_poly1305");
        assert_eq!(cases.len(), 45);
        for t in cases {
            let (key, iv, aad, msg) = (hx(&t, "key"), hx(&t, "iv"), hx(&t, "aad"), hx(&t, "msg"));
            let sealed = [hx(&t, "ct"), hx(&t, "tag")].concat();
            let opened = SuiteCrypto.aead_decrypt(AeadType::ChaCha20Poly1305, &key, &sealed, &iv, &aad);
            if t["result"] == "valid" {
                assert_eq!(opened.unwrap(), msg, "case {}", t["tcId"]);
                let ours = SuiteCrypto.aead_encrypt(AeadType::ChaCha20Poly1305, &key, &msg, &iv, &aad).unwrap();
                assert_eq!(ours, sealed, "case {}", t["tcId"]);
            } else {
                assert!(opened.is_err(), "case {}", t["tcId"]);
            }
        }
    }

    /// Wycheproof ML-DSA-44 cases without a context (OpenMLS signs with
    /// the empty one): the valid ones verify, every malformed signature or
    /// key is refused.
    #[test]
    fn mldsa44_verification_matches_wycheproof() {
        let mut checked = 0;
        for g in kat("mldsa44_verify") {
            let pk = hx(&g, "publicKey");
            for t in g["tests"].as_array().unwrap() {
                let verified = SuiteCrypto.verify_signature(SignatureScheme::MLDSA44, &hx(t, "msg"), &pk, &hx(t, "sig")).is_ok();
                assert_eq!(verified, t["result"] == "valid", "case {}", t["tcId"]);
                checked += 1;
            }
        }
        assert_eq!(checked, 18);
    }

    /// The X-Wing case of draft-ietf-hpke-pq (KEM 0x647a; its KDF and AEAD
    /// differ from the suite's, the KEM steps do not depend on them). Key
    /// derivation from `ikmR` goes through the suite's KDF, so it is not
    /// covered here: qxp-vectors checks it (`hpke.derive_public`) against
    /// the generic provider's output.
    #[test]
    fn x_wing_matches_the_hpke_pq_vector() {
        let all: serde_json::Value = serde_json::from_str(KAT).unwrap();
        let t = &all["xwing_hpke_pq"];
        assert_eq!(t["kem_id"], 0x647a);
        let (pk, sk) = SuiteHpke::kem_key_gen_derand(KemAlgorithm::XWingDraft06, &hx(t, "skRm")).unwrap();
        assert_eq!(pk, hx(t, "pkRm"));
        assert_eq!(sk, hx(t, "skRm"));
        let ss = SuiteHpke::kem_decaps(KemAlgorithm::XWingDraft06, &hx(t, "enc"), &hx(t, "skRm")).unwrap();
        assert_eq!(ss, hx(t, "shared_secret"));
    }

    /// The JSON written by `openmls_basic_credential` 0.6.0 reads back.
    #[test]
    fn stored_key_pairs_keep_their_format() {
        let signer = SignatureKeyPair::new(SignatureScheme::MLDSA44).unwrap();
        let json = serde_json::to_string(&signer).unwrap();
        let prefix = format!("{{\"private\":[{}],\"public\":[", signer.private.iter().map(u8::to_string).collect::<Vec<_>>().join(","));
        assert!(json.starts_with(&prefix), "{json}");
        assert!(json.ends_with("],\"signature_scheme\":\"MLDSA44\"}"), "{json}");
        let back: SignatureKeyPair = serde_json::from_str(&json).unwrap();
        assert_eq!(back.public(), signer.public());
        let id = serde_json::to_string(&storage_id(signer.public(), SignatureScheme::MLDSA44)).unwrap();
        assert!(id.starts_with("{\"value\":["));
        let mut value = signer.public().to_vec();
        value.extend_from_slice(b"RustCryptoSignatureKey\x09\x04");
        assert_eq!(storage_id(signer.public(), SignatureScheme::MLDSA44).value, value);
    }
}

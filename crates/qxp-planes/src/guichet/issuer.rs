//! Private operation of the Privacy Pass issuer (RFC 9474 §4.3 `BlindSign`,
//! RFC 9578 type `0x0002`), with OpenSSL.
//!
//! Why not the `rsa` crate under `blind-rsa-signatures`: its private-key
//! operation is not constant time (RUSTSEC-2023-0071, "Marvin", no fixed
//! version), and the Guichet signs blinded messages chosen by any network
//! client, then returns the result: exactly the setting where timing leaks
//! the key. Here the exponentiation `s = m^d mod n` is OpenSSL's raw RSA
//! private operation (`EVP_PKEY_decrypt` with `RSA_NO_PADDING`), which
//! applies RSA blinding (a fresh random `r` per call: the exponentiation
//! runs on `m·r^e`, unrelated to the attacker's input) and the constant-time
//! Montgomery ladder (`BN_mod_exp_mont_consttime`, CRT); there is no padding
//! check whose timing could depend on secret data. Timing cannot be unit
//! tested: this choice of implementation is the mitigation, and the tests
//! check correctness (known answers, round trip with the client code).
//!
//! Every signature is checked with the public key before it is returned
//! (RFC 9474 §4.3 step 4: a fault during the CRT computation would
//! otherwise leak a factor of `n`).
//!
//! Keys are stored as PKCS#8 DER.

use openssl::bn::BigNum;
use openssl::pkey::{PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use qxp_core::tokens::{self, TokenPublicKey, NK};
use qxp_core::CoreError;
use zeroize::Zeroizing;

use crate::{PlaneError, PlaneResult};

/// RSA modulus size of issuer keys (bits).
pub const MODULUS_BITS: u32 = 2048;
/// Public exponent of issuer keys.
pub const PUBLIC_EXPONENT: u32 = 65_537;

const _: () = assert!(MODULUS_BITS as usize == NK * 8);

/// An issuer key pair.
pub struct IssuerSecret {
    secret: PKey<Private>,
    public: PKey<Public>,
    token_public: TokenPublicKey,
    key_id: [u8; 32],
}

fn ossl(_: openssl::error::ErrorStack) -> PlaneError {
    PlaneError::State("openssl")
}

impl IssuerSecret {
    /// Generates a 2048-bit key with `e = 65537`.
    pub fn generate() -> PlaneResult<Self> {
        let e = BigNum::from_u32(PUBLIC_EXPONENT).map_err(ossl)?;
        let rsa = Rsa::generate_with_e(MODULUS_BITS, &e).map_err(ossl)?;
        Self::from_pkey(PKey::from_rsa(rsa).map_err(ossl)?)
    }

    /// Loads a stored key (PKCS#8 DER; PKCS#1 DER is accepted too). The
    /// key is checked: consistent CRT parameters, 2048 bits, `e = 65537`.
    pub fn from_der(der: &[u8]) -> PlaneResult<Self> {
        let secret = PKey::private_key_from_der(der)
            .or_else(|_| Rsa::private_key_from_der(der).and_then(PKey::from_rsa))
            .map_err(|_| PlaneError::State("issuer key encoding"))?;
        Self::from_pkey(secret)
    }

    fn from_pkey(secret: PKey<Private>) -> PlaneResult<Self> {
        let rsa = secret.rsa().map_err(|_| PlaneError::State("issuer key is not RSA"))?;
        if !rsa.check_key().map_err(|_| PlaneError::State("issuer key check"))? {
            return Err(PlaneError::State("issuer key check"));
        }
        if rsa.n().num_bits() != MODULUS_BITS as i32 || *rsa.e() != *BigNum::from_u32(PUBLIC_EXPONENT).map_err(ossl)? {
            return Err(PlaneError::State("issuer key parameters"));
        }
        // SubjectPublicKeyInfo (rsaEncryption): parsed by the same code as
        // clients use, which yields the RFC 9578 SPKI and the key id.
        let public_der = secret.public_key_to_der().map_err(ossl)?;
        let public = PKey::public_key_from_der(&public_der).map_err(ossl)?;
        let token_public = tokens::public_key_from_der(&public_der)?;
        let key_id = tokens::token_key_id(&token_public)?;
        Ok(Self {
            secret,
            public,
            token_public,
            key_id,
        })
    }

    /// PKCS#8 DER of the private key (for the encrypted store).
    pub fn to_der(&self) -> PlaneResult<Zeroizing<Vec<u8>>> {
        self.secret.private_key_to_pkcs8().map(Zeroizing::new).map_err(ossl)
    }

    /// The public key as clients and the Poste use it.
    #[must_use]
    pub fn public(&self) -> &TokenPublicKey {
        &self.token_public
    }

    /// RFC 9578 SPKI of the public key (what the transparency log holds).
    pub fn spki(&self) -> PlaneResult<Vec<u8>> {
        Ok(tokens::public_key_spki(&self.token_public)?)
    }

    /// `token_key_id = SHA-256(SPKI)`.
    #[must_use]
    pub fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// RFC 9474 `BlindSign`: `s = RSASP1(sk, m)`, then `RSAVP1(pk, s) == m`
    /// is checked before `s` is released.
    pub fn blind_sign(&self, blind_msg: &[u8]) -> Result<[u8; NK], CoreError> {
        if blind_msg.len() != NK {
            return Err(CoreError::BadToken);
        }
        // Raw private operation; OpenSSL refuses m >= n ("data too large
        // for modulus"), as RFC 9474 requires.
        let mut ctx = PkeyCtx::new(&self.secret).map_err(|_| CoreError::BadToken)?;
        ctx.decrypt_init().map_err(|_| CoreError::BadToken)?;
        ctx.set_rsa_padding(Padding::NONE).map_err(|_| CoreError::BadToken)?;
        let mut raw = Zeroizing::new(Vec::with_capacity(NK));
        ctx.decrypt_to_vec(blind_msg, &mut raw).map_err(|_| CoreError::BadToken)?;
        if raw.len() > NK {
            return Err(CoreError::BadToken);
        }
        let mut signature = [0u8; NK];
        signature[NK - raw.len()..].copy_from_slice(&raw);

        let mut check = PkeyCtx::new(&self.public).map_err(|_| CoreError::BadToken)?;
        check.encrypt_init().map_err(|_| CoreError::BadToken)?;
        check.set_rsa_padding(Padding::NONE).map_err(|_| CoreError::BadToken)?;
        let mut back = Vec::with_capacity(NK);
        check.encrypt_to_vec(&signature, &mut back).map_err(|_| CoreError::BadToken)?;
        let mut expected = [0u8; NK];
        if back.len() > NK {
            return Err(CoreError::BadToken);
        }
        expected[NK - back.len()..].copy_from_slice(&back);
        if expected[..] != blind_msg[..] {
            tracing::error!("issuer signature failed its verification");
            return Err(CoreError::BadToken);
        }
        Ok(signature)
    }

    /// Issues one `TokenRequest` (framing checked against this key).
    pub fn issue(&self, request: &[u8]) -> Result<[u8; NK], CoreError> {
        self.blind_sign(tokens::blinded_message(&self.key_id, request)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qxp_core::tokens::{Challenge, Context};

    #[test]
    fn issued_tokens_verify_with_the_client_code() {
        let key = IssuerSecret::generate().unwrap();
        let reloaded = IssuerSecret::from_der(&key.to_der().unwrap()).unwrap();
        assert_eq!(reloaded.key_id(), key.key_id());
        let challenge = Challenge::new("guichet.test", "poste.test", Context::Deposit, 20_000).unwrap();
        for _ in 0..4 {
            let (request, pending) = tokens::request(key.public(), &challenge).unwrap();
            let response = reloaded.issue(&request).unwrap();
            let token = tokens::finalize(key.public(), &pending, &response).unwrap();
            tokens::verify(key.public(), key.key_id(), &challenge.digest(), &tokens::parse(&token).unwrap())
                .unwrap();
        }
    }

    #[test]
    fn hostile_blinded_messages_are_refused() {
        let key = IssuerSecret::generate().unwrap();
        let rsa = key.secret.rsa().unwrap();
        // m = n, m > n, wrong lengths.
        let n = rsa.n().to_vec_padded(NK as i32).unwrap();
        assert!(key.blind_sign(&n).is_err());
        assert!(key.blind_sign(&[0xff; NK]).is_err());
        assert!(key.blind_sign(&[1; NK - 1]).is_err());
        assert!(key.blind_sign(&[1; NK + 1]).is_err());
        // Degenerate but valid inputs are signed and verified.
        let mut one = [0u8; NK];
        one[NK - 1] = 1;
        assert_eq!(key.blind_sign(&one).unwrap(), one);
        assert_eq!(key.blind_sign(&[0; NK]).unwrap(), [0; NK]);
        // A request for another key id is refused before signing.
        let challenge = Challenge::new("g", "p", Context::Deposit, 1).unwrap();
        let (mut request, _) = tokens::request(key.public(), &challenge).unwrap();
        request[2] ^= 1;
        assert!(key.issue(&request).is_err());
    }

    #[test]
    fn invalid_keys_are_refused() {
        assert!(IssuerSecret::from_der(b"not a key").is_err());
        let small = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
        assert!(IssuerSecret::from_der(&small.private_key_to_pkcs8().unwrap()).is_err());
        let e3 = Rsa::generate_with_e(2048, &BigNum::from_u32(3).unwrap()).unwrap();
        let e3 = PKey::from_rsa(e3).unwrap();
        assert!(IssuerSecret::from_der(&e3.private_key_to_pkcs8().unwrap()).is_err());
    }
}

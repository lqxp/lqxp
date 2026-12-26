//! Signed client configuration.
//!
//! The configuration of the planes (URLs, pinned keys, witnesses, minimum
//! web version) is signed SLH-DSA by the transparency log key and logged
//! (`LogEntry::SignedConfig`): every client receives the same bytes, and a
//! replayed older configuration is refused.
//!
//! Format version 1:
//! `"QXCF" ‖ u8 1 ‖ u64 seq ‖ u32 expires_day ‖ u32 n ‖ JSON client
//! configuration (n bytes) ‖ SLH-DSA-SHA2-128s signature`, the signature
//! over `"qxp/signed-config/v1" ‖ everything before it` (FIPS 205 context
//! `"qxp.2 signed config"`). The JSON is kept as signed (never re-encoded).
//!
//! Anti-replay: a client keeps the highest `seq` it accepted (with the log
//! key and the digest) in its state and refuses a lower one, another log
//! key, or another configuration under the same `seq`; it also refuses an
//! expired one, and (once its log view is synced) a configuration that is
//! not in the log or that a newer logged one replaced.

use serde::{Deserialize, Serialize};

use crate::sig::{verify_identity, IdentityKey, SLHDSA_PK_LEN, SLHDSA_SIG_LEN};
use crate::{kdf, CoreError, Result};

pub const MAGIC: &[u8; 4] = b"QXCF";
pub const VERSION: u8 = 1;
pub const SIGNED_CONTEXT: &[u8] = b"qxp/signed-config/v1";
pub const SIG_CONTEXT: &[u8] = b"qxp.2 signed config";
/// Largest configuration JSON accepted.
pub const MAX_JSON: usize = 32 * 1024;
const HEADER_LEN: usize = 4 + 1 + 8 + 4 + 4;

/// Why a signed configuration was refused (each one is shown to the user).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum ConfigFault {
    /// Malformed, unknown version, or a bad signature.
    Invalid,
    /// Older than one this client already accepted, or replaced by a newer
    /// logged configuration (a replay).
    Rollback,
    /// Signed by another log key than the one pinned by this client.
    KeyChanged,
    /// Past its expiry day.
    Expired,
    /// Another configuration under the same sequence number (split view).
    SplitView,
    /// Absent from the transparency log.
    NotLogged,
}

impl ConfigFault {
    /// Alarm name.
    #[must_use]
    pub const fn alarm(self) -> &'static str {
        match self {
            Self::Invalid => "config-invalid",
            Self::Rollback => "config-rollback",
            Self::KeyChanged => "config-key-changed",
            Self::Expired => "config-expired",
            Self::SplitView => "config-split-view",
            Self::NotLogged => "config-not-logged",
        }
    }
}

/// A decoded, signature-checked configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConfig {
    pub seq: u64,
    pub expires_day: u32,
    /// The client configuration JSON as signed.
    pub json: Vec<u8>,
    /// SHA-256 of the whole encoded configuration (what the log holds).
    pub digest: [u8; 32],
    /// The log key that signed it.
    pub log_key: [u8; SLHDSA_PK_LEN],
}

/// What a client keeps of the last configuration it accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigPin {
    pub seq: u64,
    pub digest: [u8; 32],
    pub log_key: [u8; SLHDSA_PK_LEN],
}

fn signed_message(unsigned: &[u8]) -> Vec<u8> {
    let mut out = SIGNED_CONTEXT.to_vec();
    out.extend_from_slice(unsigned);
    out
}

/// Encodes and signs a configuration (operator side).
pub fn sign(key: &IdentityKey, seq: u64, expires_day: u32, json: &[u8]) -> Result<Vec<u8>> {
    if json.is_empty() || json.len() > MAX_JSON {
        return Err(CoreError::TooLarge);
    }
    serde_json::from_slice::<serde_json::Value>(json).map_err(|_| CoreError::Invalid)?;
    let mut out = Vec::with_capacity(HEADER_LEN + json.len() + SLHDSA_SIG_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&expires_day.to_be_bytes());
    out.extend_from_slice(&u32::try_from(json.len()).map_err(|_| CoreError::TooLarge)?.to_be_bytes());
    out.extend_from_slice(json);
    let signature = key.sign(&signed_message(&out), SIG_CONTEXT)?;
    out.extend_from_slice(&signature);
    Ok(out)
}

/// Digest of an encoded configuration.
#[must_use]
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    kdf::sha256(&[bytes])
}

/// Decodes a configuration and checks its signature with the log key that
/// its JSON names (`logKey`, base64). The caller compares that key with
/// the one it pinned.
pub fn verify(bytes: &[u8]) -> core::result::Result<SignedConfig, ConfigFault> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    let header = bytes.get(..HEADER_LEN).ok_or(ConfigFault::Invalid)?;
    if &header[..4] != MAGIC || header[4] != VERSION {
        return Err(ConfigFault::Invalid);
    }
    let seq = u64::from_be_bytes(header[5..13].try_into().map_err(|_| ConfigFault::Invalid)?);
    let expires_day = u32::from_be_bytes(header[13..17].try_into().map_err(|_| ConfigFault::Invalid)?);
    let n = usize::try_from(u32::from_be_bytes(header[17..21].try_into().map_err(|_| ConfigFault::Invalid)?))
        .map_err(|_| ConfigFault::Invalid)?;
    if n == 0 || n > MAX_JSON || bytes.len() != HEADER_LEN + n + SLHDSA_SIG_LEN {
        return Err(ConfigFault::Invalid);
    }
    let json = &bytes[HEADER_LEN..HEADER_LEN + n];
    let signature = &bytes[HEADER_LEN + n..];
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct KeyOnly {
        log_key: String,
    }
    let named: KeyOnly = serde_json::from_slice(json).map_err(|_| ConfigFault::Invalid)?;
    let log_key: [u8; SLHDSA_PK_LEN] = B64
        .decode(named.log_key.trim())
        .map_err(|_| ConfigFault::Invalid)?
        .try_into()
        .map_err(|_| ConfigFault::Invalid)?;
    verify_identity(&log_key, &signed_message(&bytes[..HEADER_LEN + n]), SIG_CONTEXT, signature)
        .map_err(|_| ConfigFault::Invalid)?;
    Ok(SignedConfig {
        seq,
        expires_day,
        json: json.to_vec(),
        digest: digest(bytes),
        log_key,
    })
}

impl SignedConfig {
    /// Anti-replay check against the configuration accepted before (if
    /// any), at day `today`. Returns the new pin.
    pub fn check(&self, pinned: Option<&ConfigPin>, today: u32) -> core::result::Result<ConfigPin, ConfigFault> {
        if let Some(pin) = pinned {
            if pin.log_key != self.log_key {
                return Err(ConfigFault::KeyChanged);
            }
            if self.seq < pin.seq {
                return Err(ConfigFault::Rollback);
            }
            if self.seq == pin.seq && pin.digest != self.digest {
                return Err(ConfigFault::SplitView);
            }
        }
        if self.expires_day < today {
            return Err(ConfigFault::Expired);
        }
        Ok(ConfigPin {
            seq: self.seq,
            digest: self.digest,
            log_key: self.log_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn json(key: &IdentityKey) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "logKey": base64::engine::general_purpose::STANDARD.encode(key.public()),
            "feedId": 1,
        }))
        .unwrap()
    }

    #[test]
    fn signed_configs_verify_and_refuse_replays() {
        let key = IdentityKey::generate().unwrap();
        let v1 = sign(&key, 1, 100, &json(&key)).unwrap();
        let v2 = sign(&key, 2, 100, &json(&key)).unwrap();
        let c1 = verify(&v1).unwrap();
        let c2 = verify(&v2).unwrap();
        assert_eq!((c1.seq, c1.expires_day), (1, 100));
        let pin = c2.check(None, 50).unwrap();
        // The older one is refused once the newer one was accepted.
        assert_eq!(c1.check(Some(&pin), 50), Err(ConfigFault::Rollback));
        assert_eq!(c2.check(Some(&pin), 50).unwrap(), pin);
        assert_eq!(c2.check(Some(&pin), 101), Err(ConfigFault::Expired));
        // Another configuration under the same number: split view.
        let other = verify(&sign(&key, 2, 99, &json(&key)).unwrap()).unwrap();
        assert_eq!(other.check(Some(&pin), 50), Err(ConfigFault::SplitView));
        // Another log key, self-consistent: refused against the pin.
        let mallory = IdentityKey::generate().unwrap();
        let forged = verify(&sign(&mallory, 3, 100, &json(&mallory)).unwrap()).unwrap();
        assert_eq!(forged.check(Some(&pin), 50), Err(ConfigFault::KeyChanged));
    }

    #[test]
    fn hostile_encodings_are_refused() {
        let key = IdentityKey::generate().unwrap();
        let good = sign(&key, 7, 100, &json(&key)).unwrap();
        for i in [0, 4, 6, 14, 18, 30, good.len() - 1] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(verify(&bad).is_err(), "byte {i}");
        }
        assert!(verify(&good[..good.len() - 1]).is_err());
        let mut longer = good.clone();
        longer.push(0);
        assert!(verify(&longer).is_err());
        // A version this core does not know.
        let mut v2 = good.clone();
        v2[4] = 2;
        assert_eq!(verify(&v2), Err(ConfigFault::Invalid));
        // Signed by a key other than the one the JSON names.
        let mallory = IdentityKey::generate().unwrap();
        assert!(verify(&sign(&mallory, 7, 100, &json(&key)).unwrap()).is_err());
        assert!(sign(&key, 1, 1, b"not json").is_err());
    }
}

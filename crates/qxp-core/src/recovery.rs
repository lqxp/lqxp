//! Recovery key `RK`: 24 BIP-39
//! words (256 bits) drawn by the client, never transmitted, never made by a
//! server. Two independent HKDF branches: the OPAQUE input of the recovery
//! record held by the Guichet (`RECOVERY`), and the key of the vaults
//! (backups). The wordlist and checksum are the `bip39` crate's.

use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

use crate::{kdf, CoreError, Result};

/// Words of a recovery phrase (256 bits of entropy + 8 bits of checksum).
pub const WORDS: usize = 24;
/// Words the user types back before the phrase is registered.
pub const CONFIRM_WORDS: usize = 3;
/// Version of the derivation (domain strings below).
pub const DERIVATION_VERSION: u8 = 1;

const SALT: &[u8] = b"qxp/recovery/v1";
const INFO_OPAQUE: &[u8] = b"qxp/recovery/opaque/v1";
const INFO_VAULT: &[u8] = b"qxp/recovery/vault/v1";
/// Prefix of the OPAQUE credential identifier of the recovery record (the
/// password record uses the bare login).
const CREDENTIAL_PREFIX: &[u8] = b"qxp/recovery/v1\0";
const WORDS_ID: &[u8] = b"qxp/recovery/words-id/v1";

/// A recovery phrase in memory (zeroized on drop).
pub struct RecoveryPhrase {
    entropy: Zeroizing<[u8; 32]>,
}

impl RecoveryPhrase {
    /// Draws a new phrase from the OS random generator.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            entropy: Zeroizing::new(kdf::random::<32>()?),
        })
    }

    /// Parses typed words: case and spacing are free; exactly 24 words of
    /// the English BIP-39 list with a valid checksum.
    pub fn parse(text: &str) -> Result<Self> {
        let normalized = Zeroizing::new(normalize(text));
        if normalized.split(' ').count() != WORDS {
            return Err(CoreError::Invalid);
        }
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized).map_err(|_| CoreError::Invalid)?;
        let (bytes, len) = mnemonic.to_entropy_array();
        let bytes = Zeroizing::new(bytes);
        if len != 32 {
            return Err(CoreError::Invalid);
        }
        let mut entropy = Zeroizing::new([0u8; 32]);
        entropy.copy_from_slice(&bytes[..32]);
        Ok(Self { entropy })
    }

    /// The 24 words, in order.
    pub fn words(&self) -> Result<Vec<String>> {
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &self.entropy[..]).map_err(|_| CoreError::Invalid)?;
        Ok(mnemonic.words().map(str::to_owned).collect())
    }

    /// Input of the OPAQUE recovery record (the "password" of `RECOVERY`).
    pub fn opaque_input(&self) -> Result<Zeroizing<[u8; 32]>> {
        Ok(Zeroizing::new(kdf::hkdf(&self.entropy[..], SALT, INFO_OPAQUE)?))
    }

    /// Key of the vaults, independent of the OPAQUE input.
    pub fn vault_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        Ok(Zeroizing::new(kdf::hkdf(&self.entropy[..], SALT, INFO_VAULT)?))
    }

    /// Positions (0-based, distinct, ascending) the user must type back.
    pub fn confirmation_positions() -> Result<[u8; CONFIRM_WORDS]> {
        let mut out = [0u8; CONFIRM_WORDS];
        let mut chosen = 0;
        while chosen < CONFIRM_WORDS {
            let p = u8::try_from(kdf::random_below(WORDS as u64)?).map_err(|_| CoreError::Invalid)?;
            if !out[..chosen].contains(&p) {
                out[chosen] = p;
                chosen += 1;
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Whether `answers` are the words at `positions` (case and spaces free).
    pub fn check(&self, positions: &[u8], answers: &[String]) -> Result<bool> {
        if positions.len() != answers.len() || positions.is_empty() {
            return Ok(false);
        }
        let words = Zeroizing::new(self.words()?);
        let mut ok = true;
        for (p, a) in positions.iter().zip(answers) {
            let expected = words.get(usize::from(*p)).ok_or(CoreError::Invalid)?;
            ok &= kdf::ct_eq(expected.as_bytes(), normalize(a).as_bytes());
        }
        Ok(ok)
    }
}

/// Lowercase words separated by single spaces.
fn normalize(text: &str) -> String {
    text.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" ")
}

/// OPAQUE credential identifier of the recovery record of `login`
/// (canonical login).
#[must_use]
pub fn credential_id(login: &str) -> Vec<u8> {
    let mut out = CREDENTIAL_PREFIX.to_vec();
    out.extend_from_slice(login.as_bytes());
    out
}

/// Names a recovery record without the words: the first 16 bytes of
/// SHA-256 over a label and the record, which is the upload of the client
/// as the Guichet stores it. Another one at each registration, also of the
/// same words.
#[must_use]
pub fn words_id(record: &[u8]) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(&kdf::sha256(&[WORDS_ID, record])[..16]);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn phrase_roundtrips_and_derives_independent_keys() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let words = phrase.words().unwrap();
        assert_eq!(words.len(), WORDS);
        let typed = format!("  {}  ", words.join("   ").to_uppercase());
        let parsed = RecoveryPhrase::parse(&typed).unwrap();
        assert_eq!(*parsed.opaque_input().unwrap(), *phrase.opaque_input().unwrap());
        assert_ne!(*phrase.opaque_input().unwrap(), *phrase.vault_key().unwrap());
        assert_ne!(*phrase.opaque_input().unwrap(), *RecoveryPhrase::generate().unwrap().opaque_input().unwrap());
    }

    /// BIP-39 test vector (trezor, 256 bits of 0x7f): the wordlist and the
    /// checksum are the standard ones, and the derivation is pinned.
    #[test]
    fn standard_vector_and_pinned_derivation() {
        let text = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth \
                    useful legal winner thank year wave sausage worth title";
        let phrase = RecoveryPhrase::parse(text).unwrap();
        assert_eq!(*phrase.entropy, [0x7f; 32]);
        assert_eq!(phrase.words().unwrap().join(" "), text.split_whitespace().collect::<Vec<_>>().join(" "));
        let expected: [u8; 32] = kdf::hkdf(&[0x7f; 32], b"qxp/recovery/v1", b"qxp/recovery/opaque/v1").unwrap();
        assert_eq!(*phrase.opaque_input().unwrap(), expected);
    }

    #[test]
    fn words_id_is_pinned() {
        assert_eq!(hex::encode(words_id(&[7; 32])), "4fda2837bbd0fd140e570d18c30719e9");
        assert_ne!(words_id(&[7; 32]), words_id(&[8; 32]));
    }

    #[test]
    fn hostile_phrases_are_refused() {
        let words = RecoveryPhrase::generate().unwrap().words().unwrap();
        // Wrong count, unknown word, bad checksum.
        assert!(RecoveryPhrase::parse(&words[..23].join(" ")).is_err());
        let mut unknown = words.clone();
        unknown[3] = "qxchat".into();
        assert!(RecoveryPhrase::parse(&unknown.join(" ")).is_err());
        let mut bad_checksum = words.clone();
        let last = if bad_checksum[23] == "abandon" { "ability" } else { "abandon" };
        bad_checksum[23] = last.into();
        // A different last word changes the checksum bits: refused unless it
        // happens to match (then it is another valid phrase).
        if let Ok(p) = RecoveryPhrase::parse(&bad_checksum.join(" ")) {
            assert_ne!(p.words().unwrap(), words);
        }
        assert!(RecoveryPhrase::parse("").is_err());
        assert!(RecoveryPhrase::parse(&"abandon ".repeat(24)).is_err());
    }

    #[test]
    fn confirmation_checks_the_chosen_words() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let words = phrase.words().unwrap();
        let positions = RecoveryPhrase::confirmation_positions().unwrap();
        assert!(positions.windows(2).all(|w| w[0] < w[1]));
        let answers: Vec<String> = positions.iter().map(|p| words[usize::from(*p)].to_uppercase()).collect();
        assert!(phrase.check(&positions, &answers).unwrap());
        let mut wrong = answers.clone();
        wrong[1] = "zoo".into();
        if words[usize::from(positions[1])] != "zoo" {
            assert!(!phrase.check(&positions, &wrong).unwrap());
        }
        assert!(!phrase.check(&positions, &answers[..2]).unwrap());
    }

    #[test]
    fn recovery_credential_differs_from_the_login() {
        assert_ne!(credential_id("alice"), b"alice".to_vec());
        assert!(credential_id("alice").ends_with(b"alice"));
    }
}

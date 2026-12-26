//! TURN credentials in the time-limited form coturn checks with
//! `use-auth-secret` (draft-uberti-behave-turn-rest-00 §2.2): the username is
//! `<expiry>:<random>` and the password `base64(HMAC-SHA1(secret, username))`.
//! The random part replaces the account id of the draft, so the TURN server
//! cannot tie two allocations to one user.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::PonsError;

/// Lifetime of a credential (2 h, renewed with an ICE
/// restart for longer calls).
pub const TURN_TTL_SECS: u64 = 2 * 3600;

/// The secret shared with coturn (`static-auth-secret`).
pub struct TurnSecret(Vec<u8>);

impl TurnSecret {
    /// At least 32 bytes: the HMAC key is the only thing that keeps others
    /// from minting relay credentials.
    pub fn new(bytes: Vec<u8>) -> Result<Self, PonsError> {
        if bytes.len() < 32 {
            return Err(PonsError::WeakSecret);
        }
        Ok(Self(bytes))
    }
}

impl Drop for TurnSecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnCredentials {
    pub username: String,
    pub password: String,
    /// Unix seconds after which the TURN server refuses the username.
    pub expires: u64,
}

impl TurnCredentials {
    /// Fresh credentials valid from `now` (Unix seconds) for [`TURN_TTL_SECS`].
    pub fn mint(secret: &TurnSecret, now: u64) -> Result<Self, PonsError> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| PonsError::Random)?;
        Ok(Self::with_nonce(secret, now + TURN_TTL_SECS, &nonce))
    }

    fn with_nonce(secret: &TurnSecret, expires: u64, nonce: &[u8; 16]) -> Self {
        let username = format!("{expires}:{}", STANDARD.encode(nonce));
        Self { password: password(secret, &username), username, expires }
    }

    /// Whether `password` is the one `secret` gives `username` (constant time).
    #[must_use]
    pub fn check(secret: &TurnSecret, username: &str, password_b64: &str) -> bool {
        use subtle::ConstantTimeEq;
        password(secret, username).as_bytes().ct_eq(password_b64.as_bytes()).into()
    }
}

fn password(secret: &TurnSecret, username: &str) -> String {
    // HMAC accepts keys of any length.
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&secret.0) else { return String::new() };
    mac.update(username.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn password_matches_an_independent_hmac_sha1() {
        // Reference computed with Python: base64(hmac.new(b"k"*32,
        // b"1700000000:AAECAwQFBgcICQoLDA0ODw==", "sha1").digest()).
        let secret = TurnSecret::new(vec![b'k'; 32]).unwrap();
        let nonce: [u8; 16] = core::array::from_fn(|i| i as u8);
        let c = TurnCredentials::with_nonce(&secret, 1_700_000_000, &nonce);
        assert_eq!(c.username, "1700000000:AAECAwQFBgcICQoLDA0ODw==");
        assert_eq!(c.password, "6yex994KduY4TeXwZZo3v86EhmE=");
        assert!(TurnCredentials::check(&secret, &c.username, &c.password));
        assert!(!TurnCredentials::check(&secret, "1700000001:AAECAwQFBgcICQoLDA0ODw==", &c.password));
    }

    #[test]
    fn minted_usernames_carry_expiry_and_differ() {
        let secret = TurnSecret::new(vec![7; 32]).unwrap();
        let a = TurnCredentials::mint(&secret, 1_000).unwrap();
        let b = TurnCredentials::mint(&secret, 1_000).unwrap();
        assert_eq!(a.expires, 1_000 + TURN_TTL_SECS);
        assert!(a.username.starts_with(&format!("{}:", a.expires)));
        assert_ne!(a.username, b.username);
        assert!(TurnSecret::new(vec![0; 31]).is_err());
    }
}

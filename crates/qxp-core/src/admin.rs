//! Signed requests to the server's admin listener (lqxp),
//! made by the admin section of the
//! apps: ML-DSA-65 by an operator key over method, path and query,
//! nonce, expiry and body digest. The server checks them; this side only
//! signs. The operator key is the 32-byte seed of `qxp admin keygen`.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::sig::MlDsa65Key;
use crate::{kdf, CoreError, Result};

pub const REQUEST_CONTEXT: &[u8] = b"qxp/admin-request/v1";
pub const HEADER_KEY: &str = "qxp-admin-key";
pub const HEADER_NONCE: &str = "qxp-admin-nonce";
pub const HEADER_EXPIRY: &str = "qxp-admin-expiry";
pub const HEADER_SIGNATURE: &str = "qxp-admin-signature";
pub const NONCE_LEN: usize = 16;
/// Lifetime of a request signed by the apps.
pub const REQUEST_TTL_MS: u64 = 60_000;

/// The bytes an operator signs.
#[must_use]
pub fn request_message(method: &str, path_and_query: &str, nonce: &[u8; NONCE_LEN], expiry_ms: u64, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(64 + path_and_query.len());
    m.push(u8::try_from(method.len()).unwrap_or(u8::MAX));
    m.extend_from_slice(method.as_bytes());
    m.extend_from_slice(&u16::try_from(path_and_query.len()).unwrap_or(u16::MAX).to_be_bytes());
    m.extend_from_slice(path_and_query.as_bytes());
    m.extend_from_slice(nonce);
    m.extend_from_slice(&expiry_ms.to_be_bytes());
    m.extend_from_slice(&kdf::sha256(&[body]));
    m
}

/// The four headers of a request signed by `key`, valid `ttl_ms`.
pub fn sign_request(key: &MlDsa65Key, method: &str, path_and_query: &str, body: &[u8], now_ms: u64, ttl_ms: u64) -> Result<Vec<(&'static str, String)>> {
    let nonce = kdf::random::<NONCE_LEN>()?;
    let expiry = now_ms.saturating_add(ttl_ms);
    let signature = key.sign(&request_message(method, path_and_query, &nonce, expiry, body), REQUEST_CONTEXT)?;
    Ok(vec![
        (HEADER_KEY, hex::encode(key.key_id())),
        (HEADER_NONCE, hex::encode(nonce)),
        (HEADER_EXPIRY, expiry.to_string()),
        (HEADER_SIGNATURE, B64.encode(signature)),
    ])
}

/// The operator key from the base64 of its 32-byte key file
/// (`base64 admin.key`), as an operator pastes it.
pub fn operator_key(base64: &str) -> Result<MlDsa65Key> {
    let bytes = zeroize::Zeroizing::new(B64.decode(base64.trim()).map_err(|_| CoreError::Invalid)?);
    let seed: &[u8; 32] = bytes.as_slice().try_into().map_err(|_| CoreError::Invalid)?;
    Ok(MlDsa65Key::from_seed(seed))
}

/// Percent-encodes everything but RFC 3986 unreserved characters, for a
/// login or badge id in a path.
#[must_use]
pub fn path_segment(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// Path of an account's badges, or of one of them.
#[must_use]
pub fn account_badges_path(login: &str, badge: Option<&str>) -> String {
    let base = format!("/admin/v1/accounts/{}/badges", path_segment(login));
    badge.map_or(base.clone(), |b| format!("{base}/{}", path_segment(b)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::sig::MlDsa65Public;

    #[test]
    fn signed_headers_verify_only_for_their_request() {
        let key = operator_key(&B64.encode([7u8; 32])).unwrap();
        let headers = sign_request(&key, "POST", "/a", b"", 1_000, REQUEST_TTL_MS).unwrap();
        let nonce: [u8; NONCE_LEN] = hex::decode(&headers[1].1).unwrap().try_into().unwrap();
        let signature = B64.decode(&headers[3].1).unwrap();
        let public = MlDsa65Public::from_bytes(&key.public()).unwrap();
        assert!(public.verify(&request_message("POST", "/a", &nonce, 61_000, b""), REQUEST_CONTEXT, &signature).is_ok());
        assert!(public.verify(&request_message("POST", "/b", &nonce, 61_000, b""), REQUEST_CONTEXT, &signature).is_err());
        assert!(operator_key("AAAA").is_err());
        assert!(operator_key("not base64!").is_err());
    }

    #[test]
    fn path_segments_are_encoded() {
        assert_eq!(account_badges_path("a b/c", Some("early")), "/admin/v1/accounts/a%20b%2Fc/badges/early");
        assert_eq!(account_badges_path("alice", None), "/admin/v1/accounts/alice/badges");
    }
}

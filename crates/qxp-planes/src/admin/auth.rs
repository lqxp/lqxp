//! Signed admin requests: ML-DSA-65
//! over method, path and query, nonce, expiry and body digest; expiry at
//! most five minutes ahead; each nonce accepted once.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::sig::MlDsa65Public;
use serde::Serialize;

pub use qxp_core::admin::{request_message, sign_request, HEADER_EXPIRY, HEADER_KEY, HEADER_NONCE, HEADER_SIGNATURE, NONCE_LEN, REQUEST_CONTEXT};
/// Latest expiry accepted, from now.
pub const MAX_EXPIRY_AHEAD_MS: u64 = 300_000;
/// Nonces remembered at once (each until its expiry).
pub const MAX_NONCES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    UnknownKey,
    Expired,
    Replay,
    BadSignature,
    /// The nonce set is full: refused, never let through unchecked.
    Busy,
}

/// Refused requests since start, by reason.
#[derive(Default)]
pub struct Refusals {
    pub malformed: AtomicU64,
    pub unknown_key: AtomicU64,
    pub expired: AtomicU64,
    pub replay: AtomicU64,
    pub bad_signature: AtomicU64,
    pub busy: AtomicU64,
}

#[derive(Debug, Serialize)]
pub struct RefusalCounts {
    pub malformed: u64,
    pub unknown_key: u64,
    pub expired: u64,
    pub replay: u64,
    pub bad_signature: u64,
    pub busy: u64,
}

impl Refusals {
    #[must_use]
    pub fn counts(&self) -> RefusalCounts {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        RefusalCounts {
            malformed: get(&self.malformed),
            unknown_key: get(&self.unknown_key),
            expired: get(&self.expired),
            replay: get(&self.replay),
            bad_signature: get(&self.bad_signature),
            busy: get(&self.busy),
        }
    }

    fn count(&self, refusal: Refusal) {
        let counter = match refusal {
            Refusal::Malformed => &self.malformed,
            Refusal::UnknownKey => &self.unknown_key,
            Refusal::Expired => &self.expired,
            Refusal::Replay => &self.replay,
            Refusal::BadSignature => &self.bad_signature,
            Refusal::Busy => &self.busy,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

pub struct Verifier {
    keys: Vec<MlDsa65Public>,
    /// Nonce and its expiry.
    nonces: std::sync::Mutex<HashMap<[u8; NONCE_LEN], u64>>,
    pub refusals: Refusals,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Refusal> {
    headers.get(name).and_then(|v| v.to_str().ok()).ok_or(Refusal::Malformed)
}

impl Verifier {
    #[must_use]
    pub fn new(keys: Vec<MlDsa65Public>) -> Self {
        Self {
            keys,
            nonces: std::sync::Mutex::new(HashMap::new()),
            refusals: Refusals::default(),
        }
    }

    /// Ids of the keys that may administer.
    #[must_use]
    pub fn key_ids(&self) -> Vec<[u8; 32]> {
        self.keys.iter().map(MlDsa65Public::key_id).collect()
    }

    /// Checks a request; the operator's key id when it is accepted.
    pub fn check(&self, method: &str, path_and_query: &str, headers: &HeaderMap, body: &[u8], now_ms: u64) -> Result<[u8; 32], Refusal> {
        let result = self.check_inner(method, path_and_query, headers, body, now_ms);
        if let Err(refusal) = result {
            self.refusals.count(refusal);
        }
        result
    }

    fn check_inner(&self, method: &str, path_and_query: &str, headers: &HeaderMap, body: &[u8], now_ms: u64) -> Result<[u8; 32], Refusal> {
        let key_id: [u8; 32] = hex::decode(header(headers, HEADER_KEY)?)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(Refusal::Malformed)?;
        let nonce: [u8; NONCE_LEN] = hex::decode(header(headers, HEADER_NONCE)?)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(Refusal::Malformed)?;
        let expiry: u64 = header(headers, HEADER_EXPIRY)?.parse().map_err(|_| Refusal::Malformed)?;
        let signature = B64.decode(header(headers, HEADER_SIGNATURE)?).map_err(|_| Refusal::Malformed)?;
        let key = self
            .keys
            .iter()
            .find(|k| qxp_core::kdf::ct_eq(&k.key_id(), &key_id))
            .ok_or(Refusal::UnknownKey)?;
        if expiry <= now_ms || expiry > now_ms.saturating_add(MAX_EXPIRY_AHEAD_MS) {
            return Err(Refusal::Expired);
        }
        if self.lock().contains_key(&nonce) {
            return Err(Refusal::Replay);
        }
        key.verify(&request_message(method, path_and_query, &nonce, expiry, body), REQUEST_CONTEXT, &signature)
            .map_err(|_| Refusal::BadSignature)?;
        // Recorded only once the signature holds: unsigned traffic cannot
        // fill the set. A concurrent copy that got here first wins.
        let mut nonces = self.lock();
        if nonces.len() >= MAX_NONCES {
            nonces.retain(|_, exp| *exp > now_ms);
            if nonces.len() >= MAX_NONCES {
                return Err(Refusal::Busy);
            }
        }
        if nonces.insert(nonce, expiry).is_some() {
            return Err(Refusal::Replay);
        }
        Ok(key.key_id())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; NONCE_LEN], u64>> {
        self.nonces.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qxp_core::sig::MlDsa65Key;

    fn headers(pairs: &[(&'static str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn signature_binds_method_path_body_and_nonce_once() {
        let key = MlDsa65Key::generate().unwrap();
        let other = MlDsa65Key::generate().unwrap();
        let v = Verifier::new(vec![MlDsa65Public::from_bytes(&key.public()).unwrap()]);
        let now = 1_000_000;
        let signed = headers(&sign_request(&key, "PUT", "/admin/v1/registration", b"{}", now, 60_000).unwrap());
        assert_eq!(v.check("PUT", "/admin/v1/registration", &signed, b"{\"x\":1}", now), Err(Refusal::BadSignature));
        assert_eq!(v.check("POST", "/admin/v1/registration", &signed, b"{}", now), Err(Refusal::BadSignature));
        assert_eq!(v.check("PUT", "/admin/v1/registration?x", &signed, b"{}", now), Err(Refusal::BadSignature));
        assert_eq!(v.check("PUT", "/admin/v1/registration", &signed, b"{}", now), Ok(key.key_id()));
        assert_eq!(v.check("PUT", "/admin/v1/registration", &signed, b"{}", now), Err(Refusal::Replay));
        // Expiry: past, and too far ahead.
        let late = headers(&sign_request(&key, "GET", "/a", b"", now, 1).unwrap());
        assert_eq!(v.check("GET", "/a", &late, b"", now + 1), Err(Refusal::Expired));
        let far = headers(&sign_request(&key, "GET", "/a", b"", now, MAX_EXPIRY_AHEAD_MS + 1).unwrap());
        assert_eq!(v.check("GET", "/a", &far, b"", now), Err(Refusal::Expired));
        let stranger = headers(&sign_request(&other, "GET", "/a", b"", now, 1_000).unwrap());
        assert_eq!(v.check("GET", "/a", &stranger, b"", now), Err(Refusal::UnknownKey));
        assert_eq!(v.check("GET", "/a", &HeaderMap::new(), b"", now), Err(Refusal::Malformed));
        // A key id of a known key with another key's signature.
        let mut forged = sign_request(&other, "GET", "/a", b"", now, 1_000).unwrap();
        forged[0].1 = hex::encode(key.key_id());
        assert_eq!(v.check("GET", "/a", &headers(&forged), b"", now), Err(Refusal::BadSignature));
        let r = &v.refusals;
        assert_eq!(
            [&r.malformed, &r.unknown_key, &r.expired, &r.replay, &r.bad_signature].map(|c| c.load(Ordering::Relaxed)),
            [1, 1, 2, 1, 4]
        );
    }
}

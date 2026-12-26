use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use qxp_core::tokens::{self, Challenge, Context, TokenPublicKey};
use qxp_core::translog::{self, HeadJson, LogView};
use qxp_wire::body::ErrorCode;
use tokio::sync::Mutex;

use crate::{now_ms, PlaneError, PlaneResult};

/// The log is read again at most this often (and when a key is missing).
pub const REFRESH_MS: u64 = 60_000;

/// From this age on the log is read again in the background, so requests
/// rarely wait for [`REFRESH_MS`].
const BACKGROUND_REFRESH_MS: u64 = REFRESH_MS / 2;

struct Cached {
    key: TokenPublicKey,
    key_id: [u8; 32],
    challenge_digest: [u8; 32],
}

/// The keys of one sync, read by every verification without a lock held
/// across any work.
#[derive(Default)]
struct Keys {
    synced_ms: u64,
    keys: HashMap<(u8, u32), Arc<Cached>>,
}

struct LogSync {
    view: LogView,
    /// Start of the last sync attempt, failed or not.
    attempted: Option<Instant>,
}

/// Age of keys read at `synced_ms`; too old when that is in the future
/// (the clock was set back): their age is not known.
fn age_ms(synced_ms: u64) -> u64 {
    now_ms().checked_sub(synced_ms).unwrap_or(REFRESH_MS)
}

/// Verifier of tokens presented to the Poste.
pub struct TokenKeys {
    http: reqwest::Client,
    vitrine_url: String,
    log_key: Vec<u8>,
    issuer: String,
    origin: String,
    /// Held while reading the log (up to the 10 s HTTP timeout); never by
    /// a verification whose key is known and fresh.
    sync: Mutex<LogSync>,
    keys: RwLock<Arc<Keys>>,
    refreshing: AtomicBool,
    refused: AtomicU64,
    /// `Authorization` of the reads (the publication secret): the Vitrine
    /// serves them from its internal share, not the public one.
    authorization: Option<String>,
}

impl TokenKeys {
    pub fn new(vitrine_url: &str, log_key: Vec<u8>, issuer: &str, origin: &str) -> PlaneResult<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|_| PlaneError::Vitrine("http client"))?,
            vitrine_url: vitrine_url.trim_end_matches('/').to_owned(),
            log_key,
            issuer: issuer.to_owned(),
            origin: origin.to_owned(),
            sync: Mutex::new(LogSync {
                view: LogView::default(),
                attempted: None,
            }),
            keys: RwLock::new(Arc::new(Keys::default())),
            refreshing: AtomicBool::new(false),
            refused: AtomicU64::new(0),
            authorization: None,
        })
    }

    /// Reads the log as another plane of this server (`secret`: the
    /// publication secret).
    #[must_use]
    pub fn internal(mut self, secret: &[u8]) -> Self {
        self.authorization = Some(format!("Bearer {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, secret)));
        self
    }
    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, ErrorCode> {
        let mut request = self.http.get(url);
        if let Some(authorization) = &self.authorization {
            request = request.header("authorization", authorization);
        }
        let response = request.send().await.map_err(|_| ErrorCode::Unavailable)?;
        if !response.status().is_success() {
            return Err(ErrorCode::Unavailable);
        }
        response.json().await.map_err(|_| ErrorCode::Unavailable)
    }

    /// Reads the entries added since the last sync and checks them.
    async fn sync(&self, view: &mut LogView) -> Result<(), ErrorCode> {
        let head: HeadJson = self.get_json(&format!("{}/v2/vitrine/head", self.vitrine_url)).await?;
        let head = head.to_head().map_err(|_| ErrorCode::Unavailable)?;
        head.verify(&self.log_key).map_err(|_| ErrorCode::Unavailable)?;
        let mut from = view.size();
        let mut entries = Vec::new();
        while from < head.tree_size {
            let count = (head.tree_size - from).min(translog::MAX_LIST);
            let page: translog::EntriesJson = self
                .get_json(&format!("{}/v2/vitrine/entries?from={from}&count={count}", self.vitrine_url))
                .await?;
            if page.is_empty() || page.len() as u64 > count {
                return Err(ErrorCode::Unavailable);
            }
            from += page.len() as u64;
            entries.extend(translog::decode_entries(&page).map_err(|_| ErrorCode::Unavailable)?);
        }
        if let Err(fault) = view.apply(&head, &entries, crate::today(), None) {
            tracing::error!(alarm = fault.alarm(), "vitrine log refused");
            return Err(ErrorCode::Unavailable);
        }
        Ok(())
    }

    /// The latest key of each context for yesterday, today and tomorrow
    /// (a key is used once the day turns, before the next sync).
    fn keys_of(&self, view: &LogView, synced_ms: u64) -> Result<Keys, ErrorCode> {
        let today = crate::today();
        let mut keys = HashMap::new();
        for context in Context::ALL {
            for day in [today.saturating_sub(1), today, today + 1] {
                let Some(entry) = view.token_key(context.code(), day, u64::MAX) else {
                    continue;
                };
                let key = tokens::public_key_from_spki(&entry.spki).map_err(|_| ErrorCode::Unavailable)?;
                let key_id = tokens::token_key_id(&key).map_err(|_| ErrorCode::Unavailable)?;
                let challenge = Challenge::new(&self.issuer, &self.origin, context, day).map_err(|_| ErrorCode::Unavailable)?;
                keys.insert(
                    (context.code(), day),
                    Arc::new(Cached {
                        key,
                        key_id,
                        challenge_digest: challenge.digest(),
                    }),
                );
            }
        }
        Ok(Keys { synced_ms, keys })
    }

    fn current(&self) -> Arc<Keys> {
        self.keys.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Reads the log unless another caller did since `seen` (the
    /// `synced_ms` the caller holds) or `min_age_ms` has not passed. A
    /// caller that waited for a failed attempt gets its error, not a
    /// second wait.
    async fn refresh(&self, seen: u64, min_age_ms: u64) -> Result<Arc<Keys>, ErrorCode> {
        let asked = Instant::now();
        let mut sync = self.sync.lock().await;
        let current = self.current();
        if current.synced_ms != seen || age_ms(seen) < min_age_ms {
            return Ok(current);
        }
        if sync.attempted.is_some_and(|at| at >= asked) {
            return Err(ErrorCode::Unavailable);
        }
        sync.attempted = Some(Instant::now());
        self.sync(&mut sync.view).await?;
        let keys = Arc::new(self.keys_of(&sync.view, now_ms())?);
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = keys.clone();
        Ok(keys)
    }

    /// Starts one background read of the log.
    fn refresh_later(self: &Arc<Self>, seen: u64) {
        if self.refreshing.swap(true, Ordering::AcqRel) {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            if this.refresh(seen, BACKGROUND_REFRESH_MS).await.is_err() {
                tracing::warn!("token keys not refreshed from the vitrine log");
            }
            this.refreshing.store(false, Ordering::Release);
        });
    }

    /// The key of `context` for `day` that issued `key_id`.
    fn find(keys: &Keys, context: Context, today: u32, key_id: &[u8]) -> Option<(Arc<Cached>, u32)> {
        [today, today.saturating_sub(1)].into_iter().find_map(|day| {
            let cached = keys.keys.get(&(context.code(), day))?;
            qxp_core::kdf::ct_eq(key_id, &cached.key_id).then(|| (cached.clone(), day))
        })
    }

    /// Verifies a token of `context` valid today or yesterday. Returns its
    /// nonce and day; the caller spends the nonce atomically with the
    /// operation.
    pub async fn verify(self: &Arc<Self>, context: Context, token: &[u8]) -> Result<([u8; 32], u32), ErrorCode> {
        let outcome = self.check(context, token).await;
        if outcome == Err(ErrorCode::Unauthorized) {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        outcome
    }

    /// Tokens refused since start (forged, another key, a rotated
    /// generation).
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    async fn check(self: &Arc<Self>, context: Context, token: &[u8]) -> Result<([u8; 32], u32), ErrorCode> {
        let parsed = tokens::parse(token).map_err(|_| ErrorCode::Unauthorized)?;
        let today = crate::today();
        let mut keys = self.current();
        let age = age_ms(keys.synced_ms);
        if age >= REFRESH_MS {
            // Never older than REFRESH_MS (an emergency rotation):
            // wait for the log, fail when it cannot be read.
            keys = self.refresh(keys.synced_ms, REFRESH_MS).await?;
        } else if age >= BACKGROUND_REFRESH_MS {
            self.refresh_later(keys.synced_ms);
        }
        let found = match Self::find(&keys, context, today, parsed.key_id) {
            Some(found) => Some(found),
            // A key logged since the last read: read again, at most once
            // a second.
            None => Self::find(&*self.refresh(keys.synced_ms, 1_000).await?, context, today, parsed.key_id),
        };
        let Some((cached, day)) = found else {
            return Err(ErrorCode::Unauthorized);
        };
        tokens::verify(&cached.key, &cached.key_id, &cached.challenge_digest, &parsed).map_err(|_| ErrorCode::Unauthorized)?;
        Ok((*parsed.nonce, day))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guichet::issuer::IssuerSecret;

    /// Keys as if read from the log `age_ms` ago, with `issuer` for
    /// deposits today.
    fn with_key(keys: &TokenKeys, issuer: &IssuerSecret, age_ms: u64) {
        let today = crate::today();
        let challenge = Challenge::new("guichet.test", "poste.test", Context::Deposit, today).unwrap();
        let key = tokens::public_key_from_spki(&tokens::public_key_spki(issuer.public()).unwrap()).unwrap();
        let cached = Cached { key, key_id: *issuer.key_id(), challenge_digest: challenge.digest() };
        *keys.keys.write().unwrap() = Arc::new(Keys {
            synced_ms: now_ms().wrapping_sub(age_ms),
            keys: HashMap::from([((Context::Deposit.code(), today), Arc::new(cached))]),
        });
    }

    fn token(issuer: &IssuerSecret) -> Vec<u8> {
        let challenge = Challenge::new("guichet.test", "poste.test", Context::Deposit, crate::today()).unwrap();
        let (request, pending) = tokens::request(issuer.public(), &challenge).unwrap();
        tokens::finalize(issuer.public(), &pending, &issuer.issue(&request).unwrap()).unwrap().to_vec()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_log_read_does_not_stall_tokens_of_a_known_key() {
        // A Vitrine that accepts and never answers (10 s client timeout).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for s in listener.incoming() {
                held.push(s);
            }
        });
        let keys = Arc::new(TokenKeys::new(&format!("http://{addr}"), Vec::new(), "guichet.test", "poste.test").unwrap());
        let issuer = IssuerSecret::generate().unwrap();
        with_key(&keys, &issuer, BACKGROUND_REFRESH_MS + 1_000);
        let started = std::time::Instant::now();
        for _ in 0..20 {
            let (_, day) = keys.verify(Context::Deposit, &token(&issuer)).await.unwrap();
            assert_eq!(day, crate::today());
        }
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert!(keys.refreshing.load(Ordering::Acquire), "the log is read in the background");
        // A forged token is still refused.
        let mut forged = token(&issuer);
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert_eq!(keys.verify(Context::Deposit, &forged).await, Err(ErrorCode::Unauthorized));
    }

    #[tokio::test]
    async fn keys_older_than_the_refresh_period_are_not_used_without_the_log() {
        // Nothing listens: the read fails at once.
        let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let keys = Arc::new(TokenKeys::new(&format!("http://{addr}"), Vec::new(), "guichet.test", "poste.test").unwrap());
        let issuer = IssuerSecret::generate().unwrap();
        with_key(&keys, &issuer, REFRESH_MS);
        assert_eq!(keys.verify(Context::Deposit, &token(&issuer)).await, Err(ErrorCode::Unavailable));
        with_key(&keys, &issuer, 0);
        assert!(keys.verify(Context::Deposit, &token(&issuer)).await.is_ok());
        // Read an hour ahead, before the clock was set back: their age is
        // unknown, so the log is read again instead of trusting them.
        with_key(&keys, &issuer, 0u64.wrapping_sub(3_600_000));
        assert_eq!(keys.verify(Context::Deposit, &token(&issuer)).await, Err(ErrorCode::Unavailable));
    }

    #[tokio::test]
    async fn the_planes_read_the_log_with_the_publication_secret() {
        // A Vitrine that records the request and answers 503.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n").unwrap();
            String::from_utf8_lossy(&buf[..n]).to_lowercase()
        });
        let keys = TokenKeys::new(&format!("http://{addr}"), Vec::new(), "guichet.test", "poste.test").unwrap().internal(&[5; 32]);
        assert!(keys.get_json::<serde_json::Value>(&format!("http://{addr}/v2/vitrine/head")).await.is_err());
        let request = seen.join().unwrap();
        let expected = format!("authorization: bearer {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [5u8; 32])).to_lowercase();
        assert!(request.contains(&expected), "{request}");
    }
}

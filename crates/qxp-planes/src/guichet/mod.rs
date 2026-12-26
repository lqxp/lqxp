//! The Guichet: identity plane.
//!
//! * OPAQUE registration and login (the password never reaches the
//!   server), followed by a device-bound session: an ML-DSA-44 key whose
//!   possession is proven on every new Noise channel.
//! * Blind issuance of Privacy Pass tokens under one key per
//!   `(context, day)`, each published in the Vitrine log before use;
//! a per-account daily quota counted in memory only.
//! * Blind issuance of anonymous badge proofs under one key per `(badge,
//!   month)`, logged the same way ([`qxp_core::badge`]); a per-account
//!   daily count in memory only.

pub mod batch;
pub mod issuer;
pub mod quota;
pub mod registration;
pub mod rpc;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use qxp_core::badge;
use qxp_core::opaque::canonical_login;
use qxp_core::tokens::Context;
use qxp_core::translog::LogEntry;
use qxp_wire::body::Welcome;
use qxp_wire::TIERS;
use sha2::Sha256;
use sqlx::postgres::PgPool;
use sqlx::Row;
use tokio::sync::Mutex;

use crate::config::PlanesConfig;
use issuer::IssuerSecret;
use batch::{AccountWrites, Failures};
use quota::TokenCounters;
use crate::keys::GuichetKeys;
use crate::vitrine::Publisher;
use crate::limits::ConnSlots;
use crate::ws::{busy, check_upgrade, plane_welcome, Conn, RPC_MAX_FRAME};
use crate::{today, PlaneError, PlaneResult};

/// Days ahead for which issuer keys exist (published in advance).
pub const KEY_DAYS_AHEAD: u32 = 2;
/// Proof of work of a token request beyond the free daily quota
/// (no hard cap, work instead).
pub const EXTRA_TOKENS_POW_BITS: u8 = 12;
/// Failed logins of the hour before a proof of work is required
/// (no hard lock that anyone could trigger; each further attempt,
/// by anyone, costs one more bit of work, up to [`LOGIN_POW_MAX_BITS`]).
pub const FREE_FAILURES_PER_HOUR: i32 = 5;
pub const LOGIN_POW_BASE_BITS: u8 = 8;
pub const LOGIN_POW_MAX_BITS: u8 = 16;
/// Registrations of the hour before the difficulty starts to grow.
pub const REGISTRATIONS_FREE_PER_HOUR: i64 = 32;

/// Badge proofs an account may get per day, all badges together
/// (an old account lends its seniority to at most this many
/// conversations a day).
pub const BADGE_PROOFS_PER_DAY: u32 = 8;
/// Most proofs asked in one `BADGE_ISSUE`.
pub const MAX_BADGE_REQUESTS: usize = 4;
const _: () = assert!(MAX_BADGE_REQUESTS <= BADGE_PROOFS_PER_DAY as usize);
/// Most granted badges that get keys, besides seniority.
pub const MAX_BADGE_KINDS: i64 = 31;

const ISSUER_KEY_AAD: &[u8] = b"qxp/guichet/issuer-key/v1";
const BADGE_KEY_AAD: &[u8] = b"qxp/guichet/badge-key/v1";
const LOGIN_KEY_DOMAIN: &[u8] = b"qxp/guichet/login/v1";


/// Writes the one row of the purge clock, there or not yet.
pub(crate) const STORE_PURGE_CLOCK: &str =
    "INSERT INTO guichet_meta (name, value) VALUES ('purge-clock', $1) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value";

/// The Guichet plane.
pub struct Guichet {
    pub(crate) pool: PgPool,
    keys: GuichetKeys,
    pub(crate) publisher: Publisher,
    allowed_origins: Vec<String>,
    session_ms: u64,
    registration_pow_bits: u8,
    registrations_per_hour: u32,
    config_digest: [u8; 32],
    issuers: Mutex<HashMap<(u8, u32, i16), Arc<IssuerSecret>>>,
    /// Free daily quota and burst guard per account, counted in
    /// memory only.
    tokens: std::sync::Mutex<TokenCounters>,
    badge_issuers: Mutex<HashMap<(String, u32), Arc<IssuerSecret>>>,
    /// Badge proofs issued per account and day, in memory only.
    badge_proofs: std::sync::Mutex<HashMap<(i64, u32), u32>>,
    /// Inactivity after which an account is deleted.
    inactive_account_days: u32,
    /// Open connections, all clients together.
    pub connections: ConnSlots,
    /// Sessions and login weeks waiting for their window.
    writes: AccountWrites,
    /// The date the purges of every plane go by.
    pub purge_clock: Arc<crate::db::PurgeClock>,
    write_window: Duration,
    failures: Failures,
    pub maintenance: crate::limits::Maintenance,
    /// Registration mode (`guichet.settings`), cached.
    pub(crate) registration: std::sync::atomic::AtomicU8,
}

/// A replay of a rotation already applied is answered for this long after
/// it (hours): enough for a device that missed the reply and retries, not
/// an open-ended memory of old keys.
pub(crate) const SESSION_REPLAY_HOURS: i64 = 7 * 24;

/// Week number of a day number: weeks since Monday 1969-12-29 (day 0,
/// 1970-01-01, is a Thursday), so each week runs Monday to Sunday.
#[must_use]
pub fn week_of_day(day: u32) -> i32 {
    i32::try_from((day + 3) / 7).unwrap_or(i32::MAX)
}

/// Oldest last-login week kept when the current week is `week`: an
/// account is deleted only when even the last day of its last-login week
/// is at least `days` days ago.
#[must_use]
pub fn oldest_kept_week(week: i32, days: u32) -> i32 {
    // Week w runs from day 7w - 3 to day 7w + 3. With the current week c,
    // at least 7(c - w) - 6 days passed since any day of w: deleted only
    // when that is >= days, i.e. c - w >= ceil((days + 6) / 7).
    let gap = i32::try_from((days + 6).div_ceil(7)).unwrap_or(i32::MAX).saturating_sub(1);
    week.saturating_sub(gap)
}

/// Confusable skeleton (UTS #39) of the canonical form of `login`: what
/// names one account, whatever the spelling.
fn login_skeleton(login: &str) -> String {
    unicode_security::skeleton(&canonical_login(login)).collect()
}

fn current_hour() -> i64 {
    i64::try_from(crate::now_ms() / 3_600_000).unwrap_or(i64::MAX)
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Option<[u8; 32]> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).ok()?;
    for p in parts {
        mac.update(p);
    }
    Some(mac.finalize().into_bytes().into())
}

impl Guichet {
    pub async fn start(config: &PlanesConfig, keys: GuichetKeys) -> PlaneResult<Arc<Self>> {
        let pool = crate::db::connect_with_timeout(&config.guichet_db, crate::db::Schema::Guichet, 16, config.db_statement_timeout_ms).await?;
        let publisher = Publisher::new(&config.vitrine_url, keys.publish.clone())?;
        // Before keys are made for today.
        let purge_clock = Arc::new(Self::load_purge_clock(&pool).await?);
        let guichet = Arc::new(Self {
            pool,
            publisher,
            allowed_origins: config.allowed_origins.clone(),
            session_ms: u64::from(config.session_days) * 86_400_000,
            registration_pow_bits: config.registration_pow_bits,
            registrations_per_hour: config.registrations_per_hour,
            config_digest: config.config_digest().map_err(PlaneError::State)?,
            issuers: Mutex::new(HashMap::new()),
            tokens: std::sync::Mutex::new(TokenCounters::new(
                config.free_tokens_per_day,
                config.tokens_per_minute,
                quota::MAX_COUNTERS,
            )),
            badge_issuers: Mutex::new(HashMap::new()),
            badge_proofs: std::sync::Mutex::new(HashMap::new()),
            inactive_account_days: config.inactive_account_days,
            connections: ConnSlots::new(config.guichet_max_connections),
            writes: AccountWrites::default(),
            purge_clock,
            write_window: Duration::from_secs(config.account_write_window_secs),
            failures: Failures::default(),
            maintenance: crate::limits::Maintenance::default(),
            registration: std::sync::atomic::AtomicU8::new(0),
            keys,
        });
        guichet.check_pepper().await?;
        guichet.save_purge_clock().await?;
        let mode: i16 = sqlx::query_scalar("SELECT registration FROM settings").fetch_one(&guichet.pool).await?;
        guichet.registration.store(u8::try_from(mode).unwrap_or(2), std::sync::atomic::Ordering::Relaxed);
        Ok(guichet)
    }

    fn counters(&self) -> std::sync::MutexGuard<'_, TokenCounters> {
        self.tokens.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn badge_counts(&self) -> std::sync::MutexGuard<'_, HashMap<(i64, u32), u32>> {
        self.badge_proofs.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Burst guard, see [`TokenCounters::burst`].
    pub(crate) fn charge_burst(&self, account: i64, context: u8, n: u32, charge: bool) -> Result<(), u32> {
        self.counters().burst(account, context, n, charge, crate::now_ms())
    }

    /// Daily quota, see [`TokenCounters::count`].
    pub(crate) fn count_issued(&self, account: i64, context: u8, day: u32, n: u32, free_only: bool) -> bool {
        self.counters().count(account, context, day, n, free_only, today())
    }

    /// Tokens counted for `(account, context, day)` since the process
    /// started.
    pub fn issued_tokens(&self, account: i64, context: u8, day: u32) -> u32 {
        self.counters().issued(account, context, day)
    }

    /// Counters not kept because the in-memory maps were full.
    pub fn untracked_token_counters(&self) -> u64 {
        self.counters().untracked()
    }

    /// Forgets the token counters of past days.
    /// Hourly: sessions whose expiry passed are deleted, and a session's
    /// memory of its last rotation is forgotten once a replay of it would
    /// be refused anyway: the old id and public key are not kept
    /// past their use.
    pub async fn purge_expired_sessions(&self) {
        let _ = sqlx::query("DELETE FROM sessions WHERE expires_hour < $1")
            .bind(self.purge_hour())
            .execute(&self.pool)
            .await;
        let _ = sqlx::query("UPDATE sessions SET previous_id = NULL, previous_public = NULL, rotated_hour = NULL WHERE rotated_hour < $1")
            .bind(self.purge_hour().saturating_sub(SESSION_REPLAY_HOURS))
            .execute(&self.pool)
            .await;
    }

    pub fn purge_quotas(&self) {
        let today = today();
        self.counters().forget_days_before(today);
        self.badge_counts().retain(|(_, d), _| *d >= today);
    }

    /// Records a successful login of `account` this week (the week
    /// only), written with the next batch.
    pub(crate) fn touch_login(&self, account: i64) {
        self.writes.touch(account, self.week_of_use());
    }

    /// The week an account used now was last used in.
    pub(crate) fn week_of_use(&self) -> i32 {
        week_of_day(self.purge_clock.day_of_use(crate::now_ms()))
    }

    /// Writes the pending sessions and login weeks now, in one
    /// transaction (otherwise done once per window, and on shutdown).
    pub async fn flush_account_writes(&self) -> PlaneResult<()> {
        Ok(self.writes.flush(&self.pool).await?)
    }

    /// Sessions and login weeks refused because the pending set was full.
    pub fn refused_account_writes(&self) -> u64 {
        self.writes.refused()
    }

    /// Login failures not counted because their map was full.
    pub fn untracked_failure_counters(&self) -> u64 {
        self.failures.untracked()
    }

    /// The purge clock as stored; at the first start the day the server
    /// last ran: the newest issuer keys are those of [`KEY_DAYS_AHEAD`] days later.
    pub(crate) async fn load_purge_clock(pool: &PgPool) -> PlaneResult<crate::db::PurgeClock> {
        let stored: Option<Vec<u8>> = sqlx::query_scalar("SELECT value FROM guichet_meta WHERE name = 'purge-clock'").fetch_optional(pool).await?;
        if let Some(stored) = stored {
            return crate::db::PurgeClock::decode(&stored).ok_or(PlaneError::State("stored purge clock"));
        }
        let day: Option<i32> = sqlx::query_scalar("SELECT max(day) - $1 FROM issuer_keys").bind(i32::try_from(KEY_DAYS_AHEAD).unwrap_or(0)).fetch_one(pool).await?;
        Ok(crate::db::PurgeClock::last_run(day.and_then(|d| u32::try_from(d).ok()).unwrap_or_else(today)))
    }

    /// Looks at the date, reads whether the operator confirmed it, and
    /// stores the purge clock (at start and hourly).
    pub async fn save_purge_clock(&self) -> PlaneResult<()> {
        self.purge_clock.time(crate::now_ms());
        let mut tx = self.pool.begin().await?;
        let stored: Option<Vec<u8>> = sqlx::query_scalar("SELECT value FROM guichet_meta WHERE name = 'purge-clock' FOR UPDATE").fetch_optional(&mut *tx).await?;
        if let Some(stored) = stored.as_deref().and_then(crate::db::PurgeClock::decode) {
            self.purge_clock.hear(&stored, crate::now_ms());
        }
        sqlx::query(STORE_PURGE_CLOCK)
            .bind(self.purge_clock.encode())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The hour the purges go by ([`crate::db::PurgeClock`]).
    fn purge_hour(&self) -> i64 {
        i64::try_from(self.purge_clock.time(crate::now_ms()) / 3_600_000).unwrap_or(0)
    }

    /// Deletes the accounts inactive for `inactive_account_days`,
    /// with everything attached to them (sessions, OPAQUE records, badges:
    /// `ON DELETE CASCADE`). Returns how many. The pending login weeks are
    /// written first, so a recent login always counts.
    pub async fn purge_inactive_accounts(&self) -> PlaneResult<u64> {
        let _writing = self.writes.hold().await;
        self.writes.flush_held(&self.pool).await?;
        let keep_from = oldest_kept_week(week_of_day(self.purge_clock.day(crate::now_ms())), self.inactive_account_days);
        let deleted = sqlx::query("DELETE FROM accounts WHERE last_login_week < $1 RETURNING id")
            .bind(keep_from)
            .fetch_all(&self.pool)
            .await?;
        for row in &deleted {
            self.writes.forget(row.try_get("id")?);
        }
        Ok(deleted.len() as u64)
    }

    /// Keyed hash of a login: HMAC-SHA-256
    /// under the pepper of the confusable skeleton (UTS #39) of its
    /// canonical form, so `paypa1` and `paypal` are one account name.
    #[must_use]
    pub fn login_key(&self, login: &str) -> [u8; 32] {
        let skeleton = login_skeleton(login);
        hmac(&self.keys.pepper[..], &[LOGIN_KEY_DOMAIN, skeleton.as_bytes()])
            .unwrap_or_else(|| qxp_core::kdf::sha256(&[LOGIN_KEY_DOMAIN, &self.keys.pepper[..], skeleton.as_bytes()]))
    }

    /// Refuses a pepper other than the one the stored login keys use.
    async fn check_pepper(&self) -> PlaneResult<()> {
        let check = hmac(&self.keys.pepper[..], &[b"qxp/guichet/pepper-check/v1"]).ok_or(PlaneError::State("pepper"))?;
        sqlx::query("INSERT INTO guichet_meta (name, value) VALUES ('pepper-check', $1) ON CONFLICT DO NOTHING")
            .bind(&check[..])
            .execute(&self.pool)
            .await?;
        let stored: Vec<u8> = sqlx::query("SELECT value FROM guichet_meta WHERE name = 'pepper-check'")
            .fetch_one(&self.pool)
            .await?
            .try_get("value")?;
        if !qxp_core::kdf::ct_eq(&stored, &check) {
            return Err(PlaneError::KeyFile("guichet.pepper".into(), "does not match the stored login keys"));
        }
        Ok(())
    }

    /// Publishes the Guichet static key in the log.
    pub async fn publish_keys(&self) -> PlaneResult<()> {
        self.publisher
            .publish(&LogEntry::PlaneKey {
                plane: 2,
                kind: 1,
                key: self.keys.noise.public().to_bytes(),
            })
            .await?;
        Ok(())
    }

    fn storage_cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.keys.storage).into())
    }

    /// Generation 0 keeps the AAD of keys stored before rotations existed.
    fn issuer_aad(context: u8, day: u32, generation: i16) -> Vec<u8> {
        let mut aad = ISSUER_KEY_AAD.to_vec();
        aad.push(context);
        aad.extend_from_slice(&day.to_be_bytes());
        if generation != 0 {
            aad.extend_from_slice(&generation.to_be_bytes());
        }
        aad
    }

    /// Creates the issuer keys of today and the next days, and the badge
    /// keys, and publishes them; returns once every key is in the log. All
    /// pending token keys go in one publication, under one signed head.
    pub async fn ensure_issuer_keys(&self) -> PlaneResult<()> {
        let today = today();
        if let Err(e) = self.replace_keys_of_forgotten_nonces(today).await {
            tracing::error!(error = %e, "token keys not replaced after the date went back");
        }
        for day in today..=today + KEY_DAYS_AHEAD {
            for context in Context::ALL {
                self.create_issuer_key(context, day).await?;
            }
        }
        self.publish_pending(&Context::ALL, today, today + KEY_DAYS_AHEAD).await?;
        self.ensure_badge_keys().await
    }

    /// With the date set back, tokens spent under the later date would
    /// pass again when their day comes: their nonces are deleted. A new
    /// generation of the keys of these days ends them.
    async fn replace_keys_of_forgotten_nonces(&self, today: u32) -> PlaneResult<()> {
        let days = self.purge_clock.spent_and_forgotten(today, KEY_DAYS_AHEAD);
        if !days.is_empty() {
            let day = |d: &u32| i32::try_from(*d).map_err(|_| PlaneError::State("day"));
            let used: Vec<i32> = sqlx::query_scalar("SELECT DISTINCT day FROM issuer_keys WHERE day BETWEEN $1 AND $2 ORDER BY day")
                .bind(day(days.start())?)
                .bind(day(days.end())?)
                .fetch_all(&self.pool)
                .await?;
            let used: Vec<u32> = used.into_iter().filter_map(|d| u32::try_from(d).ok()).collect();
            self.rotate_issuer_keys(&Context::ALL, &used).await?;
        }
        self.purge_clock.keys_renewed(today + KEY_DAYS_AHEAD);
        Ok(())
    }

    fn seal(&self, aad: &[u8], secret: &[u8]) -> PlaneResult<Vec<u8>> {
        let nonce = qxp_core::kdf::random::<24>()?;
        let sealed = self
            .storage_cipher()
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: secret, aad })
            .map_err(|_| PlaneError::State("issuer key encryption"))?;
        Ok([&nonce[..], &sealed[..]].concat())
    }

    fn open(&self, aad: &[u8], stored: &[u8]) -> PlaneResult<zeroize::Zeroizing<Vec<u8>>> {
        if stored.len() < 24 {
            return Err(PlaneError::State("issuer key record"));
        }
        self.storage_cipher()
            .decrypt(XNonce::from_slice(&stored[..24]), Payload { msg: &stored[24..], aad })
            .map(zeroize::Zeroizing::new)
            .map_err(|_| PlaneError::State("issuer key decryption"))
    }

    fn badge_aad(badge: &str, month: u32) -> Vec<u8> {
        let mut aad = BADGE_KEY_AAD.to_vec();
        aad.push(badge.len() as u8);
        aad.extend_from_slice(badge.as_bytes());
        aad.extend_from_slice(&month.to_be_bytes());
        aad
    }

    /// Creates the keys of this month and the next for seniority and every
    /// badge granted to some account, and publishes the new ones.
    pub async fn ensure_badge_keys(&self) -> PlaneResult<()> {
        let month = badge::month_of_day(today());
        let rows = sqlx::query("SELECT DISTINCT badge FROM account_badges ORDER BY badge LIMIT $1")
            .bind(MAX_BADGE_KINDS)
            .fetch_all(&self.pool)
            .await?;
        let mut badges = vec![badge::SENIORITY.to_owned()];
        for row in rows {
            let name: String = row.try_get("badge")?;
            if badge::valid_badge(&name) && !badges.contains(&name) {
                badges.push(name);
            }
        }
        let first = i32::try_from(month).map_err(|_| PlaneError::State("month"))?;
        let existing: Vec<(String, i32)> = sqlx::query("SELECT badge, month FROM badge_keys WHERE month BETWEEN $1 AND $2")
            .bind(first)
            .bind(first + 1)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| Ok::<_, sqlx::Error>((r.try_get::<String, _>("badge")?, r.try_get::<i32, _>("month")?)))
            .collect::<Result<_, sqlx::Error>>()?;
        for name in &badges {
            for m in [month, month + 1] {
                if existing.iter().any(|(b, k)| b == name && i64::from(*k) == i64::from(m)) {
                    continue;
                }
                let pair = IssuerSecret::generate()?;
                let sealed = self.seal(&Self::badge_aad(name, m), &pair.to_der()?)?;
                // Another instance may create it first: theirs is kept.
                sqlx::query(
                    "INSERT INTO badge_keys (badge, month, secret_enc, spki) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                )
                .bind(name)
                .bind(i32::try_from(m).map_err(|_| PlaneError::State("month"))?)
                .bind(sealed)
                .bind(pair.spki()?)
                .execute(&self.pool)
                .await?;
            }
        }
        let rows = sqlx::query(
            "SELECT badge, month, spki FROM badge_keys WHERE NOT published AND month BETWEEN $1 AND $2 ORDER BY month, badge",
        )
        .bind(first)
        .bind(first + 1)
        .fetch_all(&self.pool)
        .await?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in &rows {
            entries.push(LogEntry::BadgeKey {
                badge: row.try_get("badge")?,
                month: u32::try_from(row.try_get::<i32, _>("month")?).map_err(|_| PlaneError::State("month"))?,
                spki: row.try_get("spki")?,
            });
        }
        for chunk in entries.chunks(crate::vitrine::MAX_BATCH) {
            self.publisher.publish_batch(chunk).await?;
            for entry in chunk {
                if let LogEntry::BadgeKey { badge, month, .. } = entry {
                    sqlx::query("UPDATE badge_keys SET published = TRUE WHERE badge = $1 AND month = $2")
                        .bind(badge)
                        .bind(i32::try_from(*month).map_err(|_| PlaneError::State("month"))?)
                        .execute(&self.pool)
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// The published key of `(badge, month)`.
    pub(crate) async fn badge_issuer(&self, badge: &str, month: u32) -> PlaneResult<Arc<IssuerSecret>> {
        let id = (badge.to_owned(), month);
        if let Some(k) = self.badge_issuers.lock().await.get(&id) {
            return Ok(k.clone());
        }
        let row = sqlx::query("SELECT secret_enc FROM badge_keys WHERE badge = $1 AND month = $2 AND published")
            .bind(badge)
            .bind(i32::try_from(month).map_err(|_| PlaneError::State("month"))?)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(PlaneError::State("badge key not published"))?;
        let der = self.open(&Self::badge_aad(badge, month), &row.try_get::<Vec<u8>, _>("secret_enc")?)?;
        let key = Arc::new(IssuerSecret::from_der(&der)?);
        let mut cache = self.badge_issuers.lock().await;
        cache.retain(|(_, m), _| m + 1 >= month);
        cache.insert(id, key.clone());
        Ok(key)
    }

    /// Whether `account` holds `badge` today: seniority from the creation
    /// day, any other badge from its grants.
    pub(crate) async fn entitled(&self, account: i64, badge: &str, today: u32) -> Result<bool, sqlx::Error> {
        if badge == badge::SENIORITY {
            let created: Option<i32> = sqlx::query("SELECT created_day FROM accounts WHERE id = $1")
                .bind(account)
                .fetch_optional(&self.pool)
                .await?
                .map(|r| r.try_get("created_day"))
                .transpose()?;
            return Ok(created.is_some_and(|d| i64::from(d) + i64::from(badge::SENIORITY_DAYS) <= i64::from(today)));
        }
        Ok(sqlx::query("SELECT 1 FROM account_badges WHERE account_id = $1 AND badge = $2")
            .bind(account)
            .bind(badge)
            .fetch_optional(&self.pool)
            .await?
            .is_some())
    }

    /// Counts `n` badge proofs of `account` today if they fit the daily
    /// bound; returns whether they were counted.
    pub(crate) fn count_badge_proofs(&self, account: i64, today: u32, n: u32) -> bool {
        let mut counts = self.badge_counts();
        if counts.len() >= quota::MAX_COUNTERS && !counts.contains_key(&(account, today)) {
            counts.retain(|(_, d), _| *d >= today);
        }
        let total = counts.get(&(account, today)).copied().unwrap_or(0).saturating_add(n);
        if total > BADGE_PROOFS_PER_DAY {
            return false;
        }
        // Past the bound a counter is not kept (more generous, never
        // stricter), as for token counters.
        if counts.len() < quota::MAX_COUNTERS || counts.contains_key(&(account, today)) {
            counts.insert((account, today), total);
        }
        true
    }

    async fn ensure_issuer_key(&self, context: Context, day: u32) -> PlaneResult<()> {
        self.create_issuer_key(context, day).await?;
        self.publish_pending(&[context], day, day).await
    }

    /// Creates (unpublished) generation 0 of `(context, day)` if absent.
    async fn create_issuer_key(&self, context: Context, day: u32) -> PlaneResult<()> {
        let day_i = i32::try_from(day).map_err(|_| PlaneError::State("day"))?;
        let exists = sqlx::query("SELECT 1 FROM issuer_keys WHERE context = $1 AND day = $2")
            .bind(i16::from(context.code()))
            .bind(day_i)
            .fetch_optional(&self.pool)
            .await?
            .is_some();
        if !exists {
            // Another instance may create it first: theirs is kept.
            self.store_key(context, day, 0).await?;
        }
        Ok(())
    }

    /// Creates and stores (unpublished) the key of `(context, day,
    /// generation)`; false when that generation already exists.
    async fn store_key(&self, context: Context, day: u32, generation: i16) -> PlaneResult<bool> {
        let code = context.code();
        let day_i = i32::try_from(day).map_err(|_| PlaneError::State("day"))?;
        let pair = IssuerSecret::generate()?;
        let der = pair.to_der()?;
        let spki = pair.spki()?;
        let nonce_bytes = qxp_core::kdf::random::<24>()?;
        let sealed = self
            .storage_cipher()
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &der,
                    aad: &Self::issuer_aad(code, day, generation),
                },
            )
            .map_err(|_| PlaneError::State("issuer key encryption"))?;
        let mut stored = nonce_bytes.to_vec();
        stored.extend_from_slice(&sealed);
        let done = sqlx::query(
            "INSERT INTO issuer_keys (context, day, generation, secret_enc, spki) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT DO NOTHING",
        )
        .bind(i16::from(code))
        .bind(day_i)
        .bind(generation)
        .bind(stored)
        .bind(&spki)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Publishes the unpublished generations of `contexts` for the days
    /// `first..=last`, in one batch (generations in order).
    async fn publish_pending(&self, contexts: &[Context], first: u32, last: u32) -> PlaneResult<()> {
        let codes: Vec<i16> = contexts.iter().map(|c| i16::from(c.code())).collect();
        let first = i32::try_from(first).map_err(|_| PlaneError::State("day"))?;
        let last = i32::try_from(last).map_err(|_| PlaneError::State("day"))?;
        let rows = sqlx::query(
            "SELECT context, day, generation, spki FROM issuer_keys
             WHERE NOT published AND context = ANY($1) AND day BETWEEN $2 AND $3
             ORDER BY day, context, generation",
        )
        .bind(&codes)
        .bind(first)
        .bind(last)
        .fetch_all(&self.pool)
        .await?;
        if rows.is_empty() {
            return Ok(());
        }
        let mut entries = Vec::with_capacity(rows.len());
        let mut ids = Vec::with_capacity(rows.len());
        for row in rows {
            let context: i16 = row.try_get("context")?;
            let day: i32 = row.try_get("day")?;
            let generation: i16 = row.try_get("generation")?;
            entries.push(LogEntry::TokenKey {
                context: u8::try_from(context).map_err(|_| PlaneError::State("context"))?,
                day: u32::try_from(day).map_err(|_| PlaneError::State("day"))?,
                generation: u8::try_from(generation).map_err(|_| PlaneError::State("generation"))?,
                spki: row.try_get("spki")?,
            });
            ids.push((context, day, generation));
        }
        self.publisher.publish_batch(&entries).await?;
        for (context, day, generation) in ids {
            sqlx::query("UPDATE issuer_keys SET published = TRUE WHERE context = $1 AND day = $2 AND generation = $3")
                .bind(context)
                .bind(day)
                .bind(generation)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Emergency rotation: a new key generation for each
    /// `(context, day)`, published in the log, used from now on by the
    /// Guichet; the Poste refuses tokens of older generations once it sees
    /// the new entry (within a minute), and clients drop them and refill.
    /// Without a rotation, tokens issued before a ban or a deletion stay
    /// valid on their day and the next (at most 48 hours).
    /// Returns the new generations.
    pub async fn rotate_issuer_keys(&self, contexts: &[Context], days: &[u32]) -> PlaneResult<Vec<(Context, u32, u8)>> {
        let mut out = Vec::new();
        for day in days {
            for context in contexts {
                self.ensure_issuer_key(*context, *day).await?;
                let row = sqlx::query("SELECT max(generation) AS g FROM issuer_keys WHERE context = $1 AND day = $2")
                    .bind(i16::from(context.code()))
                    .bind(i32::try_from(*day).map_err(|_| PlaneError::State("day"))?)
                    .fetch_one(&self.pool)
                    .await?;
                let next = row.try_get::<Option<i16>, _>("g")?.unwrap_or(0) + 1;
                if next >= i16::from(qxp_core::translog::MAX_GENERATIONS) {
                    return Err(PlaneError::State("too many rotations for this day"));
                }
                if !self.store_key(*context, *day, next).await? {
                    return Err(PlaneError::State("concurrent rotation"));
                }
                self.publish_pending(&[*context], *day, *day).await?;
                out.push((*context, *day, u8::try_from(next).map_err(|_| PlaneError::State("generation"))?));
            }
        }
        Ok(out)
    }

    /// Issuer key of `(context, day)`: its latest published generation.
    async fn issuer(&self, context: Context, day: u32) -> PlaneResult<Arc<IssuerSecret>> {
        let row = sqlx::query(
            "SELECT generation, secret_enc FROM issuer_keys WHERE context = $1 AND day = $2 AND published
             ORDER BY generation DESC LIMIT 1",
        )
        .bind(i16::from(context.code()))
        .bind(i32::try_from(day).map_err(|_| PlaneError::State("day"))?)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(PlaneError::State("issuer key not published"))?;
        let generation: i16 = row.try_get("generation")?;
        let id = (context.code(), day, generation);
        if let Some(k) = self.issuers.lock().await.get(&id) {
            return Ok(k.clone());
        }
        let stored: Vec<u8> = row.try_get("secret_enc")?;
        if stored.len() < 24 {
            return Err(PlaneError::State("issuer key record"));
        }
        let der = zeroize::Zeroizing::new(
            self.storage_cipher()
                .decrypt(
                    XNonce::from_slice(&stored[..24]),
                    Payload {
                        msg: &stored[24..],
                        aad: &Self::issuer_aad(context.code(), day, generation),
                    },
                )
                .map_err(|_| PlaneError::State("issuer key decryption"))?,
        );
        let key = Arc::new(IssuerSecret::from_der(&der)?);
        let mut cache = self.issuers.lock().await;
        let today = today();
        cache.retain(|(c, d, g), _| d + 1 >= today && !(*c == context.code() && *d == day && *g < generation));
        cache.insert(id, key.clone());
        Ok(key)
    }

    /// Decrypts every stored issuer key (all days and generations) and
    /// checks it against its stored public key: an operator self-check
    /// after a restore. Returns how many keys were checked.
    pub async fn verify_stored_issuer_keys(&self) -> PlaneResult<usize> {
        let rows = sqlx::query("SELECT context, day, generation, secret_enc, spki FROM issuer_keys ORDER BY day, context, generation")
            .fetch_all(&self.pool)
            .await?;
        for row in &rows {
            let context = u8::try_from(row.try_get::<i16, _>("context")?).map_err(|_| PlaneError::State("context"))?;
            let day = u32::try_from(row.try_get::<i32, _>("day")?).map_err(|_| PlaneError::State("day"))?;
            let generation: i16 = row.try_get("generation")?;
            let stored: Vec<u8> = row.try_get("secret_enc")?;
            if stored.len() < 24 {
                return Err(PlaneError::State("issuer key record"));
            }
            let der = zeroize::Zeroizing::new(
                self.storage_cipher()
                    .decrypt(
                        XNonce::from_slice(&stored[..24]),
                        Payload {
                            msg: &stored[24..],
                            aad: &Self::issuer_aad(context, day, generation),
                        },
                    )
                    .map_err(|_| PlaneError::State("issuer key decryption"))?,
            );
            let key = IssuerSecret::from_der(&der)?;
            if key.spki()? != row.try_get::<Vec<u8>, _>("spki")? {
                return Err(PlaneError::State("issuer key does not match its public key"));
            }
        }
        Ok(rows.len())
    }

    /// Runs the key manager (hourly) and the batch writer until the
    /// process exits.
    pub fn spawn_tasks(self: &Arc<Self>) {
        let writer = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tokio::time::sleep(writer.write_window) => {}
                    () = writer.writes.full.notified() => {}
                }
                if let Err(e) = writer.flush_account_writes().await {
                    tracing::error!(error = %e, "account batch write failed");
                }
            }
        });
        let guichet = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3_600));
            loop {
                interval.tick().await;
                if let Err(e) = guichet.ensure_issuer_keys().await {
                    tracing::error!(error = %e, "issuer key rotation failed");
                }
                let hour = i64::try_from(crate::now_ms() / 3_600_000).unwrap_or(i64::MAX);
                guichet.failures.purge(hour);
                guichet.purge_quotas();
                if let Err(e) = guichet.save_purge_clock().await {
                    tracing::error!(error = %e, "purge clock not stored");
                }
                let hour = guichet.purge_hour();
                // Rows of versions that wrote the failures to the database.
                let _ = sqlx::query("DELETE FROM auth_failures WHERE hour < $1")
                    .bind(hour - 1)
                    .execute(&guichet.pool)
                    .await;
                guichet.purge_expired_sessions().await;
                let _ = sqlx::query("DELETE FROM registrations WHERE hour < $1")
                    .bind(hour - 1)
                    .execute(&guichet.pool)
                    .await;
                let _ = sqlx::query("DELETE FROM invites WHERE expires_day < $1")
                    .bind(i32::try_from(hour / 24).unwrap_or(0))
                    .execute(&guichet.pool)
                    .await;
                if let Err(e) = guichet.purge_inactive_accounts().await {
                    tracing::error!(error = %e, "inactive account purge failed");
                }
            }
        });
    }

    pub(crate) fn welcome(&self) -> Welcome {
        plane_welcome(TIERS[2], 0, 0, self.config_digest)
    }

    /// Keyed hash of a login for the failure counter (no clear login in
    /// that table). Over the skeleton, as accounts are found: otherwise each look-alike spelling of one account name
    /// would bring its own free attempts.
    fn failure_key(&self, login: &str) -> [u8; 32] {
        let skeleton = login_skeleton(login);
        // HMAC-SHA-256 takes keys of any length; the fallback is never used.
        hmac(&self.keys.failures[..], &[b"qxp/guichet/failures/v1", skeleton.as_bytes()])
            .unwrap_or_else(|| qxp_core::kdf::sha256(&[b"qxp/guichet/failures/v1", skeleton.as_bytes()]))
    }

    /// Failed attempts for `login` this hour.
    pub fn failures(&self, login: &str) -> i32 {
        self.failures.get(&self.failure_key(login), current_hour(), FREE_FAILURES_PER_HOUR)
    }

    /// Proof of work a login attempt needs after
    /// `failures` failures this hour.
    #[must_use]
    pub fn login_pow_bits(failures: i32) -> u8 {
        if failures < FREE_FAILURES_PER_HOUR {
            return 0;
        }
        let extra = u8::try_from(failures - FREE_FAILURES_PER_HOUR).unwrap_or(u8::MAX);
        LOGIN_POW_BASE_BITS.saturating_add(extra).min(LOGIN_POW_MAX_BITS)
    }

    /// Proof of work of a registration given those of the hour:
    /// one more bit each time they double beyond 32, and one more
    /// each time the room left in the hour's budget halves past its
    /// middle, so that whoever wants to use up the budget pays for it
    /// more and more.
    #[must_use]
    pub fn registration_pow_bits(&self, registrations: i64) -> u8 {
        let cap = i64::from(self.registrations_per_hour);
        let left = cap.saturating_sub(registrations);
        if left <= 0 {
            return qxp_core::pow::MAX_BITS;
        }
        let mut bits = self.registration_pow_bits;
        let mut n = registrations;
        while n >= REGISTRATIONS_FREE_PER_HOUR {
            bits = bits.saturating_add(1);
            n /= 2;
        }
        let mut room = left;
        while room.saturating_mul(2) <= cap {
            bits = bits.saturating_add(1);
            room *= 2;
        }
        bits.min(qxp_core::pow::MAX_BITS)
    }

    /// Registrations of this hour.
    pub(crate) async fn registrations(&self) -> Result<i64, sqlx::Error> {
        let hour = i64::try_from(crate::now_ms() / 3_600_000).unwrap_or(i64::MAX);
        let row = sqlx::query("SELECT count FROM registrations WHERE hour = $1")
            .bind(hour)
            .fetch_optional(&self.pool)
            .await?;
        Ok(match row {
            Some(r) => i64::from(r.try_get::<i32, _>("count")?),
            None => 0,
        })
    }

    /// Whether the hour's budget of new accounts is spent.
    pub(crate) fn registrations_spent(&self, registrations: i64) -> bool {
        registrations >= i64::from(self.registrations_per_hour)
    }

    /// Charges the global registration budget of the hour, in the
    /// transaction that writes the account; false when spent.
    pub(crate) async fn charge_registration(&self, tx: &mut sqlx::PgConnection) -> Result<bool, sqlx::Error> {
        let hour = i64::try_from(crate::now_ms() / 3_600_000).unwrap_or(i64::MAX);
        let row = sqlx::query(
            "INSERT INTO registrations (hour, count) VALUES ($1, 1)
             ON CONFLICT (hour) DO UPDATE SET count = registrations.count + 1
             WHERE registrations.count < $2
             RETURNING count",
        )
        .bind(hour)
        .bind(i32::try_from(self.registrations_per_hour).unwrap_or(i32::MAX))
        .fetch_optional(tx)
        .await?;
        Ok(row.is_some())
    }

    /// A successful login does not count against the limit.
    pub(crate) fn forgive_attempt(&self, login: &str) {
        self.failures.forgive(&self.failure_key(login), current_hour());
    }

    pub(crate) fn record_failure(&self, login: &str) {
        self.failures.record(self.failure_key(login), current_hour());
    }

    /// Badges the account `login` is entitled to, sorted.
    pub async fn account_badges(&self, login: &str) -> PlaneResult<Vec<String>> {
        let rows = sqlx::query(
            "SELECT b.badge FROM account_badges b JOIN accounts a ON a.id = b.account_id
             WHERE a.login_key = $1 ORDER BY b.badge",
        )
        .bind(&self.login_key(login)[..])
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| r.try_get("badge")).collect::<Result<_, _>>()?)
    }
}

/// Routes of the Guichet.
pub fn router(guichet: Arc<Guichet>) -> Router {
    Router::new()
        .route("/v2/guichet/rpc", get(upgrade))
        .route("/v2/guichet/healthz", get(healthz))
        .with_state(guichet)
}

async fn upgrade(State(guichet): State<Arc<Guichet>>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    if let Err(status) = check_upgrade(&headers, &guichet.allowed_origins) {
        return status.into_response();
    }
    if let Some(refusal) = guichet.maintenance.refusal() {
        return refusal;
    }
    let Some(slot) = guichet.connections.take() else {
        return busy();
    };
    ws.protocols([qxp_wire::SUBPROTOCOL])
        .read_buffer_size(crate::ws::READ_BUFFER)
        .write_buffer_size(crate::ws::WRITE_BUFFER)
        .max_write_buffer_size(crate::ws::MAX_WRITE_BUFFER)
        .max_message_size(RPC_MAX_FRAME)
        .max_frame_size(RPC_MAX_FRAME)
        .on_upgrade(move |socket| async move {
            rpc::serve(guichet, Conn::new(socket)).await;
            drop(slot);
        })
}

async fn healthz(State(guichet): State<Arc<Guichet>>) -> Response {
    crate::health(&guichet.pool).await
}

#[cfg(test)]
mod tests {
    use super::{oldest_kept_week, week_of_day};

    /// bounds over every pair of days: never deleted before
    /// `days` days without a login, always deleted after `days` + 13.
    #[test]
    fn inactivity_weeks_bound_the_deletion_delay() {
        assert_eq!(week_of_day(0), 0); // Thursday 1970-01-01
        assert_eq!(week_of_day(3), 0); // Sunday 1970-01-04
        assert_eq!(week_of_day(4), 1); // Monday 1970-01-05
        for days in [7_u32, 30, 180, 365] {
            for now in 1_000..1_030_u32 {
                for last in (now - days - 20)..=now {
                    let deleted = week_of_day(last) < oldest_kept_week(week_of_day(now), days);
                    if deleted {
                        assert!(now - last >= days, "deleted after {} < {days} days", now - last);
                    }
                    if now - last >= days + 13 {
                        assert!(deleted, "kept after {} days ({days})", now - last);
                    }
                }
            }
        }
    }
}

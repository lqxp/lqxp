//! Server administration API: aggregate counters
//! and the few operator actions that name no user, on a listener of its
//! own, every request signed by an operator key.
//!
//! Nothing here returns or stores an account, login, session, token,
//! label, object, call or address: only totals the planes already keep,
//! settings, and reports sealed for the admin device that asks.

pub mod audit;
pub mod auth;
mod reports;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;
use qxp_wire::body::ErrorCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

use crate::guichet::registration::{RegistrationMode, MAX_INVITES_PER_REQUEST, MAX_INVITE_DAYS};
use crate::guichet::Guichet;
use crate::poste::Poste;
use crate::studio::Studio;
use crate::vitrine::Vitrine;
use crate::{now_ms, PlaneError, PlaneResult, PlanesConfig};

pub const MAX_ADMIN_KEYS: usize = 16;
/// Largest admin request body (a channel entry in base64 fits).
pub const MAX_BODY: usize = 128 * 1024;
/// One sample a minute for a day.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(60);
pub const SERIES_LEN: usize = 1_440;
pub const MAX_SERVER_BADGES: i64 = 16;
/// Most badges one account holds (the Guichet reads 17 rows to tell).
pub const MAX_ACCOUNT_BADGES: i64 = 16;
/// Longest login accepted in a path.
const MAX_LOGIN_LEN: usize = 64;
/// Per-minute event counts below this are shown as "<5": on a quiet
/// server a count of one or two is one person's action.
pub const MIN_BUCKET: u64 = 5;
/// The audit head goes to the Vitrine log once an hour.
const AUDIT_PUBLISH_MINUTES: u64 = 60;

/// Events of one minute, shown only from [`MIN_BUCKET`] on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventCount(pub u64);

impl Serialize for EventCount {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0 < MIN_BUCKET {
            serializer.serialize_str("<5")
        } else {
            serializer.serialize_u64(self.0)
        }
    }
}
/// Built-in trust badges: never created, removed or sold.
pub const RESERVED_BADGES: [&str; 3] = ["admin", "staff", "system"];
const MAX_RETRY_AFTER_S: u32 = 3_600;

/// The operator who signed the request (SHA-256 of the public key).
#[derive(Clone, Copy)]
struct Operator([u8; 32]);

/// One minute of the series: open connections at the sample, events
/// during the minute.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct Sample {
    pub minute: u64,
    pub guichet: usize,
    pub poste_rpc: usize,
    pub feed: usize,
    pub studio_members: usize,
    pub deposits: EventCount,
    pub errors: EventCount,
    pub witness_failures: EventCount,
}

#[derive(Clone, Copy, Default)]
struct Totals {
    deposits: u64,
    errors: u64,
    witness_failures: u64,
}

pub struct Admin {
    guichet: Arc<Guichet>,
    poste: Arc<Poste>,
    vitrine: Arc<Vitrine>,
    studio: Arc<Studio>,
    config: PlanesConfig,
    verifier: auth::Verifier,
    audit: audit::AuditLog,
    started: Instant,
    series: std::sync::Mutex<(VecDeque<Sample>, Option<Totals>)>,
    /// Size of the audit head last published in the Vitrine log.
    audit_published: std::sync::atomic::AtomicU64,
}

fn errors_total() -> u64 {
    crate::ws::ERRORS_SENT.iter().map(|c| c.load(Ordering::Relaxed)).sum()
}

impl Admin {
    pub fn new(
        config: &PlanesConfig,
        guichet: Arc<Guichet>,
        poste: Arc<Poste>,
        vitrine: Arc<Vitrine>,
        studio: Arc<Studio>,
    ) -> PlaneResult<Arc<Self>> {
        let keys = config.admin_public_keys().map_err(PlaneError::State)?;
        let seed = crate::keys::secret32(&config.key_dir, audit::AUDIT_KEY_FILE, true)?;
        let audit = audit::AuditLog::new(guichet.pool.clone(), qxp_core::sig::MlDsa65Key::from_seed(&seed));
        Ok(Arc::new(Self {
            guichet,
            poste,
            vitrine,
            studio,
            config: config.clone(),
            verifier: auth::Verifier::new(keys),
            audit,
            started: Instant::now(),
            series: std::sync::Mutex::new((VecDeque::with_capacity(SERIES_LEN), None)),
            audit_published: std::sync::atomic::AtomicU64::new(0),
        }))
    }

    /// Samples the series every minute, publishes the audit head every
    /// hour (at start too) and drops the readers of reports that are not
    /// admins any more, until the process exits.
    pub fn spawn_tasks(self: &Arc<Self>) {
        let admin = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(SAMPLE_EVERY);
            let mut minute = 0_u64;
            loop {
                interval.tick().await;
                admin.sample().await;
                minute = minute.wrapping_add(1);
                if minute % AUDIT_PUBLISH_MINUTES == 1 {
                    if let Err(e) = admin.publish_audit_head().await {
                        tracing::error!(error = %e, "audit head not published");
                    }
                }
                if let Err(e) = admin.refresh_report_readers().await {
                    tracing::error!(error = %e, "report readers not refreshed");
                }
            }
        });
    }

    /// Adds one sample to the series (the first call only sets the base).
    pub async fn sample(&self) {
        let totals = Totals {
            deposits: self.poste.hub.snapshot().await.next_seq,
            errors: errors_total(),
            witness_failures: self.poste.hub.witness_failures.load(Ordering::Relaxed),
        };
        let sample = Sample {
            minute: now_ms() / 60_000,
            guichet: self.guichet.connections.open(),
            poste_rpc: self.poste.rpc_connections.open(),
            feed: self.poste.feed_connections.open(),
            studio_members: self.studio.active_members(),
            ..Sample::default()
        };
        let mut series = self.series.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (ring, last) = &mut *series;
        if let Some(prev) = last.replace(totals) {
            if ring.len() == SERIES_LEN {
                ring.pop_front();
            }
            ring.push_back(Sample {
                deposits: EventCount(totals.deposits.saturating_sub(prev.deposits)),
                errors: EventCount(totals.errors.saturating_sub(prev.errors)),
                witness_failures: EventCount(totals.witness_failures.saturating_sub(prev.witness_failures)),
                ..sample
            });
        }
    }

    /// Publishes the audit log head in the Vitrine log when it moved since
    /// the last publication; the head published, if any.
    pub async fn publish_audit_head(&self) -> PlaneResult<Option<audit::AuditHead>> {
        let head = self.audit.head().await?;
        if head.size == 0 || self.audit_published.load(Ordering::Relaxed) == head.size {
            return Ok(None);
        }
        self.guichet
            .publisher
            .publish(&qxp_core::translog::LogEntry::AdminAuditHead {
                size: head.size,
                head: head.head,
            })
            .await?;
        self.audit_published.store(head.size, Ordering::Relaxed);
        Ok(Some(head))
    }

    /// Stores the nonce of an accepted request until its expiry; false when
    /// it was already used (a replay, maybe across a restart).
    async fn keep_nonce(&self, headers: &axum::http::HeaderMap) -> PlaneResult<bool> {
        let field = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default();
        let nonce = hex::decode(field(auth::HEADER_NONCE)).map_err(|_| PlaneError::State("nonce"))?;
        let expiry: i64 = field(auth::HEADER_EXPIRY).parse().map_err(|_| PlaneError::State("expiry"))?;
        // A day more: a date a little ahead may be set back.
        let past = i64::try_from(self.guichet.purge_clock.time(now_ms()).saturating_sub(86_400_000)).unwrap_or(0);
        sqlx::query("DELETE FROM admin_nonces WHERE expiry_ms < $1").bind(past).execute(&self.guichet.pool).await?;
        let inserted = sqlx::query("INSERT INTO admin_nonces (request_nonce, expiry_ms) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(&nonce)
            .bind(expiry)
            .execute(&self.guichet.pool)
            .await?;
        if inserted.rows_affected() == 0 {
            self.verifier.refusals.replay.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(inserted.rows_affected() == 1)
    }

    async fn record(&self, operator: Operator, action: &str, detail: serde_json::Value) -> Result<(), Fail> {
        self.audit.append(&operator.0, action, &detail).await?;
        Ok(())
    }
}

/// Routes of the admin listener, all behind the signature check.
pub fn router(admin: Arc<Admin>) -> Router {
    Router::new()
        .route("/admin/v1/overview", get(overview))
        .route("/admin/v1/series", get(series))
        .route("/admin/v1/limits", get(limits))
        .route("/admin/v1/registration", get(registration).put(set_registration))
        .route("/admin/v1/invites", get(invites).post(issue_invites).delete(revoke_invites))
        .route("/admin/v1/badges", get(badges).post(add_badge))
        .route("/admin/v1/badges/{badge}", delete(remove_badge))
        .route("/admin/v1/accounts/{login}/badges", get(account_badges))
        .route("/admin/v1/accounts/{login}/badges/{badge}", post(grant_badge).delete(revoke_badge))
        .route("/admin/v1/channels", get(channels))
        .route("/admin/v1/channels/{id}/entries", post(append_entry))
        .route("/admin/v1/witnesses", get(witnesses))
        .route("/admin/v1/maintenance", get(maintenance).put(set_maintenance))
        .route("/admin/v1/report-key", put(reports::put_key))
        .route("/admin/v1/reports", get(reports::list))
        .route("/admin/v1/reports/waiting", get(reports::waiting))
        .route("/admin/v1/reports/{id}", post(reports::mark).delete(reports::erase))
        .route("/admin/v1/audit", get(audit_log))
        .layer(middleware::from_fn_with_state(admin.clone(), authenticate))
        .layer(cors(&admin.config.allowed_origins))
        .with_state(admin)
}

/// The web client's admin section calls this listener from its own origin:
/// CORS for the configured web origins only. The signature is the
/// only credential (no cookie), and a preflight never reaches a route.
fn cors(origins: &[String]) -> tower_http::cors::CorsLayer {
    use axum::http::{header::CONTENT_TYPE, HeaderName, HeaderValue, Method};
    let origins: Vec<HeaderValue> = origins.iter().filter_map(|o| HeaderValue::from_str(o).ok()).collect();
    tower_http::cors::CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            CONTENT_TYPE,
            HeaderName::from_static(auth::HEADER_KEY),
            HeaderName::from_static(auth::HEADER_NONCE),
            HeaderName::from_static(auth::HEADER_EXPIRY),
            HeaderName::from_static(auth::HEADER_SIGNATURE),
        ])
}

async fn authenticate(State(admin): State<Arc<Admin>>, request: Request, next: Next) -> Response {
    let (mut parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, MAX_BODY).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    match admin.verifier.check(parts.method.as_str(), path, &parts.headers, &body, now_ms()) {
        Ok(operator) => {
            // The in-memory set ends at a restart; the database keeps each
            // nonce until its expiry, so a request is never replayed.
            match admin.keep_nonce(&parts.headers).await {
                Ok(true) => {}
                Ok(false) => return StatusCode::UNAUTHORIZED.into_response(),
                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            }
            parts.extensions.insert(Operator(operator));
            next.run(Request::from_parts(parts, Body::from(body))).await
        }
        Err(auth::Refusal::Busy) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(_) => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// Failure of an admin request. Details stay in the server log.
#[derive(Debug)]
enum Fail {
    Bad(&'static str),
    Conflict(&'static str),
    NotFound,
    Internal,
}

impl From<PlaneError> for Fail {
    fn from(e: PlaneError) -> Self {
        tracing::error!(error = %e, "admin request failed");
        Self::Internal
    }
}

impl From<sqlx::Error> for Fail {
    fn from(e: sqlx::Error) -> Self {
        PlaneError::from(e).into()
    }
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        match self {
            Self::Bad(why) => (StatusCode::BAD_REQUEST, why).into_response(),
            Self::Conflict(why) => (StatusCode::CONFLICT, why).into_response(),
            Self::NotFound => StatusCode::NOT_FOUND.into_response(),
            Self::Internal => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
}

type Reply<T> = Result<Json<T>, Fail>;

#[derive(Serialize)]
pub struct Connections {
    pub guichet: usize,
    pub poste_rpc: usize,
    pub feed: usize,
    pub studio_members: usize,
    pub studio_calls: usize,
}

#[derive(Serialize)]
pub struct ConnectionsRefused {
    pub guichet: u64,
    pub poste_rpc: u64,
    pub feed: u64,
}

#[derive(Serialize)]
pub struct FeedView {
    pub epoch: u64,
    pub next_seq: u64,
    pub late_subscribers: u64,
    pub watched_labels: usize,
}

#[derive(Serialize)]
pub struct ObjectsView {
    pub stored: u64,
    pub served: u64,
    pub erased_at_last_read: u64,
    pub deleted: u64,
}

#[derive(Serialize)]
pub struct WitnessProgress {
    /// Public key (base64).
    pub key: String,
    pub cosigned_size: u64,
    /// Log heads not yet cosigned by this witness.
    pub lag: u64,
}

#[derive(Serialize)]
pub struct WitnessView {
    pub feed_failures: u64,
    pub log_size: u64,
    pub witnesses: Vec<WitnessProgress>,
}

#[derive(Serialize)]
pub struct ChannelView {
    pub id: String,
    pub feed_id: u32,
    pub size: u64,
    pub appended: u64,
    pub throttled: u64,
}

#[derive(Serialize)]
pub struct Overview {
    pub version: &'static str,
    pub uptime_s: u64,
    pub connections: Connections,
    pub connections_refused: ConnectionsRefused,
    pub feed: FeedView,
    pub objects: ObjectsView,
    pub errors_by_code: BTreeMap<String, u64>,
    pub witness: WitnessView,
    pub channel: Option<ChannelView>,
    pub accounts_total: i64,
    pub db_bytes: i64,
    pub registration: RegistrationMode,
    pub invites_outstanding: i64,
    /// Reports the asking device has not marked done.
    pub reports_open: i64,
    /// `Retry-After` seconds while maintenance is on.
    pub maintenance: Option<u32>,
    pub auth_refusals: auth::RefusalCounts,
    /// The latest minute of the series.
    pub last_minute: Option<Sample>,
}

impl Admin {
    async fn witness_view(&self) -> PlaneResult<WitnessView> {
        let log_size = self.vitrine.head().await.tree_size;
        let witnesses = self
            .vitrine
            .witness_progress()
            .await?
            .into_iter()
            .map(|(key, cosigned_size)| WitnessProgress {
                key,
                cosigned_size,
                lag: log_size.saturating_sub(cosigned_size),
            })
            .collect();
        Ok(WitnessView {
            feed_failures: self.poste.hub.witness_failures.load(Ordering::Relaxed),
            log_size,
            witnesses,
        })
    }

    async fn channel_views(&self) -> Vec<ChannelView> {
        let Some(hub) = &self.poste.channel else {
            return Vec::new();
        };
        vec![ChannelView {
            id: hex::encode(hub.channel().0),
            feed_id: hub.feed_id(),
            size: hub.size().await,
            appended: hub.stats.appended(),
            throttled: hub.stats.throttled(),
        }]
    }
}

async fn overview(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>) -> Reply<Overview> {
    let snap = admin.poste.hub.snapshot().await;
    let objects = &admin.poste.objects;
    let errors_by_code = crate::ws::ERRORS_SENT
        .iter()
        .enumerate()
        .filter_map(|(code, count)| {
            let code = ErrorCode::from_u16(u16::try_from(code).ok()?)?;
            Some((format!("{code:?}").to_lowercase(), count.load(Ordering::Relaxed)))
        })
        .collect();
    let accounts_total: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts").fetch_one(&admin.guichet.pool).await?;
    let db_bytes: i64 =
        sqlx::query_scalar("SELECT pg_database_size(current_database())").fetch_one(&admin.guichet.pool).await?;
    let reports_open = i64::from(admin.poste.reports_waiting(&op.0).await?.count);
    let overview = Overview {
        version: env!("CARGO_PKG_VERSION"),
        uptime_s: admin.started.elapsed().as_secs(),
        connections: Connections {
            guichet: admin.guichet.connections.open(),
            poste_rpc: admin.poste.rpc_connections.open(),
            feed: admin.poste.feed_connections.open(),
            studio_members: admin.studio.active_members(),
            studio_calls: admin.studio.active_calls(),
        },
        connections_refused: ConnectionsRefused {
            guichet: admin.guichet.connections.refused(),
            poste_rpc: admin.poste.rpc_connections.refused(),
            feed: admin.poste.feed_connections.refused(),
        },
        feed: FeedView {
            epoch: snap.epoch,
            next_seq: snap.next_seq,
            late_subscribers: admin.poste.late_subscribers.load(Ordering::Relaxed),
            watched_labels: admin.poste.watched_labels(),
        },
        objects: ObjectsView {
            stored: objects.stored.load(Ordering::Relaxed),
            served: objects.served.load(Ordering::Relaxed),
            erased_at_last_read: objects.erased_at_last_read.load(Ordering::Relaxed),
            deleted: objects.deleted.load(Ordering::Relaxed),
        },
        errors_by_code,
        witness: admin.witness_view().await?,
        channel: admin.channel_views().await.into_iter().next(),
        accounts_total,
        db_bytes,
        registration: admin.guichet.registration_mode(),
        invites_outstanding: admin.guichet.outstanding_invites().await?,
        reports_open,
        maintenance: admin.poste.maintenance.retry_after(),
        auth_refusals: admin.verifier.refusals.counts(),
        last_minute: admin.series.lock().unwrap_or_else(std::sync::PoisonError::into_inner).0.back().copied(),
    };
    Ok(Json(overview))
}

#[derive(Serialize)]
pub struct Series {
    pub interval_s: u64,
    pub samples: Vec<Sample>,
}

async fn series(State(admin): State<Arc<Admin>>) -> Reply<Series> {
    let series = admin.series.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    Ok(Json(Series {
        interval_s: SAMPLE_EVERY.as_secs(),
        samples: series.0.iter().copied().collect(),
    }))
}

/// The effective limits of the configuration (read only: they change in
/// the configuration file, at restart).
#[derive(Serialize)]
pub struct Limits {
    pub free_tokens_per_day: u32,
    pub tokens_per_minute: u32,
    pub registrations_per_hour: u32,
    pub registration_pow_bits: u8,
    pub deposits_per_second: u32,
    pub deposit_floor_percent: u8,
    pub deposit_small_lane: u32,
    pub guichet_max_connections: usize,
    pub poste_rpc_max_connections: usize,
    pub feed_max_connections: usize,
    pub max_watch_labels: usize,
    pub max_watch_labels_total: usize,
    pub retention_days: u32,
    pub session_days: u32,
    pub inactive_account_days: u32,
    pub report_retention_days: u32,
}

async fn limits(State(admin): State<Arc<Admin>>) -> Reply<Limits> {
    let c = &admin.config;
    Ok(Json(Limits {
        free_tokens_per_day: c.free_tokens_per_day,
        tokens_per_minute: c.tokens_per_minute,
        registrations_per_hour: c.registrations_per_hour,
        registration_pow_bits: c.registration_pow_bits,
        deposits_per_second: c.deposits_per_second,
        deposit_floor_percent: c.deposit_floor_percent,
        deposit_small_lane: c.deposit_small_lane,
        guichet_max_connections: c.guichet_max_connections,
        poste_rpc_max_connections: c.poste_rpc_max_connections,
        feed_max_connections: c.feed_max_connections,
        max_watch_labels: c.max_watch_labels,
        max_watch_labels_total: c.max_watch_labels_total,
        retention_days: c.retention_days,
        session_days: c.session_days,
        inactive_account_days: c.inactive_account_days,
        report_retention_days: c.report_retention_days,
    }))
}

#[derive(Serialize, Deserialize)]
pub struct Registration {
    pub mode: RegistrationMode,
}

async fn registration(State(admin): State<Arc<Admin>>) -> Reply<Registration> {
    Ok(Json(Registration {
        mode: admin.guichet.registration_mode(),
    }))
}

async fn set_registration(
    State(admin): State<Arc<Admin>>,
    Extension(op): Extension<Operator>,
    Json(r): Json<Registration>,
) -> Reply<Registration> {
    admin.guichet.set_registration_mode(r.mode).await?;
    admin.record(op, "registration.set", json!({ "mode": r.mode })).await?;
    Ok(Json(r))
}

#[derive(Serialize, Deserialize)]
pub struct InviteRequest {
    pub count: u32,
    pub days: u32,
}

#[derive(Serialize, Deserialize)]
pub struct Invites {
    /// Fresh tokens (base64url), shown once.
    pub invites: Vec<String>,
}

async fn invites(State(admin): State<Arc<Admin>>) -> Result<Response, Fail> {
    Ok(Json(json!({ "outstanding": admin.guichet.outstanding_invites().await? })).into_response())
}

async fn issue_invites(
    State(admin): State<Arc<Admin>>,
    Extension(op): Extension<Operator>,
    Json(r): Json<InviteRequest>,
) -> Reply<Invites> {
    if !(1..=MAX_INVITES_PER_REQUEST).contains(&r.count) || !(1..=MAX_INVITE_DAYS).contains(&r.days) {
        return Err(Fail::Bad("count 1-100, days 1-30"));
    }
    let tokens = admin.guichet.issue_invites(r.count, r.days).await?;
    // How many and for how long; never a token or its hash.
    admin.record(op, "invites.issue", json!({ "count": r.count, "days": r.days })).await?;
    Ok(Json(Invites {
        invites: tokens.iter().map(|t| B64URL.encode(t)).collect(),
    }))
}

async fn revoke_invites(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>) -> Result<Response, Fail> {
    let revoked = admin.guichet.revoke_invites().await?;
    admin.record(op, "invites.revoke", json!({ "revoked": revoked })).await?;
    Ok(Json(json!({ "revoked": revoked })).into_response())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BadgeKind {
    Trust = 1,
    Expression = 2,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Badge {
    pub badge: String,
    pub kind: BadgeKind,
    #[serde(default)]
    pub paid: bool,
    #[serde(default)]
    pub reserved: bool,
}

fn valid_badge(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Account of `login` and its login key, the name the audit log uses: the
/// log never carries the login itself.
fn badge_target(admin: &Admin, login: &str, badge: &str) -> Result<[u8; 32], Fail> {
    if login.is_empty() || login.len() > MAX_LOGIN_LEN {
        return Err(Fail::Bad("login"));
    }
    if !valid_badge(badge) {
        return Err(Fail::Bad("badge id: [a-z0-9_-]{1,32}"));
    }
    if RESERVED_BADGES.contains(&badge) {
        return Err(Fail::Conflict("reserved badge"));
    }
    Ok(admin.guichet.login_key(login))
}

/// Grants `badge` to the account of `login`.
async fn grant_badge(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>, Path((login, badge)): Path<(String, String)>) -> Result<Response, Fail> {
    let key = badge_target(&admin, &login, &badge)?;
    let mut tx = admin.guichet.pool.begin().await?;
    // Only a catalogue badge (the foreign key refuses others too).
    sqlx::query_scalar::<_, i32>("SELECT 1 FROM badge_catalog WHERE badge = $1 FOR SHARE")
        .bind(&badge)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Fail::NotFound)?;
    // The account row is locked: two grants cannot pass the cap together.
    let account: i64 = sqlx::query_scalar("SELECT id FROM accounts WHERE login_key = $1 FOR UPDATE")
        .bind(&key[..])
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Fail::NotFound)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM account_badges WHERE account_id = $1").bind(account).fetch_one(&mut *tx).await?;
    if count >= MAX_ACCOUNT_BADGES {
        return Err(Fail::Conflict("16 badges per account at most"));
    }
    let inserted = sqlx::query("INSERT INTO account_badges (account_id, badge) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(account)
        .bind(&badge)
        .execute(&mut *tx)
        .await?;
    if inserted.rows_affected() == 0 {
        return Err(Fail::Conflict("badge already granted"));
    }
    tx.commit().await?;
    admin.record(op, "badge.grant", json!({ "account": hex::encode(key), "badge": badge })).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The badges of the account of `login`, for the admin section to revoke
/// one. Read only, not logged.
async fn account_badges(State(admin): State<Arc<Admin>>, Path(login): Path<String>) -> Result<Response, Fail> {
    if login.is_empty() || login.len() > MAX_LOGIN_LEN {
        return Err(Fail::Bad("login"));
    }
    let key = admin.guichet.login_key(&login);
    let account: i64 = sqlx::query_scalar("SELECT id FROM accounts WHERE login_key = $1")
        .bind(&key[..])
        .fetch_optional(&admin.guichet.pool)
        .await?
        .ok_or(Fail::NotFound)?;
    let badges: Vec<String> = sqlx::query_scalar("SELECT badge FROM account_badges WHERE account_id = $1 ORDER BY badge")
        .bind(account)
        .fetch_all(&admin.guichet.pool)
        .await?;
    Ok(Json(json!({ "badges": badges })).into_response())
}

/// Takes `badge` back from the account of `login`.
async fn revoke_badge(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>, Path((login, badge)): Path<(String, String)>) -> Result<Response, Fail> {
    let key = badge_target(&admin, &login, &badge)?;
    let removed = sqlx::query("DELETE FROM account_badges b USING accounts a WHERE a.id = b.account_id AND a.login_key = $1 AND b.badge = $2")
        .bind(&key[..])
        .bind(&badge)
        .execute(&admin.guichet.pool)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(Fail::NotFound);
    }
    admin.record(op, "badge.revoke", json!({ "account": hex::encode(key), "badge": badge })).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn badges(State(admin): State<Arc<Admin>>) -> Result<Response, Fail> {
    let mut list: Vec<Badge> = RESERVED_BADGES
        .iter()
        .map(|b| Badge {
            badge: (*b).to_owned(),
            kind: BadgeKind::Trust,
            paid: false,
            reserved: true,
        })
        .collect();
    for r in sqlx::query("SELECT badge, kind, paid FROM badge_catalog ORDER BY badge").fetch_all(&admin.guichet.pool).await? {
        list.push(Badge {
            badge: r.try_get("badge")?,
            kind: if r.try_get::<i16, _>("kind")? == 1 { BadgeKind::Trust } else { BadgeKind::Expression },
            paid: r.try_get("paid")?,
            reserved: false,
        });
    }
    Ok(Json(json!({ "max": MAX_SERVER_BADGES, "badges": list })).into_response())
}

async fn add_badge(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>, Json(b): Json<Badge>) -> Reply<Badge> {
    if !valid_badge(&b.badge) {
        return Err(Fail::Bad("badge id: [a-z0-9_-]{1,32}"));
    }
    if RESERVED_BADGES.contains(&b.badge.as_str()) || b.reserved {
        return Err(Fail::Conflict("reserved badge"));
    }
    if b.paid && b.kind == BadgeKind::Trust {
        return Err(Fail::Bad("a paid badge is an expression badge"));
    }
    let mut tx = admin.guichet.pool.begin().await?;
    // Count and insert under one lock: two requests cannot pass 16.
    sqlx::query("LOCK TABLE badge_catalog IN SHARE ROW EXCLUSIVE MODE").execute(&mut *tx).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM badge_catalog").fetch_one(&mut *tx).await?;
    if count >= MAX_SERVER_BADGES {
        return Err(Fail::Conflict("16 server badges at most"));
    }
    let inserted = sqlx::query("INSERT INTO badge_catalog (badge, kind, paid) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
        .bind(&b.badge)
        .bind(b.kind as i16)
        .bind(b.paid)
        .execute(&mut *tx)
        .await?;
    if inserted.rows_affected() == 0 {
        return Err(Fail::Conflict("badge exists"));
    }
    tx.commit().await?;
    admin.record(op, "badge.add", json!({ "badge": b.badge, "kind": b.kind, "paid": b.paid })).await?;
    Ok(Json(b))
}

async fn remove_badge(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>, Path(badge): Path<String>) -> Result<Response, Fail> {
    if RESERVED_BADGES.contains(&badge.as_str()) {
        return Err(Fail::Conflict("reserved badge"));
    }
    let removed = sqlx::query("DELETE FROM badge_catalog WHERE badge = $1").bind(&badge).execute(&admin.guichet.pool).await?;
    if removed.rows_affected() == 0 {
        return Err(Fail::NotFound);
    }
    admin.record(op, "badge.remove", json!({ "badge": badge })).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn channels(State(admin): State<Arc<Admin>>) -> Result<Response, Fail> {
    Ok(Json(json!({ "channels": admin.channel_views().await })).into_response())
}

#[derive(Deserialize)]
pub struct EntryRequest {
    /// A signed entry file (base64), as `qxp channel append` sends it.
    pub entry: String,
}

async fn append_entry(
    State(admin): State<Arc<Admin>>,
    Extension(op): Extension<Operator>,
    Path(id): Path<String>,
    Json(r): Json<EntryRequest>,
) -> Result<Response, Fail> {
    let hub = admin.poste.channel.as_ref().filter(|h| hex::encode(h.channel().0) == id).ok_or(Fail::NotFound)?;
    let entry = B64.decode(r.entry.trim()).map_err(|_| Fail::Bad("entry: base64"))?;
    let ack = hub.append(&entry).await.map_err(|_| Fail::Conflict("entry refused"))?;
    admin
        .record(op, "channel.append", json!({ "channel": id, "first_index": ack.first_index, "leaves": ack.leaves }))
        .await?;
    Ok(Json(json!({ "first_index": ack.first_index, "leaves": ack.leaves })).into_response())
}

async fn witnesses(State(admin): State<Arc<Admin>>) -> Reply<WitnessView> {
    Ok(Json(admin.witness_view().await?))
}

#[derive(Serialize, Deserialize)]
pub struct MaintenanceState {
    pub on: bool,
    #[serde(default)]
    pub retry_after_s: u32,
}

async fn maintenance(State(admin): State<Arc<Admin>>) -> Reply<MaintenanceState> {
    let retry = admin.poste.maintenance.retry_after();
    Ok(Json(MaintenanceState {
        on: retry.is_some(),
        retry_after_s: retry.unwrap_or(0),
    }))
}

async fn set_maintenance(
    State(admin): State<Arc<Admin>>,
    Extension(op): Extension<Operator>,
    Json(m): Json<MaintenanceState>,
) -> Reply<MaintenanceState> {
    if m.retry_after_s > MAX_RETRY_AFTER_S {
        return Err(Fail::Bad("retry_after_s: 3600 at most"));
    }
    let state = m.on.then_some(m.retry_after_s);
    admin.guichet.maintenance.set(state);
    admin.poste.maintenance.set(state);
    admin.record(op, "maintenance.set", json!({ "on": m.on, "retry_after_s": m.retry_after_s })).await?;
    Ok(Json(m))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    pub from: u64,
}

async fn audit_log(State(admin): State<Arc<Admin>>, Query(q): Query<AuditQuery>) -> Result<Response, Fail> {
    let entries = admin.audit.list(q.from).await?;
    Ok(Json(json!({ "public_key": B64.encode(admin.audit.public()), "entries": entries })).into_response())
}

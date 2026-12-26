//! Server planes of `qxp.2`:
//!
//! * [`guichet`]: identity plane. OPAQUE accounts, device-bound sessions,
//!   blind issuance of Privacy Pass tokens.
//! * [`poste`]: anonymous plane. Public feed of fixed-size envelopes with
//!   signed checkpoints, idempotent deposits, write-once
//!   objects, a single spent-token registry.
//! * [`studio`]: call signalling relayed between the members of a call,
//!   in memory only; it pays with the Poste's token registry.
//! * [`vitrine`]: public transparency log of the keys every client must see
//!   identically.
//!
//! Each plane has its own router, its own keys, and its own schema and
//! role in the one database ([`db`]); no table, key
//! or connection is shared between the Guichet and the Poste, so nothing
//! on the server links an account to anonymous activity. The planes run
//! in one process; the separation is in the code and the database roles.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod admin;
pub mod channel_admin;
pub mod config;
pub mod confirm_date;
pub mod db;
pub mod dbbackup;
pub mod guichet;
pub mod keys;
pub mod limits;
pub mod poste;
pub mod releases;
pub mod signing;
pub mod studio;
pub mod tokenkeys;
pub mod vitrine;
pub mod witness;
pub mod ws;

use std::time::{SystemTime, UNIX_EPOCH};

pub use config::PlanesConfig;

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// `ms` rounded up to the next hour (stored times
/// are hours, never milliseconds; rounding up keeps every window at least
/// as long as asked).
#[must_use]
pub fn round_up_hour(ms: u64) -> u64 {
    ms.div_ceil(3_600_000).saturating_mul(3_600_000)
}

/// Current UTC day number.
#[must_use]
pub fn today() -> u32 {
    qxp_core::client::day_of(now_ms())
}

/// Runs CPU-bound work (RSA issuance, Argon2 proofs of work, Noise
/// handshakes, witness cosignatures) on the blocking pool, so the async
/// workers keep serving feeds meanwhile. At most one job per core at once:
/// the blocking pool itself would start up to 512 threads. `None` when the
/// job panicked.
pub async fn offload<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let _permit = offload_permits().acquire().await.ok()?;
    tokio::task::spawn_blocking(job).await.ok()
}

fn offload_permits() -> &'static tokio::sync::Semaphore {
    static PERMITS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    PERMITS.get_or_init(|| tokio::sync::Semaphore::new(std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get)))
}

/// Longest wait for a core of a job a client asked for (a handshake, a
/// proof of work to check): a flood of them is refused after it instead of
/// queueing without end, and the server's own jobs keep their turn.
pub const OFFLOAD_WAIT_MS: u64 = 2_000;

static OFFLOAD_SHED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// As [`offload`], but `Err(Shed)` (counted) when no core was free within
/// [`OFFLOAD_WAIT_MS`]; `Ok(None)` when the job panicked.
pub async fn offload_or_shed<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> Result<Option<T>, Shed> {
    let _permit = acquire_or_shed(offload_permits(), std::time::Duration::from_millis(OFFLOAD_WAIT_MS)).await?;
    Ok(tokio::task::spawn_blocking(job).await.ok())
}

async fn acquire_or_shed(permits: &tokio::sync::Semaphore, wait: std::time::Duration) -> Result<tokio::sync::SemaphorePermit<'_>, Shed> {
    match tokio::time::timeout(wait, permits.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => {
            OFFLOAD_SHED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(Shed)
        }
    }
}

/// A client job refused for want of a free core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shed;

/// Client jobs refused since start for want of a free core.
#[must_use]
pub fn offload_shed() -> u64 {
    OFFLOAD_SHED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Dependencies whose debug and trace logs carry what this server must
/// never write down: tungstenite prints every frame payload (resume
/// tokens, watched labels), hyper and h2 print headers, rustls prints key
/// schedule events, sqlx prints statements. They log at `warn` at most,
/// whatever `RUST_LOG` asks.
pub const LOG_CAPPED_TARGETS: [&str; 10] = [
    "tungstenite",
    "tokio_tungstenite",
    "hyper",
    "hyper_util",
    "h2",
    "rustls",
    "tokio_rustls",
    "sqlx",
    "reqwest",
    "tower_http",
];

/// Whether a log event of `target` at `level` may be written:
/// The WebRTC stack of the media relay: it sees member addresses (ICE,
/// DTLS, SCTP), so it writes nothing at any level.
pub const LOG_SILENT_TARGETS: [&str; 7] = ["str0m", "str0m_proto", "str0m_rust_crypto", "is", "dimpl", "sctp_proto", "qxp_pons"];

/// [`LOG_CAPPED_TARGETS`] and their modules stop at `warn`;
/// [`LOG_SILENT_TARGETS`] never log.
#[must_use]
pub fn log_allowed(target: &str, level: tracing::Level) -> bool {
    let under = |t: &&str| target.strip_prefix(*t).is_some_and(|rest| rest.is_empty() || rest.starts_with("::"));
    if LOG_SILENT_TARGETS.iter().any(under) {
        return false;
    }
    !LOG_CAPPED_TARGETS.iter().any(under) || level <= tracing::Level::WARN
}

/// The log filter of `qxp`: `directives` (`RUST_LOG` syntax, `info` when
/// invalid), and [`log_allowed`] on top. The cap is a second filter, not
/// a directive, so no directive (`tungstenite::protocol=trace`, a span
/// filter) can lift it.
pub fn log_filter<S>(directives: &str) -> impl tracing_subscriber::layer::Filter<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use tracing_subscriber::filter::{filter_fn, EnvFilter, FilterExt};
    let env = EnvFilter::try_new(directives).unwrap_or_else(|_| EnvFilter::new("info"));
    env.and(filter_fn(|meta| log_allowed(meta.target(), *meta.level())))
}

/// Errors of plane startup and background tasks (request errors are
/// answered with `ERROR` records and never carry details).
#[derive(Debug, thiserror::Error)]
pub enum PlaneError {
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("core: {0}")]
    Core(#[from] qxp_core::CoreError),
    #[error("key file {0}: {1}")]
    KeyFile(String, &'static str),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("vitrine: {0}")]
    Vitrine(&'static str),
    #[error("media relay: {0}")]
    Media(#[from] qxp_pons::PonsError),
    #[error("state: {0}")]
    State(&'static str),
    #[error("{0}")]
    Web(String),
}

pub type PlaneResult<T> = Result<T, PlaneError>;

impl From<&'static str> for PlaneError {
    fn from(what: &'static str) -> Self {
        Self::State(what)
    }
}

impl From<qxp_witness::WitnessError> for PlaneError {
    fn from(e: qxp_witness::WitnessError) -> Self {
        use qxp_witness::WitnessError;
        match e {
            WitnessError::Core(e) => Self::Core(e),
            WitnessError::Io(e) => Self::Io(e),
            WitnessError::Remote(what) => Self::Vitrine(what),
            WitnessError::Refused => Self::Vitrine("checkpoint refused by the witness"),
            WitnessError::State(what) => Self::State(what),
        }
    }
}

/// Converts a database integer back to the unsigned value it stores.
pub(crate) fn u64_of(v: i64) -> PlaneResult<u64> {
    u64::try_from(v).map_err(|_| PlaneError::State("negative value in database"))
}

/// Converts an unsigned value for a `BIGINT` column.
pub(crate) fn i64_of(v: u64) -> PlaneResult<i64> {
    i64::try_from(v).map_err(|_| PlaneError::State("value out of range"))
}

/// Readiness of a plane: its database answers (`/v2/<plane>/healthz`).
/// 200 `ok` or 503; never reveals anything else.
pub async fn health(pool: &sqlx::PgPool) -> axum::response::Response {
    health_response(database_answers(pool).await)
}

pub(crate) async fn database_answers(pool: &sqlx::PgPool) -> bool {
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        sqlx::query("SELECT 1").execute(pool),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}

pub(crate) fn health_response(ok: bool) -> axum::response::Response {
    use axum::response::IntoResponse;
    if ok {
        (axum::http::StatusCode::OK, "ok").into_response()
    } else {
        (axum::http::StatusCode::SERVICE_UNAVAILABLE, "unavailable").into_response()
    }
}

#[cfg(test)]
mod tests {
    use tracing::Level;

    #[test]
    fn capped_targets_stop_at_warn() {
        assert!(!super::log_allowed("tungstenite::protocol", Level::TRACE));
        assert!(!super::log_allowed("tokio_tungstenite", Level::DEBUG));
        assert!(!super::log_allowed("sqlx::query", Level::INFO));
        assert!(super::log_allowed("tungstenite::protocol", Level::WARN));
        assert!(super::log_allowed("h2", Level::ERROR));
        // Only the crate and its modules, not a name that starts the same.
        assert!(super::log_allowed("h2o", Level::TRACE));
        assert!(super::log_allowed("qxp_planes::poste", Level::TRACE));
        assert!(!super::log_allowed("str0m::ice", Level::ERROR));
        assert!(!super::log_allowed("dimpl", Level::ERROR));
        assert!(super::log_allowed("issuer", Level::INFO));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_job_without_a_free_core_is_refused_and_counted() {
        let permits = tokio::sync::Semaphore::new(2);
        let busy = permits.acquire_many(2).await.unwrap();
        let before = super::offload_shed();
        let wait = std::time::Duration::from_millis(super::OFFLOAD_WAIT_MS);
        let started = tokio::time::Instant::now();
        assert_eq!(super::acquire_or_shed(&permits, wait).await.err(), Some(super::Shed));
        assert_eq!(started.elapsed(), wait);
        assert!(super::offload_shed() > before);
        drop(busy);
        assert!(super::acquire_or_shed(&permits, wait).await.is_ok());
    }
}

//! The Poste: anonymous plane.
//!
//! * `/v2/poste/feed`: public feed (no Noise layer, integrity by signed
//!   checkpoints).
//! * `/v2/poste/rpc`: deposits, objects, proofs and signals inside Noise
//!   hybridNK.
//! * The default public channel ([`channel`]): appends on the request
//!   plane, readers on the feed endpoint under the channel `feed_id`.
//!
//! Every operation that consumes a resource is paid with a Privacy Pass
//! token of its own context, spent in the single registry.
//! The Poste never sees an account, a session or a group.

pub mod backup;
pub mod channel;
pub mod feed;
pub mod reports;
pub mod rpc;
pub mod signal;
pub mod store;
pub mod subscriber;
pub mod watch;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use qxp_core::tokens::Context;
use qxp_core::translog::LogEntry;
use qxp_wire::body::{ErrorCode, Welcome};
use qxp_wire::TIERS;
use sqlx::postgres::PgPool;

use crate::config::PlanesConfig;
use crate::keys::PosteKeys;
use crate::limits::{Bucket, ConnSlots, FairRate, SlotBuckets};
use crate::tokenkeys::TokenKeys;
use crate::vitrine::Publisher;
use crate::ws::{busy, check_upgrade, plane_welcome, Conn, FEED_MAX_FRAME, RPC_MAX_FRAME};
use crate::{PlaneError, PlaneResult};

use feed::{FeedHub, FeedSettings};

/// The Poste plane.
pub struct Poste {
    pub hub: Arc<FeedHub>,
    /// The default public channel, when its root key is configured.
    pub channel: Option<Arc<channel::ChannelHub>>,
    /// Every signed log: the default channel and the user-created ones.
    pub logs: Arc<channel::LogStore>,
    pub(crate) pool: PgPool,
    noise: qxp_core::noise::StaticKeys,
    tokens: Arc<TokenKeys>,
    deposits: FairRate,
    /// Answers to deposits already committed (twice the deposit rate).
    replays: Bucket,
    /// Rate of reports to the admins, for everyone together.
    reports: Bucket,
    allowed_origins: Vec<String>,
    checkpoint_interval_ms: u32,
    config_digest: [u8; 32],
    /// Slot clock and rotation window of feed connections.
    pub(crate) slots: qxp_core::label::SlotParams,
    /// Feed subscriptions and entries refused for naming a slot the
    /// connection does not serve (a count, nothing about who).
    pub slot_refusals: std::sync::atomic::AtomicU64,
    /// Feed connections closed for a record they sent that was refused
    /// (unreadable, malformed, over the rate, not allowed there): a count.
    pub feed_refusals: std::sync::atomic::AtomicU64,
    /// Times a subscriber fell behind its live queue and continued from
    /// the database (a count, nothing about who).
    pub late_subscribers: std::sync::atomic::AtomicU64,
    /// Feed connections ended by the server failing to serve them (a send
    /// timed out, the database failed); they get `GOAWAY`.
    pub feeds_failed: std::sync::atomic::AtomicU64,
    /// Set once the server stops: feed connections send `GOAWAY` and
    /// close.
    stopping: tokio::sync::watch::Sender<bool>,
    pub objects: rpc::ObjectCounters,
    /// Bytes of objects and backups the Poste holds at most.
    pub store: store::StoreBudget,
    /// Backup versions forwarded to the Vitrine, and refused before that.
    pub backup_log: backup::LogCounters,
    /// Contact-key entries forwarded to the Vitrine, and refused.
    pub kt_log: backup::LogCounters,
    /// Contact-key revocations forwarded to the Vitrine, and refused.
    pub revocation_log: backup::LogCounters,
    /// Where backup versions and contact-key entries go (the publication secret of the Poste).
    vitrine: Publisher,
    /// Rate of each label bucket.
    buckets: SlotBuckets,
    /// Deposits refused for a label outside the slot window, and for a
    /// bucket over its rate (counts only).
    pub deposit_slot_refusals: std::sync::atomic::AtomicU64,
    pub bucket_refusals: std::sync::atomic::AtomicU64,
    /// Labels one feed connection may watch.
    pub(crate) max_watch_labels: usize,
    /// Labels all feed connections may hold at once.
    pub(crate) watch_budget: subscriber::WatchBudget,
    /// Feed keep-alive.
    pub(crate) feed_ping_ms: u64,
    /// Typing signals, relayed and never stored.
    pub signals: signal::Signals,
    /// Database lookups of the unauthenticated HTTP routes (`/healthz`,
    /// channel cosignatures) running at once: a flood of them takes at most
    /// this many connections from the pool that deposits use.
    pub(crate) public_lookups: tokio::sync::Semaphore,
    /// Requests of those routes answered 503 because every lookup was taken.
    pub public_lookups_refused: std::sync::atomic::AtomicU64,
    /// Last `/healthz` probe, reused for a second.
    health: std::sync::Mutex<Option<(std::time::Instant, bool)>>,
    /// Open connections of each endpoint, all clients together.
    pub rpc_connections: ConnSlots,
    pub feed_connections: ConnSlots,
    pub maintenance: crate::limits::Maintenance,
}

const PUBLIC_LOOKUPS: usize = 2;
/// Longest database lookup of an unauthenticated route.
pub(crate) const PUBLIC_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

impl Poste {
    /// Connects, migrates, loads the feed and starts its tasks. `log_key`
    /// is the pinned public key of the Vitrine log, `purge_clock` the date
    /// the purges go by, which the Guichet keeps.
    pub async fn start(config: &PlanesConfig, keys: PosteKeys, log_key: Vec<u8>, purge_clock: Arc<crate::db::PurgeClock>) -> PlaneResult<Arc<Self>> {
        let slots = config.slot_params().map_err(PlaneError::State)?;
        let pool = crate::db::connect_with_timeout(&config.poste_db, crate::db::Schema::Poste, 16, config.db_statement_timeout_ms).await?;
        let PosteKeys { noise, checkpoint: signer, channel: channel_signer, publish } = keys;
        let vitrine = Publisher::new(&config.vitrine_url, publish.clone())?;
        let witnesses = config
            .witness_keys()?
            .iter()
            .map(|k| {
                let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, k.trim())
                    .map_err(|_| PlaneError::State("witness key"))?;
                Ok(qxp_core::sig::MlDsa65Public::from_bytes(&bytes)?)
            })
            .collect::<PlaneResult<Vec<_>>>()?;
        let logs = channel::LogStore::start(
            pool.clone(),
            config.channel_feed_id,
            config.channel_root_key().map_err(PlaneError::State)?,
            channel_signer,
            config.key_dir.clone(),
            witnesses,
            channel::LogSettings {
                max_logs: config.user_channels,
                in_memory: config.channel_logs_in_memory,
                limits: channel::ChannelLimits::user(config.user_channel_max_leaves, config.user_channel_max_bytes),
            },
        )
        .await?;
        let channel = logs.default_channel().cloned();
        if let Some(hub) = &channel {
            if hub.size().await == 0 {
                for path in &config.channel_initial_entries {
                    if let Err((code, _)) = hub.append(&std::fs::read(path)?).await {
                        tracing::error!(path = %path.display(), ?code, "channel initial entry refused");
                        return Err(PlaneError::State("a channel initial entry was refused"));
                    }
                }
            }
        }
        logs.spawn_heartbeat(Duration::from_millis(qxp_core::channel::CHANNEL_HEARTBEAT_MS));
        let hub = FeedHub::start(
            pool.clone(),
            signer,
            FeedSettings {
                feed_id: config.feed_id,
                checkpoint_interval_ms: config.checkpoint_interval_ms,
                heartbeat_ms: config.checkpoint_heartbeat_ms,
                epoch_max_items: config.epoch_max_items,
                retention_days: config.retention_days,
                backup_keep_days: config.inactive_account_days,
                report_keep_days: config.report_retention_days,
                live_queue: config.live_queue_items,
                deposits_per_second: config.deposits_per_second,
                anchor_ms: config.checkpoint_push_ms,
                witness_anchor_ms: config.witness_anchor_ms()?,
            },
            purge_clock,
        )
        .await?;
        hub.spawn_tasks();
        let store = store::StoreBudget::start(&pool, config.store_max_bytes).await?;
        let poste = Arc::new(Self {
            hub,
            channel,
            logs,
            pool,
            tokens: Arc::new(TokenKeys::new(&config.vitrine_url, log_key, &config.issuer, &config.origin)?.internal(&publish[..])),
            deposits: FairRate::new(config.deposits_per_second, config.deposit_floor_percent, config.deposit_small_lane),
            replays: Bucket::new(
                config.deposits_per_second.saturating_mul(2),
                config.deposits_per_second.saturating_mul(8),
            ),
            reports: Bucket::new(reports::RATE.0, reports::RATE.1),
            allowed_origins: config.allowed_origins.clone(),
            checkpoint_interval_ms: u32::try_from(config.checkpoint_interval_ms).unwrap_or(u32::MAX),
            config_digest: config.config_digest().map_err(PlaneError::State)?,
            slots,
            slot_refusals: std::sync::atomic::AtomicU64::new(0),
            feed_refusals: std::sync::atomic::AtomicU64::new(0),
            late_subscribers: std::sync::atomic::AtomicU64::new(0),
            feeds_failed: std::sync::atomic::AtomicU64::new(0),
            stopping: tokio::sync::watch::Sender::new(false),
            objects: rpc::ObjectCounters::default(),
            store,
            backup_log: backup::LogCounters::default(),
            kt_log: backup::LogCounters::default(),
            revocation_log: backup::LogCounters::default(),
            vitrine,
            max_watch_labels: config.max_watch_labels,
            watch_budget: subscriber::WatchBudget::new(config.max_watch_labels_total),
            feed_ping_ms: config.feed_ping_ms,
            signals: signal::Signals::default(),
            public_lookups: tokio::sync::Semaphore::new(PUBLIC_LOOKUPS),
            public_lookups_refused: std::sync::atomic::AtomicU64::new(0),
            health: std::sync::Mutex::new(None),
            rpc_connections: ConnSlots::new(config.poste_rpc_max_connections),
            feed_connections: ConnSlots::new(config.feed_max_connections),
            buckets: SlotBuckets::default(),
            deposit_slot_refusals: std::sync::atomic::AtomicU64::new(0),
            bucket_refusals: std::sync::atomic::AtomicU64::new(0),
            maintenance: crate::limits::Maintenance::default(),
            noise,
        });
        Ok(poste)
    }

    /// Admits a new deposit under `label`: its slot is the current one, the
    /// next one inside the rotation window before it starts, or the one
    /// before until its window ends (`WrongSlot`, the client seals it
    /// again); then its bucket's rate, the global rate, its bucket's unit
    /// (`Quota` with the wait).
    pub fn admit_deposit(&self, label: &[u8], lane_deposits: u32) -> Result<(), (ErrorCode, u32)> {
        use std::sync::atomic::Ordering;
        let Ok(label) = <&[u8; qxp_wire::body::LABEL_LEN]>::try_from(label) else {
            return Err((ErrorCode::Invalid, 0));
        };
        let now = crate::now_ms();
        let open = self.slots.live_slots_at(now);
        let current = *open.start();
        let slot = qxp_core::label::full_slot(qxp_core::label::label_slot(label), *open.end());
        let closing = slot.saturating_add(1) == current && now < self.slots.live_close_ms(slot);
        if !open.contains(&slot) && !closing {
            self.deposit_slot_refusals.fetch_add(1, Ordering::Relaxed);
            return Err((ErrorCode::WrongSlot, 0));
        }
        let large = label[2] & 0x80 != 0;
        let class = if large { qxp_core::label::Class::Large } else { qxp_core::label::Class::Small };
        let bits = qxp_core::label::TAG_OFFSET_BITS + self.slots.tag_bits(slot, class);
        let key = qxp_core::label::prefix(label, bits).map_err(|_| (ErrorCode::Invalid, 0))?;
        let mut global_refused = false;
        let admitted = self.buckets.admit(slot, key, large, || {
            self.deposits.take(lane_deposits).inspect_err(|_| global_refused = true)
        });
        admitted.map_err(|wait| {
            if !global_refused {
                self.bucket_refusals.fetch_add(1, Ordering::Relaxed);
            }
            (ErrorCode::Quota, wait)
        })
    }

    /// Has the local witness cosign every feed checkpoint before it goes
    /// out; the cosignatures go to the Vitrine.
    pub async fn attach_feed_witness(
        &self,
        witness: Arc<crate::witness::FeedWitness>,
        publisher: Publisher,
        remote: Vec<crate::witness::FeedPusher>,
        counted: (Vec<String>, u32),
    ) -> PlaneResult<()> {
        self.hub.attach_witness(witness, publisher, remote, counted).await
    }

    /// Checkpoint key of the feed (what witnesses verify).
    pub fn checkpoint_public(&self) -> PlaneResult<qxp_core::sig::MlDsa65Public> {
        Ok(qxp_core::sig::MlDsa65Public::from_bytes(&self.hub.checkpoint_key())?)
    }

    /// Publishes the public keys of the Poste in the Vitrine log.
    pub async fn publish_keys(&self, publisher: &Publisher) -> PlaneResult<()> {
        // One publication, one signed head.
        publisher
            .publish_batch(&[
                LogEntry::PlaneKey {
                    plane: 1,
                    kind: 1,
                    key: self.noise.public().to_bytes(),
                },
                LogEntry::PlaneKey {
                    plane: 1,
                    kind: 2,
                    key: self.hub.checkpoint_key().to_vec(),
                },
            ])
            .await?;
        Ok(())
    }

    /// Labels held by all feed connections now (a count, nothing about
    /// which or whose).
    #[must_use]
    pub fn watched_labels(&self) -> usize {
        self.watch_budget.used()
    }

    /// Static key of the Poste's Noise responder (the Studio answers with
    /// it too, under its own plane name).
    pub(crate) fn noise_keys(&self) -> &qxp_core::noise::StaticKeys {
        &self.noise
    }

    /// Tokens refused since start (a count only).
    #[must_use]
    pub fn token_refusals(&self) -> u64 {
        self.tokens.refused()
    }

    pub(crate) fn welcome(&self) -> Welcome {
        plane_welcome(TIERS[3], 0, self.checkpoint_interval_ms, self.config_digest)
    }

    /// Verifies a token of `context` and spends it alone (operations whose
    /// effect is not a database write, e.g. a subscription).
    pub(crate) async fn spend_token(&self, context: Context, token: &[u8]) -> Result<(), ErrorCode> {
        let (nonce, day) = self.tokens.verify(context, token).await?;
        let done = sqlx::query("INSERT INTO spent_tokens (nonce, day) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(&nonce[..])
            .bind(i32::try_from(day).map_err(|_| ErrorCode::Invalid)?)
            .execute(&self.pool)
            .await
            .map_err(|_| ErrorCode::Unavailable)?;
        if done.rows_affected() == 1 {
            Ok(())
        } else {
            Err(ErrorCode::DoubleSpend)
        }
    }

    /// Asks every feed connection to send `GOAWAY` and close, then waits
    /// until they are gone or `wait` has passed. Returns the connections
    /// still open.
    pub async fn stop_feeds(&self, wait: std::time::Duration) -> usize {
        self.stopping.send_replace(true);
        let deadline = tokio::time::Instant::now() + wait;
        while self.feed_connections.open() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        self.feed_connections.open()
    }

    pub(crate) fn stopping(&self) -> tokio::sync::watch::Receiver<bool> {
        self.stopping.subscribe()
    }
}

/// Routes of the Poste.
pub fn router(poste: Arc<Poste>) -> Router {
    Router::new()
        .route("/v2/poste/feed", get(feed_upgrade))
        .route("/v2/poste/rpc", get(rpc_upgrade))
        .route("/v2/poste/healthz", get(healthz))
        // Public like the Vitrine's reads: the web client may be served from
        // another origin than the planes, and its worker fetches these.
        .route(
            "/v2/poste/channel-cosignatures",
            get(channel::cosignatures_handler).layer(
                tower_http::cors::CorsLayer::new().allow_origin(tower_http::cors::Any).allow_methods([axum::http::Method::GET]),
            ),
        )
        .route(
            "/v2/poste/channel-root",
            get(channel::root_handler).layer(
                tower_http::cors::CorsLayer::new().allow_origin(tower_http::cors::Any).allow_methods([axum::http::Method::GET]),
            ),
        )
        .route("/v2/poste/channel-logs", get(channel::logs_handler))
        .route("/v2/poste/channel-head", get(channel::head_handler))
        .route("/v2/poste/channel-consistency", get(channel::consistency_handler))
        .route("/v2/poste/channel-cosign", axum::routing::post(channel::cosign_handler))
        .with_state(poste)
}

async fn feed_upgrade(State(poste): State<Arc<Poste>>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    if let Err(status) = check_upgrade(&headers, &poste.allowed_origins) {
        return status.into_response();
    }
    if let Some(refusal) = poste.maintenance.refusal() {
        return refusal;
    }
    let Some(slot) = poste.feed_connections.take() else {
        return busy();
    };
    ws.protocols([qxp_wire::SUBPROTOCOL])
        .read_buffer_size(crate::ws::READ_BUFFER)
        .write_buffer_size(crate::ws::WRITE_BUFFER)
        .max_write_buffer_size(crate::ws::MAX_WRITE_BUFFER)
        .max_message_size(FEED_MAX_FRAME)
        .max_frame_size(FEED_MAX_FRAME)
        .on_upgrade(move |socket| async move {
            subscriber::serve(poste, Conn::new(socket)).await;
            drop(slot);
        })
}

async fn rpc_upgrade(State(poste): State<Arc<Poste>>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    if let Err(status) = check_upgrade(&headers, &poste.allowed_origins) {
        return status.into_response();
    }
    if let Some(refusal) = poste.maintenance.refusal() {
        return refusal;
    }
    let Some(slot) = poste.rpc_connections.take() else {
        return busy();
    };
    ws.protocols([qxp_wire::SUBPROTOCOL])
        .read_buffer_size(crate::ws::READ_BUFFER)
        .write_buffer_size(crate::ws::WRITE_BUFFER)
        .max_write_buffer_size(crate::ws::MAX_WRITE_BUFFER)
        .max_message_size(RPC_MAX_FRAME)
        .max_frame_size(RPC_MAX_FRAME)
        .on_upgrade(move |socket| async move {
            rpc::serve(poste, Conn::new(socket)).await;
            drop(slot);
        })
}

async fn healthz(State(poste): State<Arc<Poste>>) -> Response {
    crate::health_response(poste.healthy().await)
}

impl Poste {
    /// The last probe if under a second old; else a new one, unless every
    /// public lookup is taken, in which case the last answer stands.
    async fn healthy(&self) -> bool {
        let last = self.health.lock().ok().and_then(|h| *h);
        if let Some((_, ok)) = last.filter(|(at, _)| at.elapsed() < std::time::Duration::from_secs(1)) {
            return ok;
        }
        let Ok(_lookup) = self.public_lookups.try_acquire() else {
            self.public_lookups_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return last.is_some_and(|(_, ok)| ok);
        };
        let ok = crate::database_answers(&self.pool).await && self.hub.settled() && self.logs.settled();
        if let Ok(mut health) = self.health.lock() {
            *health = Some((std::time::Instant::now(), ok));
        }
        ok
    }
}

//! Test harness: a real PostgreSQL database per test, with the three
//! plane schemas and roles of production (`qxp_planes::db`),
//! the three planes served by axum on loopback, and a native [`Platform`]
//! for the shared client.
//!
//! `QXP_TEST_POSTGRES_URL` must point to a PostgreSQL server where the user
//! may create databases and roles (e.g.
//! `postgres://user:pw@127.0.0.1:55432/postgres`).
//! These tests FAIL when it is absent: they never pass silently.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod dbproxy;
pub mod hostile;
pub mod household;
pub mod linkability;
pub mod objects;
pub mod logs;
pub mod process;
pub mod reports;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::future::LocalBoxFuture;
use futures::{SinkExt, StreamExt};
use qxp_core::client::{ClientConfig, Platform, Socket};
use qxp_core::{CoreError, Result};
use qxp_planes::guichet::Guichet;
use qxp_planes::keys::{GuichetKeys, PinnedKeys, PosteKeys, VitrineKeys};
use qxp_planes::poste::Poste;
use qxp_planes::vitrine::{Publisher, Vitrine};
use qxp_planes::db::{RoleSpec, Schema};
use qxp_planes::PlanesConfig;
use sqlx::Connection;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

pub fn admin_url() -> String {
    std::env::var("QXP_TEST_POSTGRES_URL").unwrap_or_else(|_| {
        panic!("QXP_TEST_POSTGRES_URL is not set: these tests need a real PostgreSQL server (they never pass silently)")
    })
}

fn with_db(url: &str, db: &str) -> String {
    let (base, _) = url.rsplit_once('/').expect("database URL with a path");
    format!("{base}/{db}")
}

/// `url` with another user and password.
fn with_user(url: &str, user: &str, password: &str) -> String {
    let (scheme, rest) = url.split_once("://").expect("database URL");
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    format!("{scheme}://{user}:{password}@{host}")
}

/// One test database: its name and the URL of each plane's role.
#[derive(Clone, Debug)]
pub struct Database {
    pub name: String,
    pub roles: Vec<String>,
    pub guichet: String,
    pub poste: String,
    pub vitrine: String,
}

impl Database {
    /// URL of the role of `schema`.
    pub fn url(&self, schema: Schema) -> &str {
        match schema {
            Schema::Guichet => &self.guichet,
            Schema::Poste => &self.poste,
            Schema::Vitrine => &self.vitrine,
        }
    }

    /// A connection as the role of `schema`, in its schema.
    pub async fn connect(&self, schema: Schema) -> sqlx::PgConnection {
        sqlx::PgConnection::connect_with(&qxp_planes::db::options(self.url(schema), schema).unwrap()).await.unwrap()
    }

    /// An administrator connection to this database.
    pub async fn admin(&self) -> sqlx::PgConnection {
        sqlx::PgConnection::connect(&with_db(&admin_url(), &self.name)).await.unwrap()
    }

    /// Drops the database and its roles.
    pub async fn drop(&self) {
        let mut conn = sqlx::PgConnection::connect(&admin_url()).await.unwrap();
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name)))
            .execute(&mut conn)
            .await;
        for role in &self.roles {
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {role}"))).execute(&mut conn).await;
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A running deployment of the three planes.
pub struct Planes {
    pub config: PlanesConfig,
    pub vitrine: Arc<Vitrine>,
    pub guichet: Arc<Guichet>,
    pub poste: Arc<Poste>,
    pub studio: Arc<qxp_planes::studio::Studio>,
    /// Pons and its UDP address, when the options asked for media.
    pub pons: Option<(qxp_pons::udp::PonsHandle, std::net::SocketAddr)>,
    pub turn_secret: Vec<u8>,
    pub pinned: PinnedKeys,
    pub http_base: String,
    pub ws_base: String,
    pub vitrine_base: String,
    pub database: Database,
    pub key_dir: PathBuf,
    /// Every client connection to the Guichet and the Poste goes through
    /// this proxy (connection counting, simulated restarts).
    pub proxy: Proxy,
    pub ports: Ports,
    /// The local witness of the log heads, as in production.
    log_witness: tokio::task::AbortHandle,
}

pub struct Options {
    pub epoch_max_items: u64,
    pub allowed_origins: Vec<String>,
    pub deposits_per_second: u32,
    /// Fair share of the deposit rate.
    pub deposit_floor_percent: u8,
    pub deposit_small_lane: u32,
    pub witnesses: Vec<String>,
    /// Independent witnesses the Poste pushes feed checkpoints to.
    pub feed_witnesses: Vec<String>,
    /// Period of the cosigned anchors; none: the production one.
    pub witness_anchor_ms: Option<u64>,
    pub registration_pow_bits: u8,
    /// Global budget of new accounts per hour.
    pub registrations_per_hour: u32,
    /// Database and key directory that already exist (upgrade tests),
    /// instead of fresh ones.
    pub existing: Option<(Database, PathBuf)>,
    /// Signed client configuration announced by the planes.
    pub signed_config: Option<PathBuf>,
    /// Token quotas of the Guichet.
    pub free_tokens_per_day: u32,
    pub tokens_per_minute: u32,
    /// Live queue of each feed subscriber (records).
    pub live_queue_items: usize,
    /// Labels one feed connection may watch.
    pub max_watch_labels: usize,
    /// Labels all feed connections may hold.
    pub max_watch_labels_total: usize,
    /// Fixed loopback addresses (a restart keeps the URLs of its clients).
    pub ports: Option<Ports>,
    /// Feed ping and checkpoint cadence (production by default).
    pub feed_ping_ms: u64,
    pub checkpoint_push_ms: u64,
    /// Checkpoint signing interval when there are new items (200 ms here,
    /// 2 s in production).
    pub checkpoint_interval_ms: u64,
    /// Feed label slots (an hour in production, seconds in tests).
    pub slot_ms: u64,
    pub rotation_window_ms: u64,
    /// Root key of the public channel; none: no channel.
    pub channel_root: Option<[u8; 32]>,
    /// Studio token period (production by default).
    pub studio: qxp_planes::studio::StudioTimes,
    /// Entries appended to an empty channel log at start.
    pub channel_initial_entries: Vec<PathBuf>,
    /// User-created channels: how many, leaves and bytes of each, and
    /// how many stay in memory unused (production defaults).
    pub user_channels: u64,
    pub user_channel_max_leaves: u64,
    pub user_channel_max_bytes: u64,
    pub channel_logs_in_memory: usize,
    /// Open connections allowed on each endpoint.
    pub guichet_max_connections: usize,
    pub poste_rpc_max_connections: usize,
    pub feed_max_connections: usize,
    /// Object and backup bytes the Poste holds at most.
    pub store_max_bytes: u64,
    /// Starts Pons on 127.0.0.1 with this egress budget (kbit/s); no media
    /// relay when absent.
    pub media_budget_kbps: Option<u64>,
    /// Longest database statement of the Guichet and the Poste.
    pub db_statement_timeout_ms: u64,
    /// Operator keys of the admin API (base64).
    pub admin_keys: Vec<String>,
    /// Session lifetime of the Guichet (production default when not set).
    pub session_days: Option<u32>,
}

/// Loopback addresses of a deployment: the Vitrine, the planes and the
/// proxy their clients connect through.
#[derive(Clone, Copy, Debug)]
pub struct Ports {
    pub vitrine: std::net::SocketAddr,
    pub planes: std::net::SocketAddr,
    pub proxy: std::net::SocketAddr,
}

/// Binds `addr`, retrying while a stopped deployment still holds it.
async fn bind(addr: Option<std::net::SocketAddr>) -> tokio::net::TcpListener {
    let Some(addr) = addr else {
        return tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => return l,
            Err(e) => assert!(std::time::Instant::now() < deadline, "cannot bind {addr} again: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            epoch_max_items: 65_536,
            allowed_origins: vec!["https://qxp.test".into()],
            deposits_per_second: 200,
            deposit_floor_percent: 25,
            deposit_small_lane: 8,
            witnesses: Vec::new(),
            feed_witnesses: Vec::new(),
            witness_anchor_ms: None,
            registration_pow_bits: 2,
            registrations_per_hour: 600,
            existing: None,
            signed_config: None,
            free_tokens_per_day: 10_000,
            tokens_per_minute: 300,
            live_queue_items: qxp_planes::poste::feed::BROADCAST_CAPACITY,
            max_watch_labels: 4_096,
            max_watch_labels_total: 1 << 22,
            ports: None,
            feed_ping_ms: qxp_planes::poste::subscriber::FEED_PING_MS,
            checkpoint_push_ms: qxp_planes::poste::subscriber::CHECKPOINT_PUSH_MS,
            checkpoint_interval_ms: 200,
            slot_ms: qxp_core::label::PROVISIONAL_SLOT_SETTINGS.slot_ms,
            rotation_window_ms: qxp_core::label::PROVISIONAL_SLOT_SETTINGS.rotation_window_ms,
            channel_root: None,
            studio: qxp_planes::studio::StudioTimes::default(),
            channel_initial_entries: Vec::new(),
            user_channels: 256,
            user_channel_max_leaves: 8_192,
            user_channel_max_bytes: 16 << 20,
            channel_logs_in_memory: 256,
            guichet_max_connections: 4_096,
            poste_rpc_max_connections: 8_192,
            feed_max_connections: 40_000,
            store_max_bytes: 16 << 30,
            media_budget_kbps: None,
            db_statement_timeout_ms: qxp_planes::db::STATEMENT_TIMEOUT_MS,
            admin_keys: Vec::new(),
            session_days: None,
        }
    }
}

impl Options {
    /// Options whose current slot started ten minutes ago and ends decades
    /// from now, so that no rotation happens during the test. With the
    /// hour-long default slots, a run that overlaps the last two minutes of
    /// an hour opens one more connection per client, for the next slot.
    /// A test that moves a client's clock while it is connected needs this:
    /// the client corrects its clock at each connection only, so near the end
    /// of an hour it would label for a slot its peer does not follow yet, or
    /// no longer.
    pub fn one_slot() -> Self {
        Self { slot_ms: qxp_planes::now_ms() - 600_000, ..Self::default() }
    }
}

/// App release files served by the test Vitrine, next to the key
/// directory (tests walk the key directory and expect files only).
pub fn release_dir(key_dir: &Path) -> PathBuf {
    let mut name = key_dir.as_os_str().to_owned();
    name.push(".releases");
    PathBuf::from(name)
}

/// `QXP_TEST_DB_PREFIX` (lowercase letters, digits, `_`) separates
/// concurrent users of one server; default `qxp2`.
fn db_prefix() -> String {
    let prefix = std::env::var("QXP_TEST_DB_PREFIX").unwrap_or_else(|_| "qxp2".into());
    assert!(
        !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
        "QXP_TEST_DB_PREFIX: lowercase letters, digits and underscores only"
    );
    prefix
}

/// Creates database `name`, a copy of `template` or empty, and a login
/// role `{name}_{schema}` per plane. An empty database is provisioned as
/// in production; a copy already holds the schemas, owned by the
/// template's roles, and hands them over to its own.
async fn new_database(name: &str, template: Option<&str>) -> Database {
    let admin = admin_url();
    let mut conn = sqlx::PgConnection::connect(&admin).await.expect("connect to QXP_TEST_POSTGRES_URL");
    // Names are built from the checked prefix and hex digits only.
    let create = match template {
        Some(template) => format!("CREATE DATABASE {name} TEMPLATE {template}"),
        None => format!("CREATE DATABASE {name}"),
    };
    sqlx::query(sqlx::AssertSqlSafe(create)).execute(&mut conn).await.unwrap();
    conn.close().await.unwrap();
    let roles: Vec<(Schema, String, String)> = Schema::ALL
        .iter()
        .map(|s| (*s, format!("{name}_{}", s.name()), hex(&qxp_core::kdf::random::<16>().unwrap())))
        .collect();
    let mut db_admin = sqlx::PgConnection::connect(&with_db(&admin, name)).await.unwrap();
    match template {
        None => {
            let specs: Vec<RoleSpec<'_>> = roles
                .iter()
                .map(|(schema, role, password)| RoleSpec { schema: *schema, role, password })
                .collect();
            qxp_planes::db::provision(&mut db_admin, name, &specs).await.unwrap();
        }
        Some(template) => {
            // The database ACL is not copied from the template; the schema
            // ACLs are, and follow the new owner.
            let mut statements = vec![format!("REVOKE ALL ON DATABASE {name} FROM PUBLIC")];
            for (schema, role, password) in &roles {
                statements.extend([
                    format!("CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT"),
                    format!("GRANT CONNECT ON DATABASE {name} TO {role}"),
                    format!("ALTER ROLE {role} SET search_path = {}", schema.name()),
                    format!("REASSIGN OWNED BY {template}_{} TO {role}", schema.name()),
                ]);
            }
            for statement in statements {
                sqlx::raw_sql(sqlx::AssertSqlSafe(statement)).execute(&mut db_admin).await.unwrap();
            }
        }
    }
    db_admin.close().await.unwrap();
    let url = |i: usize| with_db(&with_user(&admin, &roles[i].1, &roles[i].2), name);
    Database {
        name: name.to_owned(),
        roles: roles.iter().map(|r| r.1.clone()).collect(),
        guichet: url(0),
        poste: url(1),
        vitrine: url(2),
    }
}

/// The migrated template of this migration set, built by the first test
/// process that needs it (others wait on an advisory lock) and closed to
/// connections once built: `CREATE DATABASE ... TEMPLATE` fails while
/// anyone is connected to the template, and a closed database is also the
/// mark that the build finished. Templates of former migration sets stay
/// on the server (one small database each, `<prefix>_tpl_*`).
async fn migrated_template() -> String {
    use sha2::{Digest, Sha256};
    let sum = Sha256::digest(include_bytes!("../../migrations/CHECKSUMS"));
    let name = format!("{}_tpl_{}", db_prefix(), hex(&sum[..8]));
    let mut conn = sqlx::PgConnection::connect(&admin_url()).await.expect("connect to QXP_TEST_POSTGRES_URL");
    if template_built(&mut conn, &name).await {
        return name;
    }
    sqlx::query("SET lock_timeout = '120s'").execute(&mut conn).await.unwrap();
    let key = i64::from_be_bytes(sum[..8].try_into().unwrap());
    sqlx::query("SELECT pg_advisory_lock($1)").bind(key).execute(&mut conn).await.unwrap();
    if !template_built(&mut conn, &name).await {
        // What a build that died half way left behind.
        let mut leftovers = vec![format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")];
        leftovers.extend(Schema::ALL.iter().map(|s| format!("DROP ROLE IF EXISTS {name}_{}", s.name())));
        for statement in leftovers {
            sqlx::query(sqlx::AssertSqlSafe(statement)).execute(&mut conn).await.unwrap();
        }
        let template = new_database(&name, None).await;
        for schema in Schema::ALL {
            // As a plane connects at start: isolation check, then migrations.
            qxp_planes::db::connect(template.url(schema), schema, 1).await.unwrap().close().await;
        }
        sqlx::query(sqlx::AssertSqlSafe(format!("ALTER DATABASE {name} ALLOW_CONNECTIONS false")))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    // Closing the session releases the lock.
    conn.close().await.unwrap();
    name
}

async fn template_built(conn: &mut sqlx::PgConnection, name: &str) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT NOT datallowconn FROM pg_database WHERE datname = $1")
        .bind(name)
        .fetch_optional(conn)
        .await
        .unwrap()
        == Some(true)
}

impl Planes {
    /// Creates an empty database with the three plane schemas and roles;
    /// returns it and a fresh key directory path.
    pub async fn create_databases() -> (Database, PathBuf) {
        let tag = hex(&qxp_core::kdf::random::<6>().unwrap());
        let database = new_database(&format!("{}_{tag}", db_prefix()), None).await;
        (database, std::env::temp_dir().join(format!("qxp-planes-{tag}")))
    }

    /// As [`Self::create_databases`], every migration already applied: a
    /// copy of the migrated template.
    pub async fn create_migrated_databases() -> (Database, PathBuf) {
        let template = migrated_template().await;
        let tag = hex(&qxp_core::kdf::random::<6>().unwrap());
        let database = new_database(&format!("{}_{tag}", db_prefix()), Some(&template)).await;
        (database, std::env::temp_dir().join(format!("qxp-planes-{tag}")))
    }

    pub async fn start(options: Options) -> Self {
        let (database, key_dir) = match options.existing.clone() {
            Some(existing) => existing,
            None => Self::create_migrated_databases().await,
        };
        // The Vitrine is served first: the other planes publish to it.
        let release_root = qxp_planes::keys::release_key(&key_dir.join("release-root.key"), true).unwrap().public();
        let vitrine_listener = bind(options.ports.map(|p| p.vitrine)).await;
        let vitrine_base = format!("http://{}", vitrine_listener.local_addr().unwrap());
        let listener = bind(options.ports.map(|p| p.planes)).await;
        let addr = listener.local_addr().unwrap();
        let config = PlanesConfig {
            key_dir: key_dir.clone(),
            witness_state_dir: None,
            guichet_db: database.guichet.clone(),
            poste_db: database.poste.clone(),
            vitrine_db: database.vitrine.clone(),
            vitrine_url: vitrine_base.clone(),
            issuer: "guichet.qxp.test".into(),
            origin: "poste.qxp.test".into(),
            feed_id: 1,
            channel_root: options.channel_root.map(|k| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, k)),
            channel_feed_id: 2,
            channel_initial_entries: options.channel_initial_entries.clone(),
            user_channels: options.user_channels,
            user_channel_max_leaves: options.user_channel_max_leaves,
            user_channel_max_bytes: options.user_channel_max_bytes,
            channel_logs_in_memory: options.channel_logs_in_memory,
            allowed_origins: options.allowed_origins,
            checkpoint_interval_ms: options.checkpoint_interval_ms,
            checkpoint_heartbeat_ms: options.checkpoint_interval_ms.max(1_000),
            epoch_max_items: options.epoch_max_items,
            retention_days: 7,
            deposits_per_second: options.deposits_per_second,
            deposit_floor_percent: options.deposit_floor_percent,
            deposit_small_lane: options.deposit_small_lane,
            store_max_bytes: options.store_max_bytes,
            live_queue_items: options.live_queue_items,
            max_watch_labels: options.max_watch_labels,
            max_watch_labels_total: options.max_watch_labels_total,
            feed_ping_ms: options.feed_ping_ms,
            checkpoint_push_ms: options.checkpoint_push_ms,
            guichet_max_connections: options.guichet_max_connections,
            poste_rpc_max_connections: options.poste_rpc_max_connections,
            feed_max_connections: options.feed_max_connections,
            db_statement_timeout_ms: options.db_statement_timeout_ms,
            session_days: options.session_days.unwrap_or(365),
            account_write_window_secs: 3_600,
            vitrine_publish_enabled: true,
            vitrine_log_key: None,
            witnesses: options.witnesses,
            witness_threshold: None,
            feed_witnesses: options.feed_witnesses,
            witness_anchor_ms: options.witness_anchor_ms,
            registration_pow_bits: options.registration_pow_bits,
            registrations_per_hour: options.registrations_per_hour,
            signed_config: options.signed_config.clone(),
            app_release_dir: Some(release_dir(&key_dir)),
            app_release_root: Some(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, release_root)),
            free_tokens_per_day: options.free_tokens_per_day,
            tokens_per_minute: options.tokens_per_minute,
            inactive_account_days: 180,
            slot_ms: options.slot_ms,
            rotation_window_ms: options.rotation_window_ms,
            bucket_bits_small: 14,
            bucket_bits_large_extra: 6,
            large_class_devices: 32,
            bucket_bits_since_slot: 0,
            previous_bucket_bits_small: 14,
            media: None,
            admin_keys: options.admin_keys.clone(),
            report_retention_days: 30,
        };
        config.validate().unwrap();

        let vitrine_keys = VitrineKeys::load(&key_dir, true).unwrap();
        let vitrine = Vitrine::start(&config.vitrine_db, vitrine_keys, true, &config.witness_keys().unwrap(), config.app_release_root_key().unwrap()).await.unwrap();
        let log_key = vitrine.log_key().to_vec();
        let release_dir = release_dir(&key_dir);
        std::fs::create_dir_all(&release_dir).unwrap();
        let vrouter = qxp_planes::vitrine::router(vitrine.clone()).merge(qxp_planes::releases::router(release_dir));
        tokio::spawn(async move {
            axum::serve(vitrine_listener, vrouter).await.unwrap();
        });
        let log_witness = qxp_planes::witness::Witness::new(
            qxp_planes::witness::local_key(&key_dir).unwrap(),
            log_key.clone(),
            &vitrine_base,
            key_dir.join(qxp_planes::witness::LOCAL_LOG_WITNESS_STATE),
        )
        .unwrap()
        .release_root(release_root)
        .internal(&qxp_planes::keys::publish_secret(&key_dir, false).unwrap()[..]);
        let heads = vitrine
            .attach_local_witness(&qxp_planes::witness::local_key(&key_dir).unwrap().public())
            .await
            .unwrap();
        let log_witness =
            tokio::spawn(async move { log_witness.run(Duration::from_secs(5), Some(heads)).await }).abort_handle();

        let guichet_keys = GuichetKeys::load(&key_dir, true).unwrap();
        let poste_keys = PosteKeys::load(&key_dir, true).unwrap();
        let pinned = PinnedKeys::new(&guichet_keys, &poste_keys, &VitrineKeys::load(&key_dir, false).unwrap());
        let guichet = Guichet::start(&config, guichet_keys).await.unwrap();
        vitrine.follow_purge_clock(guichet.purge_clock.clone());
        guichet.ensure_issuer_keys().await.unwrap();
        guichet.publish_keys().await.unwrap();
        guichet.spawn_tasks();
        let poste = Poste::start(&config, poste_keys, log_key, guichet.purge_clock.clone()).await.unwrap();
        let publisher = Publisher::new(&config.vitrine_url, qxp_planes::keys::publish_secret(&key_dir, false).unwrap())
            .unwrap();
        poste.publish_keys(&publisher).await.unwrap();
        // The local witness cosigns the feed checkpoints, as in production.
        let feed_witness = qxp_planes::witness::FeedWitness::new(
            qxp_planes::witness::local_key(&key_dir).unwrap(),
            poste.checkpoint_public().unwrap(),
            key_dir.join(qxp_planes::witness::LOCAL_FEED_WITNESS_STATE),
        )
        .unwrap();
        let witness_publisher =
            Publisher::new(&config.vitrine_url, qxp_planes::keys::publish_secret(&key_dir, false).unwrap()).unwrap();
        let remote = config.feed_witnesses.iter().map(|url| qxp_planes::witness::FeedPusher::new(url).unwrap()).collect();
        poste.attach_feed_witness(Arc::new(feed_witness), witness_publisher, remote, config.client_witnesses().unwrap()).await.unwrap();

        let turn_secret = vec![0x5e; 32];
        let (media, pons) = match options.media_budget_kbps {
            Some(budget_kbps) => {
                let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let public_addr = socket.local_addr().unwrap();
                let relay = qxp_pons::PonsConfig { public_addr, max_calls: 64, max_members: 256, max_members_per_call: 64, budget_kbps };
                let handle = qxp_pons::udp::spawn(socket, relay).unwrap();
                let media = qxp_planes::studio::StudioMedia {
                    pons: handle.clone(),
                    turn_secret: qxp_pons::turn::TurnSecret::new(turn_secret.clone()).unwrap(),
                    turn_urls: "turn:127.0.0.1:3478?transport=udp".into(),
                };
                (Some(media), Some((handle, public_addr)))
            }
            None => (None, None),
        };
        let studio = qxp_planes::studio::Studio::new(poste.clone(), config.allowed_origins.clone(), options.studio, media);
        let router = qxp_planes::guichet::router(guichet.clone())
            .merge(qxp_planes::poste::router(poste.clone()))
            .merge(qxp_planes::studio::router(studio.clone()));
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let proxy = Proxy::start_on(addr, options.ports.map(|p| p.proxy)).await;
        let ports = Ports {
            vitrine: vitrine_base.trim_start_matches("http://").parse().unwrap(),
            planes: addr,
            proxy: proxy.addr,
        };
        let addr = proxy.addr;
        Self {
            config,
            vitrine,
            guichet,
            poste,
            studio,
            pons,
            turn_secret,
            pinned,
            http_base: format!("http://{addr}"),
            ws_base: format!("ws://{addr}"),
            vitrine_base,
            database,
            key_dir,
            proxy,
            ports,
            log_witness,
        }
    }

    pub fn client_config(&self) -> ClientConfig {
        // As `qxp client-config` serves them: the independent witnesses
        // and their threshold, or the local witness alone.
        let (witnesses, witness_threshold) = self.config.client_witnesses().unwrap();
        ClientConfig {
            guichet_url: format!("{}/v2/guichet/rpc", self.ws_base),
            poste_rpc_url: format!("{}/v2/poste/rpc", self.ws_base),
            poste_feed_url: format!("{}/v2/poste/feed", self.ws_base),
            vitrine_url: format!("{}/v2/vitrine", self.vitrine_base),
            guichet_static: self.pinned.guichet_static.clone(),
            poste_static: self.pinned.poste_static.clone(),
            checkpoint_key: self.pinned.checkpoint_key.clone(),
            log_key: self.pinned.log_key.clone(),
            issuer: self.config.issuer.clone(),
            origin: self.config.origin.clone(),
            feed_id: self.config.feed_id,
            invite_base: "https://qxp.test/#invite=".into(),
            reaction_delay_ms: (0, 0),
            token_batch: 8,
            token_reserve: None,
            // Small wallets: tests that need the production reserve set it.
            deposit_burst: 0,
            refill_delay_ms: (0, 0),
            flush_delay_ms: (0, 0),
            proof_delay_ms: (0, 0),
            send_delay_ms: Some((0, 0)),
            profile_delay_ms: (0, 0),
            history_delay_ms: Some((0, 0)),
            household_add_delay_ms: Some((0, 0)),
            household_session_rotate_ms: None,
            household_catch_up_floor_ms: Some(0),
            // Production waits minutes; the receipt tests that measure
            // the delay set it back.
            receipt_delay_ms: Some((1_000, 4_000)),
            // Lone receipts leave, as on the app over Tor; the tests of
            // linked transports set it.
            deposits_linked: false,
            witnesses,
            witness_threshold,
            privacy_profile: qxp_core::client::PrivacyProfile::Standard,
            gap_alarm_ms: 10 * 60_000,
            feed_stall_ms: 60_000,
            join_batch_ms: 30_000,
            slot_ms: self.config.slot_ms,
            rotation_window_ms: self.config.rotation_window_ms,
            bucket_bits_small: self.config.bucket_bits_small,
            bucket_bits_large_extra: self.config.bucket_bits_large_extra,
            large_class_devices: self.config.large_class_devices,
            bucket_bits_since_slot: self.config.bucket_bits_since_slot,
            previous_bucket_bits_small: self.config.previous_bucket_bits_small,
            anchor_ms: self.config.checkpoint_push_ms,
            witness_anchor_ms: Some(self.config.witness_anchor_ms().unwrap()),
            feed_epoch_window: 4,
            poste_max_uses: None,
            poste_max_age_ms: None,
            min_web_version: None,
            channel: self.config.channel_root.as_ref().map(|root| qxp_core::client::ChannelConfig {
                root: root.clone(),
                feed_id: self.config.channel_feed_id,
                cosignatures_url: format!("{}/v2/poste/channel-cosignatures", self.http_base),
                witness_threshold,
            }),
            user_channels: (self.config.user_channels > 0).then(|| qxp_core::client::UserChannelsConfig {
                feed_id: self.config.channel_feed_id,
                root_url: format!("{}/v2/poste/channel-root", self.http_base),
                cosignatures_url: format!("{}/v2/poste/channel-cosignatures", self.http_base),
                witness_threshold,
            }),
        }
    }

    /// A connection as the Poste role (in the Poste schema).
    /// The slot the Poste is in now (full index).
    #[allow(dead_code)]
    pub fn slot_now(&self) -> u64 {
        qxp_planes::now_ms() / self.config.slot_ms
    }

    pub async fn poste_db(&self) -> sqlx::PgConnection {
        self.database.connect(Schema::Poste).await
    }

    /// A connection as the Guichet role (in the Guichet schema).
    pub async fn guichet_db(&self) -> sqlx::PgConnection {
        self.database.connect(Schema::Guichet).await
    }

    /// Drops the test database and its roles (connections of the planes
    /// are closed forcibly).
    pub async fn cleanup(self) {
        self.log_witness.abort();
        self.database.drop().await;
        let _ = std::fs::remove_dir_all(&self.key_dir);
        let _ = std::fs::remove_dir_all(release_dir(&self.key_dir));
    }
}

// ---- proxy ------------------------------------------------------------------------

/// The key of an independent witness that never runs: the server refuses
/// a single independent witness, so tests that drive one witness
/// list this one beside it.
pub fn idle_witness() -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, qxp_core::sig::MlDsa65Key::generate().unwrap().public())
}

/// Open connections of a [`Proxy`]: the request path, once read, and the task.
type Conns = Arc<std::sync::Mutex<Vec<(Arc<std::sync::OnceLock<String>>, tokio::task::AbortHandle)>>>;

/// A TCP proxy that records the path of each WebSocket upgrade and can cut
/// connections (what a plane restart does to its clients) or refuse new
/// ones for a while.
pub struct Proxy {
    pub addr: std::net::SocketAddr,
    conns: Conns,
    paths: Arc<std::sync::Mutex<Vec<String>>>,
    refuse: Arc<std::sync::atomic::AtomicBool>,
}

impl Proxy {
    pub async fn start(target: std::net::SocketAddr) -> Self {
        Self::start_on(target, None).await
    }

    /// A proxy listening on `addr` (any free port when `None`).
    pub async fn start_on(target: std::net::SocketAddr, addr: Option<std::net::SocketAddr>) -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = bind(addr).await;
        let addr = listener.local_addr().unwrap();
        let conns: Conns = Arc::default();
        let paths: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (c, p, r) = (conns.clone(), paths.clone(), refuse.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else { return };
                if r.load(std::sync::atomic::Ordering::SeqCst) {
                    drop(inbound);
                    continue;
                }
                // The first read is the connection's own: an HTTP client
                // may open a connection and keep it idle in its pool without
                // sending anything (it lost a race to a reused one), which
                // must not hold up the connections accepted after it.
                let path_slot = Arc::new(std::sync::OnceLock::new());
                let (slot, p) = (path_slot.clone(), p.clone());
                let task = tokio::spawn(async move {
                    let mut first = vec![0u8; 8192];
                    let Ok(n) = inbound.read(&mut first).await else { return };
                    first.truncate(n);
                    let path = String::from_utf8_lossy(&first)
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("")
                        .to_owned();
                    p.lock().unwrap().push(path.clone());
                    let _ = slot.set(path);
                    let Ok(mut outbound) = TcpStream::connect(target).await else { return };
                    if outbound.write_all(&first).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                });
                let mut list = c.lock().unwrap();
                list.retain(|(_, h)| !h.is_finished());
                list.push((path_slot, task.abort_handle()));
            }
        });
        Self { addr, conns, paths, refuse }
    }

    /// Cuts every open connection whose path starts with `prefix`.
    pub fn kill(&self, prefix: &str) {
        for (path, handle) in self.conns.lock().unwrap().iter() {
            if path.get().is_some_and(|p| p.starts_with(prefix)) {
                handle.abort();
            }
        }
    }

    /// Refuses (closes at once) new connections while `on`.
    pub fn refuse(&self, on: bool) {
        self.refuse.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Connections opened so far to paths starting with `prefix`.
    pub fn opened(&self, prefix: &str) -> usize {
        self.paths.lock().unwrap().iter().filter(|p| p.starts_with(prefix)).count()
    }
}

// ---- native platform ----------------------------------------------------------

pub type NativeWs = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Ws = NativeWs;

pub struct NativeSocket {
    ws: Ws,
    meter: Option<FeedMeter>,
    /// The connection broke (see [`MeterData::break_next_send`]).
    broken: bool,
}

/// What a feed connection carried, counted at the WebSocket level: bytes
/// received per record kind, the labels of the items received, and the
/// labels the client asked to watch (`WATCH_SET`/`WATCH_ADD`).
#[derive(Debug, Default, Clone)]
pub struct MeterData {
    /// Payload bytes of every binary message received.
    pub received_bytes: u64,
    pub received_messages: u64,
    /// Op of the first record of a message → (messages, bytes).
    pub by_op: std::collections::BTreeMap<u8, (u64, u64)>,
    /// Label of every `ITEM` record received, in order.
    pub item_labels: Vec<[u8; 32]>,
    /// Every entry sent in `WATCH_SET` or `WATCH_ADD`.
    pub watched: std::collections::HashSet<qxp_wire::body::WatchEntry>,
    /// Body of every `SIGNAL` record received (`label ‖ sealed`).
    pub signals: Vec<Vec<u8>>,
    /// The next send on a feed connection fails as on a connection the
    /// Poste closed, and the connection stays broken.
    pub break_next_send: bool,
    /// Messages the metered connections may still send before each one
    /// breaks the same way, if set.
    pub sends_left: Option<u32>,
    /// `ITEM` and `CHECKPOINT` records received: each earns the client
    /// requests at the Poste.
    pub earning_records: u64,
    /// Records sent on an open feed connection (every one the Poste counts
    /// against its request rate).
    pub requests_sent: u64,
    /// Count the connections of every plane, not only the feed's.
    pub all_planes: bool,
    /// Payload bytes of every binary message sent, and per op of its
    /// first record.
    pub sent_bytes: u64,
    pub sent_by_op: std::collections::BTreeMap<u8, (u64, u64)>,
}

impl MeterData {
    /// Messages and bytes received whose first record is `code`.
    pub fn op(&self, code: u8) -> (u64, u64) {
        self.by_op.get(&code).copied().unwrap_or((0, 0))
    }

    /// Whether `label` was asked for, by its full entry.
    pub fn watches(&self, label: &[u8; 32]) -> bool {
        self.watched.iter().any(|e| qxp_wire::body::WatchEntry::of_label(label, e.bits()).is_ok_and(|l| l == *e))
    }
}

pub type FeedMeter = Arc<std::sync::Mutex<MeterData>>;

fn meter_received(meter: &FeedMeter, bytes: &[u8]) {
    use qxp_wire::{decode_message, op, Direction};
    let mut m = meter.lock().unwrap();
    m.received_bytes += bytes.len() as u64;
    m.received_messages += 1;
    let Ok(parsed) = decode_message(bytes, Direction::ServerToClient) else {
        let e = m.by_op.entry(0).or_default();
        e.0 += 1;
        e.1 += bytes.len() as u64;
        return;
    };
    let first = parsed.first().map_or(0, |r| r.op);
    let e = m.by_op.entry(first).or_default();
    e.0 += 1;
    e.1 += bytes.len() as u64;
    for record in parsed.records() {
        if record.op == op::ITEM {
            let item = qxp_wire::body::Item::decode(record.body).expect("ITEM body");
            m.item_labels.push(item.label.try_into().unwrap());
        }
        if record.op == op::SIGNAL {
            m.signals.push(record.body.to_vec());
        }
    }
}

fn meter_sent(meter: &FeedMeter, bytes: &[u8]) {
    use qxp_wire::{decode_message, op, Direction};
    let mut m = meter.lock().unwrap();
    m.sent_bytes += bytes.len() as u64;
    let Ok(parsed) = decode_message(bytes, Direction::ClientToServer) else { return };
    let e = m.sent_by_op.entry(parsed.first().map_or(0, |r| r.op)).or_default();
    e.0 += 1;
    e.1 += bytes.len() as u64;
    for record in parsed.records() {
        if record.op == op::WATCH_SET || record.op == op::WATCH_ADD {
            let watch = qxp_wire::body::Watch::decode(record.body).expect("WATCH body");
            m.watched.extend(watch.iter());
        }
    }
}

#[async_trait(?Send)]
impl Socket for NativeSocket {
    async fn send(&mut self, frame: Vec<u8>) -> Result<()> {
        if let Some(meter) = &self.meter {
            let mut m = meter.lock().unwrap();
            self.broken |= std::mem::take(&mut m.break_next_send) || m.sends_left == Some(0);
            m.sends_left = m.sends_left.map(|n| n.saturating_sub(1));
        }
        if self.broken {
            return Err(CoreError::Network("send"));
        }
        if let Some(meter) = &self.meter {
            meter_sent(meter, &frame);
        }
        self.ws
            .send(Message::Binary(frame))
            .await
            .map_err(|_| CoreError::Network("send"))
    }

    async fn recv(&mut self, timeout_ms: u64) -> Result<Option<Vec<u8>>> {
        if self.broken {
            return Err(CoreError::Network("receive"));
        }
        loop {
            let next = tokio::time::timeout(Duration::from_millis(timeout_ms), self.ws.next())
                .await
                .map_err(|_| CoreError::Timeout)?;
            return match next {
                None | Some(Ok(Message::Close(_))) => Ok(None),
                Some(Ok(Message::Binary(b))) => {
                    if let Some(meter) = &self.meter {
                        meter_received(meter, &b);
                    }
                    Ok(Some(b))
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Text(_))) => Err(CoreError::Network("text frame")),
                Some(Err(_)) => Err(CoreError::Network("receive")),
            };
        }
    }

    async fn close(&mut self) {
        let _ = self.ws.close(None).await;
    }
}

/// Opens a raw `qxp.2` WebSocket (optionally with an Origin header).
pub async fn raw_connect(url: &str, origin: Option<&str>, subprotocol: bool) -> std::result::Result<Ws, String> {
    let mut request = url.into_client_request().map_err(|e| e.to_string())?;
    if subprotocol {
        request
            .headers_mut()
            .insert("sec-websocket-protocol", qxp_wire::SUBPROTOCOL.parse().unwrap());
    }
    if let Some(origin) = origin {
        request.headers_mut().insert("origin", origin.parse().unwrap());
    }
    tokio_tungstenite::connect_async(request)
        .await
        .map(|(ws, _)| ws)
        .map_err(|e| e.to_string())
}

pub struct NativePlatform {
    http: reqwest::Client,
    /// Receive buffer of feed and Studio connections (a slow reader), if set.
    feed_rcvbuf: Option<u32>,
    /// Counts what every feed connection carries, if set.
    feed_meter: Option<FeedMeter>,
    /// Milliseconds added to the clock: each sleep adds its duration here
    /// and returns at once, if set.
    skipped_ms: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// Added to the real clock (a device whose clock is wrong).
    clock_skew_ms: i64,
    /// Milliseconds added to the clock by the test, if set (sleeps stay
    /// real).
    offset_ms: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl NativePlatform {
    pub fn boxed() -> Box<dyn Platform> {
        Box::new(Self {
            http: reqwest::Client::new(),
            feed_rcvbuf: None,
            feed_meter: None,
            skipped_ms: None,
            clock_skew_ms: 0,
            offset_ms: None,
        })
    }

    /// A platform whose sleeps return at once and move its clock forward:
    /// bounded waits of the client run out without waiting for real.
    pub fn fast_clock() -> Box<dyn Platform> {
        Box::new(Self {
            http: reqwest::Client::new(),
            feed_rcvbuf: None,
            feed_meter: None,
            skipped_ms: Some(Arc::default()),
            clock_skew_ms: 0,
            offset_ms: None,
        })
    }

    /// A platform whose clock runs ahead of the real one by what the test
    /// adds to `ahead_ms` (and by its sleeps, which return at once).
    pub fn driven_clock(ahead_ms: Arc<std::sync::atomic::AtomicU64>) -> Box<dyn Platform> {
        Box::new(Self {
            http: reqwest::Client::new(),
            feed_rcvbuf: None,
            feed_meter: None,
            skipped_ms: Some(ahead_ms),
            clock_skew_ms: 0,
            offset_ms: None,
        })
    }

    /// A platform whose clock is `skew_ms` off the real one.
    pub fn skewed(skew_ms: i64) -> Box<dyn Platform> {
        Box::new(Self {
            http: reqwest::Client::new(),
            feed_rcvbuf: None,
            feed_meter: None,
            skipped_ms: None,
            clock_skew_ms: skew_ms,
            offset_ms: None,
        })
    }

    /// A platform whose clock the test moves through `offset`: forward, or
    /// back by storing `0u64.wrapping_sub(ms)`.
    pub fn shifted(offset: Arc<std::sync::atomic::AtomicU64>) -> Box<dyn Platform> {
        Box::new(Self {
            http: reqwest::Client::new(),
            feed_rcvbuf: None,
            feed_meter: None,
            skipped_ms: None,
            clock_skew_ms: 0,
            offset_ms: Some(offset),
        })
    }

    /// A platform whose feed connections have a small TCP receive buffer:
    /// what it does not read stays at the Poste, as for a slow phone.
    pub fn slow_feed_reader(rcvbuf: u32) -> Box<dyn Platform> {
        Box::new(Self {
            http: reqwest::Client::new(),
            feed_rcvbuf: Some(rcvbuf),
            feed_meter: None,
            skipped_ms: None,
            clock_skew_ms: 0,
            offset_ms: None,
        })
    }

    /// A platform whose feed connections are counted in `meter` (and have
    /// a small receive buffer when `rcvbuf` is set).
    pub fn metered(meter: FeedMeter, rcvbuf: Option<u32>) -> Box<dyn Platform> {
        Box::new(Self {
            http: reqwest::Client::new(),
            feed_rcvbuf: rcvbuf,
            feed_meter: Some(meter),
            skipped_ms: None,
            clock_skew_ms: 0,
            offset_ms: None,
        })
    }
}

#[async_trait(?Send)]
impl Platform for NativePlatform {
    async fn connect(&self, url: &str) -> Result<Box<dyn Socket>> {
        let all = self.feed_meter.as_ref().is_some_and(|m| m.lock().unwrap().all_planes);
        let meter = if all || url.contains("/feed") { self.feed_meter.clone() } else { None };
        if let (Some(rcvbuf), true) = (self.feed_rcvbuf, url.contains("/feed") || url.contains("/studio")) {
            let mut request = url.into_client_request().map_err(|_| CoreError::Network("url"))?;
            request
                .headers_mut()
                .insert("sec-websocket-protocol", qxp_wire::SUBPROTOCOL.parse().unwrap());
            let host = request.uri().authority().map(|a| a.as_str().to_owned()).ok_or(CoreError::Network("url"))?;
            let addr: std::net::SocketAddr = host.parse().map_err(|_| CoreError::Network("addr"))?;
            let socket = tokio::net::TcpSocket::new_v4().map_err(|_| CoreError::Network("socket"))?;
            socket.set_recv_buffer_size(rcvbuf).map_err(|_| CoreError::Network("rcvbuf"))?;
            let stream = socket.connect(addr).await.map_err(|_| CoreError::Network("connect"))?;
            let (ws, _) = tokio_tungstenite::client_async(request, MaybeTlsStream::Plain(stream))
                .await
                .map_err(|_| CoreError::Network("upgrade"))?;
            return Ok(Box::new(NativeSocket { ws, meter, broken: false }));
        }
        let ws = raw_connect(url, None, true).await.map_err(|_| CoreError::Network("connect"))?;
        Ok(Box::new(NativeSocket { ws, meter, broken: false }))
    }

    async fn http_get(&self, url: &str) -> Result<Vec<u8>> {
        let response = self.http.get(url).send().await.map_err(|_| CoreError::Network("http"))?;
        if !response.status().is_success() {
            return Err(CoreError::Network("http status"));
        }
        Ok(response.bytes().await.map_err(|_| CoreError::Network("http body"))?.to_vec())
    }

    fn now_ms(&self) -> u64 {
        let skipped = self.skipped_ms.as_ref().map_or(0, |s| s.load(std::sync::atomic::Ordering::SeqCst));
        let offset = self.offset_ms.as_ref().map_or(0, |s| s.load(std::sync::atomic::Ordering::SeqCst));
        qxp_planes::now_ms().wrapping_add(skipped).wrapping_add(offset).saturating_add_signed(self.clock_skew_ms)
    }

    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()> {
        if let Some(skipped) = &self.skipped_ms {
            skipped.fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
            return Box::pin(tokio::task::yield_now());
        }
        Box::pin(tokio::time::sleep(Duration::from_millis(ms)))
    }
}

// ---- client helpers ------------------------------------------------------------

use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::{Client, MessageStatus};

/// Processes the feed until `done` holds (reconnecting when asked).
pub async fn sync_until(client: &mut Client, conn: &mut FeedConn, what: &str, done: impl Fn(&Client) -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !done(client) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for: {what}; {:?}",
            client.diagnostics()
        );
        // Background work of the platform (refills, deposit retries,
        // gossip proofs); errors are retried by the next step.
        let _ = client.maintenance().await;
        match client.sync_feed(conn, 300).await.unwrap() {
            FeedStatus::Continue => {}
            FeedStatus::Reconnect => {
                *conn = client.connect_feed().await.unwrap();
            }
        }
    }
}

/// Sends a text, then runs the background work the platform would run
/// (a refill when the wallet ran low, queued deposits).
pub async fn send(client: &mut Client, contact: &str, text: &str) {
    client.send_text(contact, text).await.unwrap();
    let _ = client.maintenance().await;
}

pub fn received(client: &Client, contact: &str, text: &str) -> bool {
    client
        .messages(contact)
        .iter()
        .any(|m| !m.from_me() && m.text() == Some(text))
}

/// Messages from the contact with this text (a duplicate shows twice).
pub fn copies(client: &Client, contact: &str, text: &str) -> usize {
    client.messages(contact).iter().filter(|m| !m.from_me() && m.text() == Some(text)).count()
}

/// The user compared the safety number shown now, and says it matches.
pub fn verify(client: &mut Client, contact: &str) {
    let key = client.safety(contact).unwrap().key;
    client.set_verified(contact, Some(&key)).unwrap();
}

/// Next feed sequence number (the database is the truth).
pub async fn next_seq(planes: &Planes) -> i64 {
    use sqlx::Row;
    let mut db = planes.poste_db().await;
    sqlx::query("SELECT COALESCE(MAX(seq) + 1, 0) AS next FROM feed_items")
        .fetch_one(&mut db)
        .await
        .unwrap()
        .get::<i64, _>("next")
}

/// Labels of the feed items from `from_seq` on.
pub async fn item_labels_since(planes: &Planes, from_seq: i64) -> Vec<[u8; 32]> {
    use sqlx::Row;
    let mut db = planes.poste_db().await;
    sqlx::query("SELECT label FROM feed_items WHERE seq >= $1 ORDER BY seq")
        .bind(from_seq)
        .fetch_all(&mut db)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<Vec<u8>, _>("label").try_into().unwrap())
        .collect()
}

pub fn epoch(client: &Client) -> u64 {
    client.state().groups[0].epoch
}

pub fn status_of(client: &Client, contact: &str, text: &str) -> Option<MessageStatus> {
    client
        .messages(contact)
        .iter()
        .find(|m| m.from_me() && m.text() == Some(text))
        .map(|m| m.status.clone())
}


/// Starts the independent witness `i` (key `w{i}.key` in `dir`; log
/// pulls and feed pushes) on a listener bound before the planes started.
/// Aborting the handle stops its pulls.
#[allow(dead_code)]
pub async fn start_witness(planes: &Planes, dir: &std::path::Path, i: usize, listener: tokio::net::TcpListener) -> tokio::task::AbortHandle {
    use qxp_planes::witness::{self, node::Node, FeedWitness, Witness};
    let key_file = dir.join(format!("w{i}.key"));
    let release_root = qxp_planes::keys::release_key(&planes.key_dir.join("release-root.key"), false).unwrap().public();
    let log = Witness::new(witness::load_key(&key_file, false).unwrap(), planes.vitrine.log_key().to_vec(), &planes.vitrine_base, dir.join(format!("w{i}-log.json")))
        .unwrap()
        .release_root(release_root);
    let feed = FeedWitness::new(witness::load_key(&key_file, false).unwrap(), planes.poste.checkpoint_public().unwrap(), dir.join(format!("w{i}-feed.json"))).unwrap();
    let node = Node::new(Some(log), Some(feed), None);
    let router = node.clone().router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    tokio::spawn(node.run_pulls(std::time::Duration::from_millis(500))).abort_handle()
}

/// A connected client with its feed and its only contact.
pub struct Peer {
    pub client: Client,
    pub feed: FeedConn,
    pub contact: String,
}

/// Registers two clients and makes them contacts.
/// The pair futures are boxed: each holds two whole clients, and debug
/// builds keep several copies of a future in its caller's frame.
pub async fn pair(planes: &Planes) -> (Peer, Peer) {
    Box::pin(pair_on(planes, NativePlatform::boxed())).await
}

/// A pair where Bob runs on `bob_platform`.
pub async fn pair_on(planes: &Planes, bob_platform: Box<dyn Platform>) -> (Peer, Peer) {
    Box::pin(pair_with(planes, NativePlatform::boxed(), bob_platform)).await
}

/// A pair on the given platforms.
pub async fn pair_with(planes: &Planes, alice_platform: Box<dyn Platform>, bob_platform: Box<dyn Platform>) -> (Peer, Peer) {
    Box::pin(pair_of(planes.client_config(), alice_platform, planes.client_config(), bob_platform)).await
}

/// A pair where Bob uses `bob_config` (another feed URL, say).
pub async fn pair_with_config(planes: &Planes, bob_config: ClientConfig) -> (Peer, Peer) {
    Box::pin(pair_of(planes.client_config(), NativePlatform::boxed(), bob_config, NativePlatform::boxed())).await
}

/// A pair and the invitation link that made it.
pub async fn pair_keeping_link(planes: &Planes) -> (Peer, Peer, String) {
    Box::pin(pair_link(planes.client_config(), NativePlatform::boxed(), planes.client_config(), NativePlatform::boxed())).await
}

/// A pair with both configurations given.
pub async fn pair_of_configs(alice_config: ClientConfig, bob_config: ClientConfig) -> (Peer, Peer) {
    pair_of(alice_config, NativePlatform::boxed(), bob_config, NativePlatform::boxed()).await
}

pub async fn pair_of(alice_config: ClientConfig, alice_platform: Box<dyn Platform>, bob_config: ClientConfig, bob_platform: Box<dyn Platform>) -> (Peer, Peer) {
    let (alice, bob, _) = Box::pin(pair_link(alice_config, alice_platform, bob_config, bob_platform)).await;
    (alice, bob)
}

async fn pair_link(alice_config: ClientConfig, alice_platform: Box<dyn Platform>, bob_config: ClientConfig, bob_platform: Box<dyn Platform>) -> (Peer, Peer, String) {
    let mut alice = Client::new(alice_config, alice_platform, None).unwrap();
    let mut bob = Client::new(bob_config, bob_platform, None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    sync_until(&mut bob, &mut bob_feed, "bob active", |c| {
        c.contacts()[0].state == qxp_core::client::state::ContactState::Active
    })
    .await;
    (
        Peer {
            client: alice,
            feed: alice_feed,
            contact: alice_contact,
        },
        Peer {
            client: bob,
            feed: bob_feed,
            contact: bob_contact,
        },
        link,
    )
}

/// A deposit straight into the hub.
pub struct Deposit {
    id: [u8; 16],
    label: [u8; 32],
    envelope: Vec<u8>,
    generation: [u8; 32],
    nonce: [u8; 32],
}

impl Deposit {
    pub fn new() -> Self {
        Self {
            id: qxp_core::kdf::random().unwrap(),
            label: qxp_core::kdf::random().unwrap(),
            envelope: vec![7; qxp_wire::body::ENVELOPE_LEN],
            generation: qxp_core::kdf::random().unwrap(),
            nonce: qxp_core::kdf::random().unwrap(),
        }
    }

    pub async fn send(&self, hub: &qxp_planes::poste::feed::FeedHub) -> std::result::Result<u64, qxp_wire::body::ErrorCode> {
        let req = qxp_planes::poste::feed::DepositReq {
            id: &self.id,
            label: &self.label,
            envelope: &self.envelope,
            generation_id: &self.generation,
            digest: qxp_core::kdf::sha256(&[&self.envelope]),
            nonce: self.nonce,
            token_day: qxp_planes::today(),
        };
        hub.deposit(&req, || Ok(())).await.map_err(|(code, _)| code)
    }
}

/// `n` tokens of a new account for the anonymous writes of the Poste.
pub async fn object_put_tokens(planes: &Planes, n: u32) -> Vec<Vec<u8>> {
    let mut c = qxp_core::client::Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("tokens", "a long enough password", "T").await.unwrap();
    c.refill_tokens(qxp_core::tokens::Context::ObjectPut, qxp_planes::today(), n).await.unwrap();
    let tokens: Vec<Vec<u8>> =
        c.state().tokens.iter().filter(|t| t.context == qxp_core::tokens::Context::ObjectPut.code()).map(|t| t.token.clone()).collect();
    assert!(tokens.len() >= n as usize, "{} tokens", tokens.len());
    tokens
}

/// A `KT_PUT` body.
pub fn kt_put_body(token: &[u8], label: [u8; 32], commitment: [u8; 32]) -> [u8; qxp_wire::body::KT_PUT_LEN] {
    let mut body = [0u8; qxp_wire::body::KT_PUT_LEN];
    qxp_wire::body::KtPut { token, label, commitment }.encode(&mut body).unwrap();
    body
}

/// Someone with an account and object-put tokens who writes whatever it
/// likes with `KT_PUT`, as a hostile client can.
pub struct KtWriter {
    rpc: qxp_core::client::rpc::Rpc,
    tokens: Vec<Vec<u8>>,
}

impl KtWriter {
    pub async fn open(planes: &Planes, name: &str, tokens: u32) -> Self {
        use base64::Engine as _;
        use qxp_core::tokens::Context;
        let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
        c.register(name, "a long enough password", "W").await.unwrap();
        c.refill_tokens(Context::ObjectPut, qxp_planes::today(), tokens).await.unwrap();
        let tokens = c.state().tokens.iter().filter(|t| t.context == Context::ObjectPut.code()).map(|t| t.token.clone()).collect();
        let server = base64::engine::general_purpose::STANDARD.decode(&planes.pinned.poste_static).unwrap();
        let server = qxp_core::noise::StaticPublic::from_bytes(&server).unwrap();
        let url = format!("{}/v2/poste/rpc", planes.ws_base);
        let rpc = qxp_core::client::rpc::Rpc::open(NativePlatform::boxed().as_ref(), &url, qxp_wire::Plane::Poste, &server).await.unwrap();
        Self { rpc, tokens }
    }

    pub async fn put(&mut self, label: [u8; 32], commitment: [u8; 32]) -> Result<u64> {
        use qxp_wire::body::{KtPut, KtPutAck, KT_PUT_LEN};
        let token = self.tokens.pop().expect("a token");
        let mut body = [0u8; KT_PUT_LEN];
        KtPut { token: &token, label, commitment }.encode(&mut body).unwrap();
        let ack = self.rpc.call(qxp_wire::op::KT_PUT, &body).await?;
        Ok(KtPutAck::decode(&ack.body).unwrap().epoch)
    }

    /// What the latest map holds under `label`, checked against `root`.
    pub async fn lookup(&mut self, label: [u8; 32], root: &[u8; 32]) -> Option<[u8; 32]> {
        use qxp_wire::body::{KtLookup, KtProof};
        let answer = self.rpc.call(qxp_wire::op::KT_LOOKUP, &KtLookup { label }.encode()).await.unwrap();
        let proof = KtProof::decode(&answer.body).unwrap();
        qxp_core::ktmap::MapProof::decode(proof.proof).unwrap().verify(&label, root).unwrap()
    }
}

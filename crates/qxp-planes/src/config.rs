//! Configuration of the planes.

use std::path::PathBuf;

use qxp_core::label::{SlotParams, SlotSettings, PROVISIONAL_SLOT_SETTINGS};
use serde::{Deserialize, Serialize};

/// Configuration shared by the three planes (each plane only reads what
/// it needs).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanesConfig {
    /// Directory of the key files (mode 0600).
    pub key_dir: PathBuf,
    /// Where the local witness keeps the last log head and feed checkpoint
    /// it cosigned; `key_dir` when absent. The process writes there, so a
    /// deployment that mounts the keys read-only points it elsewhere.
    #[serde(default)]
    pub witness_state_dir: Option<PathBuf>,
    /// Connection URLs of the planes' roles in the ONE database:
    /// same host and database, one login role per plane, each
    /// owning only its schema (`guichet`, `poste`, `vitrine`). A plane
    /// refuses to start with a role that can reach another plane's schema
    /// ([`crate::db::check_isolation`]).
    #[serde(default)]
    pub guichet_db: String,
    #[serde(default)]
    pub poste_db: String,
    #[serde(default)]
    pub vitrine_db: String,
    /// Internal URL of the Vitrine (publication by the Guichet and the
    /// Poste, key lookups by the Poste), e.g. `http://127.0.0.1:8080`.
    pub vitrine_url: String,
    /// Names bound into Privacy Pass challenges.
    pub issuer: String,
    pub origin: String,
    #[serde(default = "default_feed_id")]
    pub feed_id: u32,
    /// SLH-DSA-SHA2-128s public key (base64) of the default public
    /// channel's root. Without it the Poste serves no channel.
    #[serde(default)]
    pub channel_root: Option<String>,
    /// `feed_id` of the channel log on the feed connection.
    #[serde(default = "default_channel_feed_id")]
    pub channel_feed_id: u32,
    /// Signed entries (files from `qxp channel sign-*`) appended in this
    /// order when the channel log is empty at start, usually the genesis
    /// and the first moderator certificate. A refused entry stops the
    /// start; ignored once the log holds anything.
    #[serde(default)]
    pub channel_initial_entries: Vec<PathBuf>,
    /// Public channels users may create on this server, all
    /// together; 0: none. Disk at the caps: this many times
    /// `user_channel_max_bytes`, plus about 6.8 KB of signed head and
    /// cosignature per append.
    #[serde(default = "default_user_channels")]
    pub user_channels: u64,
    /// Leaves and bytes of leaves one user-created channel holds at most.
    #[serde(default = "default_user_channel_max_leaves")]
    pub user_channel_max_leaves: u64,
    #[serde(default = "default_user_channel_max_bytes")]
    pub user_channel_max_bytes: u64,
    /// User-created channels kept in memory while nobody reads or posts
    /// (64 bytes a leaf plus the moderator keys: about 0.6 MB each at
    /// the default caps). At least `user_channels` by default: a log out
    /// of memory is verified again at its next load, so fewer lets
    /// paying readers make the Poste verify logs again and again.
    #[serde(default = "default_channel_logs_in_memory")]
    pub channel_logs_in_memory: usize,
    /// Browser origins allowed to open the WebSocket endpoints. A missing
    /// `Origin` header (native clients) is accepted; any other origin is
    /// refused.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Signed checkpoint cadence when items arrive, and heartbeat.
    #[serde(default = "default_checkpoint_interval")]
    pub checkpoint_interval_ms: u64,
    #[serde(default = "default_heartbeat")]
    pub checkpoint_heartbeat_ms: u64,
    /// Items per feed epoch before rotation.
    #[serde(default = "default_epoch_items")]
    pub epoch_max_items: u64,
    /// Feed retention.
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Global deposit rate of the feed (a fixed global rate).
    #[serde(default = "default_deposit_rate")]
    pub deposits_per_second: u32,
    /// Share of `deposits_per_second`, in percent, kept for request
    /// connections that have made fewer than `deposit_small_lane` deposits,
    /// so that busy connections cannot take the whole rate.
    /// 0 turns the floor off.
    #[serde(default = "default_deposit_floor_percent")]
    pub deposit_floor_percent: u8,
    #[serde(default = "default_deposit_small_lane")]
    pub deposit_small_lane: u32,
    /// Bytes of object and backup content the Poste holds at most; puts
    /// beyond are refused (`Quota`) so a full disk never stops deposits,
    /// logins and checkpoints. Size it below the free space of the
    /// database volume.
    #[serde(default = "default_store_max_bytes")]
    pub store_max_bytes: u64,
    /// Live queue of each feed subscriber, in records (at most 4096): a
    /// subscriber behind it continues from the database, never dropped.
    #[serde(default = "default_live_queue_items")]
    pub live_queue_items: usize,
    /// Labels one feed connection may watch at once: its
    /// conversations' windows, their recent past labels and its decoys.
    #[serde(default = "default_max_watch_labels")]
    pub max_watch_labels: usize,
    /// Labels all feed connections may hold at once (watched, or
    /// remembered as already caught up); a `WATCH_*` beyond is refused
    /// with `QUOTA`.
    #[serde(default = "default_max_watch_labels_total")]
    pub max_watch_labels_total: usize,
    /// WebSocket ping interval of feed connections (RFC 6455 §5.5.2); a
    /// connection that answers nothing for two intervals is dropped.
    #[serde(default = "default_feed_ping")]
    pub feed_ping_ms: u64,
    /// A feed connection receives a checkpoint covering none of its items
    /// at least this often, for its consistency check; covering ones go at
    /// once.
    #[serde(default = "default_checkpoint_push")]
    pub checkpoint_push_ms: u64,
    /// Open connections allowed at once on each endpoint, all clients
    /// together (a client is never told apart by its address); one more is
    /// refused with 503 until another ends.
    #[serde(default = "default_guichet_max_connections")]
    pub guichet_max_connections: usize,
    #[serde(default = "default_poste_rpc_max_connections")]
    pub poste_rpc_max_connections: usize,
    #[serde(default = "default_feed_max_connections")]
    pub feed_max_connections: usize,
    /// Longest database statement of the Guichet and the Poste, lock
    /// waits included: a stalled database answers `UNAVAILABLE` after it.
    #[serde(default = "default_db_statement_timeout")]
    pub db_statement_timeout_ms: u64,
    /// Session lifetime on the Guichet: a year, sliding at every signed
    /// rotation, so only a device inactive for that long, a logout or a
    /// removal ends a session.
    #[serde(default = "default_session_days")]
    pub session_days: u32,
    /// The Guichet writes new sessions and login weeks in one transaction
    /// per window of this length, never while answering the login: the
    /// cluster-wide transaction ids would otherwise link a login to the
    /// writes its owner makes next in the Poste.
    #[serde(default = "default_account_write_window")]
    pub account_write_window_secs: u64,
    /// Bearer secret of the Vitrine publication endpoint is read from the
    /// key directory; this switch only enables the endpoint.
    #[serde(default = "default_true")]
    pub vitrine_publish_enabled: bool,
    /// Pinned public key of the Vitrine log (base64), for a Poste running
    /// without the Vitrine key file.
    #[serde(default)]
    pub vitrine_log_key: Option<String>,
    /// Witnesses (base64 ML-DSA-65 public keys) whose cosignatures the
    /// Vitrine accepts and serves. Each witness runs
    /// `qxp witness` with its own key, on its own host.
    #[serde(default)]
    pub witnesses: Vec<String>,
    /// Independent witnesses a client requires among `witnesses` (default:
    /// the smallest with `2t - N >= 2`, 3 of 4). The server
    /// refuses to start with a threshold below that, or with a single
    /// independent witness. Without independent witnesses, clients require
    /// the local one.
    #[serde(default)]
    pub witness_threshold: Option<u32>,
    /// Period of the anchors the witnesses cosign, a multiple of
    /// `checkpoint_push_ms` (default: two hours per witness clients
    /// require, the longest clients accept).
    #[serde(default)]
    pub witness_anchor_ms: Option<u64>,
    /// Base URLs of the independent witnesses that cosign feed checkpoints
    /// (`qxp-witness run --feed-key`): each checkpoint is pushed to all of
    /// them before it goes out.
    #[serde(default)]
    pub feed_witnesses: Vec<String>,
    /// Proof of work of a registration when few accounts are created
    /// (bits). It grows by one bit each time the registrations
    /// of the hour double beyond 32.
    #[serde(default = "default_registration_pow_bits")]
    pub registration_pow_bits: u8,
    /// Global registration budget per hour, charged after a valid proof of
    /// work.
    #[serde(default = "default_registrations_per_hour")]
    pub registrations_per_hour: u32,
    /// Free tokens per account, context and day (generous,
    /// the same for every account whatever its age); beyond, each request
    /// costs a proof of work, without a hard cap.
    #[serde(default = "default_free_tokens")]
    pub free_tokens_per_day: u32,
    /// Burst guard per account: tokens per minute.
    #[serde(default = "default_tokens_per_minute")]
    pub tokens_per_minute: u32,
    /// Accounts without a successful login for this long are deleted
    /// with everything attached to them. Only the week of
    /// the last login is stored, so a deletion happens between this many
    /// days and this many days plus 13 after the last login.
    #[serde(default = "default_inactive_days")]
    pub inactive_account_days: u32,
    /// Signed client configuration served to the clients (written by
    /// `qxp sign-config`): every plane announces its digest in
    /// `WELCOME` (DC-22), so a client holding another one refetches it.
    #[serde(default)]
    pub signed_config: Option<std::path::PathBuf>,
    /// Directory of the app release files (signed index and artifacts,
    /// written by `qxp release publish`); none: no app releases served.
    #[serde(default)]
    pub app_release_dir: Option<PathBuf>,
    /// Offline release root public key (base64 SLH-DSA-SHA2-128s): the
    /// Vitrine logs delegations and revocations only under this key.
    /// Required with `app_release_dir`.
    #[serde(default)]
    pub app_release_root: Option<String>,
    /// Slot and bucket parameters of the feed labels, copied into the
    /// client configuration by `qxp client-config` (the clients use the
    /// signed ones). Defaults provisional until the load test sets them.
    #[serde(default = "default_slot_ms")]
    pub slot_ms: u64,
    #[serde(default = "default_rotation_window")]
    pub rotation_window_ms: u64,
    #[serde(default = "default_bucket_bits")]
    pub bucket_bits_small: u8,
    #[serde(default = "default_bucket_bits_large_extra")]
    pub bucket_bits_large_extra: u8,
    #[serde(default = "default_large_class_devices")]
    pub large_class_devices: u32,
    /// First slot of `bucket_bits_small`; earlier slots keep
    /// `previous_bucket_bits_small`.
    #[serde(default)]
    pub bucket_bits_since_slot: u64,
    #[serde(default = "default_bucket_bits")]
    pub previous_bucket_bits_small: u8,
    /// Operator keys (base64 ML-DSA-65 public keys) allowed to sign admin
    /// requests; none: no admin listener.
    #[serde(default)]
    pub admin_keys: Vec<String>,
    /// Days a report is kept (at most 90).
    #[serde(default = "default_report_retention_days")]
    pub report_retention_days: u32,
    /// Media relay of calls (Pons) and the TURN server in front of it.
    /// Without it, calls ring and signal but carry no media.
    #[serde(default)]
    pub media: Option<MediaConfig>,
}

/// Pons, the media relay, and the TURN credentials it
/// hands out.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaConfig {
    /// UDP socket of Pons.
    pub udp_listen: std::net::SocketAddr,
    /// Plain TCP socket for native media streams (app members, through
    /// Tor). The front ends TLS (ALPN `qxp-media/1`) and connects here; keep
    /// it on 127.0.0.1. No native transport when absent.
    #[serde(default)]
    pub native_listen: Option<std::net::SocketAddr>,
    /// Address and port members reach Pons at (the relay candidate the TURN
    /// server forwards to), usually the public address of `udp_listen`.
    pub public_addr: std::net::SocketAddr,
    /// TURN URLs handed to members, e.g. `turn:example.org:3478?transport=udp`.
    pub turn_urls: Vec<String>,
    /// File holding the secret shared with coturn (`static-auth-secret`),
    /// at least 32 bytes.
    pub turn_secret_file: PathBuf,
    /// Egress budget of all calls together, kbit/s (80 Mbit/s of the
    /// 100 Mbit/s target link).
    #[serde(default = "default_media_budget")]
    pub budget_kbps: u64,
    #[serde(default = "default_media_calls")]
    pub max_calls: usize,
    #[serde(default = "default_media_members")]
    pub max_members: usize,
    #[serde(default = "default_media_members_per_call")]
    pub max_members_per_call: usize,
}

fn default_media_budget() -> u64 {
    80_000
}
fn default_media_calls() -> usize {
    1_024
}
fn default_media_members() -> usize {
    4_096
}
fn default_media_members_per_call() -> usize {
    1_000

}

fn default_report_retention_days() -> u32 {
    30
}

fn default_slot_ms() -> u64 {
    PROVISIONAL_SLOT_SETTINGS.slot_ms
}
fn default_rotation_window() -> u64 {
    PROVISIONAL_SLOT_SETTINGS.rotation_window_ms
}
fn default_bucket_bits() -> u8 {
    PROVISIONAL_SLOT_SETTINGS.bucket_bits_small
}
fn default_bucket_bits_large_extra() -> u8 {
    PROVISIONAL_SLOT_SETTINGS.bucket_bits_large_extra
}
fn default_large_class_devices() -> u32 {
    PROVISIONAL_SLOT_SETTINGS.large_class_devices
}

fn default_registration_pow_bits() -> u8 {
    10
}
fn default_registrations_per_hour() -> u32 {
    600
}

fn default_feed_id() -> u32 {
    1
}
fn default_channel_feed_id() -> u32 {
    2
}
fn default_user_channels() -> u64 {
    256
}
fn default_user_channel_max_leaves() -> u64 {
    8_192
}
fn default_user_channel_max_bytes() -> u64 {
    16 << 20
}
fn default_channel_logs_in_memory() -> usize {
    256
}
fn default_checkpoint_interval() -> u64 {
    2_000
}
fn default_heartbeat() -> u64 {
    10_000
}
fn default_feed_ping() -> u64 {
    crate::poste::subscriber::FEED_PING_MS
}
fn default_checkpoint_push() -> u64 {
    crate::poste::subscriber::CHECKPOINT_PUSH_MS
}
fn default_epoch_items() -> u64 {
    65_536
}
/// 7 days of feed at most, with
/// a daily epoch rotation.
fn default_free_tokens() -> u32 {
    10_000
}
fn default_tokens_per_minute() -> u32 {
    300
}
fn default_inactive_days() -> u32 {
    180
}

/// Longest feed retention allowed.
pub const MAX_RETENTION_DAYS: u32 = 7;

fn default_retention_days() -> u32 {
    7
}
/// Entries per feed connection: a client watches one per conversation
/// epoch and slot, at most one `WATCH` body (1 024) at a time.
fn default_max_watch_labels() -> usize {
    4_096
}
/// 2^22 labels: about 1 GiB at an estimated 256 bytes per label held
/// (set entry, catch-up floor, hash table slack), a sixteenth of the
/// 16 GB target server; 40 000 connections watching about 100 labels each.
fn default_max_watch_labels_total() -> usize {
    1 << 22
}
/// Request connections are short (a few operations, minutes at most), so
/// a few thousand serve far more clients than that. Provisional until the
/// load test measures memory per connection.
fn default_guichet_max_connections() -> usize {
    4_096
}
fn default_poste_rpc_max_connections() -> usize {
    8_192
}
/// Every online device holds one feed connection: the 40 000 connections
/// the watch budget is sized for.
fn default_feed_max_connections() -> usize {
    40_000
}
fn default_db_statement_timeout() -> u64 {
    crate::db::STATEMENT_TIMEOUT_MS
}
fn default_live_queue_items() -> usize {
    crate::poste::feed::BROADCAST_CAPACITY
}
fn default_deposit_rate() -> u32 {
    50
}
fn default_deposit_floor_percent() -> u8 {
    25
}
fn default_deposit_small_lane() -> u32 {
    8
}
fn default_store_max_bytes() -> u64 {
    16 << 30
}
fn default_session_days() -> u32 {
    365
}
fn default_account_write_window() -> u64 {
    3_600
}
fn default_true() -> bool {
    true
}

impl PlanesConfig {
    /// Every witness the Vitrine accepts and clients require: the server's
    /// local witness (its key created on first use), then the configured
    /// independent ones.
    pub fn witness_keys(&self) -> crate::PlaneResult<Vec<String>> {
        use base64::Engine as _;
        let local = base64::engine::general_purpose::STANDARD.encode(crate::witness::local_key(&self.key_dir)?.public());
        let mut keys: Vec<String> = self.witnesses.iter().filter(|w| w.trim() != local).cloned().collect();
        keys.insert(0, local);
        Ok(keys)
    }

    /// The witnesses clients require and how many of them: the
    /// independent ones, or the local one alone when there are none. The
    /// local witness key is the operator's, so it never counts toward the
    /// threshold of independent witnesses.
    pub fn client_witnesses(&self) -> crate::PlaneResult<(Vec<String>, u32)> {
        let mut keys = self.witness_keys()?;
        if keys.len() == 1 {
            return Ok((keys, 1));
        }
        keys.remove(0);
        let threshold = independent_threshold(keys.len(), self.witness_threshold).map_err(crate::PlaneError::State)?;
        Ok((keys, threshold))
    }

    /// Period of the anchors the witnesses cosign (`witnessAnchorMs` of
    /// the client configuration): `witness_anchor_ms`, or the longest
    /// clients accept rounded down to a multiple of `checkpoint_push_ms`.
    /// A shorter one must divide the longest, which a client without the
    /// value in its configuration assumes.
    pub fn witness_anchor_ms(&self) -> crate::PlaneResult<u64> {
        let (_, threshold) = self.client_witnesses()?;
        let longest = qxp_core::client::max_witness_anchor_ms(threshold);
        let push = self.checkpoint_push_ms.max(1);
        let rounded = longest - longest % push;
        let period = self.witness_anchor_ms.unwrap_or(rounded);
        if period == 0 || !period.is_multiple_of(push) || !rounded.is_multiple_of(period) {
            return Err(crate::PlaneError::State("witness_anchor_ms: a multiple of checkpoint_push_ms dividing two hours per witness clients require"));
        }
        Ok(period)
    }

    #[must_use]
    pub fn witness_state_dir(&self) -> &std::path::Path {
        self.witness_state_dir.as_deref().unwrap_or(&self.key_dir)
    }


    /// Digest of the signed client configuration announced in `WELCOME`
    /// (zero without one). The file must verify (signature, format).
    pub fn config_digest(&self) -> Result<[u8; 32], &'static str> {
        let Some(path) = &self.signed_config else {
            return Ok([0; 32]);
        };
        let meta = std::fs::metadata(path).map_err(|_| "signed_config: unreadable")?;
        if meta.len() > 64 * 1024 {
            return Err("signed_config: too large");
        }
        let bytes = std::fs::read(path).map_err(|_| "signed_config: unreadable")?;
        qxp_core::signedconfig::verify(&bytes).map_err(|_| "signed_config: does not verify")?;
        Ok(qxp_core::signedconfig::digest(&bytes))
    }

    /// The slot and bucket parameters, checked.
    pub fn slot_params(&self) -> Result<SlotParams, &'static str> {
        SlotParams::new(SlotSettings {
            slot_ms: self.slot_ms,
            rotation_window_ms: self.rotation_window_ms,
            bucket_bits_small: self.bucket_bits_small,
            bucket_bits_large_extra: self.bucket_bits_large_extra,
            large_class_devices: self.large_class_devices,
            bucket_bits_since_slot: self.bucket_bits_since_slot,
            previous_bucket_bits_small: self.previous_bucket_bits_small,
        })
    }

    /// The operator keys of the admin API.
    pub fn admin_public_keys(&self) -> Result<Vec<qxp_core::sig::MlDsa65Public>, &'static str> {
        use base64::Engine as _;
        self.admin_keys
            .iter()
            .map(|k| {
                let bytes = base64::engine::general_purpose::STANDARD.decode(k.trim()).map_err(|_| "admin_keys: not base64")?;
                qxp_core::sig::MlDsa65Public::from_bytes(&bytes).map_err(|_| "admin_keys: not an ML-DSA-65 public key")
            })
            .collect()
    }

    /// The channel root key, when a channel is configured.
    /// The offline root release delegations and revocations verify from.
    pub fn app_release_root_key(&self) -> Result<Option<[u8; qxp_core::sig::SLHDSA_PK_LEN]>, &'static str> {
        use base64::Engine as _;
        let Some(key) = self.app_release_root.as_deref() else {
            return Ok(None);
        };
        let bytes = base64::engine::general_purpose::STANDARD.decode(key.trim()).map_err(|_| "app_release_root: not base64")?;
        let key = <[u8; qxp_core::sig::SLHDSA_PK_LEN]>::try_from(bytes).map_err(|_| "app_release_root: not an SLH-DSA-SHA2-128s public key")?;
        Ok(Some(key))
    }

    pub fn channel_root_key(&self) -> Result<Option<[u8; qxp_core::sig::SLHDSA_PK_LEN]>, &'static str> {
        use base64::Engine as _;
        let Some(text) = &self.channel_root else {
            return Ok(None);
        };
        let bytes = base64::engine::general_purpose::STANDARD.decode(text).map_err(|_| "channel_root: not base64")?;
        bytes.try_into().map(Some).map_err(|_| "channel_root: not an SLH-DSA-SHA2-128s public key")
    }

    /// Reads and validates a TOML configuration file.
    ///
    /// # Errors
    /// The file cannot be read, is not a configuration, or fails
    /// [`PlanesConfig::validate`].
    pub fn load(path: &std::path::Path) -> crate::PlaneResult<Self> {
        let text = std::fs::read_to_string(path)?;
        let config: Self = toml::from_str(&text).map_err(|_| crate::PlaneError::State("invalid configuration file"))?;
        config.validate().map_err(crate::PlaneError::State)?;
        Ok(config)
    }

    /// Validates values that would otherwise fail at runtime.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.slot_params()?;
        self.channel_root_key()?;
        if self.user_channel_max_leaves < 16 || self.user_channel_max_bytes < 65_536 || self.channel_logs_in_memory == 0 {
            return Err("user channel limits: at least 16 leaves, 64 KiB and one log in memory");
        }
        self.app_release_root_key()?;
        if self.app_release_dir.is_some() && self.app_release_root_key()?.is_none() {
            return Err("app_release_root is required with app_release_dir");
        }
        if self.channel_feed_id == self.feed_id {
            return Err("channel_feed_id must differ from feed_id");
        }
        if self.db_statement_timeout_ms < 100 {
            return Err("db_statement_timeout_ms below 100");
        }
        // Clients believe a status about their recovery words this long
        // after the last request: none may still be running then.
        if crate::guichet::rpc::latest_write_ms(self.db_statement_timeout_ms) > qxp_core::client::recovery::LATE_REQUEST_MS {
            return Err("db_statement_timeout_ms too long for recovery words");
        }
        if self.checkpoint_interval_ms < 100 || self.checkpoint_heartbeat_ms < self.checkpoint_interval_ms {
            return Err("checkpoint intervals out of range");
        }
        // Native clients must see two pings within their idle timeout;
        // browsers, which see no ping, a checkpoint within theirs.
        if self.feed_ping_ms < 100 || self.feed_ping_ms.saturating_mul(2) > qxp_core::client::feedconn::FEED_IDLE_TIMEOUT_MS {
            return Err("feed_ping_ms out of range");
        }
        if self.checkpoint_push_ms < 100
            || self.checkpoint_push_ms.saturating_add(self.checkpoint_heartbeat_ms)
                >= qxp_core::client::feedconn::FEED_IDLE_TIMEOUT_BROWSER_MS
        {
            return Err("checkpoint_push_ms out of range");
        }
        if !(16..=(1 << 22)).contains(&self.epoch_max_items) {
            return Err("epoch_max_items out of range");
        }
        if self.retention_days == 0 || self.deposits_per_second == 0 || self.session_days == 0 || self.account_write_window_secs == 0 {
            return Err("zero limit");
        }
        // A session slides at every rotation; a bound keeps the stored
        // hour of its expiry far from any overflow.
        if self.session_days > 3_650 {
            return Err("session_days: 3650 at most");
        }
        if self.deposit_floor_percent > 90 {
            return Err("deposit_floor_percent: 90 at most");
        }
        if !(1..=crate::poste::rpc::LIMITS.max_ops).contains(&self.deposit_small_lane) {
            return Err("deposit_small_lane out of range");
        }
        if !(64..=65_536).contains(&self.max_watch_labels) {
            return Err("max_watch_labels out of range");
        }
        if !(self.max_watch_labels..=(1 << 26)).contains(&self.max_watch_labels_total) {
            return Err("max_watch_labels_total out of range");
        }
        for max in [self.guichet_max_connections, self.poste_rpc_max_connections, self.feed_max_connections] {
            if !(1..=(1 << 20)).contains(&max) {
                return Err("max connections out of range");
            }
        }
        if self.free_tokens_per_day == 0 || self.tokens_per_minute == 0 {
            return Err("token quotas must be positive");
        }
        if self.inactive_account_days < 7 {
            return Err("inactive_account_days: one week at least");
        }
        if self.retention_days > MAX_RETENTION_DAYS {
            return Err("retention_days: 7 days at most (decision D-20)");
        }
        if self.issuer.is_empty() || self.origin.is_empty() {
            return Err("issuer and origin are required");
        }
        if self.registration_pow_bits > qxp_core::pow::MAX_BITS || self.registrations_per_hour == 0 {
            return Err("registration limits out of range");
        }
        if self.admin_keys.len() > crate::admin::MAX_ADMIN_KEYS {
            return Err("admin_keys: 16 at most");
        }
        self.admin_public_keys()?;
        if !(1..=90).contains(&self.report_retention_days) {
            return Err("report_retention_days: 1 to 90");
        }
        // The local witness takes one place.
        if self.witnesses.len() >= qxp_core::translog::MAX_WITNESSES || self.feed_witnesses.len() > self.witnesses.len() {
            return Err("too many witnesses");
        }
        // Clients refuse a configuration that requires no witness.
        if self.witness_threshold == Some(0) {
            return Err("witness_threshold must be at least 1");
        }
        if !self.witnesses.is_empty() {
            independent_threshold(self.witnesses.len(), self.witness_threshold)?;
        }
        Ok(())
    }

    /// The database URL of `plane`, required when that plane is served.
    pub fn database_of(&self, plane: &str) -> Result<&str, &'static str> {
        let url = match plane {
            "guichet" => &self.guichet_db,
            "poste" => &self.poste_db,
            "vitrine" => &self.vitrine_db,
            _ => return Err("unknown plane"),
        };
        if url.trim().is_empty() {
            return Err("the database URL of a served plane is missing");
        }
        Ok(url)
    }
}

/// The threshold of `n` independent witnesses: `configured`, or the
/// smallest one whose quorums share an honest witness when one witness
/// lies (`2t - n >= 2`: 3 of 4). Refused when no threshold
/// can do that (fewer than 2 witnesses) or the configured one does not.
pub(crate) fn independent_threshold(n: usize, configured: Option<u32>) -> Result<u32, &'static str> {
    let t = configured.map_or((n + 2).div_ceil(2), |t| t as usize);
    if !qxp_core::translog::quorums_survive_one_liar(n, t) {
        return Err("witnesses: 2 x witness_threshold - witnesses must be at least 2 (D-99), e.g. 4 witnesses, threshold 3");
    }
    u32::try_from(t).map_err(|_| "witness_threshold")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::PlanesConfig;

    fn config(extra: &str) -> PlanesConfig {
        let text = format!("key_dir = \"/k\"\nvitrine_url = \"http://127.0.0.1:1\"\nissuer = \"i\"\norigin = \"o\"\n{extra}");
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn channel_root_is_optional_and_checked() {
        let c = config("");
        assert_eq!((c.channel_root_key(), c.channel_feed_id), (Ok(None), 2));
        let key = format!("channel_root = \"{}\"", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert_eq!(config(&key).channel_root_key(), Ok(Some([0; 32])));
        assert!(config("channel_root = \"AAAA\"").validate().is_err());
        assert!(config("channel_root = \"not base64\"").validate().is_err());
        assert!(config("channel_feed_id = 1").validate().is_err());
    }

    #[test]
    fn release_root_is_checked_and_required_when_releases_are_served() {
        assert!(config("").validate().is_ok());
        assert!(config("app_release_dir = \"/releases\"").validate().is_err());
        let root = "app_release_root = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"";
        assert!(config(root).validate().is_ok());
        assert!(config(&format!("app_release_dir = \"/releases\"\n{root}")).validate().is_ok());
        assert!(config("app_release_root = \"AAAA\"").validate().is_err());
        assert!(config("app_release_root = \"not base64\"").validate().is_err());
    }

    /// A session lasts a year, renewed at every rotation; the
    /// configured lifetime stays within sane bounds.
    #[test]
    fn session_days_default_to_a_year_and_are_bounded() {
        assert_eq!(config("").session_days, 365);
        assert!(config("").validate().is_ok());
        assert!(config("session_days = 1").validate().is_ok());
        assert!(config("session_days = 30").validate().is_ok());
        assert!(config("session_days = 3650").validate().is_ok());
        assert!(config("session_days = 0").validate().is_err());
        assert!(config("session_days = 3651").validate().is_err());
    }

    #[test]
    fn deposit_fair_share_defaults_and_bounds() {
        let c = config("");
        assert_eq!((c.deposit_floor_percent, c.deposit_small_lane), (25, 8));
        assert!(config("deposit_floor_percent = 0").validate().is_ok());
        assert!(config("deposit_floor_percent = 90").validate().is_ok());
        assert!(config("deposit_floor_percent = 91").validate().is_err());
        assert!(config("deposit_small_lane = 0").validate().is_err());
        assert!(config("deposit_small_lane = 32").validate().is_ok());
        assert!(config("deposit_small_lane = 33").validate().is_err());
    }

    /// Two quorums of independent witnesses always share an honest
    /// one even when one witness lies (`2t - N >= 2`).
    #[test]
    fn witness_quorums_survive_one_corrupt_witness() {
        let witnesses = |n: usize, t: Option<u32>| {
            let keys: Vec<String> = (0..n).map(|i| format!("\"k{i}\"")).collect();
            let threshold = t.map(|t| format!("\nwitness_threshold = {t}")).unwrap_or_default();
            config(&format!("witnesses = [{}]{threshold}", keys.join(", ")))
        };
        assert!(witnesses(0, None).validate().is_ok(), "the local witness alone");
        assert!(witnesses(0, Some(0)).validate().is_err(), "no witness required at all");
        for (n, t) in [(4, None), (4, Some(3)), (3, None), (3, Some(3)), (2, None), (5, Some(4)), (6, None)] {
            assert!(witnesses(n, t).validate().is_ok(), "{n} witnesses, threshold {t:?}");
        }
        for (n, t) in [(1, None), (1, Some(1)), (3, Some(2)), (4, Some(2)), (5, Some(3)), (4, Some(5)), (4, Some(0))] {
            assert!(witnesses(n, t).validate().is_err(), "{n} witnesses, threshold {t:?}");
        }
        assert_eq!(super::independent_threshold(4, None), Ok(3));
    }

    /// Witnesses cosign an anchor every max(2 h, 2t h) by
    /// default; a shorter period must stay on the anchor grid and divide
    /// that one.
    #[test]
    fn witness_anchors_default_to_two_hours_per_witness_required() {
        let dir = std::env::temp_dir().join(format!("qxp-config-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
        std::fs::create_dir_all(&dir).unwrap();
        let keys: Vec<String> = (0..4u8)
            .map(|i| format!("\"{}\"", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, qxp_core::sig::MlDsa65Key::from_seed(&[i; 32]).public())))
            .collect();
        let at = |extra: &str| {
            let mut c = config(extra);
            c.key_dir = dir.clone();
            c.witness_anchor_ms()
        };
        let four = format!("witnesses = [{}]", keys.join(", "));
        assert_eq!(at("").unwrap(), 2 * 3_600_000, "local witness alone");
        assert_eq!(at(&four).unwrap(), 6 * 3_600_000, "3 of 4");
        assert_eq!(at("witness_anchor_ms = 1_800_000").unwrap(), 1_800_000);
        assert_eq!(at("checkpoint_push_ms = 1_000\nwitness_anchor_ms = 2_000").unwrap(), 2_000);
        for bad in ["witness_anchor_ms = 0", "witness_anchor_ms = 10_800_000", "witness_anchor_ms = 2_700_000", "witness_anchor_ms = 1_000_000"] {
            assert!(at(bad).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The wait the clients count on covers the longest write of words.
    #[test]
    fn a_statement_cannot_outlast_the_wait_for_recovery_words() {
        assert_eq!(crate::guichet::rpc::latest_write_ms(crate::db::STATEMENT_TIMEOUT_MS), 95_000);
        assert!(config("db_statement_timeout_ms = 42_500").validate().is_ok());
        assert!(config("db_statement_timeout_ms = 42_501").validate().is_err());
    }

    /// Ping every 60 s, a non-covering checkpoint every 15 min.
    #[test]
    fn feed_cadence_defaults_and_bounds() {
        let c = config("");
        assert_eq!((c.feed_ping_ms, c.checkpoint_push_ms), (60_000, 900_000));
        assert!(c.validate().is_ok());
        // A native client (150 s idle timeout) must see two pings in it.
        assert!(config("feed_ping_ms = 75_000").validate().is_ok());
        assert!(config("feed_ping_ms = 75_001").validate().is_err());
        assert!(config("feed_ping_ms = 99").validate().is_err());
        let mut huge = config("");
        huge.feed_ping_ms = u64::MAX;
        assert!(huge.validate().is_err());
        // A browser (960 s, no pings seen) must see a checkpoint in it: the
        // due one leaves with the next heartbeat checkpoint (10 s).
        assert!(config("checkpoint_push_ms = 949_999").validate().is_ok());
        assert!(config("checkpoint_push_ms = 950_000").validate().is_err());
        assert!(config("checkpoint_push_ms = 99").validate().is_err());
    }

    #[test]
    fn slot_settings_default_and_are_checked() {
        let c = config("");
        let p = c.slot_params().unwrap();
        assert_eq!((p.slot_ms().get(), p.rotation_window_ms()), (3_600_000, 120_000));
        assert_eq!(p.tag_bits(0, qxp_core::label::Class::Small), 14);
        let set = config("slot_ms = 6_000\nrotation_window_ms = 1_500\nbucket_bits_small = 16\nprevious_bucket_bits_small = 12\nbucket_bits_since_slot = 9");
        assert!(set.validate().is_ok());
        assert_eq!(set.slot_params().unwrap().tag_bits(8, qxp_core::label::Class::Large), 18);
        for bad in [
            "slot_ms = 999",
            "rotation_window_ms = 900_001",
            "bucket_bits_small = 7",
            "bucket_bits_small = 25",
            "previous_bucket_bits_small = 30",
            "bucket_bits_large_extra = 7",
            "large_class_devices = 1",
        ] {
            assert!(config(bad).validate().is_err(), "{bad}");
        }
        assert!(toml::from_str::<super::PlanesConfig>("key_dir = \"/k\"\nvitrine_url = \"u\"\nissuer = \"i\"\norigin = \"o\"\nbucket_bits_small = 256").is_err());
    }
}

//! The public feed of the Poste.
//!
//! One writer: deposits are serialized by the hub lock, committed to
//! PostgreSQL (token spent, idempotency record, item) in one transaction,
//! then appended to the in-memory epoch tree and routed to the connections
//! watching it. The acknowledgement is sent only after the commit.
//! Checkpoints are signed when items arrived (every
//! `checkpoint_interval_ms`) and as a heartbeat, and broadcast; clients
//! release items only after verifying one.
//!
//! Epochs: the tree restarts every `epoch_max_items` items. Rotation signs
//! the final checkpoint of the old epoch, then an empty checkpoint of the
//! new one whose `first_seq` continues the sequence.
//!
//! Witnesses cosign the anchors signed at a multiple of
//! `witness_anchor_ms` and the final checkpoint of each epoch, nothing in
//! between: the local witness before the checkpoint goes out, the
//! independent ones in the background (waited for on a final). Their
//! cosignatures follow the checkpoint on the feed connections and are
//! stored with it.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use qxp_core::checkpoint::{CheckpointSigner, SignedCheckpoint};
use qxp_core::merkle::{leaf_data, leaf_data_from_digest, leaf_hash, CompactRange, ProofTree};
use qxp_wire::body::{ErrorCode, FeedCosignature, Item, WatchEntry, CHECKPOINT_LEN, ENVELOPE_LEN, FEED_COSIGNATURE_LEN, ITEM_LEN, LABEL_LEN};
use qxp_wire::op;
use futures_util::TryStreamExt;
use sqlx::postgres::{PgPool, Postgres};
use sqlx::{Connection, PgConnection, Row};
use tokio::sync::{broadcast, Mutex, OnceCell, Semaphore};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use super::watch::WatchIndex;
use crate::db::LogLock;
use crate::vitrine::{FeedCosignBody, Publisher};
use crate::witness::{FeedPusher, FeedWitness, WitnessError};
use crate::ws::reply;
use crate::{i64_of, now_ms, today, u64_of, PlaneError, PlaneResult};

/// Messages buffered per subscriber before it is considered too slow.
pub const BROADCAST_CAPACITY: usize = 4_096;

/// A message every feed connection receives (already encoded, shared).
/// Items go only to the connections watching them, through
/// [`WatchIndex`].
#[derive(Clone, Debug)]
pub enum FeedMsg {
    Checkpoint(Arc<Published>),
    /// Cosignatures of the latest cosigned anchor that came back after it
    /// went out (independent witnesses).
    Cosignatures(Arc<AnchorCosignatures>),
}

/// `FEED_COSIGNATURE` messages of a cosigned anchor.
#[derive(Debug, Clone, Default)]
pub struct AnchorCosignatures {
    pub epoch: u64,
    pub tree_size: u64,
    /// Signed time of the anchor.
    pub time_ms: u64,
    pub msgs: Vec<Arc<Vec<u8>>>,
    /// The anchor went out: cosignatures that come back before go with
    /// it, none ahead of it.
    pub sent: bool,
}

/// Inclusion paths computed with each checkpoint, at most this many (the
/// items appended since the one before; at the default rate about 100).
/// Beyond, a connection asks the hub for the paths it needs.
pub const MAX_PUBLISHED_PATHS: usize = 4_096;

/// A signed checkpoint as it goes out.
#[derive(Debug)]
pub struct Published {
    pub epoch: u64,
    pub first_seq: u64,
    pub tree_size: u64,
    /// Every connection gets it: the final checkpoint of an epoch, the
    /// empty first one of the next, and the anchors (a signed time that is
    /// a multiple of `anchor_ms`), from which clients prove the next
    /// checkpoints without naming one only they saw.
    pub to_all: bool,
    pub msg: Arc<Vec<u8>>,
    /// Cosignatures that follow it (a cosigned anchor).
    pub cosignatures: Vec<Arc<Vec<u8>>>,
    /// Inclusion path at `tree_size` of each item appended since the
    /// checkpoint before, by sequence number.
    pub paths: HashMap<u64, Vec<[u8; 32]>>,
}

impl Published {
    /// End of the sequence numbers it covers.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.first_seq + self.tree_size
    }
}

/// Memory held by cached past epoch trees (a client catching up proves
/// items of the epochs rotated since it left).
pub const OLD_TREES_BYTES: usize = 256 << 20;
/// Estimated bytes of a rebuilt tree per leaf: leaf data (72), ct-merkle
/// nodes (about 2 x 32) and proof levels (about 2 x 32). An estimate, not
/// a measurement; it only sizes the cache.
const OLD_TREE_BYTES_PER_LEAF: usize = 200;
/// Past epoch trees rebuilt from the database at once.
pub const OLD_TREE_REBUILDS: usize = 2;
/// How long a rebuild waits for a free slot before `UNAVAILABLE`. Clients
/// drop an item whose inclusion proof is refused, so a short burst of
/// misses waits instead of failing; waiting costs no database work.
pub const OLD_TREE_WAIT_MS: u64 = 5_000;
/// Stored items read per catch-up query (each one is a 4 KiB envelope).
pub const CATCH_UP_PAGE: usize = 256;
/// Rows a retention purge deletes per statement, so that no purge holds
/// its locks or writes its WAL for long.
pub const PURGE_BATCH: u16 = 10_000;

/// Catch-up read: the first `$6` sequence numbers are picked per watched
/// range from `feed_items_label_seq`, then their items read by key. The
/// `+ 0` on `seq` keeps the planner off the primary key: with the ranges
/// unknown at plan time it otherwise walks every stored item in `seq`
/// order and filters labels (18 s for 50 ranges over 1 M items).
pub const CATCH_UP_SQL: &str = "SELECT f.seq, f.label, f.envelope FROM feed_items f
WHERE f.seq IN (
  SELECT DISTINCT h.seq FROM unnest($1::bytea[], $2::bytea[], $3::bigint[]) AS w(lo, hi, from_seq)
  CROSS JOIN LATERAL (
    SELECT i.seq FROM feed_items i
    WHERE i.label >= w.lo AND i.label < w.hi AND i.seq + 0 >= greatest(w.from_seq, $4) AND i.seq + 0 < $5
    ORDER BY i.seq + 0 LIMIT $6) h
  ORDER BY h.seq LIMIT $6)
ORDER BY f.seq";

// Retention purges, one batch each. Parameters: the bounds, the key of the
// last row deleted, the batch size. A batch walks the index from that key,
// never over the entries of rows already deleted, and returns its row
// count and last key (no row: nothing left).
const PURGE_FEED_ITEMS: &str = "WITH batch AS (SELECT ctid, created_day::bigint AS k1, seq AS k2 FROM feed_items WHERE created_day < $2 AND epoch < $1 AND (created_day, seq) > ($3, $4) ORDER BY created_day, seq LIMIT $5), gone AS (DELETE FROM feed_items WHERE ctid = ANY(ARRAY(SELECT ctid FROM batch))) SELECT count(*) OVER () AS n, k1, k2 FROM batch ORDER BY k1 DESC, k2 DESC LIMIT 1";
/// Every checkpoint of an old day except the first and last of its epoch;
/// each epoch's last tree size is looked up once, not once per row.
const PURGE_CHECKPOINTS: &str = "WITH batch AS (SELECT c.ctid, c.epoch AS k1, c.tree_size AS k2 FROM (SELECT DISTINCT epoch FROM checkpoints WHERE day < $1) e CROSS JOIN LATERAL (SELECT max(tree_size) AS last FROM checkpoints WHERE epoch = e.epoch) l JOIN checkpoints c ON c.epoch = e.epoch AND c.tree_size > 0 AND c.tree_size < l.last WHERE c.day < $1 AND (c.epoch, c.tree_size) > ($2, $3) ORDER BY c.epoch, c.tree_size LIMIT $4), gone AS (DELETE FROM checkpoints WHERE ctid = ANY(ARRAY(SELECT ctid FROM batch))) SELECT count(*) OVER () AS n, k1, k2 FROM batch ORDER BY k1 DESC, k2 DESC LIMIT 1";
const PURGE_DEPOSITS: &str = "WITH batch AS (SELECT ctid, created_hour AS k1, id AS k2 FROM deposits WHERE created_hour < $1 AND (created_hour, id) > ($2, $3) ORDER BY created_hour, id LIMIT $4), gone AS (DELETE FROM deposits WHERE ctid = ANY(ARRAY(SELECT ctid FROM batch))) SELECT count(*) OVER () AS n, k1, k2 FROM batch ORDER BY k1 DESC, k2 DESC LIMIT 1";
const PURGE_GENERATION_IDS: &str = "WITH batch AS (SELECT ctid, created_hour AS k1, id AS k2 FROM generation_ids WHERE created_hour < $1 AND (created_hour, id) > ($2, $3) ORDER BY created_hour, id LIMIT $4), gone AS (DELETE FROM generation_ids WHERE ctid = ANY(ARRAY(SELECT ctid FROM batch))) SELECT count(*) OVER () AS n, k1, k2 FROM batch ORDER BY k1 DESC, k2 DESC LIMIT 1";
const PURGE_SPENT_TOKENS: &str = "WITH batch AS (SELECT ctid, day::bigint AS k1, nonce AS k2 FROM spent_tokens WHERE day < $1 AND (day, nonce) > ($2, $3) ORDER BY day, nonce LIMIT $4), gone AS (DELETE FROM spent_tokens WHERE ctid = ANY(ARRAY(SELECT ctid FROM batch))) SELECT count(*) OVER () AS n, k1, k2 FROM batch ORDER BY k1 DESC, k2 DESC LIMIT 1";
/// Every expired object, the short ones included (their hour is set too).
const PURGE_OBJECTS: &str = "WITH batch AS (SELECT ctid, expires_hour AS k1, id AS k2 FROM objects WHERE expires_hour <= $1 AND (expires_hour, id) > ($2, $3) ORDER BY expires_hour, id LIMIT $4), gone AS (DELETE FROM objects WHERE ctid = ANY(ARRAY(SELECT ctid FROM batch))) SELECT count(*) OVER () AS n, k1, k2 FROM batch ORDER BY k1 DESC, k2 DESC LIMIT 1";

/// Everything a new subscriber needs, taken under the hub lock.
pub struct Snapshot {
    pub epoch: u64,
    pub first_seq: u64,
    /// Next sequence number to be assigned.
    pub next_seq: u64,
    pub checkpoint: SignedCheckpoint,
    pub checkpoint_msg: Arc<Vec<u8>>,
    /// Latest anchor of the epoch (its first checkpoint until the next
    /// one), kept across restarts.
    pub anchor_msg: Option<Arc<Vec<u8>>>,
    /// Its cosignatures, when the witnesses cosign it.
    pub anchor_cosignatures: Vec<Arc<Vec<u8>>>,
    /// Frontier of the epoch tree at the checkpoint size.
    pub frontier: CompactRange,
}

struct Inner {
    epoch: u64,
    first_seq: u64,
    tree: ProofTree,
    last: SignedCheckpoint,
    sign_clock: SignClock,
    last_msg: Arc<Vec<u8>>,
    last_frontier: CompactRange,
    anchor_msg: Option<Arc<Vec<u8>>>,
    /// Day the current epoch started (at least one rotation
    /// per day, so retention can delete whole days).
    epoch_day: u32,
    /// The outcome of the last deposit or rotation is unknown: the database
    /// may hold one more than the memory. Nothing is written or signed
    /// before [`FeedHub::settle`] looked. Set before each such write, so a
    /// request dropped while it waits leaves it set.
    unsettled: bool,
    /// `last` was offered to every witness as the final checkpoint of the
    /// epoch, which every rotation needs first.
    last_final: bool,
}

/// The time signed in the checkpoints. It only grows: with a clock set back
/// it goes on from the last one signed, a little slower than the clock,
/// until the clock is past it, and messages do not wait for that.
#[derive(Debug, Default)]
struct SignClock {
    /// Where it started to go on by itself: the time signed, and when.
    ahead: Option<(u64, std::time::Instant)>,
}

impl SignClock {
    /// What it loses on the clock: one part in this many. The anchors come
    /// further apart by as much, and a browser takes a feed for dead
    /// `FEED_IDLE_TIMEOUT_BROWSER_MS` after the last: 16 minutes, for an
    /// anchor every 15.
    const LOSES: u64 = 32;

    /// The time to sign at `at`, when the clock says `now` and the last
    /// checkpoint was signed `last`.
    fn time(&mut self, now: u64, last: u64, at: std::time::Instant) -> u64 {
        if self.ahead.is_none() && now >= last {
            return now;
        }
        let (from, since) = *self.ahead.get_or_insert((last, at));
        let elapsed = u64::try_from(at.saturating_duration_since(since).as_millis()).unwrap_or(0);
        let ahead = from.saturating_add(elapsed - elapsed / Self::LOSES).max(last);
        if now >= ahead {
            self.ahead = None;
            return now;
        }
        ahead
    }
}

/// Most epochs a witness that refuses the feed is taken back to find what
/// it cosigned last (at least one epoch a day).
// one request an epoch; ask the witness where it stands if feeds
// rotate many times a day.
const CATCH_UP_EPOCHS: u64 = 64;
/// Epochs the local witness catches up at once: deposits wait meanwhile.
const LOCAL_CATCH_UP_EPOCHS: u64 = 8;

/// Feed settings.
#[derive(Debug, Clone, Copy)]
pub struct FeedSettings {
    pub feed_id: u32,
    pub checkpoint_interval_ms: u64,
    pub heartbeat_ms: u64,
    pub epoch_max_items: u64,
    pub retention_days: u32,
    /// Backup slots not rewritten for this many days are deleted
    /// (the same period as inactive accounts; clients rewrite theirs
    /// monthly).
    pub backup_keep_days: u32,
    /// Reports to the admins are erased after this many days.
    pub report_keep_days: u32,
    /// Live queue of each subscriber, in records: one that falls behind it
    /// continues from the database (subscriber.rs).
    pub live_queue: usize,
    /// Global deposit rate, used to size the past epoch cache.
    pub deposits_per_second: u32,
    /// Period of the anchor checkpoints, signed at each multiple of it.
    pub anchor_ms: u64,
    /// Anchors signed at a multiple of this (a multiple of `anchor_ms`)
    /// are cosigned by the witnesses.
    pub witness_anchor_ms: u64,
}

impl FeedSettings {
    /// Upper bound on the epochs within retention: one daily rotation plus
    /// one per full epoch at the global deposit rate, per day, plus the
    /// current epoch.
    #[must_use]
    pub fn epochs_in_retention(&self) -> usize {
        let per_day = u64::from(self.deposits_per_second).saturating_mul(86_400);
        let full = per_day.div_ceil(self.epoch_max_items.max(1));
        let epochs = u64::from(self.retention_days).saturating_mul(1 + full).saturating_add(1);
        usize::try_from(epochs).unwrap_or(usize::MAX)
    }
}

type OldTree = Result<Option<Arc<ProofTree>>, ErrorCode>;

/// Rebuilt past epoch trees: least recently used first, bounded in count
/// (retention) and in memory; rebuilds in flight, one per epoch.
#[derive(Default)]
struct OldTrees {
    ready: VecDeque<(u64, Arc<ProofTree>)>,
    bytes: usize,
    building: HashMap<u64, Arc<OnceCell<OldTree>>>,
}

impl OldTrees {
    /// A cached tree, marked most recently used.
    fn touch(&mut self, epoch: u64) -> Option<Arc<ProofTree>> {
        let i = self.ready.iter().position(|(e, _)| *e == epoch)?;
        let hit = self.ready.remove(i)?;
        let tree = hit.1.clone();
        self.ready.push_back(hit);
        Some(tree)
    }

    /// Caches a tree, evicting the least recently used beyond `max_len`
    /// trees or `max_bytes` (the newest one always stays).
    fn insert(&mut self, epoch: u64, tree: Arc<ProofTree>, max_len: usize, max_bytes: usize) {
        self.bytes = self.bytes.saturating_add(tree_bytes(&tree));
        self.ready.push_back((epoch, tree));
        while self.ready.len() > 1 && (self.ready.len() > max_len || self.bytes > max_bytes) {
            if let Some((_, old)) = self.ready.pop_front() {
                self.bytes = self.bytes.saturating_sub(tree_bytes(&old));
            }
        }
    }
}

fn tree_bytes(tree: &ProofTree) -> usize {
    usize::try_from(tree.len()).unwrap_or(usize::MAX).saturating_mul(OLD_TREE_BYTES_PER_LEAF)
}

/// A deposit that passed decoding and token verification.
pub struct DepositReq<'a> {
    pub id: &'a [u8],
    pub label: &'a [u8],
    pub envelope: &'a [u8],
    pub generation_id: &'a [u8],
    pub digest: [u8; 32],
    pub nonce: [u8; 32],
    pub token_day: u32,
}

enum DepositError {
    Code(ErrorCode),
    Quota(u32),
    /// The database connection or hub lock was not free in time:
    /// `UNAVAILABLE`, retry after this.
    Busy(u32),
}

impl From<ErrorCode> for DepositError {
    fn from(code: ErrorCode) -> Self {
        Self::Code(code)
    }
}

/// The feed hub.
pub struct FeedHub {
    /// Itself, for its background tasks.
    me: Weak<Self>,
    purge_clock: Arc<crate::db::PurgeClock>,
    /// The memory could not be brought back to the database at the last
    /// attempt: nothing is published.
    doubtful: AtomicBool,
    pool: PgPool,
    signer: CheckpointSigner,
    settings: FeedSettings,
    inner: Mutex<Inner>,
    tx: broadcast::Sender<FeedMsg>,
    /// Live connections by watch entry; items are routed under `inner`, so
    /// in sequence order.
    pub watch: WatchIndex,
    /// Trees of past epochs, rebuilt from the database on demand.
    old_trees: Mutex<OldTrees>,
    old_trees_max: usize,
    rebuild_permits: Semaphore,
    rebuilds: AtomicU64,
    /// One deposit waits for a database connection at a time. Writes are
    /// already serialized by `inner`, so extra waiters would only consume
    /// connections needed by readers.
    deposit_turn: Semaphore,
    /// Deposits answered `UNAVAILABLE` because a database connection or the
    /// hub lock was not free for [`DEPOSIT_LOCK_WAIT_MS`].
    deposits_shed: AtomicU64,
    /// The witnesses and where their cosignatures go (set once at start).
    witness: std::sync::OnceLock<FeedWitnesses>,
    /// Checkpoints an independent witness did not cosign (down, slow, or
    /// refusing), counted once per witness.
    pub witness_misses: Arc<AtomicU64>,
    /// Checkpoints the local witness refused or whose cosignatures could
    /// not be stored.
    pub witness_failures: AtomicU64,
    /// Held by the checkpointer for a whole checkpoint.
    ticking: Mutex<()>,
    /// Cosignatures of the latest anchor (empty unless the witnesses
    /// cosign it), completed as the independent witnesses answer.
    anchor_cosignatures: Arc<std::sync::Mutex<AnchorCosignatures>>,
}

struct FeedWitnesses {
    local: Arc<FeedWitness>,
    publisher: Arc<Publisher>,
    remote: Vec<Arc<FeedPusher>>,
    counted: Counted,
}

/// Key ids of the witnesses clients count, and how many they need: the
/// cosignatures sent and stored are theirs, that many at most.
#[derive(Clone)]
struct Counted {
    ids: Vec<[u8; 32]>,
    threshold: usize,
}

impl Counted {
    /// The cosignatures of `cp` among `answers` that clients count, as
    /// `FEED_COSIGNATURE` bodies.
    fn bodies(&self, cp: &SignedCheckpoint, answers: &[qxp_core::translog::CosignatureJson]) -> Vec<[u8; FEED_COSIGNATURE_LEN]> {
        answers
            .iter()
            .filter_map(|a| qxp_core::checkpoint::feed_cosignature(cp, a).ok())
            .filter(|b| FeedCosignature::decode(b).is_ok_and(|c| self.ids.contains(&c.witness)))
            .take(self.threshold)
            .collect()
    }
}

/// Consistency proofs of one checkpoint for each witness, from the size it
/// last cosigned, taken while the tree is at the checkpoint's size.
#[derive(Default)]
struct WitnessProofs {
    local: Vec<[u8; 32]>,
    remote: Vec<(Arc<FeedPusher>, u64, Vec<[u8; 32]>)>,
}

/// Longest wait of a deposit for a database connection or the hub lock.
/// The lock is normally held a few milliseconds per deposit; when the
/// database stalls, the holder waits up to the statement timeout and the
/// deposits behind it would each wait that long in turn. They are refused
/// instead, and the client retries later with the same id.
pub const DEPOSIT_LOCK_WAIT_MS: u64 = 2_000;

/// Longest wait for the Vitrine to store a checkpoint's cosignatures; the
/// checkpoint goes out after it either way.
const WITNESS_PUBLISH_TIMEOUT_MS: u64 = 2_000;

/// The deposit in one statement, so the hub lock waits for one round
/// trip and the commit instead of six. Nothing is written for a known id;
/// the item and the deposit row only when both the token and the
/// generation id are fresh. The caller rolls back unless every part
/// succeeded, so a refused deposit spends nothing. It takes
/// [`LogLock::Feed`] as every write of the feed does.
const DEPOSIT: &str = "WITH prior AS (SELECT digest, seq FROM deposits WHERE id = $1), \
     spent AS (INSERT INTO spent_tokens (nonce, day) SELECT $2, $3 WHERE NOT EXISTS (SELECT 1 FROM prior) ON CONFLICT DO NOTHING RETURNING 1), \
     generation AS (INSERT INTO generation_ids (id, created_hour) SELECT $4, $5 WHERE NOT EXISTS (SELECT 1 FROM prior) ON CONFLICT DO NOTHING RETURNING 1), \
     item AS (INSERT INTO feed_items (seq, epoch, label, envelope, created_day) SELECT $6, $7, $8, $9, $10 FROM spent, generation RETURNING 1), \
     deposit AS (INSERT INTO deposits (id, digest, seq, created_hour) SELECT $1, $11, $6, $5 FROM spent, generation RETURNING 1) \
     SELECT (SELECT digest FROM prior) AS prior_digest, (SELECT seq FROM prior) AS prior_seq, \
     EXISTS (SELECT 1 FROM spent) AS spent, EXISTS (SELECT 1 FROM generation) AS generation, \
     (SELECT 1 FROM pg_advisory_xact_lock_shared($12)) AS locked";

/// Encodes an `ITEM` message.
pub fn item_message(seq: u64, label: &[u8], envelope: &[u8]) -> PlaneResult<Vec<u8>> {
    let mut body = [0u8; ITEM_LEN];
    Item { seq, label, envelope }
        .encode(&mut body)
        .map_err(|_| PlaneError::State("item encoding"))?;
    reply(op::ITEM, 0, &body).ok_or(PlaneError::State("item message"))
}

/// Encodes a `CHECKPOINT` message.
pub fn checkpoint_message(cp: &SignedCheckpoint) -> PlaneResult<Vec<u8>> {
    let body: [u8; CHECKPOINT_LEN] = cp.encode()?;
    reply(op::CHECKPOINT, 0, &body).ok_or(PlaneError::State("checkpoint message"))
}

fn arr32(v: &[u8]) -> PlaneResult<[u8; 32]> {
    v.try_into().map_err(|_| PlaneError::State("bad 32-byte value in database"))
}

impl FeedHub {
    /// Loads the current epoch from the database (creating epoch 0 on a
    /// fresh database) and checks it against its last signed checkpoint.
    pub async fn start(pool: PgPool, signer: CheckpointSigner, settings: FeedSettings, purge_clock: Arc<crate::db::PurgeClock>) -> PlaneResult<Arc<Self>> {
        let current = sqlx::query("SELECT epoch, first_seq FROM feed_epochs ORDER BY epoch DESC LIMIT 1")
            .fetch_optional(&pool)
            .await?;
        let (epoch, first_seq) = match current {
            Some(row) => (u64_of(row.try_get("epoch")?)?, u64_of(row.try_get("first_seq")?)?),
            None => {
                sqlx::query("INSERT INTO feed_epochs (epoch, first_seq) VALUES (0, 0)")
                    .execute(&pool)
                    .await?;
                (0, 0)
            }
        };
        // The envelope digest is computed by PostgreSQL: the whole epoch is
        // never loaded into memory.
        let rows = sqlx::query("SELECT seq, label, sha256(envelope) AS digest FROM feed_items WHERE epoch = $1 ORDER BY seq")
            .bind(i64_of(epoch)?)
            .fetch_all(&pool)
            .await?;
        let last_row = sqlx::query("SELECT tree_size, body FROM checkpoints WHERE epoch = $1 ORDER BY tree_size DESC LIMIT 1")
            .bind(i64_of(epoch)?)
            .fetch_optional(&pool)
            .await?;
        let mut tree = ProofTree::new();
        let mut range = CompactRange::new();
        let cp_size = match &last_row {
            Some(row) => u64_of(row.try_get("tree_size")?)?,
            None => 0,
        };
        let mut cp_frontier = CompactRange::new();
        for (i, row) in rows.iter().enumerate() {
            let seq = u64_of(row.try_get("seq")?)?;
            if seq != first_seq + i as u64 {
                return Err(PlaneError::State("feed items are not contiguous"));
            }
            let label = arr32(&row.try_get::<Vec<u8>, _>("label")?)?;
            let digest = arr32(&row.try_get::<Vec<u8>, _>("digest")?)?;
            let data = leaf_data_from_digest(seq, &label, &digest);
            range.append(leaf_hash(&data))?;
            tree.push(data)?;
            if range.size() == cp_size {
                cp_frontier = range.clone();
            }
        }
        if cp_size > tree.len() {
            return Err(PlaneError::State("checkpoint covers missing items"));
        }
        let hub_signer = signer;
        let (last, last_msg) = match last_row {
            Some(row) => {
                let body: Vec<u8> = row.try_get("body")?;
                let key = qxp_core::sig::MlDsa65Public::from_bytes(&hub_signer.public())?;
                let cp = SignedCheckpoint::verify(&body, &key)?;
                if cp.root != cp_frontier.root() || cp.first_seq != first_seq || cp.epoch != epoch {
                    return Err(PlaneError::State("stored checkpoint does not match the items"));
                }
                let msg = Arc::new(checkpoint_message(&cp)?);
                (cp, msg)
            }
            None => {
                let cp = hub_signer.sign(settings.feed_id, epoch, first_seq, 0, CompactRange::new().root(), now_ms())?;
                store_checkpoint(&pool, &cp).await?;
                let msg = Arc::new(checkpoint_message(&cp)?);
                (cp, msg)
            }
        };
        let mut anchor_cosignatures = AnchorCosignatures::default();
        let anchor_msg = match stored_anchor(&pool, &hub_signer, epoch, first_seq, &tree).await? {
            Some(cp) => {
                if cp.time_ms.is_multiple_of(settings.witness_anchor_ms.max(1)) {
                    let stored = stored_cosignatures(&pool, cp.epoch, cp.tree_size).await?;
                    anchor_cosignatures = AnchorCosignatures {
                        epoch: cp.epoch,
                        tree_size: cp.tree_size,
                        time_ms: cp.time_ms,
                        msgs: stored.iter().map(|b| cosignature_message(b).map(Arc::new)).collect::<PlaneResult<_>>()?,
                        sent: true,
                    };
                }
                let msg = checkpoint_message(&cp)?;
                Some(if msg == *last_msg { last_msg.clone() } else { Arc::new(msg) })
            }
            None => None,
        };
        let started: Option<i32> = sqlx::query("SELECT min(day) AS d FROM checkpoints WHERE epoch = $1")
            .bind(i64_of(epoch)?)
            .fetch_one(&pool)
            .await?
            .try_get("d")?;
        let epoch_day = started.and_then(|d| u32::try_from(d).ok()).unwrap_or_else(today);
        let (tx, _) = broadcast::channel(settings.live_queue.clamp(1, BROADCAST_CAPACITY));
        Ok(Arc::new_cyclic(|me| Self {
            me: me.clone(),
            purge_clock,
            pool,
            signer: hub_signer,
            settings,
            inner: Mutex::new(Inner {
                epoch,
                first_seq,
                tree,
                last,
                sign_clock: SignClock::default(),
                last_msg,
                last_frontier: cp_frontier,
                anchor_msg,
                epoch_day,
                unsettled: false,
                last_final: false,
            }),
            doubtful: AtomicBool::new(false),
            tx,
            watch: WatchIndex::new(settings.live_queue.clamp(1, BROADCAST_CAPACITY)),
            old_trees: Mutex::new(OldTrees::default()),
            old_trees_max: settings.epochs_in_retention(),
            rebuild_permits: Semaphore::new(OLD_TREE_REBUILDS),
            rebuilds: AtomicU64::new(0),
            deposit_turn: Semaphore::new(1),
            deposits_shed: AtomicU64::new(0),
            witness_failures: AtomicU64::new(0),
            witness: std::sync::OnceLock::new(),
            witness_misses: Arc::new(AtomicU64::new(0)),
            ticking: Mutex::new(()),
            anchor_cosignatures: Arc::new(std::sync::Mutex::new(anchor_cosignatures)),
        }))
    }

    /// Has every anchor and final checkpoint from now on cosigned by the
    /// local witness before it goes out, and pushed to the `remote`
    /// independent witnesses; the current checkpoint is cosigned now.
    /// `counted`: the witnesses clients require (base64 keys) and how
    /// many of them.
    pub async fn attach_witness(&self, witness: Arc<FeedWitness>, publisher: Publisher, remote: Vec<FeedPusher>, counted: (Vec<String>, u32)) -> PlaneResult<()> {
        let _turn = self.ticking.lock().await;
        let inner = self.inner.lock().await;
        let keys = counted
            .0
            .iter()
            .map(|k| Ok(qxp_core::sig::MlDsa65Public::from_bytes(&B64.decode(k.trim()).map_err(|_| PlaneError::State("witness key"))?)?.key_id()))
            .collect::<PlaneResult<_>>()?;
        let witnesses = FeedWitnesses {
            local: witness,
            publisher: Arc::new(publisher),
            remote: remote.into_iter().map(Arc::new).collect(),
            counted: Counted { ids: keys, threshold: usize::try_from(counted.1).map_err(|_| PlaneError::State("witness threshold"))? },
        };
        if self.witness.set(witnesses).is_err() {
            return Err(PlaneError::State("feed witness already attached"));
        }
        let proof = self.witness_proof(&inner.tree, inner.last.epoch, inner.last.tree_size);
        self.witness_checkpoint(&inner.last, proof, false).await;
        // The current checkpoint may be the latest anchor: its stored
        // cosignatures, the local one included.
        let last = &inner.last;
        if inner.anchor_msg.as_ref().is_some_and(|a| Arc::ptr_eq(a, &inner.last_msg)) && self.cosigned(last, false) {
            let stored = stored_cosignatures(&self.pool, last.epoch, last.tree_size).await?;
            let msgs = stored.iter().map(|b| cosignature_message(b).map(Arc::new)).collect::<PlaneResult<_>>()?;
            self.set_anchor_cosignatures(AnchorCosignatures { epoch: last.epoch, tree_size: last.tree_size, time_ms: last.time_ms, msgs, sent: true });
        }
        Ok(())
    }

    /// Consistency proofs to `size` from the last checkpoint each witness
    /// cosigned in `epoch`.
    fn witness_proof(&self, tree: &ProofTree, epoch: u64, size: u64) -> WitnessProofs {
        let Some(witnesses) = self.witness.get() else {
            return WitnessProofs::default();
        };
        let from = |old: u64| if old > 0 && old < size { tree.consistency_between(old, size).unwrap_or_default() } else { Vec::new() };
        WitnessProofs {
            local: from(witnesses.local.last_size(epoch).unwrap_or(0)),
            remote: witnesses
                .remote
                .iter()
                .map(|pusher| {
                    let old = pusher.held_size(epoch);
                    (Arc::clone(pusher), old, from(old))
                })
                .collect(),
        }
    }

    fn set_anchor_cosignatures(&self, anchor: AnchorCosignatures) {
        if let Ok(mut latest) = self.anchor_cosignatures.lock() {
            *latest = anchor;
        }
    }

    /// Whether the witnesses cosign `cp`, a checkpoint going out to every
    /// connection: an anchor at a multiple of `witness_anchor_ms`, or the
    /// final one of its epoch.
    fn cosigned(&self, cp: &SignedCheckpoint, final_: bool) -> bool {
        final_ || cp.time_ms.is_multiple_of(self.settings.witness_anchor_ms.max(1))
    }

    /// Has the local witness cosign `cp` (with a consistency proof from the
    /// last checkpoint it cosigned), stores the cosignatures clients count
    /// with the checkpoint and in the Vitrine, and returns them as
    /// `FEED_COSIGNATURE` messages. A refusal, which means the feed does
    /// not extend what the witness cosigned (a fork, or a database
    /// restored to an older state), or an unreachable Vitrine is logged:
    /// clients that require the cosignature do not trust this checkpoint.
    /// The independent witnesses get it in the background, so one that is
    /// down delays nothing; what they send back follows on the feed. For a
    /// final checkpoint they are waited for (at most
    /// [`qxp_witness::PUSH_TIMEOUT`], once a rotation): a client may ask
    /// for the finals as soon as the next epoch shows.
    async fn witness_checkpoint(&self, cp: &SignedCheckpoint, proofs: WitnessProofs, final_: bool) -> Vec<Arc<Vec<u8>>> {
        let Some(witnesses) = self.witness.get() else {
            return Vec::new();
        };
        let remote = self.push_to_witnesses(cp, proofs.remote, final_);
        if let Err(e) = self.catch_up_local(&witnesses.local, cp).await {
            tracing::error!(error = %e, epoch = cp.epoch, "local witness not brought back to the feed");
        }
        // Verify, sign and two fsyncs of the witness state.
        let (job_witness, job_cp, job_proof) = (witnesses.local.clone(), cp.clone(), proofs.local);
        let cosigned = crate::offload(move || job_witness.cosign(&job_cp, &job_proof))
            .await
            .unwrap_or(Err(WitnessError::State("witness job failed")));
        let cosignature = match cosigned {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, epoch = cp.epoch, size = cp.tree_size, "local witness refused a feed checkpoint");
                self.witness_failures.fetch_add(1, Ordering::Relaxed);
                return Vec::new();
            }
        };
        let counted = witnesses.counted.bodies(cp, std::slice::from_ref(&cosignature));
        if let Err(e) = add_cosignatures(&self.pool, cp, &counted, witnesses.counted.threshold).await {
            tracing::error!(error = %e, epoch = cp.epoch, size = cp.tree_size, "feed cosignature not stored");
            self.witness_failures.fetch_add(1, Ordering::Relaxed);
        }
        publish_cosignatures(&witnesses.publisher, cp, vec![cosignature]).await;
        if let (true, Some(remote)) = (final_, remote) {
            if let Err(e) = remote.await {
                tracing::error!(error = %e, epoch = cp.epoch, "independent witnesses of a final checkpoint");
            }
        }
        counted.iter().filter_map(|b| cosignature_message(b).ok().map(Arc::new)).collect()
    }

    /// Pushes `cp` to every independent witness at once, each with a proof
    /// from the size it last cosigned. The cosignatures that come back
    /// within [`qxp_witness::PUSH_TIMEOUT`] are stored, and those of the
    /// latest anchor go to the feed connections.
    /// One that refuses `cp`, unless `final_`, is offered the final
    /// checkpoints it missed, and `cp` after them.
    fn push_to_witnesses(&self, cp: &SignedCheckpoint, pushes: Vec<(Arc<FeedPusher>, u64, Vec<[u8; 32]>)>, final_: bool) -> Option<tokio::task::JoinHandle<()>> {
        if pushes.is_empty() {
            return None;
        }
        let (cp, hub) = (cp.clone(), self.me.upgrade()?);
        Some(tokio::spawn(async move {
            let answers = futures_util::future::join_all(pushes.iter().map(|(pusher, old, proof)| pusher.push(&cp, *old, proof))).await;
            let mut cosignatures = Vec::new();
            let mut behind = Vec::new();
            for (answer, (pusher, ..)) in answers.into_iter().zip(&pushes) {
                match answer {
                    Ok(c) => cosignatures.push(c),
                    Err(e) => {
                        hub.witness_misses.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(error = %e, epoch = cp.epoch, size = cp.tree_size, "feed checkpoint not cosigned by an independent witness");
                        if matches!(e, WitnessError::Refused) && !final_ && cp.epoch > 0 && pusher.catch_up_due() {
                            behind.push(pusher);
                        }
                    }
                }
            }
            hub.keep_cosignatures(&cp, cosignatures).await;
            for pusher in behind {
                match hub.catch_up(pusher, &cp).await {
                    Ok(c) => {
                        tracing::info!(epoch = cp.epoch, "an independent witness caught up with the feed");
                        hub.keep_cosignatures(&cp, vec![c]).await;
                    }
                    Err(e) => tracing::error!(error = %e, epoch = cp.epoch, "an independent witness was not brought back to the feed"),
                }
            }
        }))
    }

    /// Stores and publishes cosignatures of `cp` by independent witnesses;
    /// those of the latest anchor go to the feed connections.
    async fn keep_cosignatures(&self, cp: &SignedCheckpoint, cosignatures: Vec<qxp_core::translog::CosignatureJson>) {
        let Some(FeedWitnesses { counted, publisher, .. }) = self.witness.get() else { return };
        if cosignatures.is_empty() {
            return;
        }
        let bodies = counted.bodies(cp, &cosignatures);
        if let Err(e) = add_cosignatures(&self.pool, cp, &bodies, counted.threshold).await {
            tracing::error!(error = %e, epoch = cp.epoch, size = cp.tree_size, "feed cosignatures not stored");
        }
        let msgs: Vec<Arc<Vec<u8>>> = bodies.iter().filter_map(|b| cosignature_message(b).ok().map(Arc::new)).collect();
        let late = self.anchor_cosignatures.lock().ok().and_then(|mut latest| {
            if (latest.epoch, latest.tree_size, latest.time_ms) != (cp.epoch, cp.tree_size, cp.time_ms) || msgs.is_empty() {
                return None;
            }
            let room = counted.threshold.saturating_sub(latest.msgs.len());
            let added: Vec<_> = msgs.into_iter().take(room).collect();
            latest.msgs.extend(added.iter().cloned());
            // Before the anchor went out, they go with it.
            latest.sent.then(|| AnchorCosignatures { msgs: added, ..latest.clone() })
        });
        if let Some(late) = late.filter(|l| !l.msgs.is_empty()) {
            // No connection may be listening.
            let _ = self.tx.send(FeedMsg::Cosignatures(Arc::new(late)));
        }
        publish_cosignatures(publisher, cp, cosignatures).await;
    }

    /// The final checkpoint of the past `epoch`.
    async fn final_checkpoint(&self, epoch: u64) -> PlaneResult<SignedCheckpoint> {
        let row = sqlx::query("SELECT body FROM checkpoints WHERE epoch = $1 ORDER BY tree_size DESC LIMIT 1")
            .bind(i64_of(epoch)?)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(PlaneError::State("no final checkpoint"))?;
        let key = qxp_core::sig::MlDsa65Public::from_bytes(&self.signer.public())?;
        Ok(SignedCheckpoint::verify(&row.try_get::<Vec<u8>, _>("body")?, &key)?)
    }

    /// Proof that `last`, a final checkpoint, extends the first `held`
    /// items of its epoch.
    async fn final_proof(&self, last: &SignedCheckpoint, held: u64) -> PlaneResult<Vec<[u8; 32]>> {
        if held == 0 || held == last.tree_size {
            return Ok(Vec::new());
        }
        let tree = self.old_tree(last.epoch).await.map_err(|_| PlaneError::State("past epoch not read"))?;
        let tree = tree.ok_or(PlaneError::State("the items a witness missed are deleted: its state needs a reset"))?;
        Ok(tree.consistency_between(held, last.tree_size)?)
    }

    /// Has a witness that refused `cp` cosign the final checkpoints it
    /// missed, in order, then `cp`. It checks each as any other checkpoint,
    /// so one that saw another history refuses them all.
    async fn catch_up(&self, pusher: &FeedPusher, cp: &SignedCheckpoint) -> PlaneResult<qxp_core::translog::CosignatureJson> {
        let mut epoch = cp.epoch;
        loop {
            epoch = epoch
                .checked_sub(1)
                .filter(|e| cp.epoch - e <= CATCH_UP_EPOCHS)
                .ok_or(PlaneError::State("the witness cosigned no part of this feed"))?;
            if self.offer_final(pusher, epoch).await? {
                break;
            }
        }
        for missed in epoch + 1..cp.epoch {
            if !self.offer_final(pusher, missed).await? {
                return Err(WitnessError::Refused.into());
            }
        }
        // The first of its epoch the witness sees: no proof to give.
        Ok(pusher.push(cp, 0, &[]).await?)
    }

    /// Offers a witness the final checkpoint of `epoch`; `false` when it
    /// refuses it.
    async fn offer_final(&self, pusher: &FeedPusher, epoch: u64) -> PlaneResult<bool> {
        let last = self.final_checkpoint(epoch).await?;
        let mut held = pusher.held_size(epoch);
        // The second time from the size the witness answered it holds.
        for _ in 0..2 {
            match pusher.push(&last, held, &self.final_proof(&last, held).await?).await {
                Ok(c) => {
                    self.keep_cosignatures(&last, vec![c]).await;
                    return Ok(true);
                }
                Err(WitnessError::Refused) => return Ok(false),
                Err(e) if pusher.held_size(epoch) == held => return Err(e.into()),
                Err(_) => held = pusher.held_size(epoch),
            }
        }
        Ok(false)
    }

    /// As [`Self::catch_up`] for the local witness, when `cp` is of a later
    /// epoch than the one it stopped in (its state could not be written).
    async fn catch_up_local(&self, witness: &Arc<FeedWitness>, cp: &SignedCheckpoint) -> PlaneResult<()> {
        let Some(at) = witness.last().filter(|l| l.epoch < cp.epoch && l.first_seq.saturating_add(l.tree_size) != cp.first_seq) else {
            return Ok(());
        };
        // The hub lock is held: the next witnessed checkpoints do the rest.
        let until = cp.epoch.min(at.epoch.saturating_add(LOCAL_CATCH_UP_EPOCHS));
        for epoch in at.epoch..until {
            let last = self.final_checkpoint(epoch).await?;
            let proof = self.final_proof(&last, witness.last_size(epoch).unwrap_or(0)).await?;
            let (witness, cp) = (witness.clone(), last.clone());
            let cosignature = crate::offload(move || witness.cosign(&cp, &proof)).await.ok_or(PlaneError::State("witness job failed"))??;
            self.keep_cosignatures(&last, vec![cosignature]).await;
        }
        if until < cp.epoch {
            return Err(PlaneError::State("the local witness is many epochs behind: it goes on at its next checkpoint"));
        }
        Ok(())
    }

    #[must_use]
    pub fn settings(&self) -> FeedSettings {
        self.settings
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<FeedMsg> {
        self.tx.subscribe()
    }

    /// Returns once no deposit holds the hub lock: a deposit admitted
    /// before the call (its slot checked under the lock) is routed by then.
    pub async fn deposits_routed(&self) {
        drop(self.inner.lock().await);
    }

    pub async fn snapshot(&self) -> Snapshot {
        let inner = self.inner.lock().await;
        Snapshot {
            epoch: inner.epoch,
            first_seq: inner.first_seq,
            next_seq: inner.first_seq + inner.tree.len(),
            checkpoint: inner.last.clone(),
            checkpoint_msg: inner.last_msg.clone(),
            anchor_msg: inner.anchor_msg.clone(),
            anchor_cosignatures: self.anchor_cosignatures.lock().map(|a| a.msgs.clone()).unwrap_or_default(),
            frontier: inner.last_frontier.clone(),
        }
    }

    /// The answer to a deposit already committed, looked up without the hub
    /// lock so that a replay never waits behind (or delays) new deposits:
    /// its sequence number, `Conflict` if the id was used with another
    /// content, `None` for an id not seen.
    pub async fn committed(&self, id: &[u8], digest: &[u8; 32]) -> Result<Option<u64>, ErrorCode> {
        let row = sqlx::query("SELECT digest, seq FROM deposits WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| ErrorCode::Unavailable)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let stored: Vec<u8> = row.try_get("digest").map_err(|_| ErrorCode::Unavailable)?;
        let seq: i64 = row.try_get("seq").map_err(|_| ErrorCode::Unavailable)?;
        if qxp_core::kdf::ct_eq(&stored, digest) {
            u64::try_from(seq).map(Some).map_err(|_| ErrorCode::Unavailable)
        } else {
            Err(ErrorCode::Conflict)
        }
    }

    /// deposit transaction. Returns the sequence number. `charge`
    /// admits the deposit (its slot, the label bucket's rate, then one unit
    /// of the global deposit rate: `Err((code, retry_ms))` when refused); it
    /// is called only for a deposit whose id, token and generation id are
    /// all new, before the transaction commits.
    pub async fn deposit(
        &self,
        d: &DepositReq<'_>,
        charge: impl FnOnce() -> Result<(), (ErrorCode, u32)>,
    ) -> Result<u64, (ErrorCode, u32)> {
        self.deposit_inner(d, charge).await.map_err(|e| match e {
            DepositError::Code(code) => (code, 0),
            DepositError::Quota(wait) => (ErrorCode::Quota, wait),
            DepositError::Busy(wait) => (ErrorCode::Unavailable, wait),
        })
    }

    async fn deposit_inner(
        &self,
        d: &DepositReq<'_>,
        charge: impl FnOnce() -> Result<(), (ErrorCode, u32)>,
    ) -> Result<u64, DepositError> {
        if d.label.len() != LABEL_LEN || d.envelope.len() != ENVELOPE_LEN {
            return Err(ErrorCode::Invalid.into());
        }
        let token_day = i32::try_from(d.token_day).map_err(|_| DepositError::from(ErrorCode::Invalid))?;
        // Hour numbers only: the 49-hour
        // window starts at most an hour later, never earlier.
        let now_i = i64::try_from(crate::round_up_hour(now_ms()) / 3_600_000)
            .map_err(|_| DepositError::from(ErrorCode::Unavailable))?;
        let day_i = i32::try_from(today()).map_err(|_| DepositError::from(ErrorCode::Unavailable))?;
        let db = |_: sqlx::Error| DepositError::Code(ErrorCode::Unavailable);
        let wait = Duration::from_millis(DEPOSIT_LOCK_WAIT_MS);
        let _turn = match tokio::time::timeout(wait, self.deposit_turn.acquire()).await {
            Ok(Ok(permit)) => permit,
            _ => {
                self.deposits_shed.fetch_add(1, Ordering::Relaxed);
                return Err(DepositError::Busy(1_000));
            }
        };
        let mut connection = match tokio::time::timeout(wait, self.pool.acquire()).await {
            Ok(Ok(connection)) => connection,
            Ok(Err(_)) => return Err(ErrorCode::Unavailable.into()),
            Err(_) => {
                self.deposits_shed.fetch_add(1, Ordering::Relaxed);
                return Err(DepositError::Busy(1_000));
            }
        };
        let Ok(mut inner) = tokio::time::timeout(wait, self.inner.lock()).await else {
            self.deposits_shed.fetch_add(1, Ordering::Relaxed);
            return Err(DepositError::Busy(1_000));
        };
        self.settle(&mut inner, &mut connection).await.map_err(|_| DepositError::from(ErrorCode::Unavailable))?;
        let seq = inner.first_seq + inner.tree.len();
        let seq_i = i64::try_from(seq).map_err(|_| DepositError::from(ErrorCode::Unavailable))?;
        let epoch_i = i64::try_from(inner.epoch).map_err(|_| DepositError::from(ErrorCode::Unavailable))?;
        let mut tx = connection.begin().await.map_err(db)?;
        // Refused by the database, it may mean that the sequence number is
        // taken: looked up before the next one.
        inner.unsettled = true;
        let row = sqlx::query(DEPOSIT)
            .bind(d.id)
            .bind(&d.nonce[..])
            .bind(token_day)
            .bind(d.generation_id)
            .bind(now_i)
            .bind(seq_i)
            .bind(epoch_i)
            .bind(d.label)
            .bind(d.envelope)
            .bind(day_i)
            .bind(&d.digest[..])
            .bind(LogLock::Feed.key())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        inner.unsettled = false;
        // Every early return below drops `tx`, which rolls it back.
        if let Some(digest) = row.try_get::<Option<Vec<u8>>, _>("prior_digest").map_err(db)? {
            let seq: i64 = row.try_get::<Option<i64>, _>("prior_seq").map_err(db)?.ok_or(ErrorCode::Unavailable)?;
            return if qxp_core::kdf::ct_eq(&digest, &d.digest) {
                // Same deposit again: same answer, nothing spent twice.
                u64::try_from(seq).map_err(|_| ErrorCode::Unavailable.into())
            } else {
                Err(ErrorCode::Conflict.into())
            };
        }
        if !row.try_get::<bool, _>("spent").map_err(db)? {
            return Err(ErrorCode::DoubleSpend.into());
        }
        if !row.try_get::<bool, _>("generation").map_err(db)? {
            return Err(ErrorCode::Conflict.into());
        }
        // Charged only once the token and the generation id are known to be
        // fresh: a replayed token must not drain the rate shared by every
        // user. A refusal here rolls the statement back, so the token stays
        // usable.
        charge().map_err(|(code, wait)| match code {
            ErrorCode::Quota => DepositError::Quota(wait),
            other => DepositError::Code(other),
        })?;
        let label: [u8; 32] = d.label.try_into().map_err(|_| DepositError::from(ErrorCode::Invalid))?;
        let msg = item_message(seq, d.label, d.envelope).map_err(|_| DepositError::from(ErrorCode::Unavailable))?;
        inner.unsettled = true;
        tx.commit().await.map_err(db)?;
        // Committed: the in-memory tree follows the database.
        if inner.tree.push(leaf_data(seq, &label, d.envelope)).is_err() {
            tracing::error!("feed tree append failed after commit");
            return Err(ErrorCode::Unavailable.into());
        }
        inner.unsettled = false;
        self.watch.route(seq, &label, &msg.into());
        Ok(seq)
    }

    /// After a write of unknown outcome, reads back what the database holds
    /// past the memory: the item of that deposit, routed to the connections
    /// watching it as they never got it, or the epoch of that rotation.
    /// Anything else in the database (another writer, a restored backup) is
    /// an error, and the feed stays as it is: neither written nor signed.
    async fn settle(&self, inner: &mut Inner, connection: &mut PgConnection) -> PlaneResult<()> {
        if !inner.unsettled {
            return Ok(());
        }
        let done = self.read_back(inner, connection).await;
        self.doubtful.store(done.is_err(), Ordering::Relaxed);
        if let Err(e) = &done {
            tracing::error!(error = %e, "feed not settled after a write of unknown outcome");
        }
        done
    }

    async fn read_back(&self, inner: &mut Inner, connection: &mut PgConnection) -> PlaneResult<()> {
        let size = inner.tree.len();
        let mut next = inner.first_seq + size;
        let mut tx = connection.begin().await?;
        LogLock::Feed.settle(&mut tx).await?;
        // From the last known item on: it must still be there. At most one
        // write was in doubt.
        let items = sqlx::query("SELECT seq, epoch, label, envelope FROM feed_items WHERE seq >= $1 ORDER BY seq LIMIT 3")
            .bind(i64_of(if size > 0 { next - 1 } else { next })?)
            .fetch_all(&mut *tx)
            .await?;
        let epochs = sqlx::query(
            "SELECT e.epoch, e.first_seq, c.body FROM feed_epochs e LEFT JOIN checkpoints c ON c.epoch = e.epoch AND c.tree_size = 0
             WHERE e.epoch > $1 ORDER BY e.epoch LIMIT 2",
        )
        .bind(i64_of(inner.epoch)?)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut items = items.into_iter();
        if let Some(known) = size.checked_sub(1).and_then(|i| inner.tree.get(i)) {
            let row = items.next().ok_or(PlaneError::State("the database lost the last feed item"))?;
            let label = arr32(&row.try_get::<Vec<u8>, _>("label")?)?;
            if leaf_data(u64_of(row.try_get("seq")?)?, &label, &row.try_get::<Vec<u8>, _>("envelope")?) != *known {
                return Err(PlaneError::State("the database changed the last feed item"));
            }
        }
        let mut routed = Vec::new();
        for row in items {
            if u64_of(row.try_get("seq")?)? != next || u64_of(row.try_get("epoch")?)? != inner.epoch {
                return Err(PlaneError::State("feed items written by another process"));
            }
            let label = arr32(&row.try_get::<Vec<u8>, _>("label")?)?;
            let envelope: Vec<u8> = row.try_get("envelope")?;
            routed.push((next, label, leaf_data(next, &label, &envelope), item_message(next, &label, &envelope)?));
            next += 1;
        }
        let rotated = match epochs.as_slice() {
            [] => None,
            [row] if routed.is_empty() && u64_of(row.try_get("epoch")?)? == inner.epoch + 1 && u64_of(row.try_get("first_seq")?)? == next => {
                let body = row.try_get::<Option<Vec<u8>>, _>("body")?.ok_or(PlaneError::State("feed epoch without its first checkpoint"))?;
                let cp = SignedCheckpoint::verify(&body, &qxp_core::sig::MlDsa65Public::from_bytes(&self.signer.public())?)?;
                if (cp.epoch, cp.first_seq, cp.tree_size) != (inner.epoch + 1, next, 0) {
                    return Err(PlaneError::State("first checkpoint of another feed epoch"));
                }
                Some(cp)
            }
            _ => return Err(PlaneError::State("feed epochs written by another process")),
        };
        for (seq, label, leaf, msg) in routed {
            inner.tree.push(leaf)?;
            self.watch.route(seq, &label, &msg.into());
            tracing::warn!(seq, "a deposit whose commit went unanswered was stored");
        }
        inner.unsettled = false;
        if let Some(cp) = rotated {
            self.enter_epoch(inner, cp)?;
        }
        Ok(())
    }

    /// Whether the feed can publish as far as is known: `false` once the
    /// memory could not be brought back to the database.
    #[must_use]
    pub fn settled(&self) -> bool {
        !self.doubtful.load(Ordering::Relaxed)
    }

    /// Stores, cosigns (an anchor of the witnesses, or a `final_` one) and
    /// sends to every connection `cp`, with the hub lock held throughout.
    async fn publish_checkpoint(&self, inner: &mut Inner, cp: SignedCheckpoint, final_: bool) -> PlaneResult<()> {
        if cp.tree_size != inner.tree.len() {
            return Err(PlaneError::State("checkpoint of a partial tree"));
        }
        store_checkpoint(&self.pool, &cp).await?;
        inner.last_final = false;
        let cosignatures = if self.cosigned(&cp, final_) {
            let anchor = AnchorCosignatures { epoch: cp.epoch, tree_size: cp.tree_size, time_ms: cp.time_ms, msgs: Vec::new(), sent: false };
            if !final_ {
                // Before the independent witnesses can answer.
                self.set_anchor_cosignatures(anchor.clone());
            }
            let proof = self.witness_proof(&inner.tree, cp.epoch, cp.tree_size);
            let msgs = self.witness_checkpoint(&cp, proof, final_).await;
            if final_ {
                // Those of the independent witnesses too, waited for: every
                // client online at the rotation keeps them for its check of
                // the window of finals.
                let stored = stored_cosignatures(&self.pool, cp.epoch, cp.tree_size).await?;
                stored.iter().map(|b| cosignature_message(b).map(Arc::new)).collect::<PlaneResult<_>>()?
            } else {
                // Those of the independent witnesses that came back
                // meanwhile go with it, under the lock their task takes:
                // the ones after it follow it (`push_to_witnesses`).
                let frontier = inner.tree.frontier().clone();
                let mut latest = self.anchor_cosignatures.lock().map_err(|_| PlaneError::State("anchor cosignatures"))?;
                if (latest.epoch, latest.tree_size, latest.time_ms) != (anchor.epoch, anchor.tree_size, anchor.time_ms) {
                    return self.install(inner, cp, frontier, true, msgs);
                }
                latest.msgs.extend(msgs);
                let all = latest.msgs.clone();
                self.install(inner, cp, frontier, true, all)?;
                latest.sent = true;
                return Ok(());
            }
        } else {
            Vec::new()
        };
        let frontier = inner.tree.frontier().clone();
        self.install(inner, cp, frontier, true, cosignatures)?;
        inner.last_final = final_;
        Ok(())
    }

    /// Makes `cp`, stored and cosigned, the current checkpoint and sends it
    /// with the inclusion paths of the items appended since the one before.
    fn install(&self, inner: &mut Inner, cp: SignedCheckpoint, frontier: CompactRange, to_all: bool, cosignatures: Vec<Arc<Vec<u8>>>) -> PlaneResult<()> {
        let msg = Arc::new(checkpoint_message(&cp)?);
        inner.last_frontier = frontier;
        let since = if inner.last.epoch == cp.epoch { inner.last.tree_size } else { 0 };
        let mut paths = HashMap::new();
        for index in since..cp.tree_size.min(since + MAX_PUBLISHED_PATHS as u64) {
            paths.insert(cp.first_seq + index, inner.tree.inclusion_at(index, cp.tree_size)?);
        }
        inner.last_msg = msg.clone();
        inner.last = cp.clone();
        let _ = self.tx.send(FeedMsg::Checkpoint(Arc::new(Published {
            epoch: cp.epoch,
            first_seq: cp.first_seq,
            tree_size: cp.tree_size,
            to_all,
            msg,
            cosignatures,
            paths,
        })));
        Ok(())
    }

    /// One step of the checkpointer.
    pub async fn tick(&self) -> PlaneResult<()> {
        self.tick_at(now_ms()).await
    }

    /// [`FeedHub::tick`] as of `now` (tests pass a later time).
    pub async fn tick_at(&self, now: u64) -> PlaneResult<()> {
        // Checkpoints go out one at a time and in order; only this turn
        // and `attach_witness` change `inner.last`.
        let _turn = self.ticking.lock().await;
        let mut inner = self.inner.lock().await;
        if inner.unsettled {
            let mut connection = self.pool.acquire().await?;
            self.settle(&mut inner, &mut connection).await?;
        }
        let last = inner.last.time_ms;
        let now = inner.sign_clock.time(now, last, std::time::Instant::now());
        let size = inner.tree.len();
        // Whether this step ends the epoch: full, or the
        // first of a new day. Its last checkpoint is then the final one,
        // cosigned by the witnesses, an anchor too: they refuse an epoch
        // that starts past what they cosigned.
        let full = size >= self.settings.epoch_max_items;
        let new_day = qxp_core::client::day_of(now) > inner.epoch_day && size > 0;
        let ends = full || new_day;
        let anchor = now - now % self.settings.anchor_ms.max(1);
        if anchor > inner.last.time_ms {
            let cp = self
                .signer
                .sign(self.settings.feed_id, inner.epoch, inner.first_seq, size, inner.tree.root(), anchor)?;
            self.publish_checkpoint(&mut inner, cp.clone(), ends).await?;
            if ends || !self.cosigned(&cp, false) {
                self.set_anchor_cosignatures(AnchorCosignatures::default());
            }
            sqlx::query(
                "INSERT INTO feed_anchor (epoch, body) VALUES ($1, $2)
                 ON CONFLICT (only_row) DO UPDATE SET epoch = EXCLUDED.epoch, body = EXCLUDED.body",
            )
            .bind(i64_of(cp.epoch)?)
            .bind(cp.encode()?.to_vec())
            .execute(&self.pool)
            .await?;
            inner.anchor_msg = Some(inner.last_msg.clone());
        }
        let since = now.saturating_sub(inner.last.time_ms);
        let grew = size > inner.last.tree_size;
        let unsigned_end = ends && !grew && !inner.last_final;
        if (grew && since >= self.settings.checkpoint_interval_ms) || since >= self.settings.heartbeat_ms || unsigned_end {
            let time = now.max(inner.last.time_ms + 1);
            let (epoch, first_seq, root) = (inner.epoch, inner.first_seq, inner.tree.root());
            if ends {
                // The lock stays held up to the rotation below, so no item
                // lands after the final checkpoint.
                let cp = self.signer.sign(self.settings.feed_id, epoch, first_seq, size, root, time)?;
                self.publish_checkpoint(&mut inner, cp, true).await?;
            } else {
                // Deposits go on while the checkpoint of `size` items is
                // signed and stored; the tree only grows, so the frontier
                // taken now stays that of `size`. No witness cosigns it.
                let frontier = inner.tree.frontier().clone();
                drop(inner);
                let cp = self.signer.sign(self.settings.feed_id, epoch, first_seq, size, root, time)?;
                store_checkpoint(&self.pool, &cp).await?;
                inner = self.inner.lock().await;
                self.install(&mut inner, cp, frontier, false, Vec::new())?;
                inner.last_final = false;
            }
        }
        // Every item under the final checkpoint: the next epoch starts.
        if inner.last_final && inner.last.tree_size == inner.tree.len() && !inner.unsettled {
            self.rotate(&mut inner, now).await?;
        }
        Ok(())
    }

    /// Starts the next epoch: its row and its empty checkpoint in one
    /// transaction, then the memory.
    async fn rotate(&self, inner: &mut Inner, now: u64) -> PlaneResult<()> {
        let epoch = inner.epoch + 1;
        let first_seq = inner.first_seq + inner.tree.len();
        let time = now.max(inner.last.time_ms + 1);
        let cp = self
            .signer
            .sign(self.settings.feed_id, epoch, first_seq, 0, CompactRange::new().root(), time)?;
        let mut tx = self.pool.begin().await?;
        LogLock::Feed.write(&mut tx).await?;
        inner.unsettled = true;
        sqlx::query("INSERT INTO feed_epochs (epoch, first_seq) VALUES ($1, $2)")
            .bind(i64_of(epoch)?)
            .bind(i64_of(first_seq)?)
            .execute(&mut *tx)
            .await?;
        store_checkpoint(&mut *tx, &cp).await?;
        tx.commit().await?;
        inner.unsettled = false;
        self.enter_epoch(inner, cp.clone())?;
        if self.cosigned(&cp, false) {
            // The epoch is open already: the cosignatures follow.
            let anchor = AnchorCosignatures { epoch, tree_size: 0, time_ms: cp.time_ms, msgs: Vec::new(), sent: true };
            self.set_anchor_cosignatures(anchor.clone());
            let msgs = self.witness_checkpoint(&cp, self.witness_proof(&inner.tree, epoch, 0), false).await;
            if let Ok(mut latest) = self.anchor_cosignatures.lock() {
                latest.msgs.extend(msgs.iter().cloned());
            }
            if !msgs.is_empty() {
                let _ = self.tx.send(FeedMsg::Cosignatures(Arc::new(AnchorCosignatures { msgs, ..anchor })));
            }
        }
        Ok(())
    }

    /// Makes the epoch of `cp`, its stored empty checkpoint, the current
    /// one and sends `cp` to every connection.
    fn enter_epoch(&self, inner: &mut Inner, cp: SignedCheckpoint) -> PlaneResult<()> {
        inner.epoch = cp.epoch;
        inner.epoch_day = qxp_core::client::day_of(cp.time_ms);
        inner.first_seq = cp.first_seq;
        inner.tree = ProofTree::new();
        inner.last_final = false;
        let epoch = cp.epoch;
        self.install(inner, cp, CompactRange::new(), true, Vec::new())?;
        // The epoch's first checkpoint is its anchor until the next one:
        // every tree of the epoch extends it.
        inner.anchor_msg = Some(inner.last_msg.clone());
        self.set_anchor_cosignatures(AnchorCosignatures::default());
        tracing::info!(epoch, "feed epoch rotated");
        Ok(())
    }

    /// Runs the checkpointer and the purge until the process exits.
    pub fn spawn_tasks(self: &Arc<Self>) {
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let step = (hub.settings.checkpoint_interval_ms / 4).clamp(50, 500);
            let mut interval = tokio::time::interval(Duration::from_millis(step));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                if let Err(e) = hub.tick().await {
                    tracing::error!(error = %e, "checkpointer step failed");
                }
            }
        });
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            // Short objects (invite codes) are erased within a minute
            // of their expiry.
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                if let Err(e) = hub.purge_short_objects(now_ms()).await {
                    tracing::error!(error = %e, "short object purge failed");
                }
            }
        });
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(600));
            loop {
                interval.tick().await;
                if let Err(e) = hub.purge().await {
                    tracing::error!(error = %e, "purge failed");
                }
            }
        });
    }

    /// Deletes the short objects expired at `now` (milliseconds).
    pub async fn purge_short_objects(&self, now: u64) -> PlaneResult<u64> {
        let now = self.purge_clock.time(now);
        let done = sqlx::query("DELETE FROM objects WHERE expires_minute IS NOT NULL AND expires_minute <= $1")
            .bind(i64_of(now / 60_000)?)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    /// Retention: old epochs' items, idempotency records and spent tokens
    /// after their validity window (48 h), expired objects,
    /// old reports.
    pub async fn purge(&self) -> PlaneResult<()> {
        self.purge_at(now_ms()).await
    }

    /// [`FeedHub::purge`] as of `now` (milliseconds; tests pass a later
    /// time).
    ///
    /// Signed checkpoints older than the retention horizon are deleted too:
    /// every 2 s checkpoint maps a sequence number to a
    /// signed time, which would keep when each item was deposited long
    /// after the item itself. Only the first (empty) and the last
    /// checkpoint of each epoch are kept, which is all that clients need to
    /// resume and verify across epochs (`stored_checkpoint`); they
    /// reveal when an epoch started and ended, not when its items arrived.
    ///
    /// Everything goes by [`crate::db::PurgeClock`]: after a jump of the
    /// date nothing goes early, nor a spent token that is still valid on the
    /// true date.
    pub async fn purge_at(&self, now: u64) -> PlaneResult<()> {
        let now = self.purge_clock.time(now);
        let today = i64::from(qxp_core::client::day_of(now));
        let epoch = self.inner.lock().await.epoch;
        let horizon = today - i64::from(self.settings.retention_days);
        self.purge_in_batches(PURGE_FEED_ITEMS, &[i64_of(epoch)?, horizon], i64::MIN).await?;
        self.purge_in_batches(PURGE_CHECKPOINTS, &[horizon], i64::MIN).await?;
        let hour = i64_of(now / 3_600_000)?;
        let window = hour - 49;
        self.purge_in_batches(PURGE_DEPOSITS, &[window], Vec::<u8>::new()).await?;
        self.purge_in_batches(PURGE_GENERATION_IDS, &[window], Vec::<u8>::new()).await?;
        // A token of day d is valid on d and d + 1.
        self.purge_in_batches(PURGE_SPENT_TOKENS, &[today + 1 - i64::from(crate::db::SPENT_TOKENS_KEPT)], Vec::<u8>::new()).await?;
        self.purge_in_batches(PURGE_OBJECTS, &[hour], Vec::<u8>::new()).await?;
        sqlx::query("DELETE FROM backups WHERE updated_day < $1")
            .bind(i32::try_from(today.saturating_sub(i64::from(self.settings.backup_keep_days))).map_err(|_| PlaneError::State("day out of range"))?)
            .execute(&self.pool)
            .await?;
        super::reports::purge(&self.pool, today, self.settings.report_keep_days).await
    }

    /// Runs the batched purge `sql` with `bounds` from the smallest key
    /// (`first` is the least value of the second key column) until a batch
    /// comes back short. It ends: purged rows are older than any new row.
    async fn purge_in_batches<K>(&self, sql: &'static str, bounds: &[i64], first: K) -> PlaneResult<()>
    where
        K: for<'q> sqlx::Encode<'q, Postgres> + for<'r> sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres> + Send + Unpin + 'static,
    {
        let mut after = (i64::MIN, first);
        loop {
            let mut query = sqlx::query(sql);
            for bound in bounds {
                query = query.bind(*bound);
            }
            // Not cut by the statement timeout: right after a large purge,
            // until autovacuum runs, the first batch walks every dead index
            // entry (466 s for 10 M spent tokens in scripts/bench-poste-db.sh).
            // Each batch is short in locks and writes either way.
            let mut tx = self.pool.begin().await?;
            sqlx::query("SET LOCAL statement_timeout = 0").execute(&mut *tx).await?;
            let row = query.bind(after.0).bind(after.1).bind(i64::from(PURGE_BATCH)).fetch_optional(&mut *tx).await?;
            tx.commit().await?;
            let Some(row) = row else {
                return Ok(());
            };
            if row.try_get::<i64, _>("n")? < i64::from(PURGE_BATCH) {
                return Ok(());
            }
            after = (row.try_get("k1")?, row.try_get("k2")?);
        }
    }

    /// RFC 9162 proof in `epoch`: consistency between any two sizes
    /// (gossip compares heads of different sizes), or the
    /// inclusion of leaf `a` in the tree of size `b`. Past epochs are
    /// rebuilt from the database (a client catching up proves the
    /// items it receives, not the whole feed).
    ///
    /// # Errors
    ///
    /// `NOT_FOUND` for an unknown
    /// or purged epoch or a size beyond it, `UNAVAILABLE` when the
    /// database fails or every rebuild slot is taken.
    pub async fn proof(&self, kind: u8, epoch: u64, a: u64, b: u64) -> Result<Vec<[u8; 32]>, ErrorCode> {
        let answer = |tree: &ProofTree| -> Result<Vec<[u8; 32]>, ErrorCode> {
            if b > tree.len() {
                return Err(ErrorCode::NotFound);
            }
            match kind {
                qxp_wire::body::PROOF_CONSISTENCY => tree.consistency_between(a, b).map_err(|_| ErrorCode::NotFound),
                qxp_wire::body::PROOF_INCLUSION => tree.inclusion_at(a, b).map_err(|_| ErrorCode::NotFound),
                _ => Err(ErrorCode::NotFound),
            }
        };
        {
            let inner = self.inner.lock().await;
            if epoch == inner.epoch {
                return answer(&inner.tree);
            }
            if epoch > inner.epoch {
                return Err(ErrorCode::NotFound);
            }
        }
        let tree = self.old_tree(epoch).await?.ok_or(ErrorCode::NotFound)?;
        answer(&tree)
    }

    /// Deposits refused because the hub lock stayed taken (a count).
    #[must_use]
    pub fn deposits_shed(&self) -> u64 {
        self.deposits_shed.load(Ordering::Relaxed)
    }

    /// Past epoch trees rebuilt from the database since start (a count).
    #[must_use]
    pub fn old_tree_rebuilds(&self) -> u64 {
        self.rebuilds.load(Ordering::Relaxed)
    }

    /// Concurrent misses on one epoch share a single rebuild.
    async fn old_tree(&self, epoch: u64) -> OldTree {
        let cell = {
            let mut cache = self.old_trees.lock().await;
            if let Some(tree) = cache.touch(epoch) {
                return Ok(Some(tree));
            }
            cache.building.entry(epoch).or_default().clone()
        };
        // If the caller running the rebuild is cancelled, the next waiter
        // runs it (tokio OnceCell semantics).
        let result = cell.get_or_init(|| self.rebuild(epoch)).await.clone();
        let mut cache = self.old_trees.lock().await;
        if cache.building.get(&epoch).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
            cache.building.remove(&epoch);
            if let Ok(Some(tree)) = &result {
                cache.insert(epoch, tree.clone(), self.old_trees_max, OLD_TREES_BYTES);
            }
        }
        result
    }

    /// Reads at most the epoch's final signed size of rows: the live tree
    /// of that epoch held as much in memory.
    async fn rebuild(&self, epoch: u64) -> OldTree {
        let db = |_| ErrorCode::Unavailable;
        let Some(first_seq) = self.epoch_start(epoch).await.map_err(db)? else {
            return Ok(None);
        };
        let size: Option<i64> = sqlx::query("SELECT max(tree_size) AS s FROM checkpoints WHERE epoch = $1")
            .bind(i64_of(epoch).map_err(db)?)
            .fetch_one(&self.pool)
            .await
            .and_then(|r| r.try_get("s"))
            .map_err(|_| ErrorCode::Unavailable)?;
        let size = match size {
            Some(s) if s > 0 => s,
            _ => return Ok(None),
        };
        let wait = Duration::from_millis(OLD_TREE_WAIT_MS);
        let Ok(Ok(_permit)) = tokio::time::timeout(wait, self.rebuild_permits.acquire()).await else {
            return Err(ErrorCode::Unavailable);
        };
        self.rebuilds.fetch_add(1, Ordering::Relaxed);
        let mut rows = sqlx::query(
            "SELECT seq, label, sha256(envelope) AS digest FROM feed_items WHERE epoch = $1 ORDER BY seq LIMIT $2",
        )
        .bind(i64_of(epoch).map_err(db)?)
        .bind(size)
        .fetch(&self.pool);
        let mut tree = ProofTree::new();
        while let Some(row) = rows.try_next().await.map_err(|_| ErrorCode::Unavailable)? {
            let (seq, leaf) = (|| -> PlaneResult<(u64, [u8; qxp_core::merkle::LEAF_DATA_LEN])> {
                let seq = u64_of(row.try_get("seq")?)?;
                let label = arr32(&row.try_get::<Vec<u8>, _>("label")?)?;
                let digest = arr32(&row.try_get::<Vec<u8>, _>("digest")?)?;
                Ok((seq, leaf_data_from_digest(seq, &label, &digest)))
            })()
            .map_err(|_| ErrorCode::Unavailable)?;
            if seq != first_seq + tree.len() {
                // Partly purged (retention): it cannot be proved any more.
                return Ok(None);
            }
            tree.push(leaf).map_err(|_| ErrorCode::Unavailable)?;
        }
        if tree.is_empty() {
            // Purged (retention).
            return Ok(None);
        }
        Ok(Some(Arc::new(tree)))
    }

    /// Stored items of the `entries` (each from its own sequence number) in
    /// `[after, to)`, in order, at most `limit`; an item matching several
    /// entries comes once.
    pub async fn items_of_entries(
        &self,
        entries: &[(WatchEntry, u64)],
        after: u64,
        to: u64,
        limit: usize,
    ) -> PlaneResult<Vec<(u64, [u8; LABEL_LEN], Vec<u8>)>> {
        if entries.is_empty() || after >= to || limit == 0 {
            return Ok(Vec::new());
        }
        // An entry is the byte range [lo, hi) of labels; a 33-byte bound
        // sorts after every 32-byte label.
        let mut los: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut his: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut froms: Vec<i64> = Vec::with_capacity(entries.len());
        for (entry, from) in entries {
            let (lo, hi) = entry.label_range();
            los.push(lo.to_vec());
            his.push(hi.map_or_else(|| vec![0xff; LABEL_LEN + 1], |h| h.to_vec()));
            froms.push(i64_of(*from)?);
        }
        let rows = sqlx::query(CATCH_UP_SQL)
        .bind(&los)
        .bind(&his)
        .bind(&froms)
        .bind(i64_of(after)?)
        .bind(i64_of(to)?)
        .bind(i64::try_from(limit).map_err(|_| PlaneError::State("page size"))?)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let seq = u64_of(row.try_get("seq")?)?;
            let label = arr32(&row.try_get::<Vec<u8>, _>("label")?)?;
            let envelope: Vec<u8> = row.try_get("envelope")?;
            out.push((seq, label, item_message(seq, &label, &envelope)?));
        }
        Ok(out)
    }

    /// Items `[from, to)` from the database, in order.
    pub async fn items(&self, from: u64, to: u64) -> PlaneResult<Vec<Vec<u8>>> {
        let rows = sqlx::query("SELECT seq, label, envelope FROM feed_items WHERE seq >= $1 AND seq < $2 ORDER BY seq")
            .bind(i64_of(from)?)
            .bind(i64_of(to)?)
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            let seq = u64_of(row.try_get("seq")?)?;
            if seq != from + i as u64 {
                return Err(PlaneError::State("missing feed item"));
            }
            let label: Vec<u8> = row.try_get("label")?;
            let envelope: Vec<u8> = row.try_get("envelope")?;
            out.push(item_message(seq, &label, &envelope)?);
        }
        Ok(out)
    }

    /// Smallest sequence number still stored (retention).
    pub async fn oldest_seq(&self) -> PlaneResult<Option<u64>> {
        let row = sqlx::query("SELECT MIN(seq) AS m FROM feed_items").fetch_one(&self.pool).await?;
        row.try_get::<Option<i64>, _>("m")?.map(u64_of).transpose()
    }

    /// Epoch containing `seq` with its first sequence number.
    pub async fn epoch_of(&self, seq: u64) -> PlaneResult<Option<(u64, u64)>> {
        let row = sqlx::query("SELECT epoch, first_seq FROM feed_epochs WHERE first_seq <= $1 ORDER BY epoch DESC LIMIT 1")
            .bind(i64_of(seq)?)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| Ok((u64_of(r.try_get("epoch")?)?, u64_of(r.try_get("first_seq")?)?)))
            .transpose()
    }

    /// First sequence number of `epoch`.
    pub async fn epoch_start(&self, epoch: u64) -> PlaneResult<Option<u64>> {
        let row = sqlx::query("SELECT first_seq FROM feed_epochs WHERE epoch = $1")
            .bind(i64_of(epoch)?)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| u64_of(r.try_get("first_seq")?)).transpose()
    }

    /// Stored checkpoint message of `epoch`: its last one (`final_ = true`)
    /// or its empty first one.
    pub async fn stored_checkpoint(&self, epoch: u64, final_: bool) -> PlaneResult<Option<Vec<u8>>> {
        let sql = if final_ {
            "SELECT body FROM checkpoints WHERE epoch = $1 ORDER BY tree_size DESC LIMIT 1"
        } else {
            "SELECT body FROM checkpoints WHERE epoch = $1 AND tree_size = 0"
        };
        let row = sqlx::query(sql).bind(i64_of(epoch)?).fetch_optional(&self.pool).await?;
        match row {
            Some(r) => {
                let body: Vec<u8> = r.try_get("body")?;
                Ok(Some(reply(op::CHECKPOINT, 0, &body).ok_or(PlaneError::State("checkpoint message"))?))
            }
            None => Ok(None),
        }
    }

    /// Final checkpoint bodies of the `window` epochs ending at `epoch`,
    /// oldest first: only the rotated ones.
    pub async fn finals(&self, epoch: u64, window: u8) -> PlaneResult<Vec<Vec<u8>>> {
        let Some(rotated) = self.inner.lock().await.epoch.checked_sub(1) else {
            return Ok(Vec::new());
        };
        let top = epoch.min(rotated);
        let low = epoch.saturating_sub(u64::from(window).saturating_sub(1));
        if low > top {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT DISTINCT ON (epoch) body FROM checkpoints WHERE epoch BETWEEN $1 AND $2 ORDER BY epoch, tree_size DESC",
        )
        .bind(i64_of(low)?)
        .bind(i64_of(top)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| Ok(r.try_get("body")?)).collect()
    }

    /// The `FEED_COSIGNATURE` bodies stored with the final checkpoints of
    /// the `window` epochs ending at `epoch` (only the rotated ones).
    pub async fn final_cosignatures(&self, epoch: u64, window: u8) -> PlaneResult<Vec<Vec<u8>>> {
        let Some(rotated) = self.inner.lock().await.epoch.checked_sub(1) else {
            return Ok(Vec::new());
        };
        let top = epoch.min(rotated);
        let low = epoch.saturating_sub(u64::from(window).saturating_sub(1));
        if low > top {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT DISTINCT ON (epoch) cosignatures FROM checkpoints WHERE epoch BETWEEN $1 AND $2 ORDER BY epoch, tree_size DESC",
        )
        .bind(i64_of(low)?)
        .bind(i64_of(top)?)
        .fetch_all(&self.pool)
        .await?;
        let mut bodies = Vec::new();
        for row in &rows {
            bodies.extend(split_cosignatures(row.try_get::<Option<Vec<u8>>, _>("cosignatures")?.as_deref()));
        }
        Ok(bodies)
    }

    /// Size of the last checkpoint of `epoch` (its final one once rotated).
    pub async fn final_size(&self, epoch: u64) -> PlaneResult<Option<u64>> {
        let row = sqlx::query("SELECT max(tree_size) AS s FROM checkpoints WHERE epoch = $1")
            .bind(i64_of(epoch)?)
            .fetch_one(&self.pool)
            .await?;
        row.try_get::<Option<i64>, _>("s")?.map(u64_of).transpose()
    }

    /// Public key of the checkpoints.
    #[must_use]
    pub fn checkpoint_key(&self) -> [u8; qxp_core::sig::MLDSA65_PK_LEN] {
        self.signer.public()
    }
}

/// The latest anchor of `epoch` kept by an earlier run, if it matches the
/// stored items; otherwise the epoch's first checkpoint (stored, never
/// purged), which every tree of the epoch extends.
async fn stored_anchor(
    pool: &PgPool,
    signer: &CheckpointSigner,
    epoch: u64,
    first_seq: u64,
    tree: &ProofTree,
) -> PlaneResult<Option<SignedCheckpoint>> {
    let key = qxp_core::sig::MlDsa65Public::from_bytes(&signer.public())?;
    let row = sqlx::query("SELECT body FROM feed_anchor WHERE epoch = $1")
        .bind(i64_of(epoch)?)
        .fetch_optional(pool)
        .await?;
    if let Some(row) = row {
        let cp = SignedCheckpoint::verify(&row.try_get::<Vec<u8>, _>("body")?, &key)?;
        if cp.first_seq == first_seq && cp.tree_size <= tree.len() && cp.root == tree.root_at(cp.tree_size)? {
            return Ok(Some(cp));
        }
        tracing::error!(epoch, size = cp.tree_size, "stored feed anchor does not match the items");
    }
    let row = sqlx::query("SELECT body FROM checkpoints WHERE epoch = $1 AND tree_size = 0")
        .bind(i64_of(epoch)?)
        .fetch_optional(pool)
        .await?;
    match row {
        Some(row) => Ok(Some(SignedCheckpoint::verify(&row.try_get::<Vec<u8>, _>("body")?, &key)?)),
        None => Ok(None),
    }
}

/// Encodes a `FEED_COSIGNATURE` message.
pub fn cosignature_message(body: &[u8]) -> PlaneResult<Vec<u8>> {
    reply(op::FEED_COSIGNATURE, 0, body).ok_or(PlaneError::State("cosignature message"))
}

/// The bodies of a `cosignatures` column: concatenated, at most
/// [`qxp_core::translog::MAX_WITNESSES`] of them.
fn split_cosignatures(stored: Option<&[u8]>) -> Vec<Vec<u8>> {
    let (bodies, _) = stored.unwrap_or_default().as_chunks::<FEED_COSIGNATURE_LEN>();
    bodies.iter().take(qxp_core::translog::MAX_WITNESSES).map(|b| b.to_vec()).collect()
}

/// Adds witness cosignatures to the stored checkpoint of their tree head
/// (a heartbeat of the same size has the same head, and a final may have
/// the head of the anchor before it), each witness once, `max` in all.
async fn add_cosignatures(pool: &PgPool, cp: &SignedCheckpoint, bodies: &[[u8; FEED_COSIGNATURE_LEN]], max: usize) -> PlaneResult<()> {
    if bodies.is_empty() {
        return Ok(());
    }
    let mut all = stored_cosignatures(pool, cp.epoch, cp.tree_size).await?;
    for body in bodies {
        let witness = |b: &[u8]| FeedCosignature::decode(b).map(|c| c.witness).ok();
        if all.len() < max && !all.iter().any(|b| witness(b) == witness(body)) {
            all.push(body.to_vec());
        }
    }
    sqlx::query("UPDATE checkpoints SET cosignatures = $3 WHERE epoch = $1 AND tree_size = $2")
        .bind(i64_of(cp.epoch)?)
        .bind(i64_of(cp.tree_size)?)
        .bind(all.concat())
        .execute(pool)
        .await?;
    Ok(())
}

async fn stored_cosignatures(pool: &PgPool, epoch: u64, tree_size: u64) -> PlaneResult<Vec<Vec<u8>>> {
    let row = sqlx::query("SELECT cosignatures FROM checkpoints WHERE epoch = $1 AND tree_size = $2")
        .bind(i64_of(epoch)?)
        .bind(i64_of(tree_size)?)
        .fetch_optional(pool)
        .await?;
    Ok(match row {
        Some(r) => split_cosignatures(r.try_get::<Option<Vec<u8>>, _>("cosignatures")?.as_deref()),
        None => Vec::new(),
    })
}

/// Stores cosignatures in the Vitrine, which serves them to anyone.
async fn publish_cosignatures(publisher: &Publisher, cp: &SignedCheckpoint, cosignatures: Vec<qxp_core::translog::CosignatureJson>) {
    let body = match cp.encode() {
        Ok(b) => FeedCosignBody { checkpoint: B64.encode(b), cosignatures },
        Err(e) => {
            tracing::error!(error = %e, "checkpoint encoding");
            return;
        }
    };
    if let Err(e) = publisher.feed_cosign(&body, WITNESS_PUBLISH_TIMEOUT_MS).await {
        tracing::error!(error = %e, epoch = cp.epoch, size = cp.tree_size, "feed cosignatures not published");
    }
}

async fn store_checkpoint(db: impl sqlx::PgExecutor<'_>, cp: &SignedCheckpoint) -> PlaneResult<()> {
    let body = cp.encode()?;
    sqlx::query(
        "INSERT INTO checkpoints (epoch, tree_size, first_seq, root, day, body) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (epoch, tree_size) DO UPDATE SET day = EXCLUDED.day, body = EXCLUDED.body",
    )
    .bind(i64_of(cp.epoch)?)
    .bind(i64_of(cp.tree_size)?)
    .bind(i64_of(cp.first_seq)?)
    .bind(cp.root.to_vec())
    // The day only (retention): the signed time stays inside the body.
    .bind(i32::try_from(qxp_core::client::day_of(cp.time_ms)).map_err(|_| PlaneError::State("day out of range"))?)
    .bind(body.to_vec())
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn tree(leaves: u64) -> Arc<ProofTree> {
        let mut t = ProofTree::new();
        for i in 0..leaves {
            t.push(leaf_data_from_digest(i, &[1; 32], &[2; 32])).unwrap();
        }
        Arc::new(t)
    }

    fn epochs(cache: &OldTrees) -> Vec<u64> {
        cache.ready.iter().map(|(e, _)| *e).collect()
    }

    /// With the clock set back, by any time, the next anchor reaches a
    /// browser before it takes the feed for dead, and the signed time joins
    /// the clock again without a longer gap.
    #[test]
    fn a_clock_set_back_keeps_the_anchors_in_a_browsers_patience() {
        use qxp_core::client::feedconn::FEED_IDLE_TIMEOUT_BROWSER_MS;
        const ANCHOR: u64 = qxp_core::feed::DEFAULT_ANCHOR_MS;
        // Between two steps of the checkpointer, and for the anchor to be
        // cosigned and sent.
        const STEP: u64 = 500;
        const ON_ITS_WAY: u64 = 10_000;
        let start = std::time::Instant::now();
        for back in [1, 60_000, ANCHOR / 2, ANCHOR - 1, ANCHOR, 3_600_000, 400 * 86_400_000] {
            let mut clock = SignClock::default();
            // An anchor was just signed, `back` ahead of the clock.
            let first = 100_000 * ANCHOR;
            let (mut last, mut sent) = (first, 0);
            for real in (0..48 * 3_600_000).step_by(usize::try_from(STEP).unwrap()) {
                let now = clock.time(first - back + real, last, start + Duration::from_millis(real));
                assert!(now >= last, "signed times only grow");
                let anchor = now - now % ANCHOR;
                if anchor > last {
                    let gap = real - sent;
                    assert!(gap + ON_ITS_WAY <= FEED_IDLE_TIMEOUT_BROWSER_MS, "set back {back} ms: {gap} ms between two anchors");
                    (last, sent) = (anchor, real);
                }
            }
            assert!(sent > 47 * 3_600_000);
            assert_eq!(clock.ahead.is_none(), back <= 3_600_000, "back on the clock");
        }
    }

    #[test]
    fn old_trees_evict_the_least_recently_used() {
        let mut cache = OldTrees::default();
        cache.insert(0, tree(4), 2, usize::MAX);
        cache.insert(1, tree(4), 2, usize::MAX);
        assert!(cache.touch(0).is_some());
        cache.insert(2, tree(4), 2, usize::MAX);
        // FIFO would have evicted 0; it was used last, 1 goes.
        assert_eq!(epochs(&cache), vec![0, 2]);
        assert!(cache.touch(1).is_none());
        // The memory bound evicts too, but keeps the newest tree.
        cache.insert(3, tree(8), 8, 8 * OLD_TREE_BYTES_PER_LEAF);
        assert_eq!(epochs(&cache), vec![3]);
        assert_eq!(cache.bytes, 8 * OLD_TREE_BYTES_PER_LEAF);
    }

    #[test]
    fn retention_bounds_the_cached_epochs() {
        let settings = FeedSettings {
            feed_id: 1,
            checkpoint_interval_ms: 2_000,
            heartbeat_ms: 10_000,
            epoch_max_items: 65_536,
            retention_days: 7,
            backup_keep_days: 180,
            report_keep_days: 30,
            live_queue: 4_096,
            deposits_per_second: 50,
            anchor_ms: 900_000,
            witness_anchor_ms: 3_600_000,
        };
        // 50/s fill ceil(4 320 000 / 65 536) = 66 epochs a day, plus the
        // daily rotation, for 7 days, plus the current epoch.
        assert_eq!(settings.epochs_in_retention(), 7 * 67 + 1);
    }
}

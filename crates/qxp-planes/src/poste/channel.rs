//! Signed public logs: the default channel, and the
//! channels users create. Each is an append-only log of signed
//! entries named by the hash of its root key, read by anonymous
//! connections.
//!
//! * `CHANNEL_APPEND` on the request plane appends to the default
//!   channel. The entry's own signature (the channel root, or a certified
//!   moderator) is the only authorisation: no token, no account.
//!   `LOG_APPEND` appends to a user-created log, and creates it when its
//!   first entry is a genesis under the root key it names. Creating a
//!   log costs a `channel-create` token (a hard cap per account and day
//!   at the Guichet), any later append a deposit token; either is spent
//!   before the entry is looked at. [`ChannelLog`]
//!   checks an entry against the stored log before a leaf is written;
//!   leaves and the new signed head go in one transaction, the local
//!   witness cosigns the head, then both go out to the connected readers
//!   and the ack is sent. An entry that a certified moderator validly
//!   signed is charged to that moderator's own budget; any other entry to
//!   a limit of its log, before its signature is checked, and a root
//!   entry refused by that limit to a budget of the root's. Every budget
//!   belongs to one log: what is sent to one log never delays another.
//! * Readers: `SUBSCRIBE` under the channel `feed_id` (default channel) or
//!   `LOG_SUBSCRIBE` naming a log, on the feed endpoint, from the first
//!   leaf they lack. They get the leaves since then as `ITEM` (`seq` =
//!   leaf index, label = log id), the head as `CHECKPOINT` (with stored
//!   heads on the way when they are far behind: a reader verifies a
//!   bounded number of leaves per head), then new ones until they close
//!   the connection: nothing is pushed for a log nobody has open.
//!   `PROOF_REQ` answers consistency and inclusion proofs (gossip).
//!   Cosignatures of a head:
//!   `GET /v2/poste/channel-cosignatures?size=N[&channel=HEX]`; the root
//!   key of a log: `GET /v2/poste/channel-root?channel=HEX`.
//! * Independent witnesses list the logs whose root-signed genesis asks
//!   to be listed (`GET /v2/poste/channel-logs`; the others, Kêr state
//!   logs among them, are never listed and no endpoint returns their id
//!   to someone who did not give it),
//!   pull `GET /v2/poste/channel-head` and
//!   `GET /v2/poste/channel-consistency?from=&to=`, and post their
//!   cosignature of the current head to `POST /v2/poste/channel-cosign`
//!   (each with `channel=HEX`; without it, the default channel); the head
//!   then goes to the readers again.
//!
//! Memory: a log in use keeps the hashes of its tree (64 bytes a leaf)
//! and what its entries established (moderators, which post is whose);
//! the leaves are read from the database. A log is loaded (every entry
//! verified again) only for a token-paid `LOG_APPEND` or `LOG_SUBSCRIBE`,
//! one load at a time; the witness endpoints answer from memory or from
//! the stored heads and leaf hashes and never load one. A log nobody
//! reads or appends to is dropped from memory once more than
//! `channel_logs_in_memory` are loaded (by default every log fits, so
//! nobody can make the Poste load the same log again and again).
//!
//! The log tables hold root keys, leaves, heads and cosignatures, all
//! public, and nothing about creators, readers, connections or tokens.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::channel::{
    envelope_of_leaf, ChannelCheckpoint, ChannelCheckpointSigner, ChannelCosignature, ChannelId, ChannelLog, EntryError,
    EntryBody, ModeratorId, SignedEntry,
};
use qxp_core::merkle::{leaf_hash, HashTree};
use qxp_core::sig::{MlDsa65Public, SLHDSA_PK_LEN};
use qxp_core::tokens::Context;
use qxp_core::translog::{encode_hashes, ConsistencyJson};
use qxp_wire::body::{
    ChannelAppend, ChannelAppendAck, ErrorCode, LogAppend, Proof, ProofReq, Subscribed, FROM_LATEST_CHECKPOINT,
    PROOF_CONSISTENCY, PROOF_INCLUSION, PROOF_MAX_LEN,
};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder};
use sqlx::postgres::{PgConnection, PgPool};
use sqlx::Row;
use tokio::sync::{broadcast, Mutex, OnceCell};

use super::feed::item_message;
use super::Poste;
use crate::db::LogLock;
use crate::limits::Bucket;
use crate::witness::{ChannelCosignBody, ChannelHeadJson, ChannelWitness};
use crate::ws::{error_message, reply, Conn, Recv};
use crate::{i64_of, now_ms, today, u64_of, PlaneError, PlaneResult};

/// Leaves the default channel holds at most: about 2.5 KB a post in the
/// database, which a post a day reaches in 179 years, and one moderator
/// at its daily quota in 2.8. In memory a leaf costs 64 bytes.
pub const MAX_LEAVES: u64 = 65_536;
/// Leaves kept for root entries (a revocation takes 2 or 3).
pub const ROOT_RESERVE: u64 = 1_024;
/// Leaves one moderator may append a day (a post takes 1 or 2): one
/// moderator alone needs years to fill the log.
pub const MODERATOR_LEAVES_PER_DAY: u64 = 64;
/// Appends per second to one log, charged before any signature is
/// checked: on the default channel anyone may send an entry to verify (a
/// root entry costs an SLH-DSA verification).
pub const APPENDS_PER_SECOND: u32 = 4;
pub const APPEND_BURST: u32 = 16;
/// Appends per second of one moderator, charged instead of the log's
/// limit once its ML-DSA-44 signature verifies: junk sent by anyone else
/// cannot delay a moderator.
pub const MODERATOR_APPENDS_PER_SECOND: u32 = 4;
pub const MODERATOR_APPEND_BURST: u32 = 16;
/// Limits of one log. Tests lower them to reach them quickly.
#[derive(Clone, Copy, Debug)]
pub struct ChannelLimits {
    pub max_leaves: u64,
    /// Bytes of leaves the log holds at most.
    pub max_bytes: u64,
    /// Leaves only the root may take: a full log still takes a revocation.
    pub root_reserve: u64,
    pub moderator_leaves_per_day: u64,
    /// Most leaves a reader is sent before a head that covers them.
    pub catch_up_window: u64,
}

impl Default for ChannelLimits {
    fn default() -> Self {
        Self {
            max_leaves: MAX_LEAVES,
            max_bytes: MAX_LEAVES * qxp_core::channel::LEAF_MAX_LEN as u64,
            root_reserve: ROOT_RESERVE,
            moderator_leaves_per_day: MODERATOR_LEAVES_PER_DAY,
            catch_up_window: qxp_core::channel::MAX_UPDATE_LEAVES as u64,
        }
    }
}

impl ChannelLimits {
    /// Limits of a user-created log: the root keeps an eighth of the
    /// leaves (at most [`ROOT_RESERVE`]) for certificates and revocations.
    #[must_use]
    pub fn user(max_leaves: u64, max_bytes: u64) -> Self {
        Self { max_leaves, max_bytes, root_reserve: (max_leaves / 8).min(ROOT_RESERVE), ..Self::default() }
    }
}

/// Root entries (certificates, revocations) once the log's limit is
/// spent: junk cannot keep the root from revoking a moderator.
pub const ROOT_APPENDS_PER_SECOND: u32 = 1;
pub const ROOT_APPEND_BURST: u32 = 8;
/// Live messages queued per reader; one behind it catches up from the
/// database.
const LIVE_QUEUE: usize = 1_024;
/// Leaves sent per catch-up step (one database read).
const CATCH_UP_PAGE: u64 = 256;
/// Requests (`PROOF_REQ`, `PING`) per second on a reader connection.
const READER_REQUESTS_PER_SECOND: u32 = 16;
/// The connection is checked for client messages this often while idle.
const CLIENT_POLL_MS: u64 = 60_000;
/// Directory, in the key directory, of the local witness's state for
/// each user-created log (one small file a log).
pub const LOG_WITNESS_DIR: &str = "local-witness-logs";

#[derive(Clone, Debug)]
enum ChannelMsg {
    Leaf { index: u64, msg: Arc<Vec<u8>> },
    Head { size: u64, msg: Arc<Vec<u8>> },
}

struct Head {
    size: u64,
    cp: ChannelCheckpoint,
    msg: Arc<Vec<u8>>,
    cosignatures: Vec<Vec<u8>>,
}

struct Inner {
    log: ChannelLog,
    tree: HashTree,
    /// Bytes of the leaves stored.
    bytes: u64,
    /// The last leaf: a witness checks that a head ends on an entry.
    last_leaf: Option<Vec<u8>>,
    head: Option<Head>,
    limits: ChannelLimits,
    /// Leaves each moderator appended on its last day of posting. In
    /// memory: a restart, or the log leaving memory, gives each moderator
    /// at most one more day's quota.
    moderator_days: HashMap<ModeratorId, (u32, u64)>,
    /// The `logs` row is written with the first entry.
    stored: bool,
    /// Set from the write of an append until its leaves and its head went
    /// out: found set, the append was dropped or its outcome is unknown,
    /// and [`ChannelHub::settle`] looks before anything else is written or
    /// signed.
    unsettled: bool,
    /// The stored log could not be taken back: when that was seen, and how
    /// long to wait before it is read again.
    refused: Option<(std::time::Instant, Duration)>,
}

/// A stored head with the cosignatures stored for it.
type StoredHead = Option<(ChannelCheckpoint, Vec<Vec<u8>>)>;

/// Counts of appends, by outcome (nothing about who sent them).
#[derive(Default)]
pub struct ChannelStats {
    appended: AtomicU64,
    throttled: AtomicU64,
    full: AtomicU64,
    refused: std::sync::Mutex<HashMap<EntryError, u64>>,
}

impl ChannelStats {
    #[must_use]
    pub fn appended(&self) -> u64 {
        self.appended.load(Ordering::Relaxed)
    }

    /// Appends refused for a rate, a moderator's daily quota or a full
    /// log.
    #[must_use]
    pub fn throttled(&self) -> u64 {
        self.throttled.load(Ordering::Relaxed) + self.full.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn refused(&self, error: EntryError) -> u64 {
        self.refused.lock().map_or(0, |m| m.get(&error).copied().unwrap_or(0))
    }

    fn refuse(&self, error: EntryError) {
        if let Ok(mut m) = self.refused.lock() {
            *m.entry(error).or_default() += 1;
        }
    }
}

/// What a refused entry answers. Nothing about the entry is reflected.
fn code_of(error: EntryError) -> ErrorCode {
    match error {
        EntryError::BadSignature | EntryError::UnknownModerator | EntryError::Revoked | EntryError::OutsideValidity => {
            ErrorCode::Unauthorized
        }
        EntryError::MissingGenesis
        | EntryError::DuplicateGenesis
        | EntryError::AlreadyRevoked
        | EntryError::StaleSerial
        | EntryError::SeqReplay
        | EntryError::SeqGap
        | EntryError::BeyondCutoff
        | EntryError::UnknownTarget
        | EntryError::AlreadyRetracted
        | EntryError::NotOwnPost => ErrorCode::Conflict,
        EntryError::TooManyModerators => ErrorCode::Quota,
        EntryError::BadLeaf
        | EntryError::PartsOutOfOrder
        | EntryError::OrphanPart
        | EntryError::Truncated
        | EntryError::Malformed
        | EntryError::UnknownVersion
        | EntryError::UnknownKind
        | EntryError::BadText
        | EntryError::BadName
        | EntryError::BadValidity
        | EntryError::WrongDay => ErrorCode::Invalid,
    }
}

fn unavailable<E>(_: E) -> (ErrorCode, u32) {
    (ErrorCode::Unavailable, 1_000)
}

/// What every log of the Poste shares.
struct Shared {
    pool: PgPool,
    feed_id: u32,
    signer: ChannelCheckpointSigner,
    checkpoint_key: MlDsa65Public,
    key_dir: PathBuf,
    /// Independent witnesses whose cosignatures are accepted.
    witnesses: Vec<MlDsa65Public>,
    /// Logs whose last append has an unknown outcome, until their memory
    /// was made equal to the database again.
    doubtful: std::sync::Mutex<HashSet<ChannelId>>,
}

/// An append under way: unless it is `over`, its log is doubtful, also when
/// the request is dropped.
struct Appending<'a> {
    shared: &'a Shared,
    log: ChannelId,
    over: bool,
}

impl Drop for Appending<'_> {
    fn drop(&mut self) {
        if !self.over {
            self.shared.doubtful().insert(self.log);
        }
    }
}

impl Shared {
    fn doubtful(&self) -> std::sync::MutexGuard<'_, HashSet<ChannelId>> {
        self.doubtful.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The local witness of one log, with what it last cosigned.
    fn witness(&self, state_file: PathBuf) -> PlaneResult<ChannelWitness> {
        Ok(ChannelWitness::new(crate::witness::local_key(&self.key_dir)?, self.checkpoint_key.clone(), state_file)?)
    }

    fn user_witness(&self, id: &ChannelId) -> PlaneResult<ChannelWitness> {
        let dir = self.key_dir.join(LOG_WITNESS_DIR);
        std::fs::create_dir_all(&dir)?;
        self.witness(dir.join(format!("{}.json", hex::encode(id.0))))
    }

    async fn store_cosignature(&self, id: &ChannelId, size: u64, witness: &[u8], bytes: &[u8]) -> PlaneResult<()> {
        sqlx::query(
            "INSERT INTO log_cosignatures (log, tree_size, witness, cosignature) VALUES ($1, $2, $3, $4)
             ON CONFLICT (log, tree_size, witness) DO UPDATE SET cosignature = EXCLUDED.cosignature",
        )
        .bind(&id.0[..])
        .bind(i64_of(size)?)
        .bind(witness)
        .bind(bytes)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Has `witness` cosign `cp` and stores the cosignature. A refusal
    /// (the log does not extend what the witness cosigned: a fork or a
    /// restored database) is logged; readers then do not trust `cp`.
    async fn cosign(&self, witness: &ChannelWitness, cp: &ChannelCheckpoint, proof: &[[u8; 32]], last: Option<(&[u8], &[[u8; 32]])>) -> Vec<Vec<u8>> {
        let cosignature = match witness.cosign(cp, proof, last) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, size = cp.tree_size, "local witness refused a channel checkpoint");
                return Vec::new();
            }
        };
        let bytes = cosignature.encode();
        // Still served from memory for the current head.
        if let Err(e) = self.store_cosignature(&cp.channel, cp.tree_size, &cosignature.witness, &bytes).await {
            tracing::error!(error = %e, size = cp.tree_size, "channel cosignature not stored");
        }
        vec![bytes]
    }

    /// Signs again, with the time of now, the head of a log that is not
    /// in memory, and has the local witness cosign it.
    async fn heartbeat_stored(&self, id: &ChannelId) -> PlaneResult<()> {
        let row = sqlx::query(
            "SELECT l.last_proof, h.checkpoint FROM logs l JOIN log_heads h ON h.log = l.id
             WHERE l.id = $1 ORDER BY h.tree_size DESC LIMIT 1",
        )
        .bind(&id.0[..])
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(()) };
        let old = ChannelCheckpoint::decode(&row.try_get::<Vec<u8>, _>("checkpoint")?)?;
        let proof: Vec<[u8; 32]> = row.try_get::<Vec<u8>, _>("last_proof")?.as_chunks::<32>().0.to_vec();
        let leaf: Vec<u8> = sqlx::query("SELECT leaf FROM log_leaves WHERE log = $1 AND idx = $2")
            .bind(&id.0[..])
            .bind(i64_of(old.tree_size - 1)?)
            .fetch_one(&self.pool)
            .await?
            .try_get("leaf")?;
        let cp = self.signer.sign(id, old.tree_size, old.root, now_ms())?;
        sqlx::query("UPDATE log_heads SET checkpoint = $3 WHERE log = $1 AND tree_size = $2")
            .bind(&id.0[..])
            .bind(i64_of(cp.tree_size)?)
            .bind(cp.encode())
            .execute(&self.pool)
            .await?;
        let witness = self.user_witness(id)?;
        self.cosign(&witness, &cp, &[], Some((&leaf, &proof))).await;
        Ok(())
    }
}

/// One log in memory.
pub struct ChannelHub {
    shared: Arc<Shared>,
    channel: ChannelId,
    root: [u8; SLHDSA_PK_LEN],
    witness: ChannelWitness,
    inner: Mutex<Inner>,
    tx: broadcast::Sender<ChannelMsg>,
    appends: Bucket,
    root_appends: Bucket,
    /// One budget per moderator whose signature verified (at most
    /// `MAX_MODERATORS` keys).
    moderator_appends: std::sync::Mutex<HashMap<ModeratorId, Bucket>>,
    pub stats: ChannelStats,
}

fn checkpoint_message(cp: &ChannelCheckpoint, feed_id: u32) -> PlaneResult<Vec<u8>> {
    reply(op::CHECKPOINT, 0, &cp.to_wire(feed_id)?).ok_or(PlaneError::State("channel checkpoint message"))
}

fn leaf_message(channel: &ChannelId, index: u64, leaf: &[u8]) -> PlaneResult<Vec<u8>> {
    let envelope = envelope_of_leaf(leaf).map_err(|_| PlaneError::State("stored channel leaf"))?;
    item_message(index, &channel.0, &envelope)
}

impl ChannelHub {
    fn new(shared: Arc<Shared>, root: [u8; SLHDSA_PK_LEN], witness: ChannelWitness, limits: ChannelLimits, inner: Inner) -> Self {
        let (tx, _) = broadcast::channel(LIVE_QUEUE);
        Self {
            shared,
            channel: ChannelId::of_root(&root),
            root,
            witness,
            inner: Mutex::new(Inner { limits, ..inner }),
            tx,
            appends: Bucket::new(APPENDS_PER_SECOND, APPEND_BURST),
            root_appends: Bucket::new(ROOT_APPENDS_PER_SECOND, ROOT_APPEND_BURST),
            moderator_appends: std::sync::Mutex::new(HashMap::new()),
            stats: ChannelStats::default(),
        }
    }

    fn empty(root: [u8; SLHDSA_PK_LEN], stored: bool) -> Inner {
        Inner {
            log: ChannelLog::new(root),
            tree: HashTree::new(),
            bytes: 0,
            last_leaf: None,
            head: None,
            limits: ChannelLimits::default(),
            moderator_days: HashMap::new(),
            stored,
            unsettled: false,
            refused: None,
        }
    }

    /// Loads the stored log, checking every entry again and the last head
    /// against the leaves, and has the local witness cosign that head if
    /// it has not yet.
    async fn load(shared: Arc<Shared>, root: [u8; SLHDSA_PK_LEN], witness: ChannelWitness, limits: ChannelLimits) -> PlaneResult<Arc<Self>> {
        // An append dropped with the hub that was in memory before, or
        // with the process before, may still be under way.
        LogLock::Channels.wait(&shared.pool).await?;
        let (inner, head) = Self::read(&shared, root, &mut *shared.pool.acquire().await?).await?;
        let feed_id = shared.feed_id;
        let hub = Arc::new(Self::new(shared, root, witness, limits, inner));
        if let Some((cp, mut cosignatures)) = head {
            let mut inner = hub.inner.lock().await;
            if hub.witness.last_size() != Some(cp.tree_size) {
                cosignatures.extend(hub.cosign(&inner, &cp).await);
            }
            inner.head = Some(Head { size: cp.tree_size, msg: Arc::new(checkpoint_message(&cp, feed_id)?), cp, cosignatures });
        }
        Ok(hub)
    }

    /// The stored log, every entry checked again, and its last head,
    /// checked against the leaves.
    async fn read(shared: &Shared, root: [u8; SLHDSA_PK_LEN], db: &mut PgConnection) -> PlaneResult<(Inner, StoredHead)> {
        let id = ChannelId::of_root(&root);
        let rows = sqlx::query("SELECT idx, leaf FROM log_leaves WHERE log = $1 ORDER BY idx").bind(&id.0[..]).fetch_all(&mut *db).await?;
        let mut leaves = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            if u64_of(row.try_get("idx")?)? != i as u64 {
                return Err(PlaneError::State("channel leaves are not contiguous"));
            }
            leaves.push(row.try_get::<Vec<u8>, _>("leaf")?);
        }
        drop(rows);
        // Seconds of signature checks for a full log: on a worker of the
        // runtime they would hold up its timers and connections too.
        let checked = tokio::task::spawn_blocking(move || -> PlaneResult<_> {
            let log = ChannelLog::replay(root, leaves.iter().map(Vec::as_slice))
                .map_err(|_| PlaneError::State("the stored channel log breaks its rules"))?;
            let mut tree = HashTree::new();
            let mut bytes = 0;
            for leaf in &leaves {
                tree.push_hash(leaf_hash(leaf))?;
                bytes += leaf.len() as u64;
            }
            Ok((log, tree, bytes, leaves.pop()))
        });
        let (log, tree, bytes, last_leaf) = checked.await.map_err(|_| PlaneError::State("channel replay stopped"))??;
        let row = sqlx::query("SELECT checkpoint FROM log_heads WHERE log = $1 ORDER BY tree_size DESC LIMIT 1")
            .bind(&id.0[..])
            .fetch_optional(&mut *db)
            .await?;
        let head = match row {
            Some(row) => {
                let cp = ChannelCheckpoint::verify(&row.try_get::<Vec<u8>, _>("checkpoint")?, &shared.checkpoint_key)?;
                if cp.channel != id || cp.tree_size != tree.len() || cp.root != tree.root() {
                    return Err(PlaneError::State("the stored channel head does not match its leaves"));
                }
                let cosignatures = sqlx::query("SELECT cosignature FROM log_cosignatures WHERE log = $1 AND tree_size = $2")
                    .bind(&id.0[..])
                    .bind(i64_of(cp.tree_size)?)
                    .fetch_all(&mut *db)
                    .await?
                    .iter()
                    .map(|r| r.try_get::<Vec<u8>, _>("cosignature"))
                    .collect::<Result<Vec<_>, _>>()?;
                Some((cp, cosignatures))
            }
            None if tree.is_empty() => None,
            None => return Err(PlaneError::State("channel leaves without a signed head")),
        };
        Ok((Inner { log, tree, bytes, last_leaf, ..Self::empty(root, true) }, head))
    }

    /// After an append of unknown outcome, makes the memory equal to the
    /// database again: unless the stored head is the one in memory, the log
    /// is read again, every entry checked, and the readers get what they
    /// missed.
    ///
    /// The lock of the logs is only waited for, not held: reading a full
    /// log takes seconds, and every other log would wait. Nothing adds to
    /// this one meanwhile. Only [`Self::store`] writes leaves and heads of
    /// a new size, [`Self::append`] alone calls it, under the mutex whose
    /// content `inner` is; the appends before this one are over once the
    /// lock was had; and a log has one hub: [`LogStore`] drops one from
    /// memory only when nobody holds it, and a new one waits for the lock
    /// too before it reads. (A heartbeat signs a head again, of the same
    /// size and root.)
    async fn settle(&self, inner: &mut Inner) -> PlaneResult<()> {
        if inner.unsettled {
            if retry_in(inner).is_some() {
                return Err(PlaneError::State("the stored channel does not match its memory: not read again yet"));
            }
            let done = self.read_back(inner).await;
            match &done {
                Ok(()) => inner.refused = None,
                // It may answer at any time.
                Err(PlaneError::Database(_)) => {}
                // Each attempt reads and checks the whole log.
                Err(_) => {
                    let wait = inner.refused.map_or(RECOVERY_RETRY, |(_, wait)| (wait * 2).min(RECOVERY_RETRY_MAX));
                    inner.refused = Some((std::time::Instant::now(), wait));
                }
            }
            done?;
        }
        self.shared.doubtful().remove(&self.channel);
        Ok(())
    }

    async fn read_back(&self, inner: &mut Inner) -> PlaneResult<()> {
        LogLock::Channels.wait(&self.shared.pool).await?;
        let mut db = self.shared.pool.acquire().await?;
        let row = sqlx::query("SELECT checkpoint FROM log_heads WHERE log = $1 ORDER BY tree_size DESC LIMIT 1")
            .bind(&self.channel.0[..])
            .fetch_optional(&mut *db)
            .await?;
        let stored = row
            .map(|row| Ok::<_, PlaneError>(ChannelCheckpoint::verify(&row.try_get::<Vec<u8>, _>("checkpoint")?, &self.shared.checkpoint_key)?))
            .transpose()?
            .map(|cp| (cp.tree_size, cp.root));
        let held = inner.head.as_ref().map(|h| (h.size, h.cp.root));
        if stored == held && held.map_or(0, |(size, _)| size) == inner.tree.len() {
            inner.unsettled = false;
            return Ok(());
        }
        let sent = held.map_or(0, |(size, _)| size);
        let (read, head) = Self::read(&self.shared, self.root, &mut db).await?;
        drop(db);
        let Some((cp, cosignatures)) = head.filter(|(cp, _)| cp.tree_size > sent) else {
            return Err(PlaneError::State("the database lost channel leaves"));
        };
        let msg = Arc::new(checkpoint_message(&cp, self.shared.feed_id)?);
        // One append at most was in doubt.
        let missed = self.leaf_messages(sent, cp.tree_size).await?;
        if missed.len() as u64 != cp.tree_size - sent {
            return Err(PlaneError::State("channel leaves are not contiguous"));
        }
        let moderator_days = std::mem::take(&mut inner.moderator_days);
        let head = Some(Head { size: cp.tree_size, cp: cp.clone(), msg: msg.clone(), cosignatures });
        *inner = Inner { limits: inner.limits, moderator_days, head, ..read };
        for (index, leaf) in (sent..).zip(missed) {
            let _ = self.tx.send(ChannelMsg::Leaf { index, msg: Arc::new(leaf) });
        }
        tracing::warn!(size = cp.tree_size, "a channel append whose commit went unanswered was stored");
        let _ = self.tx.send(ChannelMsg::Head { size: cp.tree_size, msg: msg.clone() });
        self.store_last_proof(inner).await;
        let cosignatures = self.cosign(inner, &cp).await;
        // Again: the readers fetch the cosignatures then.
        if let Some(head) = inner.head.as_mut() {
            head.cosignatures.extend(cosignatures);
        }
        let _ = self.tx.send(ChannelMsg::Head { size: cp.tree_size, msg });
        Ok(())
    }

    #[must_use]
    pub fn feed_id(&self) -> u32 {
        self.shared.feed_id
    }

    #[must_use]
    pub fn channel(&self) -> ChannelId {
        self.channel
    }

    pub async fn set_limits(&self, limits: ChannelLimits) {
        self.inner.lock().await.limits = limits;
    }

    /// Leaves stored.
    pub async fn size(&self) -> u64 {
        self.inner.lock().await.tree.len()
    }

    /// Bytes this log holds in memory for its tree: 32 a leaf and as
    /// much again for the nodes above them.
    pub async fn tree_bytes(&self) -> u64 {
        self.inner.lock().await.tree.len() * 64
    }

    /// Has the local witness cosign `cp`, the head of `inner`'s tree.
    async fn cosign(&self, inner: &Inner, cp: &ChannelCheckpoint) -> Vec<Vec<u8>> {
        let tree = &inner.tree;
        let proof = match self.witness.last_size() {
            Some(n) if n > 0 && n < cp.tree_size => tree.consistency_between(n, cp.tree_size).unwrap_or_default(),
            _ => Vec::new(),
        };
        let path = cp.tree_size.checked_sub(1).and_then(|i| tree.inclusion_at(i, cp.tree_size).ok());
        let last = inner.last_leaf.as_deref().zip(path.as_deref());
        self.shared.cosign(&self.witness, cp, &proof, last).await
    }

    /// Signs the current head again with the time of now and has it
    /// cosigned, then pushes it to the readers: readers refuse a head whose
    /// witnesses cosigned it more than an hour ago, so the head must
    /// advance in time even when nobody posts.
    pub async fn heartbeat(&self) -> PlaneResult<()> {
        let mut inner = self.inner.lock().await;
        self.settle(&mut inner).await?;
        if inner.tree.is_empty() {
            return Ok(());
        }
        let feed_id = self.shared.feed_id;
        let cp = self.shared.signer.sign(&self.channel, inner.tree.len(), inner.tree.root(), now_ms())?;
        let msg = Arc::new(checkpoint_message(&cp, feed_id)?);
        sqlx::query("UPDATE log_heads SET checkpoint = $3 WHERE log = $1 AND tree_size = $2")
            .bind(&self.channel.0[..])
            .bind(i64_of(cp.tree_size)?)
            .bind(cp.encode())
            .execute(&self.shared.pool)
            .await?;
        let cosignatures = self.cosign(&inner, &cp).await;
        let _ = self.tx.send(ChannelMsg::Head { size: cp.tree_size, msg: msg.clone() });
        inner.head = Some(Head { size: cp.tree_size, cp, msg, cosignatures });
        Ok(())
    }

    /// Takes one append from the budget of the moderator who validly
    /// signed `entry`, else from the log's, else, for a valid root
    /// entry, from the root's. The root signature is checked only once
    /// the log's limit is spent: it costs an SLH-DSA verification.
    fn charge(&self, log: &ChannelLog, entry: &[u8]) -> Result<(), u32> {
        let signed = SignedEntry::decode(entry).ok();
        let moderator = signed.as_ref().and_then(|signed| log.signed_by_moderator(signed));
        let Some(moderator) = moderator else {
            return self.appends.take().or_else(|wait| match signed {
                Some(signed) if log.signed_by_root(&signed) => self.root_appends.take(),
                _ => Err(wait),
            });
        };
        let Ok(mut budgets) = self.moderator_appends.lock() else {
            return Err(1_000);
        };
        budgets
            .entry(moderator)
            .or_insert_with(|| Bucket::new(MODERATOR_APPENDS_PER_SECOND, MODERATOR_APPEND_BURST))
            .take()
    }

    /// Checks and appends one entry.
    pub async fn append(&self, entry: &[u8]) -> Result<ChannelAppendAck, (ErrorCode, u32)> {
        let mut inner = self.inner.lock().await;
        let settled = self.settle(&mut inner).await.map_err(|e| {
            tracing::error!(error = %e, "channel not settled after an append of unknown outcome");
            unavailable(e)
        });
        if let Err((code, wait)) = settled {
            return Err((code, retry_in(&inner).map_or(wait, |w| u32::try_from(w.as_millis()).unwrap_or(u32::MAX))));
        }
        if let Err(wait) = self.charge(&inner.log, entry) {
            self.stats.throttled.fetch_add(1, Ordering::Relaxed);
            return Err((ErrorCode::Quota, wait));
        }
        let day = today();
        let accepted = inner.log.check(entry, day).map_err(|e| {
            self.stats.refuse(e);
            (code_of(e), 0)
        })?;
        // Accepted without a moderator: signed by the root.
        let moderator = SignedEntry::decode(entry).ok().and_then(|signed| signed.body.moderator());
        let first = accepted.first_index;
        let leaves = accepted.leaves.clone();
        let count = leaves.len() as u64;
        let added: u64 = leaves.iter().map(|l| l.len() as u64).sum();
        let limits = inner.limits;
        let room = if moderator.is_some() { limits.max_leaves.saturating_sub(limits.root_reserve) } else { limits.max_leaves };
        // The root's reserve of leaves comes with its share of the bytes.
        let reserved = if moderator.is_some() { limits.root_reserve * qxp_core::channel::LEAF_MAX_LEN as u64 } else { 0 };
        if inner.tree.len() + count > room || inner.bytes + added > limits.max_bytes.saturating_sub(reserved) {
            self.stats.full.fetch_add(1, Ordering::Relaxed);
            return Err((ErrorCode::Quota, 0));
        }
        if let Some(moderator) = moderator {
            let used = inner.moderator_days.get(&moderator).filter(|(d, _)| *d == day).map_or(0, |(_, n)| *n);
            if used + count > limits.moderator_leaves_per_day {
                self.stats.throttled.fetch_add(1, Ordering::Relaxed);
                let tomorrow = 86_400_000 - now_ms() % 86_400_000;
                return Err((ErrorCode::Quota, u32::try_from(tomorrow).unwrap_or(u32::MAX)));
            }
        }
        let feed_id = self.shared.feed_id;
        let mut range = inner.tree.frontier().clone();
        for leaf in &leaves {
            range.append(leaf_hash(leaf)).map_err(unavailable)?;
        }
        let cp = self.shared.signer.sign(&self.channel, range.size(), range.root(), now_ms()).map_err(unavailable)?;
        let head_msg = Arc::new(checkpoint_message(&cp, feed_id).map_err(unavailable)?);
        let leaf_msgs = (first..)
            .zip(&leaves)
            .map(|(index, leaf)| leaf_message(&self.channel, index, leaf).map(Arc::new))
            .collect::<PlaneResult<Vec<_>>>()
            .map_err(unavailable)?;
        // Not stored yet: `entry` is the genesis (`check` takes nothing else first).
        let create = (!inner.stored).then(|| {
            SignedEntry::decode(entry).is_ok_and(|signed| matches!(signed.body, EntryBody::Genesis(ref g) if g.listed))
        });
        inner.unsettled = true;
        let mut appending = Appending { shared: &self.shared, log: self.channel, over: false };
        self.store(create, first, &leaves, &cp).await.map_err(unavailable)?;
        inner.stored = true;
        inner.log.commit(accepted).map_err(unavailable)?;
        if let Some(moderator) = moderator {
            let spent = inner.moderator_days.entry(moderator).or_insert((day, 0));
            if spent.0 != day {
                *spent = (day, 0);
            }
            spent.1 += count;
        }
        for leaf in &leaves {
            inner.tree.push_hash(leaf_hash(leaf)).map_err(unavailable)?;
        }
        inner.bytes += added;
        inner.last_leaf = leaves.last().cloned();
        self.store_last_proof(&inner).await;
        let cosignatures = self.cosign(&inner, &cp).await;
        self.stats.appended.fetch_add(1, Ordering::Relaxed);
        // `send` fails only when no reader is connected: nobody to tell.
        for (index, msg) in (first..).zip(leaf_msgs) {
            let _ = self.tx.send(ChannelMsg::Leaf { index, msg });
        }
        let _ = self.tx.send(ChannelMsg::Head { size: cp.tree_size, msg: head_msg.clone() });
        inner.head = Some(Head { size: cp.tree_size, cp, msg: head_msg, cosignatures });
        inner.unsettled = false;
        appending.over = true;
        let leaves = u8::try_from(count).map_err(|_| (ErrorCode::Unavailable, 0))?;
        Ok(ChannelAppendAck { first_index: first, leaves })
    }

    /// Writes the inclusion proof of the last leaf: what a witness needs
    /// when the head is signed again while the log is out of memory. A
    /// failure is logged and repaired by the next append.
    async fn store_last_proof(&self, inner: &Inner) {
        let size = inner.tree.len();
        let Some(proof) = size.checked_sub(1).and_then(|i| inner.tree.inclusion_at(i, size).ok()) else { return };
        let stored = sqlx::query("UPDATE logs SET last_proof = $2 WHERE id = $1")
            .bind(&self.channel.0[..])
            .bind(proof.concat())
            .execute(&self.shared.pool)
            .await;
        if let Err(e) = stored {
            tracing::error!(error = %e, "inclusion proof of the last channel leaf not stored");
        }
    }

    /// `create`: the `logs` row too, `Some(listed)` from the genesis.
    async fn store(&self, create: Option<bool>, first: u64, leaves: &[Vec<u8>], cp: &ChannelCheckpoint) -> PlaneResult<()> {
        let id = &self.channel.0[..];
        let mut tx = self.shared.pool.begin().await?;
        LogLock::Channels.write(&mut tx).await?;
        if let Some(listed) = create {
            sqlx::query("INSERT INTO logs (id, listed, root) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(listed)
                .bind(&self.root[..])
                .execute(&mut *tx)
                .await?;
        }
        for (index, leaf) in (first..).zip(leaves) {
            sqlx::query("INSERT INTO log_leaves (log, idx, leaf) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(i64_of(index)?)
                .bind(leaf)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "INSERT INTO log_heads (log, tree_size, checkpoint) VALUES ($1, $2, $3)
             ON CONFLICT (log, tree_size) DO UPDATE SET checkpoint = EXCLUDED.checkpoint",
        )
            .bind(id)
            .bind(i64_of(cp.tree_size)?)
            .bind(cp.encode())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// `ITEM` messages of the leaves `from..to` (at most one page), read
    /// from the database.
    async fn leaf_messages(&self, from: u64, to: u64) -> PlaneResult<Vec<Vec<u8>>> {
        let rows = sqlx::query("SELECT idx, leaf FROM log_leaves WHERE log = $1 AND idx >= $2 AND idx < $3 ORDER BY idx")
            .bind(&self.channel.0[..])
            .bind(i64_of(from)?)
            .bind(i64_of(to)?)
            .fetch_all(&self.shared.pool)
            .await?;
        rows.iter()
            .map(|row| leaf_message(&self.channel, u64_of(row.try_get("idx")?)?, &row.try_get::<Vec<u8>, _>("leaf")?))
            .collect()
    }

    async fn catch_up_window(&self) -> u64 {
        self.inner.lock().await.limits.catch_up_window
    }

    /// The newest stored head covering more than `after` and at most
    /// `size` leaves. Every append stored one, so there is one at least
    /// every `MAX_PARTS` leaves.
    async fn head_within(&self, after: u64, size: u64) -> PlaneResult<Option<(u64, Arc<Vec<u8>>)>> {
        if let Some(head) = self.inner.lock().await.head.as_ref().filter(|h| h.size <= size) {
            return Ok((head.size > after).then(|| (head.size, head.msg.clone())));
        }
        let row = sqlx::query(
            "SELECT checkpoint FROM log_heads WHERE log = $1 AND tree_size > $2 AND tree_size <= $3 ORDER BY tree_size DESC LIMIT 1",
        )
        .bind(&self.channel.0[..])
        .bind(i64_of(after)?)
        .bind(i64_of(size)?)
        .fetch_optional(&self.shared.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let cp = ChannelCheckpoint::decode(&row.try_get::<Vec<u8>, _>("checkpoint")?)?;
        Ok(Some((cp.tree_size, Arc::new(checkpoint_message(&cp, self.shared.feed_id)?))))
    }

    async fn head(&self) -> (u64, Option<(u64, Arc<Vec<u8>>)>) {
        let inner = self.inner.lock().await;
        (inner.tree.len(), inner.head.as_ref().map(|h| (h.size, h.msg.clone())))
    }

    async fn proof(&self, req: &ProofReq) -> Result<Vec<[u8; 32]>, ErrorCode> {
        if req.feed_id != self.shared.feed_id || req.epoch != 0 {
            return Err(ErrorCode::NotFound);
        }
        let inner = self.inner.lock().await;
        let proof = match req.kind {
            PROOF_CONSISTENCY => inner.tree.consistency_between(req.size_a, req.size_b),
            PROOF_INCLUSION => inner.tree.inclusion_at(req.size_a, req.size_b),
            _ => return Err(ErrorCode::Invalid),
        };
        proof.map_err(|_| ErrorCode::NotFound)
    }

    /// The current head, its last leaf and that leaf's inclusion proof.
    async fn head_json(&self) -> Option<ChannelHeadJson> {
        let inner = self.inner.lock().await;
        let head = inner.head.as_ref()?;
        let proof = head.size.checked_sub(1).and_then(|i| inner.tree.inclusion_at(i, head.size).ok()).unwrap_or_default();
        Some(ChannelHeadJson {
            checkpoint: B64.encode(head.cp.encode()),
            last_leaf: inner.last_leaf.as_ref().map(|l| B64.encode(l)),
            last_leaf_proof: encode_hashes(&proof),
        })
    }

    /// Stores an independent witness's cosignature of the current head and
    /// sends the head to the readers again, who then fetch the
    /// cosignatures anew. One of an older head is refused (the witness
    /// pulls again).
    async fn add_cosignature(&self, bytes: &[u8]) -> Result<(), StatusCode> {
        let cosignature = ChannelCosignature::decode(bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
        let key = self
            .shared
            .witnesses
            .iter()
            .find(|k| qxp_core::kdf::ct_eq(&k.key_id(), &cosignature.witness))
            .ok_or(StatusCode::FORBIDDEN)?;
        let mut inner = self.inner.lock().await;
        let head = inner.head.as_mut().ok_or(StatusCode::CONFLICT)?;
        if cosignature.verify(key, &head.cp).is_err() {
            return Err(StatusCode::CONFLICT);
        }
        self.shared
            .store_cosignature(&self.channel, head.size, &cosignature.witness, bytes)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        head.cosignatures.retain(|c| !ChannelCosignature::decode(c).is_ok_and(|c| c.witness == cosignature.witness));
        head.cosignatures.push(bytes.to_vec());
        let _ = self.tx.send(ChannelMsg::Head { size: head.size, msg: head.msg.clone() });
        Ok(())
    }

    /// Cosignatures of the current head, when `size` is its size.
    async fn head_cosignatures(&self, size: u64) -> Option<Vec<Vec<u8>>> {
        self.inner.lock().await.head.as_ref().filter(|h| h.size == size).map(|h| h.cosignatures.clone())
    }
}

/// Counts of the store (nothing about who asked).
#[derive(Default)]
pub struct LogStats {
    created: AtomicU64,
    refused_full: AtomicU64,
    loads: AtomicU64,
    dropped: AtomicU64,
}

impl LogStats {
    /// Logs created since the start.
    #[must_use]
    pub fn created(&self) -> u64 {
        self.created.load(Ordering::Relaxed)
    }

    /// Creations refused because the Poste holds `user_channels` logs.
    #[must_use]
    pub fn refused_full(&self) -> u64 {
        self.refused_full.load(Ordering::Relaxed)
    }

    /// Logs read from the database into memory.
    #[must_use]
    pub fn loads(&self) -> u64 {
        self.loads.load(Ordering::Relaxed)
    }

    /// Logs dropped from memory.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// How often the doubtful logs are looked for, and tried again after a
/// failure.
const RECOVERY_INTERVAL: Duration = Duration::from_secs(1);
const RECOVERY_RETRY: Duration = Duration::from_secs(10);
/// Longest wait before a log that does not match its memory is read again:
/// each refusal doubles the wait from [`RECOVERY_RETRY`] on.
const RECOVERY_RETRY_MAX: Duration = Duration::from_secs(900);

/// How long the log of `inner` is not to be read again.
fn retry_in(inner: &Inner) -> Option<Duration> {
    let (at, wait) = inner.refused?;
    wait.checked_sub(at.elapsed()).filter(|left| !left.is_zero())
}

type Slot = Arc<OnceCell<Arc<ChannelHub>>>;

/// Settings of the user-created logs.
#[derive(Clone, Copy, Debug)]
pub struct LogSettings {
    /// User-created logs the Poste holds at most; 0: none may be created.
    pub max_logs: u64,
    /// Logs kept in memory while nobody uses them.
    pub in_memory: usize,
    pub limits: ChannelLimits,
}

/// Every log of the Poste: the ones in memory, and the way to the others.
pub struct LogStore {
    shared: Arc<Shared>,
    settings: LogSettings,
    default: Option<Arc<ChannelHub>>,
    /// Logs in memory or being loaded, with the tick of their last use.
    loaded: std::sync::Mutex<HashMap<ChannelId, (Slot, u64)>>,
    tick: AtomicU64,
    /// Every user-created log stored, with whether its genesis lists it:
    /// a lookup of an unknown id costs no database query, so it takes the
    /// same time whatever the id, and nothing is loaded for it.
    known: std::sync::RwLock<HashMap<ChannelId, bool>>,
    /// One creation at a time: the count is checked and raised under it.
    /// The logs whose creation was dropped or got no answer from the
    /// database, until [`LogStore::settle`] looked them up.
    creating: Mutex<HashSet<ChannelId>>,
    /// One load at a time: a load verifies every entry of a log again.
    load_gate: tokio::sync::Semaphore,
    pub stats: LogStats,
}

impl LogStore {
    /// Starts the store and loads the default channel when `default_root`
    /// names one. Its rows move from the tables of the first schema to
    /// the log tables the first time.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        pool: PgPool,
        feed_id: u32,
        default_root: Option<[u8; SLHDSA_PK_LEN]>,
        signer: ChannelCheckpointSigner,
        key_dir: PathBuf,
        witnesses: Vec<MlDsa65Public>,
        settings: LogSettings,
    ) -> PlaneResult<Arc<Self>> {
        let checkpoint_key = MlDsa65Public::from_bytes(&signer.public())?;
        let shared = Arc::new(Shared { pool, feed_id, signer, checkpoint_key, key_dir, witnesses, doubtful: std::sync::Mutex::default() });
        let default = match default_root {
            Some(root) => {
                let id = ChannelId::of_root(&root);
                let witness = shared.witness(shared.key_dir.join(crate::witness::LOCAL_CHANNEL_WITNESS_STATE))?;
                let hub = ChannelHub::load(shared.clone(), root, witness, ChannelLimits::default()).await?;
                let stored = sqlx::query("SELECT 1 FROM logs WHERE id = $1").bind(&id.0[..]).fetch_optional(&shared.pool).await?.is_some();
                hub.inner.lock().await.stored = stored;
                Some(hub)
            }
            None => None,
        };
        let default_id = default.as_ref().map(|h| h.channel.0.to_vec()).unwrap_or_default();
        let mut known = HashMap::new();
        for row in sqlx::query("SELECT id, listed FROM logs WHERE id <> $1").bind(default_id).fetch_all(&shared.pool).await? {
            let id: [u8; 32] = row.try_get::<Vec<u8>, _>("id")?.try_into().map_err(|_| PlaneError::State("stored log id"))?;
            known.insert(ChannelId(id), row.try_get::<bool, _>("listed")?);
        }
        Ok(Arc::new(Self {
            shared,
            settings,
            default,
            loaded: std::sync::Mutex::new(HashMap::new()),
            tick: AtomicU64::new(0),
            known: std::sync::RwLock::new(known),
            creating: Mutex::new(HashSet::new()),
            load_gate: tokio::sync::Semaphore::new(1),
            stats: LogStats::default(),
        }))
    }

    /// The default channel, when the Poste serves one.
    #[must_use]
    pub fn default_channel(&self) -> Option<&Arc<ChannelHub>> {
        self.default.as_ref()
    }

    /// User-created logs stored.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.known.read().map_or(0, |k| k.len() as u64)
    }

    /// Whether the Poste holds the log `id` (the default channel too).
    #[must_use]
    pub fn exists(&self, id: &ChannelId) -> bool {
        self.is_default(id) || self.known.read().is_ok_and(|k| k.contains_key(id))
    }

    /// The user-created logs whose genesis asks to be listed, by id.
    #[must_use]
    pub fn listed(&self) -> Vec<ChannelId> {
        let mut ids: Vec<ChannelId> =
            self.known.read().map(|k| k.iter().filter(|(_, listed)| **listed).map(|(id, _)| *id).collect()).unwrap_or_default();
        ids.sort_unstable_by_key(|id| id.0);
        ids
    }

    /// User-created logs in memory now.
    #[must_use]
    pub fn in_memory(&self) -> usize {
        self.loaded.lock().map_or(0, |m| m.len())
    }

    fn is_default(&self, id: &ChannelId) -> bool {
        self.default.as_ref().is_some_and(|h| h.channel == *id)
    }

    /// The log in memory, if it is there (nothing is loaded).
    fn peek(&self, id: &ChannelId) -> Option<Arc<ChannelHub>> {
        if let Some(hub) = self.default.as_ref().filter(|h| h.channel == *id) {
            return Some(hub.clone());
        }
        self.loaded.lock().ok()?.get(id).and_then(|(slot, _)| slot.get().cloned())
    }

    /// The log `id`, loaded from the database when it is not in memory;
    /// `None` when the Poste holds no such log. Loads of one log wait for
    /// each other; loads of different logs do not.
    pub async fn get(&self, id: &ChannelId) -> PlaneResult<Option<Arc<ChannelHub>>> {
        if let Some(hub) = self.default.as_ref().filter(|h| h.channel == *id) {
            return Ok(Some(hub.clone()));
        }
        if !self.exists(id) {
            return Ok(None);
        }
        let tick = self.tick.fetch_add(1, Ordering::Relaxed);
        let slot = {
            let mut loaded = self.loaded.lock().map_err(|_| PlaneError::State("log store lock"))?;
            let entry = loaded.entry(*id).or_insert_with(|| (Slot::default(), tick));
            entry.1 = tick;
            entry.0.clone()
        };
        let mut missing = false;
        let outcome = slot
            .get_or_try_init(|| async {
                match self.load(id).await {
                    Ok(Some(hub)) => Ok(hub),
                    Ok(None) => {
                        missing = true;
                        Err(PlaneError::State("no such log"))
                    }
                    Err(e) => Err(e),
                }
            })
            .await
            .cloned();
        drop(slot);
        match outcome {
            Ok(hub) => {
                self.trim();
                Ok(Some(hub))
            }
            Err(e) => {
                self.forget_unloaded(id);
                if missing { Ok(None) } else { Err(e) }
            }
        }
    }

    async fn load(&self, id: &ChannelId) -> PlaneResult<Option<Arc<ChannelHub>>> {
        let _gate = self.load_gate.acquire().await.map_err(|_| PlaneError::State("log load gate"))?;
        let row = sqlx::query("SELECT root FROM logs WHERE id = $1").bind(&id.0[..]).fetch_optional(&self.shared.pool).await?;
        let Some(row) = row else { return Ok(None) };
        let root: [u8; SLHDSA_PK_LEN] =
            row.try_get::<Vec<u8>, _>("root")?.try_into().map_err(|_| PlaneError::State("stored log root"))?;
        // The id is the hash of the root key: a row that says otherwise
        // was changed in the database.
        if ChannelId::of_root(&root) != *id {
            return Err(PlaneError::State("stored log does not match its id"));
        }
        let hub = ChannelHub::load(self.shared.clone(), root, self.shared.user_witness(id)?, self.settings.limits).await?;
        // The list of channels follows the genesis, never a changed row.
        let listed = self.known.read().map_err(|_| PlaneError::State("log store lock"))?.get(id).copied();
        if listed != Some(hub.inner.lock().await.log.listed()) {
            return Err(PlaneError::State("stored log is listed against its genesis"));
        }
        self.stats.loads.fetch_add(1, Ordering::Relaxed);
        Ok(Some(hub))
    }

    /// Removes the slot of a log that did not load, unless a later caller
    /// loaded it meanwhile.
    fn forget_unloaded(&self, id: &ChannelId) {
        if let Ok(mut loaded) = self.loaded.lock() {
            if loaded.get(id).is_some_and(|(slot, _)| slot.get().is_none() && Arc::strong_count(slot) == 1) {
                loaded.remove(id);
            }
        }
    }

    /// Drops the logs used longest ago that nobody holds (no reader, no
    /// append, no load under way) until at most `in_memory` remain. A log
    /// somebody holds stays: memory is then bounded by the connections.
    fn trim(&self) {
        let Ok(mut loaded) = self.loaded.lock() else { return };
        let excess = loaded.len().saturating_sub(self.settings.in_memory);
        if excess == 0 {
            return;
        }
        // A doubtful log stays, with the time of its next attempt.
        let doubtful = self.shared.doubtful();
        let mut idle: Vec<(u64, ChannelId)> = loaded
            .iter()
            .filter(|(id, _)| !doubtful.contains(id))
            .filter(|(_, (slot, _))| Arc::strong_count(slot) == 1 && slot.get().is_some_and(|hub| Arc::strong_count(hub) == 1))
            .map(|(id, (_, tick))| (*tick, *id))
            .collect();
        idle.sort_unstable();
        for (_, id) in idle.into_iter().take(excess) {
            loaded.remove(&id);
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Adds to the known logs those of `in_doubt` that the database holds.
    async fn settle(&self, in_doubt: &mut HashSet<ChannelId>) -> PlaneResult<()> {
        if in_doubt.is_empty() {
            return Ok(());
        }
        let mut tx = self.shared.pool.begin().await?;
        LogLock::Channels.settle(&mut tx).await?;
        let ids: Vec<Vec<u8>> = in_doubt.iter().map(|id| id.0.to_vec()).collect();
        let rows = sqlx::query("SELECT id, listed FROM logs WHERE id = ANY($1)").bind(ids).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        for row in rows {
            let id = row.try_get::<Vec<u8>, _>("id")?.try_into().map_err(|_| PlaneError::State("stored log id"))?;
            self.known.write().map_err(|_| PlaneError::State("log store lock"))?.insert(ChannelId(id), row.try_get("listed")?);
            self.stats.created.fetch_add(1, Ordering::Relaxed);
        }
        in_doubt.clear();
        Ok(())
    }

    /// `LOG_APPEND` once its token is spent: appends `entry` to the log
    /// of `root`, creating the log when there is none and `entry` is a
    /// genesis.
    pub async fn append(&self, root: &[u8; SLHDSA_PK_LEN], entry: &[u8]) -> Result<ChannelAppendAck, (ErrorCode, u32)> {
        let id = ChannelId::of_root(root);
        // The default channel takes `CHANNEL_APPEND` only.
        if self.is_default(&id) {
            return Err((ErrorCode::Invalid, 0));
        }
        if let Some(hub) = self.get(&id).await.map_err(unavailable)? {
            return hub.append(entry).await;
        }
        let mut creating = self.creating.lock().await;
        self.settle(&mut creating).await.map_err(unavailable)?;
        if let Some(hub) = self.get(&id).await.map_err(unavailable)? {
            return hub.append(entry).await;
        }
        // Checked before the SLH-DSA verification of the genesis.
        let listed = match SignedEntry::decode(entry) {
            Ok(SignedEntry { body: EntryBody::Genesis(g), .. }) => g.listed,
            // No such log for any other entry; bytes that are no entry at
            // all are refused as such.
            Ok(_) => return Err((ErrorCode::NotFound, 0)),
            Err(_) => return Err((ErrorCode::Invalid, 0)),
        };
        if self.count() >= self.settings.max_logs {
            self.stats.refused_full.fetch_add(1, Ordering::Relaxed);
            return Err((ErrorCode::Quota, 0));
        }
        let witness = self.shared.user_witness(&id).map_err(unavailable)?;
        let hub = Arc::new(ChannelHub::new(self.shared.clone(), *root, witness, self.settings.limits, ChannelHub::empty(*root, false)));
        creating.insert(id);
        let ack = match hub.append(entry).await {
            Err((ErrorCode::Unavailable, wait)) => return Err((ErrorCode::Unavailable, wait)),
            answer => {
                creating.remove(&id);
                answer?
            }
        };
        if let Ok(mut known) = self.known.write() {
            known.insert(id, listed);
        }
        self.stats.created.fetch_add(1, Ordering::Relaxed);
        let tick = self.tick.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut loaded) = self.loaded.lock() {
            loaded.insert(id, (Arc::new(OnceCell::new_with(Some(hub))), tick));
        }
        self.trim();
        Ok(ack)
    }

    /// Signs every head again (see [`ChannelHub::heartbeat`]): the logs in
    /// memory there, the others in the database without loading them.
    /// Every log is signed, read or not, so the heads say nothing about
    /// which logs have readers.
    pub async fn heartbeat(&self) -> PlaneResult<()> {
        if let Some(hub) = &self.default {
            // One damaged log must not make the heads of the others old.
            if let Err(e) = hub.heartbeat().await {
                tracing::error!(error = %e, "heartbeat of the default channel failed");
            }
        }
        self.settle(&mut *self.creating.lock().await).await?;
        let ids: Vec<ChannelId> = self.known.read().map(|k| k.keys().copied().collect()).unwrap_or_default();
        for id in ids {
            // A log in memory, or being loaded, signs its own head: the
            // slot keeps a load from starting while the stored head is
            // signed here.
            let slot = match self.loaded.lock() {
                Ok(mut loaded) => loaded.entry(id).or_insert_with(|| (Slot::default(), 0)).0.clone(),
                Err(_) => continue,
            };
            let done = match slot.get() {
                Some(hub) => hub.heartbeat().await,
                None => {
                    let stored = slot
                        .get_or_try_init(|| async {
                            // Never initialises the slot: the log stays out of memory.
                            Err::<Arc<ChannelHub>, _>(self.shared.heartbeat_stored(&id).await)
                        })
                        .await;
                    match stored {
                        Ok(hub) => hub.heartbeat().await,
                        Err(done) => done,
                    }
                }
            };
            drop(slot);
            self.forget_unloaded(&id);
            if let Err(e) = done {
                tracing::error!(error = %e, "log heartbeat failed");
            }
        }
        Ok(())
    }

    /// Whether the memory of every log follows the database.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.shared.doubtful().is_empty()
    }

    /// Settles the doubtful logs without waiting for their next append.
    async fn recover(&self) -> PlaneResult<()> {
        // A creation in doubt comes first: its log is not known yet.
        self.settle(&mut *self.creating.lock().await).await?;
        let doubtful: Vec<ChannelId> = self.shared.doubtful().iter().copied().collect();
        let mut done = Ok(());
        for id in doubtful {
            let settled = match self.get(&id).await {
                Ok(Some(hub)) => hub.settle(&mut *hub.inner.lock().await).await,
                // Its creation was rolled back.
                Ok(None) => {
                    self.shared.doubtful().remove(&id);
                    Ok(())
                }
                Err(e) => Err(e),
            };
            if let Err(e) = settled {
                tracing::error!(error = %e, "channel not settled after an append of unknown outcome");
                done = Err(e);
            }
        }
        done
    }

    /// Runs [`Self::heartbeat`] at once (a head stored before a restart
    /// may be old) and then every `every`, and settles the doubtful logs,
    /// until the process exits.
    pub fn spawn_heartbeat(self: &Arc<Self>, every: Duration) {
        let store = Arc::clone(self);
        tokio::spawn(async move {
            let mut wait = RECOVERY_INTERVAL;
            loop {
                tokio::time::sleep(wait).await;
                let failed = !store.settled() && store.recover().await.is_err();
                // Each attempt may read a full log.
                wait = if failed { RECOVERY_RETRY } else { RECOVERY_INTERVAL };
            }
        });
        let store = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(every);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                if let Err(e) = store.heartbeat().await {
                    tracing::error!(error = %e, "channel heartbeat failed");
                }
            }
        });
    }
}

/// `CHANNEL_APPEND` on the request plane.
pub(crate) async fn append(poste: &Poste, body: &[u8]) -> Result<(u8, Vec<u8>), (ErrorCode, u32)> {
    let hub = poste.channel.as_ref().ok_or((ErrorCode::NotFound, 0))?;
    let request = ChannelAppend::decode(body).map_err(|_| (ErrorCode::Invalid, 0))?;
    let ack = hub.append(request.entry).await?;
    Ok((op::CHANNEL_APPEND_ACK, ack.encode().to_vec()))
}

/// `LOG_APPEND` on the request plane. The token is spent before anything
/// of the entry is looked at: a refused entry costs its sender a token,
/// and nobody without one has a signature verified or a log loaded.
pub(crate) async fn log_append(poste: &Poste, body: &[u8]) -> Result<(u8, Vec<u8>), (ErrorCode, u32)> {
    let request = LogAppend::decode(body).map_err(|_| (ErrorCode::Invalid, 0))?;
    let root: &[u8; SLHDSA_PK_LEN] = request.root.try_into().map_err(|_| (ErrorCode::Invalid, 0))?;
    // A new log costs a token of the capped context, an append to an
    // existing one a deposit: a token of the wrong context is refused
    // (and not spent). From memory, no query.
    let context = if poste.logs.exists(&ChannelId::of_root(root)) { Context::Deposit } else { Context::ChannelCreate };
    poste.spend_token(context, request.token).await.map_err(|code| (code, 0))?;
    let ack = poste.logs.append(root, request.entry).await?;
    Ok((op::CHANNEL_APPEND_ACK, ack.encode().to_vec()))
}

#[derive(serde::Deserialize)]
pub(crate) struct ChannelQuery {
    /// Hex log id; absent: the default channel.
    channel: Option<String>,
}

impl ChannelQuery {
    /// The log named, or the default channel's id.
    fn id(&self, poste: &Poste) -> Result<ChannelId, StatusCode> {
        match &self.channel {
            Some(text) => {
                let mut id = [0u8; 32];
                // Lower-case hex only: one spelling of an id.
                if text.len() != 64 || text.bytes().any(|b| b.is_ascii_uppercase()) || hex::decode_to_slice(text, &mut id).is_err() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                Ok(ChannelId(id))
            }
            None => poste.channel.as_ref().map(|h| h.channel).ok_or(StatusCode::NOT_FOUND),
        }
    }
}

/// One of the public lookups running at once, or 503.
fn lookup(poste: &Poste) -> Result<tokio::sync::SemaphorePermit<'_>, StatusCode> {
    poste.public_lookups.try_acquire().map_err(|_| {
        poste.public_lookups_refused.fetch_add(1, Ordering::Relaxed);
        StatusCode::SERVICE_UNAVAILABLE
    })
}

async fn within<T>(query: impl std::future::Future<Output = Result<T, sqlx::Error>>) -> Result<T, StatusCode> {
    tokio::time::timeout(super::PUBLIC_LOOKUP_TIMEOUT, query)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

/// The log named, when the Poste holds it; 404 otherwise, from memory and
/// in the same time whatever the id.
fn known(poste: &Poste, q: &ChannelQuery) -> Result<ChannelId, StatusCode> {
    let id = q.id(poste)?;
    if poste.logs.exists(&id) { Ok(id) } else { Err(StatusCode::NOT_FOUND) }
}

/// The newest stored head of a log out of memory.
async fn stored_head(poste: &Poste, id: &ChannelId) -> Result<ChannelCheckpoint, StatusCode> {
    let row = within(
        sqlx::query("SELECT checkpoint FROM log_heads WHERE log = $1 ORDER BY tree_size DESC LIMIT 1").bind(&id.0[..]).fetch_optional(&poste.pool),
    )
    .await?
    .ok_or(StatusCode::NOT_FOUND)?;
    let bytes: Vec<u8> = row.try_get("checkpoint").map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    ChannelCheckpoint::decode(&bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

#[derive(serde::Deserialize)]
pub(crate) struct SizeQuery {
    size: u64,
    #[serde(flatten)]
    channel: ChannelQuery,
}

/// `GET /v2/poste/channel-cosignatures?size=N[&channel=HEX]`: base64
/// cosignatures. The current head of a log in memory from memory, any
/// other from the database within the budget of public lookups; a log
/// is never loaded for it.
pub(crate) async fn cosignatures_handler(State(poste): State<Arc<Poste>>, Query(q): Query<SizeQuery>) -> Response {
    let answer = async {
        let id = known(&poste, &q.channel)?;
        if let Some(hub) = poste.logs.peek(&id) {
            if let Some(list) = hub.head_cosignatures(q.size).await {
                return Ok(list);
            }
        }
        let _lookup = lookup(&poste)?;
        let size = i64::try_from(q.size).map_err(|_| StatusCode::BAD_REQUEST)?;
        let rows = within(
            sqlx::query("SELECT cosignature FROM log_cosignatures WHERE log = $1 AND tree_size = $2 LIMIT 16")
                .bind(&id.0[..])
                .bind(size)
                .fetch_all(&poste.pool),
        )
        .await?;
        rows.iter().map(|r| r.try_get::<Vec<u8>, _>("cosignature")).collect::<Result<Vec<_>, _>>().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    };
    match answer.await {
        Ok(list) => Json(list.iter().map(|c| B64.encode(c)).collect::<Vec<_>>()).into_response(),
        Err(status) => status.into_response(),
    }
}

/// `GET /v2/poste/channel-root?channel=HEX`: the base64 root public key
/// of a log. A reader checks that it hashes to the id it follows.
pub(crate) async fn root_handler(State(poste): State<Arc<Poste>>, Query(q): Query<ChannelQuery>) -> Response {
    let answer = async {
        let id = known(&poste, &q)?;
        let _lookup = lookup(&poste)?;
        let row = within(sqlx::query("SELECT root FROM logs WHERE id = $1").bind(&id.0[..]).fetch_optional(&poste.pool)).await?;
        let row = row.ok_or(StatusCode::NOT_FOUND)?;
        row.try_get::<Vec<u8>, _>("root").map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    };
    match answer.await {
        Ok(root) => Json(B64.encode(root)).into_response(),
        Err(status) => status.into_response(),
    }
}

/// `GET /v2/poste/channel-logs`: the hex ids of the user-created logs
/// whose root-signed genesis asks to be listed, for the independent
/// witnesses and for anyone looking for channels (the default channel is
/// the one asked for without an id). From memory. An unlisted log is
/// never named here; its owner gives its id to the witnesses it chooses.
pub(crate) async fn logs_handler(State(poste): State<Arc<Poste>>) -> Response {
    Json(poste.logs.listed().iter().map(|id| hex::encode(id.0)).collect::<Vec<_>>()).into_response()
}

/// `GET /v2/poste/channel-head[?channel=HEX]`: what an independent
/// witness checks.
pub(crate) async fn head_handler(State(poste): State<Arc<Poste>>, Query(q): Query<ChannelQuery>) -> Response {
    let answer = async {
        let id = known(&poste, &q)?;
        if let Some(hub) = poste.logs.peek(&id) {
            return hub.head_json().await.ok_or(StatusCode::NOT_FOUND);
        }
        // Out of memory: the stored head, its last leaf and the stored
        // proof of that leaf.
        let _lookup = lookup(&poste)?;
        let row = within(
            sqlx::query(
                "SELECT l.last_proof, h.checkpoint, h.tree_size FROM logs l JOIN log_heads h ON h.log = l.id
                 WHERE l.id = $1 ORDER BY h.tree_size DESC LIMIT 1",
            )
            .bind(&id.0[..])
            .fetch_optional(&poste.pool),
        )
        .await?
        .ok_or(StatusCode::NOT_FOUND)?;
        let broken = |_| StatusCode::SERVICE_UNAVAILABLE;
        let size: i64 = row.try_get("tree_size").map_err(broken)?;
        let leaf = within(sqlx::query("SELECT leaf FROM log_leaves WHERE log = $1 AND idx = $2").bind(&id.0[..]).bind(size - 1).fetch_one(&poste.pool)).await?;
        let proof: Vec<[u8; 32]> = row.try_get::<Vec<u8>, _>("last_proof").map_err(broken)?.as_chunks::<32>().0.to_vec();
        Ok(ChannelHeadJson {
            checkpoint: B64.encode(row.try_get::<Vec<u8>, _>("checkpoint").map_err(broken)?),
            last_leaf: Some(B64.encode(leaf.try_get::<Vec<u8>, _>("leaf").map_err(broken)?)),
            last_leaf_proof: encode_hashes(&proof),
        })
    };
    match answer.await {
        Ok(head) => Json(head).into_response(),
        Err(status) => status.into_response(),
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct RangeQuery {
    from: u64,
    to: u64,
    #[serde(flatten)]
    channel: ChannelQuery,
}

/// `GET /v2/poste/channel-consistency?from=&to=[&channel=HEX]`. A log in
/// memory answers from its tree; any other from the hashes of its stored
/// leaves (the database hashes them: 32 bytes a leaf come back, at most
/// `user_channel_max_leaves` of them), within the budget of public
/// lookups. No entry is verified and no log is loaded.
pub(crate) async fn consistency_handler(State(poste): State<Arc<Poste>>, Query(q): Query<RangeQuery>) -> Response {
    let answer = async {
        let id = known(&poste, &q.channel)?;
        if let Some(hub) = poste.logs.peek(&id) {
            return hub.inner.lock().await.tree.consistency_between(q.from, q.to).map_err(|_| StatusCode::NOT_FOUND);
        }
        let _lookup = lookup(&poste)?;
        let head = stored_head(&poste, &id).await?;
        if q.from == 0 || q.from > q.to || q.to > head.tree_size {
            return Err(StatusCode::NOT_FOUND);
        }
        let to = i64::try_from(q.to).map_err(|_| StatusCode::BAD_REQUEST)?;
        let rows = within(
            sqlx::query("SELECT sha256('\\x00'::bytea || leaf) AS h FROM log_leaves WHERE log = $1 AND idx < $2 ORDER BY idx")
                .bind(&id.0[..])
                .bind(to)
                .fetch_all(&poste.pool),
        )
        .await?;
        let mut tree = HashTree::new();
        for row in &rows {
            let hash: [u8; 32] = row.try_get::<Vec<u8>, _>("h").ok().and_then(|h| h.try_into().ok()).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            tree.push_hash(hash).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        }
        tree.consistency_between(q.from, q.to).map_err(|_| StatusCode::NOT_FOUND)
    };
    match answer.await {
        Ok(proof) => Json(ConsistencyJson { proof: encode_hashes(&proof) }).into_response(),
        Err(status) => status.into_response(),
    }
}

/// `POST /v2/poste/channel-cosign[?channel=HEX]`: an independent
/// witness's cosignature of the current head. A log out of memory checks
/// it against its stored head (one verification, for a configured
/// witness key only) and is not loaded.
pub(crate) async fn cosign_handler(State(poste): State<Arc<Poste>>, Query(q): Query<ChannelQuery>, Json(body): Json<ChannelCosignBody>) -> Response {
    let answer = async {
        let bytes = B64.decode(body.cosignature.trim()).map_err(|_| StatusCode::BAD_REQUEST)?;
        // Only a cosignature under a configured witness key reaches a log.
        let cosignature = ChannelCosignature::decode(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
        let key = poste
            .logs
            .shared
            .witnesses
            .iter()
            .find(|k| qxp_core::kdf::ct_eq(&k.key_id(), &cosignature.witness))
            .ok_or(StatusCode::FORBIDDEN)?;
        let id = known(&poste, &q)?;
        if let Some(hub) = poste.logs.peek(&id) {
            return hub.add_cosignature(&bytes).await;
        }
        let _lookup = lookup(&poste)?;
        let head = stored_head(&poste, &id).await?;
        if cosignature.verify(key, &head).is_err() {
            return Err(StatusCode::CONFLICT);
        }
        poste.logs.shared.store_cosignature(&id, head.tree_size, &cosignature.witness, &bytes).await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    };
    match answer.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(status) => status.into_response(),
    }
}

/// A reader connection after its `SUBSCRIBE` (token spent).
struct Reader<'a> {
    hub: &'a ChannelHub,
    conn: Conn,
    /// Next leaf index this reader has not been sent.
    next: u64,
    /// Size of the last head sent.
    head_sent: u64,
    /// Leaves the reader held when it subscribed: an older head would
    /// look like a rollback to it.
    held: u64,
    window: (Instant, u32),
}

impl Reader<'_> {
    async fn send(&mut self, msg: Vec<u8>) -> bool {
        self.conn.send(msg).await
    }

    /// Sends the leaves from `next` up to `to`. A reader verifies at most
    /// `catch_up_window` leaves per head, so one further behind also gets
    /// the stored heads on the way.
    async fn catch_up(&mut self, to: u64) -> bool {
        let window = self.hub.catch_up_window().await;
        loop {
            let held = self.head_sent.max(self.held);
            if to <= held.saturating_add(window) {
                break;
            }
            let Ok(Some((size, msg))) = self.hub.head_within(held, held.saturating_add(window)).await else {
                break;
            };
            if !self.send_leaves(size).await || !self.send_head(size, &msg).await {
                return false;
            }
        }
        self.send_leaves(to).await
    }

    async fn send_leaves(&mut self, to: u64) -> bool {
        while self.next < to {
            let end = to.min(self.next + CATCH_UP_PAGE);
            let Ok(page) = self.hub.leaf_messages(self.next, end).await else {
                return false;
            };
            if page.is_empty() {
                return false;
            }
            for msg in page {
                if !self.send(msg).await {
                    return false;
                }
                self.next += 1;
            }
        }
        true
    }

    /// Sends a head once every leaf it covers was sent.
    async fn send_head(&mut self, size: u64, msg: &[u8]) -> bool {
        // A head of the size already sent goes out again: the heartbeat
        // re-signs the same tree with a newer time.
        if size < self.head_sent || size > self.next {
            return true;
        }
        self.head_sent = size;
        self.send(msg.to_vec()).await
    }

    /// Back in step after falling behind the live queue.
    async fn resync(&mut self) -> bool {
        let (size, head) = self.hub.head().await;
        if !self.catch_up(size).await {
            return false;
        }
        match head {
            Some((size, msg)) => self.send_head(size, &msg).await,
            None => true,
        }
    }

    fn rate_ok(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.window.0) >= Duration::from_secs(1) {
            self.window = (now, 0);
        }
        self.window.1 += 1;
        self.window.1 <= READER_REQUESTS_PER_SECOND
    }

    /// False closes the connection.
    async fn on_client(&mut self, frame: &[u8]) -> bool {
        let Ok(parsed) = decode_message(frame, Direction::ClientToServer) else {
            return false;
        };
        let records: Vec<(u8, u64, Vec<u8>)> = parsed.records().map(|r| (r.op, r.rid, r.body.to_vec())).collect();
        // Padding alone is charged like a request, as on the feed.
        if records.is_empty() && !self.rate_ok() {
            return false;
        }
        for (code, rid, body) in records {
            if !self.rate_ok() {
                let _ = self.conn.send(error_message(rid, ErrorCode::Quota, 1_000)).await;
                return false;
            }
            let sent = match code {
                op::PROOF_REQ => {
                    let Ok(req) = ProofReq::decode(&body) else {
                        return false;
                    };
                    let answer = match self.hub.proof(&req).await {
                        Ok(hashes) => {
                            let mut out = [0u8; PROOF_MAX_LEN];
                            Proof::encode(req.kind, &hashes, &mut out).ok().and_then(|n| reply(op::PROOF, rid, &out[..n]))
                        }
                        Err(code) => Some(error_message(rid, code, 0)),
                    };
                    match answer {
                        Some(msg) => self.send(msg).await,
                        None => false,
                    }
                }
                op::PING => {
                    let mut builder = MessageBuilder::new(Direction::ServerToClient);
                    match builder.push(op::PONG, Flags::NONE, rid, &body).and_then(|()| builder.finish()) {
                        Ok(msg) => self.send(msg).await,
                        Err(_) => false,
                    }
                }
                op::PONG => true,
                _ => false,
            };
            if !sent {
                return false;
            }
        }
        true
    }
}

/// Serves a reader of the log `hub` (held while the connection lasts, so
/// the log stays in memory) from leaf `from_seq` (or from the current head
/// with [`FROM_LATEST_CHECKPOINT`]) until it closes.
pub(crate) async fn serve_reader(poste: &Poste, hub: Arc<ChannelHub>, mut conn: Conn, rid: u64, from_seq: u64) {
    let hub = hub.as_ref();
    // Subscribed to live messages before the snapshot: nothing is missed.
    let mut live = hub.tx.subscribe();
    let (size, head) = hub.head().await;
    let start = if from_seq == FROM_LATEST_CHECKPOINT { size } else { from_seq.min(size) };
    // No slot: a channel reader is not a feed subscription. It starts at
    // its `from_seq`, or at `head_seq` when that is beyond.
    let subscribed = Subscribed { slot: 0, head_seq: size };
    let Some(msg) = reply(op::SUBSCRIBED, rid, &subscribed.encode()) else {
        conn.close().await;
        return;
    };
    if !conn.send(msg).await {
        return;
    }
    let mut reader = Reader { hub, conn, next: start, head_sent: 0, held: start, window: (Instant::now(), 0) };
    let opened = reader.catch_up(size).await
        && match head {
            Some((size, msg)) => reader.send_head(size, &msg).await,
            None => true,
        };
    if !opened {
        reader.conn.close().await;
        return;
    }
    let ping_every = Duration::from_millis(poste.feed_ping_ms);
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + ping_every, ping_every);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let ok = tokio::select! {
            msg = live.recv() => match msg {
                Ok(ChannelMsg::Leaf { index, msg }) => {
                    if index < reader.next {
                        true
                    } else if reader.catch_up(index).await && reader.send(msg.to_vec()).await {
                        reader.next = index + 1;
                        true
                    } else {
                        false
                    }
                }
                Ok(ChannelMsg::Head { size, msg }) => reader.send_head(size, &msg).await,
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    live = hub.tx.subscribe();
                    reader.resync().await
                }
                Err(broadcast::error::RecvError::Closed) => false,
            },
            incoming = reader.conn.recv(CLIENT_POLL_MS) => match incoming {
                Recv::Frame(frame) => reader.on_client(&frame).await,
                Recv::Timeout => true,
                Recv::Closed | Recv::Bad => false,
            },
            _ = ping.tick() => {
                // Two pings unanswered while nothing went out: gone.
                let gone = reader.conn.silence() >= 2 * ping_every && reader.conn.since_sent() >= ping_every;
                !gone && reader.conn.ping().await
            }
        };
        if !ok {
            break;
        }
    }
    reader.conn.close().await;
}

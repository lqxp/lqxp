//! The Vitrine: public transparency log.
//!
//! Entries are the keys every client must see identically: one Privacy
//! Pass issuer key per `(context, day)` — enforced by a database
//! constraint — and the public keys of the planes. Heads are signed with
//! SLH-DSA-SHA2-128s. The log is append-only; clients check consistency
//! between the heads they see (`qxp_core::translog`).
//!
//! HTTP (JSON, public, read-only except publication and cosignatures):
//! * `GET  /v2/vitrine/head[?cosigned=K]` — the current head, or the
//!   largest head cosigned by at least `K` known witnesses; with its
//!   cosignatures
//! * `GET  /v2/vitrine/token-key?context=&day=` — latest generation entry +
//!   inclusion proof (auditors; clients read every entry)
//! * `GET  /v2/vitrine/app/entry?platform=&version=&size=` — the
//!   `AppRelease` entry of an app artifact + inclusion proof in the head
//!   of that size (app updater)
//! * `GET  /v2/vitrine/app/delegation?id=&size=` — delegation status in
//!   the latest map of that head, with the frontier after its root
//! * `POST /v2/vitrine/app/delegation|revocation` — bearer secret: a
//!   root-signed release delegation or revocation, then its map epoch
//! * `GET  /v2/vitrine/consistency?from=&to=`
//! * `GET  /v2/vitrine/entries?from=&count=` — what clients and the Poste
//!   recompute the root from
//! * `POST /v2/vitrine/cosign` — a witness cosignature (known witnesses
//!   only, signature verified)
//! * `POST /v2/vitrine/publish` — bearer secret, internal publishers only
//! * `POST /v2/vitrine/backup-version` — bearer secret: the Poste forwards
//!   a backup version a client paid for with an anonymous token; the
//!   signature by the key of the recovery words is verified here and the
//!   versions of one log id only grow
//! * `GET  /v2/vitrine/backup-versions?log=&size=` — the highest versions
//!   of a backup log id, with inclusion proofs in the tree of `size`
//! * `POST /v2/vitrine/contact-key` — bearer secret: the Poste forwards a
//!   contact-key entry a client paid for, for the next map epoch, stored
//!   under `kt_put_label` of its label (never under a revocation or a
//!   release label); the first entry under a label is kept, another
//!   commitment is refused
//! * `POST /v2/vitrine/kt-proof` — bearer secret: the Poste asks, for a
//!   client, what the latest key-transparency map holds under a label
//! * `GET  /v2/vitrine/kt-epoch?epoch=&from=` — the entries an epoch added
//!   to the map, for witnesses to replay it
//! * `GET  /v2/vitrine/feed-cosignatures?feed=&epoch=&size=` — witness
//!   cosignatures of a feed checkpoint
//! * `POST /v2/vitrine/feed-cosign` — bearer secret: the Poste stores the
//!   cosignatures it collected (known witnesses only, signatures verified)

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::merkle::{leaf_hash, CompactRange, ProofTree};
use qxp_core::release::AppPlatform;
use qxp_core::sig::{IdentityKey, MlDsa65Public, SLHDSA_PK_LEN};
use qxp_core::tokens;
use qxp_core::translog::{
    backup_version_entry, encode_hashes, release_delegation_digest, release_delegation_id, release_delegation_label, release_delegation_entry, release_revoked_label, LabelKind,
    release_revocation_digest, verify_contact_key_revocation, verify_release_revocation, BackupVersionJson, BackupVersionsJson, ConsistencyJson, CosignatureJson, EntryProofJson,
    HeadJson, LogEntry, LogHead, StoredLabel, WitnessPolicy, HEAD_SIG_CONTEXT, KIND_RELEASE_REVOCATION, KT_REVOKED, MAX_BACKUP_VERSIONS, MAX_GENERATIONS,
    MAX_WITNESSES,
};
use qxp_core::update::DelegationStatusJson;
use serde::Deserialize;
use sqlx::postgres::PgPool;
use sqlx::Row;
use tokio::sync::{watch, Mutex};
use zeroize::Zeroizing;

mod kt;

pub use kt::{ContactKeyBody, KtProofJson, KtProofQuery, KT_EPOCH_INTERVAL, MAX_KT_EPOCH};
pub use qxp_witness::{CosignBody, KtEpochJson};

use crate::db::LogLock;
use crate::keys::VitrineKeys;
use crate::{i64_of, now_ms, u64_of, PlaneError, PlaneResult};

/// Largest entry accepted: a release delegation or revocation is 7 897
/// bytes (an SLH-DSA signature of 7 856); an ML-DSA-65 key is 1 952, an
/// ML-KEM static key 1 216, an RSA-2048 SPKI 294.
pub const MAX_ENTRY_LEN: usize = 8_192;
/// Most entries returned by one listing.
pub const MAX_LIST: u64 = qxp_core::translog::MAX_LIST;
/// Most entries in one publication (all under one signed head).
pub const MAX_BATCH: usize = 64;
/// Longest a publication waits for the local witness to cosign the head
/// that covers it. Past it the entries stay logged and the publication
/// returns; clients requiring the cosignature wait for it themselves.
pub const LOCAL_COSIGN_WAIT: Duration = Duration::from_secs(10);

struct LogState {
    tree: ProofTree<Vec<u8>>,
    head: LogHead,
    /// The outcome of the last publication is unknown: the database may
    /// hold entries and a head past the memory. Nothing is logged or signed
    /// before [`Vitrine::settle`] looked. Set before a publication writes,
    /// so a request dropped while it waits leaves it set. What is served
    /// meanwhile is the log up to its last sure head.
    unsettled: bool,
}

/// The index of an entry already logged: by its digest, which is what the
/// log has an index on (the largest entries are too long for one).
pub const FIND_ENTRY_SQL: &str = "SELECT idx FROM log_entries WHERE sha256(entry) = sha256($1) AND entry = $1";

/// How often a Vitrine that cannot publish tries again by itself.
const RECOVERY_INTERVAL: Duration = Duration::from_secs(1);

/// The Vitrine plane.
pub struct Vitrine {
    pool: PgPool,
    /// A publication failed for a reason of the server's own, or was
    /// dropped: `healthz` says so until [`Vitrine::recover`] saw that the
    /// next one would pass.
    failing: AtomicBool,
    key: IdentityKey,
    publish_secret: Zeroizing<[u8; 32]>,
    release_publish_secret: Option<Zeroizing<[u8; 32]>>,
    publish_enabled: bool,
    /// Witnesses whose cosignatures are stored and served.
    witnesses: Vec<MlDsa65Public>,
    /// Root key of the app releases (`app_release_root`): what release
    /// delegations and revocations verify from before they are logged.
    release_root: Option<[u8; SLHDSA_PK_LEN]>,
    state: Mutex<LogState>,
    /// Size of the latest signed head (wakes the local witness).
    heads: watch::Sender<u64>,
    /// Key of the server's own witness, once attached.
    local_witness: OnceLock<Vec<u8>>,
    /// The date its purge goes by; it deletes nothing before it has one.
    purge_clock: OnceLock<Arc<crate::db::PurgeClock>>,
    /// Largest head the local witness cosigned.
    local_cosigned: watch::Sender<u64>,
    pub backup_log: BackupLogCounters,
    pub kt_log: KtLogCounters,
    pub revocations: RevocationCounters,
    pub release_log: ReleaseCounters,
    /// Taken before `state` when both are.
    kt: Mutex<kt::KtMapState>,
    /// Database reads of the public routes running at once: a flood of
    /// them leaves the rest of the pool to publication and cosigning.
    public_lookups: tokio::sync::Semaphore,
    /// Public reads answered 503 because no lookup was free in time.
    pub public_lookups_refused: std::sync::atomic::AtomicU64,
    /// The same reads by the other planes of this server (they present the
    /// publication secret): their own share, so that a public flood does
    /// not starve their periodic sync.
    internal_lookups: tokio::sync::Semaphore,
}

/// Contact-key entries taken and refused, epochs closed, since start:
/// counts only.
#[derive(Debug, Default)]
pub struct KtLogCounters {
    pub appended: AtomicU64,
    /// Another commitment under a label already taken.
    pub conflicts: AtomicU64,
    pub epochs: AtomicU64,
}

/// The latest `KtMap` entry of the log: epoch, count, root.
fn last_kt_map(tree: &ProofTree<Vec<u8>>) -> Option<(u64, u64, [u8; 32])> {
    (0..tree.len()).rev().find_map(|i| match tree.get(i).map(|e| LogEntry::decode(e)) {
        Some(Ok(LogEntry::KtMap { epoch, count, root })) => Some((epoch, count, root)),
        _ => None,
    })
}

/// Contact-key revocations taken and refused since start: counts only.
#[derive(Debug, Default)]
pub struct RevocationCounters {
    pub appended: AtomicU64,
    /// Bad encoding, or a signature that does not verify under the key.
    pub bad_signature: AtomicU64,
}

/// Release delegations and revocations logged and refused since start:
/// counts only.
#[derive(Debug, Default)]
pub struct ReleaseCounters {
    pub delegations: AtomicU64,
    pub revocations: AtomicU64,
    /// Bad encoding, or a signature that does not verify from the root.
    pub refused: AtomicU64,
    /// A delegation published again after the root revoked it.
    pub revoked: AtomicU64,
}

/// Notes in `failing` a publication that did not end well, also one whose
/// future is dropped.
struct Attempt<'a> {
    failing: &'a AtomicBool,
    failed: bool,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.failed {
            self.failing.store(true, Ordering::Relaxed);
        }
    }
}

/// Backup versions appended and refused since start: counts only.
#[derive(Debug, Default)]
pub struct BackupLogCounters {
    pub appended: AtomicU64,
    /// Bad encoding, or a signature that does not verify under the key
    /// the log id is derived from.
    pub bad_signature: AtomicU64,
    /// Not above the highest version logged for the id.
    pub not_above: AtomicU64,
}

/// Pool connections the public routes may use at once (of 8).
const PUBLIC_LOOKUPS: usize = 4;
/// Pool connections the reads of the other planes may use at once (of 8).
const INTERNAL_LOOKUPS: usize = 2;
/// Longest wait of a public read for one of them.
const PUBLIC_LOOKUP_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublishScope {
    All,
    AppRelease,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PublishError {
    Invalid,
    /// A cosignature by a witness that is not configured, or a release
    /// entry with no release root configured.
    Unknown,
    /// Another key is already logged for this `(context, day)`.
    Conflict,
    /// A delegation the root revoked is published again.
    Revoked,
    Internal,
}

impl Vitrine {
    /// Connects, migrates, rebuilds the tree and signs a head if needed.
    /// `release_root`: the key release delegations and revocations must
    /// verify from; `None` and the Vitrine logs none.
    pub async fn start(
        database_url: &str,
        keys: VitrineKeys,
        publish_enabled: bool,
        witnesses: &[String],
        release_root: Option<[u8; SLHDSA_PK_LEN]>,
    ) -> PlaneResult<Arc<Self>> {
        if witnesses.len() > MAX_WITNESSES {
            return Err(PlaneError::State("too many witnesses"));
        }
        let witnesses = witnesses
            .iter()
            .map(|w| {
                let bytes = B64.decode(w.trim()).map_err(|_| PlaneError::State("witness key"))?;
                MlDsa65Public::from_bytes(&bytes).map_err(|_| PlaneError::State("witness key"))
            })
            .collect::<PlaneResult<Vec<_>>>()?;
        let pool = crate::db::connect(database_url, crate::db::Schema::Vitrine, 8).await?;
        let rows = sqlx::query("SELECT idx, entry FROM log_entries ORDER BY idx")
            .fetch_all(&pool)
            .await?;
        let mut tree = ProofTree::new();
        for (expected, row) in rows.iter().enumerate() {
            let idx: i64 = row.try_get("idx")?;
            if u64_of(idx)? != expected as u64 {
                return Err(PlaneError::State("log entries are not contiguous"));
            }
            tree.push(row.try_get::<Vec<u8>, _>("entry")?)?;
        }
        let last = sqlx::query("SELECT tree_size, root, time_ms, signature FROM log_heads ORDER BY tree_size DESC LIMIT 1")
            .fetch_optional(&pool)
            .await?;
        let vitrine = Self {
            pool,
            failing: AtomicBool::new(false),
            key: keys.log,
            publish_secret: keys.publish,
            release_publish_secret: keys.release_publish,
            publish_enabled,
            witnesses,
            release_root,
            heads: watch::Sender::new(0),
            local_witness: OnceLock::new(),
            purge_clock: OnceLock::new(),
            local_cosigned: watch::Sender::new(0),
            backup_log: BackupLogCounters::default(),
            kt_log: KtLogCounters::default(),
            revocations: RevocationCounters::default(),
            release_log: ReleaseCounters::default(),
            kt: Mutex::new(kt::KtMapState::default()),
            public_lookups: tokio::sync::Semaphore::new(PUBLIC_LOOKUPS),
            public_lookups_refused: std::sync::atomic::AtomicU64::new(0),
            internal_lookups: tokio::sync::Semaphore::new(INTERNAL_LOOKUPS),
            state: Mutex::new(LogState {
                tree,
                head: LogHead {
                    tree_size: 0,
                    root: [0; 32],
                    time_ms: 0,
                    signature: Vec::new(),
                },
                unsettled: false,
            }),
        };
        {
            let mut state = vitrine.state.lock().await;
            let needs_head = match last {
                Some(row) => {
                    let head = vitrine.stored_head(&row)?;
                    if head.tree_size > state.tree.len() {
                        return Err(PlaneError::State("signed head larger than the log"));
                    }
                    let needs = head.tree_size != state.tree.len();
                    if !needs && head.root != state.tree.root() {
                        return Err(PlaneError::State("log does not match its signed head"));
                    }
                    state.head = head;
                    needs
                }
                None => true,
            };
            if needs_head {
                let head = vitrine.sign_head(state.tree.frontier(), state.head.time_ms)?;
                vitrine.store_head(&head).await?;
                state.head = head;
            }
            vitrine.heads.send_replace(state.head.tree_size);
            let last = last_kt_map(&state.tree);
            drop(state);
            *vitrine.kt.lock().await = vitrine.load_kt_map(last).await?;
        }
        let vitrine = Arc::new(vitrine);
        let weak = Arc::downgrade(&vitrine);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RECOVERY_INTERVAL).await;
                let Some(vitrine) = weak.upgrade() else { return };
                if vitrine.failing.load(Ordering::Relaxed) {
                    match vitrine.recover().await {
                        Ok(()) => tracing::info!("the vitrine can publish again"),
                        Err(e) => tracing::warn!(error = %e, "the vitrine cannot publish"),
                    }
                }
            }
        });
        Ok(vitrine)
    }

    /// A row of `log_heads`, its signature verified.
    fn stored_head(&self, row: &sqlx::postgres::PgRow) -> PlaneResult<LogHead> {
        let head = LogHead {
            tree_size: u64_of(row.try_get("tree_size")?)?,
            root: row
                .try_get::<Vec<u8>, _>("root")?
                .try_into()
                .map_err(|_| PlaneError::State("bad stored root"))?,
            time_ms: u64_of(row.try_get("time_ms")?)?,
            signature: row.try_get("signature")?,
        };
        head.verify(&self.key.public())?;
        Ok(head)
    }

    /// After a publication of unknown outcome, reads back what the
    /// database holds past the memory, and takes its entries with the very
    /// head stored with them: a size never gets a second head. Entries that
    /// this head does not sign are an error, and nothing changes.
    async fn settle(&self, state: &mut LogState) -> PlaneResult<()> {
        if !state.unsettled {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        LogLock::Vitrine.settle(&mut tx).await?;
        let rows = sqlx::query("SELECT idx, entry FROM log_entries WHERE idx >= $1 ORDER BY idx LIMIT $2")
            .bind(i64_of(state.tree.len())?)
            .bind(MAX_BATCH as i64 + 1)
            .fetch_all(&mut *tx)
            .await?;
        let head = sqlx::query("SELECT tree_size, root, time_ms, signature FROM log_heads ORDER BY tree_size DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(PlaneError::State("the database lost the signed heads"))?;
        tx.commit().await?;
        let head = self.stored_head(&head)?;
        let mut range = state.tree.frontier().clone();
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let entry: Vec<u8> = row.try_get("entry")?;
            if u64_of(row.try_get("idx")?)? != range.size() {
                return Err(PlaneError::State("log entries are not contiguous"));
            }
            range.append(leaf_hash(&entry))?;
            entries.push(entry);
        }
        if (head.tree_size, head.root) != (range.size(), range.root()) {
            return Err(PlaneError::State("log does not match its signed head"));
        }
        if entries.is_empty() && head.time_ms != state.head.time_ms {
            return Err(PlaneError::State("another head is stored for the same log"));
        }
        for entry in entries {
            state.tree.push(entry)?;
        }
        state.unsettled = false;
        if head.tree_size > state.head.tree_size {
            tracing::warn!(size = head.tree_size, "a publication whose commit went unanswered was logged");
            self.heads.send_replace(head.tree_size);
            state.head = head;
        }
        Ok(())
    }

    /// Settles the log and the map, and checks that the database takes a
    /// publication (written, then rolled back).
    async fn recover(&self) -> PlaneResult<()> {
        drop(self.fresh_kt().await?);
        let mut state = self.state.lock().await;
        self.settle(&mut state).await?;
        let next = i64_of(state.tree.len())?;
        let mut tx = self.pool.begin().await?;
        LogLock::Vitrine.write(&mut tx).await?;
        sqlx::query("INSERT INTO log_entries (idx, entry) VALUES ($1, $2)")
            .bind(next)
            .bind(&b"rolled back"[..])
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO log_heads (tree_size, root, time_ms, signature) VALUES ($1, $2, 0, $2)")
            .bind(next + 1)
            .bind(&[0u8; 32][..])
            .execute(&mut *tx)
            .await?;
        tx.rollback().await?;
        self.failing.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn sign_head(&self, tree: &CompactRange, previous_time: u64) -> PlaneResult<LogHead> {
        let time_ms = now_ms().max(previous_time + 1);
        let root = tree.root();
        let size = tree.size();
        let signature = self
            .key
            .sign(&LogHead::signed_message(size, &root, time_ms), HEAD_SIG_CONTEXT)?;
        Ok(LogHead {
            tree_size: size,
            root,
            time_ms,
            signature,
        })
    }

    async fn store_head(&self, head: &LogHead) -> PlaneResult<()> {
        sqlx::query(
            "INSERT INTO log_heads (tree_size, root, time_ms, signature) VALUES ($1, $2, $3, $4)
             ON CONFLICT (tree_size) DO UPDATE SET root = EXCLUDED.root, time_ms = EXCLUDED.time_ms,
             signature = EXCLUDED.signature",
        )
        .bind(i64_of(head.tree_size)?)
        .bind(head.root.to_vec())
        .bind(i64_of(head.time_ms)?)
        .bind(&head.signature)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Public key of the log heads.
    #[must_use]
    pub fn log_key(&self) -> [u8; 32] {
        self.key.public()
    }

    /// Appends an entry (idempotent for an identical entry). Returns its
    /// index.
    pub async fn publish(&self, entry: &[u8]) -> Result<u64, PublishError> {
        self.publish_batch(&[entry.to_vec()])
            .await?
            .first()
            .copied()
            .ok_or(PublishError::Internal)
    }

    /// Checks one entry on its own; returns it decoded with its
    /// `(context, day, generation)` columns.
    fn check_entry(entry: &[u8]) -> Result<CheckedEntry, PublishError> {
        if entry.is_empty() || entry.len() > MAX_ENTRY_LEN {
            return Err(PublishError::Invalid);
        }
        let decoded = LogEntry::decode(entry).map_err(|_| PublishError::Invalid)?;
        let (context, day, generation) = match &decoded {
            LogEntry::TokenKey {
                context,
                day,
                generation,
                spki,
            } => {
                if tokens::Context::from_code(*context).is_none() || *generation >= MAX_GENERATIONS {
                    return Err(PublishError::Invalid);
                }
                let key = tokens::public_key_from_spki(spki).map_err(|_| PublishError::Invalid)?;
                if key.components().n().len() != tokens::NK {
                    return Err(PublishError::Invalid);
                }
                (
                    Some(i16::from(*context)),
                    Some(i32::try_from(*day).map_err(|_| PublishError::Invalid)?),
                    Some(i16::from(*generation)),
                )
            }
            LogEntry::PlaneKey { plane, kind, .. } => {
                if !(1..=2).contains(plane) || !(1..=2).contains(kind) {
                    return Err(PublishError::Invalid);
                }
                (None, None, None)
            }
            LogEntry::BadgeKey { spki, .. } => {
                let key = tokens::public_key_from_spki(spki).map_err(|_| PublishError::Invalid)?;
                if key.components().n().len() != tokens::NK {
                    return Err(PublishError::Invalid);
                }
                (None, None, None)
            }
            LogEntry::SignedConfig { .. }
            | LogEntry::WebRelease { .. }
            | LogEntry::AppRelease { .. }
            | LogEntry::AdminAuditHead { .. } => (None, None, None),
            // Only with its signature, through `append_backup_version`;
            // when an epoch closes, through `close_kt_epoch`; and with the
            // root's signature and their map label, through
            // `log_release_delegation` and `log_release_revocation`.
            LogEntry::BackupVersion { .. } | LogEntry::KtMap { .. } | LogEntry::ReleaseDelegation { .. } | LogEntry::ReleaseRevocation { .. } => {
                return Err(PublishError::Invalid);
            }
        };
        Ok(CheckedEntry {
            decoded,
            context,
            day,
            generation,
            backup: None,
            kt_epoch: None,
            kt_pending: None,
        })
    }

    /// Appends a backup version signed by the key of the recovery words
    /// (`body.public_key`, from which the entry's log id is derived).
    /// Refused unless the signature verifies and the version is above
    /// every one logged for that id; the same entry again keeps its index.
    pub async fn append_backup_version(&self, body: &BackupVersionBody) -> Result<u64, PublishError> {
        let entry = (|| {
            let public = B64.decode(body.public_key.trim()).ok()?;
            let blob: [u8; 32] = B64.decode(body.blob_sha256.trim()).ok()?.try_into().ok()?;
            let signature = B64.decode(body.signature.trim()).ok()?;
            let entry = backup_version_entry(&public, body.version, &blob, &signature).ok()?;
            Some((entry, signature))
        })();
        let Some((decoded, signature)) = entry else {
            self.backup_log.bad_signature.fetch_add(1, Ordering::Relaxed);
            return Err(PublishError::Invalid);
        };
        let LogEntry::BackupVersion { log_id, version, .. } = &decoded else {
            return Err(PublishError::Internal);
        };
        let backup = BackupColumns {
            log_id: log_id.to_vec(),
            version: i64::try_from(*version).map_err(|_| PublishError::Invalid)?,
            signature,
        };
        let bytes = decoded.encode();
        let checked = CheckedEntry {
            decoded,
            context: None,
            day: None,
            generation: None,
            backup: Some(backup),
            kt_epoch: None,
            kt_pending: None,
        };
        let index = match self.append_checked(&[bytes], vec![checked]).await {
            Ok(indices) => indices.first().copied().ok_or(PublishError::Internal)?,
            Err(PublishError::Conflict) => {
                self.backup_log.not_above.fetch_add(1, Ordering::Relaxed);
                return Err(PublishError::Conflict);
            }
            Err(e) => return Err(e),
        };
        self.backup_log.appended.fetch_add(1, Ordering::Relaxed);
        self.await_local_cosignature(index + 1).await;
        Ok(index)
    }

    /// Takes the revocation of a contact key, signed by that key, for the
    /// next map epoch: its label set to [`KT_REVOKED`]. Only the label is
    /// kept; the key and the signature are dropped. No other path writes
    /// these labels; one already set revokes the key as well. Returns the
    /// current epoch.
    pub async fn revoke_contact_key(&self, body: &KeyRevocationBody) -> Result<u64, PublishError> {
        let label = (|| {
            let key = B64.decode(body.contact_key.trim()).ok()?;
            let signature = B64.decode(body.signature.trim()).ok()?;
            verify_contact_key_revocation(&key, &signature).ok()
        })();
        let Some(label) = label else {
            self.revocations.bad_signature.fetch_add(1, Ordering::Relaxed);
            return Err(PublishError::Invalid);
        };
        match self.put_label(LabelKind::Revocation, &label, &KT_REVOKED).await {
            Ok(epoch) => {
                self.revocations.appended.fetch_add(1, Ordering::Relaxed);
                Ok(epoch)
            }
            Err(PublishError::Conflict) => Ok(self.kt.lock().await.epoch),
            Err(e) => Err(e),
        }
    }

    /// The release entry in `bytes` and the `(label, value)` it takes in
    /// the map, once its signature verifies from the root key: a
    /// delegation the root signed, or a revocation the root signed over
    /// its key, the id and the date. `Ok(None)`: no such entry.
    fn release_entry(&self, bytes: &[u8]) -> Result<Option<(LogEntry, ReleasePending)>, PublishError> {
        let Some(root) = self.release_root else {
            return Err(PublishError::Unknown);
        };
        let found = match LogEntry::decode(bytes) {
            Ok(LogEntry::ReleaseDelegation { delegation }) => {
                if release_delegation_entry(&root, &delegation).is_err() {
                    return Ok(None);
                }
                let pending = (release_delegation_label(&release_delegation_id(&delegation)), release_delegation_digest(&delegation));
                (LogEntry::ReleaseDelegation { delegation }, pending)
            }
            Ok(LogEntry::ReleaseRevocation { id, not_before_ms, root_signature }) => {
                let entry = LogEntry::ReleaseRevocation { id, not_before_ms, root_signature };
                if verify_release_revocation(&entry.encode(), &root).is_err() {
                    return Ok(None);
                }
                let pending = (release_revoked_label(&id), release_revocation_digest(&entry));
                (entry, pending)
            }
            _ => return Ok(None),
        };
        Ok(Some(found))
    }

    /// Logs a release entry and takes its label for the next map epoch in
    /// one transaction: a crash leaves neither a label without its entry
    /// nor an entry without its label. A delegation the root revoked is
    /// refused, also when its entry is already logged. Returns the index
    /// of the entry.
    async fn log_release(&self, bytes: &[u8]) -> Result<u64, PublishError> {
        let Some((entry, pending)) = self.release_entry(bytes)? else {
            self.release_log.refused.fetch_add(1, Ordering::Relaxed);
            return Err(PublishError::Invalid);
        };
        let is_delegation = matches!(entry, LogEntry::ReleaseDelegation { .. });
        let checked = CheckedEntry {
            decoded: entry,
            context: None,
            day: None,
            generation: None,
            backup: None,
            kt_epoch: None,
            kt_pending: Some(pending),
        };
        let before = self.head().await.tree_size;
        let index = match self.append_checked(std::slice::from_ref(&bytes.to_vec()), vec![checked]).await {
            Ok(indices) => indices.first().copied().ok_or(PublishError::Internal)?,
            Err(PublishError::Revoked) => {
                self.release_log.revoked.fetch_add(1, Ordering::Relaxed);
                return Err(PublishError::Revoked);
            }
            Err(e) => return Err(e),
        };
        if self.head().await.tree_size > before {
            self.release_log
                .delegations
                .fetch_add(u64::from(is_delegation), Ordering::Relaxed);
            self.release_log
                .revocations
                .fetch_add(u64::from(!is_delegation), Ordering::Relaxed);
        }
        self.await_local_cosignature(index + 1).await;
        Ok(index)
    }

    /// `POST /v2/vitrine/app/delegation`: logs a delegation the root
    /// signed.
    pub async fn log_release_delegation(&self, delegation: &[u8]) -> Result<u64, PublishError> {
        self.log_release(delegation).await
    }

    /// `POST /v2/vitrine/app/revocation`: logs the root's revocation of a
    /// delegation. One revocation per delegation: a second one, with
    /// another date, is a conflict.
    pub async fn log_release_revocation(&self, revocation: &[u8]) -> Result<u64, PublishError> {
        self.log_release(revocation).await
    }

    /// The entry at `index` with its inclusion proof in the signed head
    /// of size `size`; `None` when `size` is not a size of the log.
    pub async fn entry_at(&self, index: u64, size: u64) -> PlaneResult<Option<EntryProofJson>> {
        let head = sqlx::query("SELECT root, time_ms, signature FROM log_heads WHERE tree_size = $1")
            .bind(i64::try_from(size).map_err(|_| PlaneError::State("size"))?)
            .fetch_optional(&self.pool)
            .await?;
        let Some(head) = head else {
            return Ok(None);
        };
        let head = LogHead {
            tree_size: size,
            root: head
                .try_get::<Vec<u8>, _>("root")?
                .try_into()
                .map_err(|_| PlaneError::State("bad stored root"))?,
            time_ms: u64_of(head.try_get("time_ms")?)?,
            signature: head.try_get("signature")?,
        };
        let state = self.state.lock().await;
        if size > state.tree.len() || index >= size {
            return Ok(None);
        }
        let entry = state
            .tree
            .get(index)
            .ok_or(PlaneError::State("entry past the log"))?
            .clone();
        let proof = state.tree.inclusion_at(index, size)?;
        Ok(Some(EntryProofJson {
            index,
            entry: B64.encode(entry),
            proof: encode_hashes(&proof),
            head: HeadJson::from_head(&head),
        }))
    }

    /// `GET /v2/vitrine/app/delegation?id=&size=`: what the map of the
    /// head `size` holds under the two labels of the delegation `id`, with
    /// the map root of that head and the frontier that follows it, for the
    /// updater to check ([`qxp_core::update::verify_delegation_status`]).
    pub async fn app_delegation(&self, id: &[u8; 32], size: u64) -> PlaneResult<DelegationLookup> {
        let latest = sqlx::query("SELECT idx, entry FROM log_entries WHERE get_byte(entry, 0) = $1 AND idx < $2 ORDER BY idx DESC LIMIT 1")
            .bind(i32::from(qxp_core::translog::KIND_KT_MAP))
            .bind(i64::try_from(size).map_err(|_| PlaneError::State("size"))?)
            .fetch_optional(&self.pool)
            .await?;
        let Some(latest) = latest else {
            // No map root in that head: nothing can be logged under it.
            return Ok(DelegationLookup::Under(DelegationStatusJson {
                map: None,
                frontier: Vec::new(),
                delegation: String::new(),
                revoked: String::new(),
            }.into()));
        };
        let index = u64_of(latest.try_get("idx")?)?;
        let entry: Vec<u8> = latest.try_get("entry")?;
        let Ok(LogEntry::KtMap { epoch, .. }) = LogEntry::decode(&entry) else {
            return Err(PlaneError::State("kt map entry malformed"));
        };
        // The proofs are made on the map in memory, that of the latest
        // closed epoch: under the root of an older one they would not
        // verify, so the updater is told to ask again from a newer head.
        let kt = self.fresh_kt().await?;
        if kt.epoch != epoch {
            return Ok(DelegationLookup::EpochMoved);
        }
        let Some(map) = self.entry_at(index, size).await? else {
            return Ok(DelegationLookup::NoHead);
        };
        Ok(DelegationLookup::Under(
            DelegationStatusJson {
                frontier: encode_hashes(self.state.lock().await.tree.frontier_at(index + 1)?.peaks()),
                delegation: B64.encode(kt.map.prove(&release_delegation_label(id)).encode()),
                revoked: B64.encode(kt.map.prove(&release_revoked_label(id)).encode()),
                map: Some(map),
            }
            .into(),
        ))
    }

    /// The highest versions (at most [`MAX_BACKUP_VERSIONS`]) of the backup
    /// log `log_id` among the first `size` entries, each with its signature
    /// and its inclusion proof in the tree of that size. `None` when `size`
    /// is not a size of the log.
    pub async fn backup_versions(&self, log_id: &[u8; 32], size: u64) -> PlaneResult<Option<BackupVersionsJson>> {
        let rows = sqlx::query(
            "SELECT idx, entry, backup_signature FROM log_entries WHERE backup_log_id = $1 AND idx < $2
             ORDER BY backup_version DESC LIMIT $3",
        )
        .bind(&log_id[..])
        .bind(i64::try_from(size).map_err(|_| PlaneError::State("size"))?)
        .bind(MAX_BACKUP_VERSIONS as i64)
        .fetch_all(&self.pool)
        .await?;
        let state = self.state.lock().await;
        if size == 0 || size > state.tree.len() {
            return Ok(None);
        }
        let mut versions = Vec::with_capacity(rows.len());
        for row in &rows {
            let index = u64_of(row.try_get("idx")?)?;
            versions.push(BackupVersionJson {
                index,
                entry: B64.encode(row.try_get::<Vec<u8>, _>("entry")?),
                signature: B64.encode(row.try_get::<Vec<u8>, _>("backup_signature")?),
                proof: encode_hashes(&state.tree.inclusion_at(index, size)?),
            });
        }
        Ok(Some(BackupVersionsJson { tree_size: size, versions }))
    }

    /// Appends entries in order, all or none, under ONE signed head (a head
    /// signs the tree state, so it covers every entry before it): a fresh
    /// server publishes its 15 bootstrap keys with one SLH-DSA signature
    /// instead of 15. Identical entries already logged keep their index.
    /// Returns the index of each entry once the head covering them is
    /// cosigned by the local witness (if attached), so that what the
    /// planes serve next is already verifiable by clients that require
    /// that cosignature.
    pub async fn publish_batch(&self, entries: &[Vec<u8>]) -> Result<Vec<u64>, PublishError> {
        let indices = self.append(entries).await?;
        if let Some(last) = indices.iter().max() {
            self.await_local_cosignature(last + 1).await;
        }
        Ok(indices)
    }

    async fn append(&self, entries: &[Vec<u8>]) -> Result<Vec<u64>, PublishError> {
        let checked = Self::check_entries(entries)?;
        self.append_checked_inner(entries, checked, false).await
    }

    /// A release-CI batch: every artifact must name the online key of a
    /// delegation already logged and not revoked by the root. The lookup is
    /// in the append transaction, so a concurrent revocation cannot slip
    /// between the authorization and the entry.
    async fn append_app_releases(&self, entries: &[Vec<u8>]) -> Result<Vec<u64>, PublishError> {
        let checked = Self::check_entries(entries)?;
        let indices = self.append_checked_inner(entries, checked, true).await?;
        if let Some(last) = indices.iter().max() {
            self.await_local_cosignature(last + 1).await;
        }
        Ok(indices)
    }

    fn check_entries(entries: &[Vec<u8>]) -> Result<Vec<CheckedEntry>, PublishError> {
        if entries.is_empty() || entries.len() > MAX_BATCH {
            return Err(PublishError::Invalid);
        }
        entries.iter().map(|e| Self::check_entry(e)).collect()
    }

    async fn append_checked(&self, entries: &[Vec<u8>], checked: Vec<CheckedEntry>) -> Result<Vec<u64>, PublishError> {
        self.append_checked_inner(entries, checked, false).await
    }

    async fn append_checked_inner(
        &self,
        entries: &[Vec<u8>],
        checked: Vec<CheckedEntry>,
        delegated_keys_only: bool,
    ) -> Result<Vec<u64>, PublishError> {
        let mut attempt = Attempt { failing: &self.failing, failed: true };
        let done = self.append_entries(entries, checked, delegated_keys_only).await;
        attempt.failed = matches!(done, Err(PublishError::Internal));
        done
    }

    async fn append_entries(
        &self,
        entries: &[Vec<u8>],
        checked: Vec<CheckedEntry>,
        delegated_keys_only: bool,
    ) -> Result<Vec<u64>, PublishError> {
        let mut state = self.state.lock().await;
        self.settle(&mut state).await.map_err(|e| {
            tracing::error!(error = %e, "vitrine log not settled after a publication of unknown outcome");
            PublishError::Internal
        })?;
        // Every check runs inside the transaction: it sees the entries
        // appended earlier in the same batch. Dropping it rolls back.
        let mut tx = self.pool.begin().await.map_err(|_| PublishError::Internal)?;
        LogLock::Vitrine.write(&mut tx).await.map_err(|_| PublishError::Internal)?;
        let mut indices = Vec::with_capacity(entries.len());
        let mut appended: Vec<Vec<u8>> = Vec::new();
        for (entry, checked) in entries.iter().zip(&checked) {
            if delegated_keys_only {
                let LogEntry::AppRelease { key_id, .. } = &checked.decoded else {
                    return Err(PublishError::Invalid);
                };
                let delegations = sqlx::query("SELECT entry FROM log_entries WHERE get_byte(entry, 0) = $1")
                    .bind(i32::from(qxp_core::translog::KIND_RELEASE_DELEGATION))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|_| PublishError::Internal)?;
                let mut logged = false;
                for row in delegations {
                    let bytes: Vec<u8> = row.try_get("entry").map_err(|_| PublishError::Internal)?;
                    let Ok(LogEntry::ReleaseDelegation { delegation }) = LogEntry::decode(&bytes) else {
                        continue;
                    };
                    if qxp_core::kdf::sha256(&[&delegation.online_key]) != *key_id {
                        continue;
                    }
                    logged = true;
                    let revoked = sqlx::query("SELECT 1 FROM log_entries WHERE get_byte(entry, 0) = $1 AND substr(entry, 2, 32) = $2 LIMIT 1")
                        .bind(i32::from(KIND_RELEASE_REVOCATION))
                        .bind(release_delegation_id(&delegation).as_slice())
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|_| PublishError::Internal)?;
                    if revoked.is_some() {
                        return Err(PublishError::Revoked);
                    }
                }
                if !logged {
                    return Err(PublishError::Invalid);
                }
            }
            if let LogEntry::ReleaseDelegation { delegation } = &checked.decoded {
                // Idempotent republication stays refused after a
                // revocation, including when the entry is already logged.
                let revoked = sqlx::query("SELECT 1 FROM log_entries WHERE get_byte(entry, 0) = $1 AND substr(entry, 2, 32) = $2 LIMIT 1")
                    .bind(i32::from(KIND_RELEASE_REVOCATION))
                    .bind(release_delegation_id(delegation).as_slice())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|_| PublishError::Internal)?;
                if revoked.is_some() {
                    return Err(PublishError::Revoked);
                }
            }
            if let Some(row) = sqlx::query(FIND_ENTRY_SQL)
                .bind(entry)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| PublishError::Internal)?
            {
                let idx: i64 = row.try_get("idx").map_err(|_| PublishError::Internal)?;
                indices.push(u64::try_from(idx).map_err(|_| PublishError::Internal)?);
                continue;
            }
            // Signed configurations only move forward (a
            // replayed older one can never be the latest logged); a release
            // version is logged once.
            match &checked.decoded {
                LogEntry::SignedConfig { seq, .. } => {
                    let rows = sqlx::query("SELECT entry FROM log_entries WHERE get_byte(entry, 0) = $1")
                        .bind(i32::from(qxp_core::translog::KIND_SIGNED_CONFIG))
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(|_| PublishError::Internal)?;
                    for row in rows {
                        let bytes: Vec<u8> = row.try_get("entry").map_err(|_| PublishError::Internal)?;
                        if let Ok(LogEntry::SignedConfig { seq: logged, .. }) = LogEntry::decode(&bytes) {
                            if logged >= *seq {
                                return Err(PublishError::Conflict);
                            }
                        }
                    }
                }
                LogEntry::WebRelease { version, .. } => {
                    let rows = sqlx::query("SELECT entry FROM log_entries WHERE get_byte(entry, 0) = $1")
                        .bind(i32::from(qxp_core::translog::KIND_WEB_RELEASE))
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(|_| PublishError::Internal)?;
                    for row in rows {
                        let bytes: Vec<u8> = row.try_get("entry").map_err(|_| PublishError::Internal)?;
                        if matches!(LogEntry::decode(&bytes), Ok(LogEntry::WebRelease { version: v, .. }) if &v == version) {
                            return Err(PublishError::Conflict);
                        }
                    }
                }
                LogEntry::AppRelease { platform, version, .. } => {
                    let logged = Self::find_app_release(&mut tx, *platform, version, i64::MAX).await?;
                    if logged.is_some() {
                        return Err(PublishError::Conflict);
                    }
                }
                // One key per badge and month.
                LogEntry::BadgeKey { badge, month, .. } => {
                    let rows = sqlx::query("SELECT entry FROM log_entries WHERE get_byte(entry, 0) = $1")
                        .bind(i32::from(qxp_core::translog::KIND_BADGE_KEY))
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(|_| PublishError::Internal)?;
                    for row in rows {
                        let bytes: Vec<u8> = row.try_get("entry").map_err(|_| PublishError::Internal)?;
                        if matches!(LogEntry::decode(&bytes), Ok(LogEntry::BadgeKey { badge: b, month: m, .. }) if &b == badge && m == *month) {
                            return Err(PublishError::Conflict);
                        }
                    }
                }
                LogEntry::BackupVersion { .. } => {
                    let Some(backup) = &checked.backup else {
                        return Err(PublishError::Invalid);
                    };
                    let row = sqlx::query("SELECT max(backup_version) AS v FROM log_entries WHERE backup_log_id = $1")
                        .bind(&backup.log_id)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|_| PublishError::Internal)?;
                    let highest: Option<i64> = row.try_get("v").map_err(|_| PublishError::Internal)?;
                    if highest.is_some_and(|h| h >= backup.version) {
                        return Err(PublishError::Conflict);
                    }
                }
                _ => {}
            }
            if let (Some(c), Some(d), Some(g)) = (checked.context, checked.day, checked.generation) {
                // Generations follow each other: a rotation only adds the next.
                let row = sqlx::query(
                    "SELECT max(token_generation) AS g FROM log_entries WHERE token_context = $1 AND token_day = $2",
                )
                .bind(c)
                .bind(d)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| PublishError::Internal)?;
                let last: Option<i16> = row.try_get("g").map_err(|_| PublishError::Internal)?;
                if g != last.map_or(0, |l| l + 1) {
                    return Err(if last.is_some_and(|l| g <= l) { PublishError::Conflict } else { PublishError::Invalid });
                }
            }
            let idx = state.tree.len() + u64::try_from(appended.len()).map_err(|_| PublishError::Internal)?;
            let backup = checked.backup.as_ref();
            // Refused by the database, it may mean that the index is taken:
            // looked up before the next publication.
            state.unsettled = true;
            let inserted = sqlx::query(
                "INSERT INTO log_entries (idx, entry, token_context, token_day, token_generation,
                 backup_log_id, backup_version, backup_signature)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
            )
            .bind(i64::try_from(idx).map_err(|_| PublishError::Internal)?)
            .bind(entry)
            .bind(checked.context)
            .bind(checked.day)
            .bind(checked.generation)
            .bind(backup.map(|b| b.log_id.as_slice()))
            .bind(backup.map(|b| b.version))
            .bind(backup.map(|b| b.signature.as_slice()))
            .execute(&mut *tx)
            .await
            .map_err(|_| PublishError::Internal)?;
            if inserted.rows_affected() != 1 {
                // Only the (context, day, generation) and (backup log id,
                // version) constraints can still conflict here.
                return Err(PublishError::Conflict);
            }
            if let Some((epoch, labels)) = &checked.kt_epoch {
                let closed = sqlx::query("UPDATE kt_entries SET epoch = $1 WHERE epoch IS NULL AND label = ANY($2)")
                    .bind(epoch)
                    .bind(labels)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| PublishError::Internal)?;
                if closed.rows_affected() != labels.len() as u64 {
                    return Err(PublishError::Internal);
                }
            }
            if let Some((label, value)) = &checked.kt_pending {
                if LabelKind::of(label) != LabelKind::Signed {
                    return Err(PublishError::Invalid);
                }
                // The signed log entry and its pending map label commit
                // together, or not at all.
                let inserted = sqlx::query("INSERT INTO kt_entries (label, commitment) VALUES ($1, $2) ON CONFLICT (label) DO NOTHING")
                    .bind(label.as_slice())
                    .bind(value.as_slice())
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| PublishError::Internal)?;
                if inserted.rows_affected() == 0 {
                    let kept = sqlx::query("SELECT commitment FROM kt_entries WHERE label = $1")
                        .bind(label.as_slice())
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|_| PublishError::Internal)?
                        .try_get::<Vec<u8>, _>("commitment")
                        .map_err(|_| PublishError::Internal)?;
                    if kept != value.as_slice() {
                        return Err(PublishError::Conflict);
                    }
                }
            }
            appended.push(entry.clone());
            indices.push(idx);
        }
        if appended.is_empty() {
            // Everything was already logged: no new head.
            return Ok(indices);
        }
        let first = state.tree.len();
        let count = appended.len();
        // The tree in memory changes only once the commit answered.
        let mut range = state.tree.frontier().clone();
        for entry in &appended {
            range.append(leaf_hash(entry)).map_err(|_| PublishError::Internal)?;
        }
        let head = self
            .sign_head(&range, state.head.time_ms)
            .map_err(|_| PublishError::Internal)?;
        sqlx::query("INSERT INTO log_heads (tree_size, root, time_ms, signature) VALUES ($1, $2, $3, $4)")
            .bind(i64::try_from(head.tree_size).map_err(|_| PublishError::Internal)?)
            .bind(head.root.to_vec())
            .bind(i64::try_from(head.time_ms).map_err(|_| PublishError::Internal)?)
            .bind(&head.signature)
            .execute(&mut *tx)
            .await
            .map_err(|_| PublishError::Internal)?;
        tx.commit().await.map_err(|_| PublishError::Internal)?;
        for entry in appended {
            state.tree.push(entry).map_err(|_| PublishError::Internal)?;
        }
        state.unsettled = false;
        self.heads.send_replace(head.tree_size);
        state.head = head;
        tracing::info!(first, count, "vitrine entries published");
        Ok(indices)
    }

    /// Registers the server's own witness (one of the configured ones):
    /// from now on a publication returns only once that witness cosigned a
    /// head covering it, or after [`LOCAL_COSIGN_WAIT`]. Returns the sizes
    /// of new heads, for the witness to cosign them at once.
    pub async fn attach_local_witness(&self, public: &[u8]) -> PlaneResult<watch::Receiver<u64>> {
        if !self.witnesses.iter().any(|w| qxp_core::kdf::ct_eq(w.bytes(), public)) {
            return Err(PlaneError::State("local witness is not a configured witness"));
        }
        let row = sqlx::query("SELECT max(tree_size) AS n FROM cosignatures WHERE witness_key = $1")
            .bind(public)
            .fetch_one(&self.pool)
            .await?;
        let cosigned: Option<i64> = row.try_get("n")?;
        self.local_cosigned.send_replace(cosigned.map_or(Ok(0), u64_of)?);
        self.local_witness
            .set(public.to_vec())
            .map_err(|_| PlaneError::State("local witness already attached"))?;
        Ok(self.heads.subscribe())
    }

    async fn await_local_cosignature(&self, size: u64) {
        if self.local_witness.get().is_none() {
            return;
        }
        let mut cosigned = self.local_cosigned.subscribe();
        // The sender lives as long as `self`: the wait ends on a
        // cosignature or on the timeout.
        if tokio::time::timeout(LOCAL_COSIGN_WAIT, cosigned.wait_for(|&s| s >= size)).await.is_err() {
            tracing::warn!(size, "published head not cosigned by the local witness in time");
        }
    }

    /// Each configured witness (base64 key) with the largest head it
    /// cosigned (0: none yet).
    pub async fn witness_progress(&self) -> PlaneResult<Vec<(String, u64)>> {
        let mut out = Vec::with_capacity(self.witnesses.len());
        for witness in &self.witnesses {
            let size: Option<i64> = sqlx::query_scalar("SELECT max(tree_size) FROM cosignatures WHERE witness_key = $1")
                .bind(&witness.bytes()[..])
                .fetch_one(&self.pool)
                .await?;
            out.push((B64.encode(witness.bytes()), size.map_or(Ok(0), u64_of)?));
        }
        Ok(out)
    }

    /// Current signed head.
    pub async fn head(&self) -> LogHead {
        self.state.lock().await.head.clone()
    }

    /// Cosignatures stored for `tree_size`.
    async fn cosignatures(&self, tree_size: u64) -> PlaneResult<Vec<CosignatureJson>> {
        let rows = sqlx::query("SELECT witness_key, time_ms, signature FROM cosignatures WHERE tree_size = $1")
            .bind(i64_of(tree_size)?)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| {
                Ok(CosignatureJson {
                    witness: B64.encode(r.try_get::<Vec<u8>, _>("witness_key")?),
                    time_ms: u64_of(r.try_get("time_ms")?)?,
                    signature: B64.encode(r.try_get::<Vec<u8>, _>("signature")?),
                })
            })
            .collect()
    }

    /// The current head with its cosignatures, or (`min_cosigned > 0`) the
    /// largest head cosigned by at least that many known witnesses. With
    /// independent witnesses configured, the local one does not count:
    /// clients require the independent ones only.
    pub async fn head_json(&self, min_cosigned: u32) -> PlaneResult<Option<HeadJson>> {
        let head = if min_cosigned == 0 {
            self.head().await
        } else {
            let not_counted = match self.local_witness.get() {
                Some(local) if self.witnesses.len() > 1 => local.clone(),
                _ => Vec::new(),
            };
            let row = sqlx::query(
                "SELECT h.tree_size, h.root, h.time_ms, h.signature FROM log_heads h
                 WHERE (SELECT count(*) FROM cosignatures c WHERE c.tree_size = h.tree_size AND c.witness_key <> $2) >= $1
                 ORDER BY h.tree_size DESC LIMIT 1",
            )
            .bind(i64::from(min_cosigned))
            .bind(not_counted)
            .fetch_optional(&self.pool)
            .await?;
            let Some(row) = row else {
                return Ok(None);
            };
            LogHead {
                tree_size: u64_of(row.try_get("tree_size")?)?,
                root: row
                    .try_get::<Vec<u8>, _>("root")?
                    .try_into()
                    .map_err(|_| PlaneError::State("bad stored root"))?,
                time_ms: u64_of(row.try_get("time_ms")?)?,
                signature: row.try_get("signature")?,
            }
        };
        let mut json = HeadJson::from_head(&head);
        json.cosignatures = self.cosignatures(head.tree_size).await?;
        Ok(Some(json))
    }

    /// Stores a witness cosignature of the head of `tree_size`. Refused
    /// unless the witness is configured, the head exists with this root and
    /// the signature verifies.
    pub async fn cosign(&self, body: &CosignBody) -> Result<(), PublishError> {
        let witness_key = B64.decode(body.witness.trim()).map_err(|_| PublishError::Invalid)?;
        let Some(witness) = self.witnesses.iter().find(|w| qxp_core::kdf::ct_eq(w.bytes(), &witness_key)) else {
            return Err(PublishError::Unknown);
        };
        let root: [u8; 32] = B64
            .decode(body.root.trim())
            .map_err(|_| PublishError::Invalid)?
            .try_into()
            .map_err(|_| PublishError::Invalid)?;
        let cosig = CosignatureJson {
            witness: body.witness.clone(),
            time_ms: body.time_ms,
            signature: body.signature.clone(),
        };
        cosig
            .verify(witness, &self.key.public(), body.tree_size, &root)
            .map_err(|_| PublishError::Invalid)?;
        let size = i64::try_from(body.tree_size).map_err(|_| PublishError::Invalid)?;
        let stored = sqlx::query("SELECT root FROM log_heads WHERE tree_size = $1")
            .bind(size)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| PublishError::Internal)?
            .ok_or(PublishError::Invalid)?;
        let stored_root: Vec<u8> = stored.try_get("root").map_err(|_| PublishError::Internal)?;
        if stored_root != root {
            return Err(PublishError::Invalid);
        }
        let signature = B64.decode(body.signature.trim()).map_err(|_| PublishError::Invalid)?;
        sqlx::query(
            "INSERT INTO cosignatures (witness_key, tree_size, time_ms, signature) VALUES ($1, $2, $3, $4)
             ON CONFLICT (witness_key, tree_size) DO UPDATE SET time_ms = EXCLUDED.time_ms, signature = EXCLUDED.signature
             WHERE cosignatures.time_ms < EXCLUDED.time_ms",
        )
        .bind(&witness_key)
        .bind(size)
        .bind(i64::try_from(body.time_ms).map_err(|_| PublishError::Invalid)?)
        .bind(signature)
        .execute(&self.pool)
        .await
        .map_err(|_| PublishError::Internal)?;
        if self.local_witness.get().is_some_and(|k| qxp_core::kdf::ct_eq(k, &witness_key)) {
            self.local_cosigned.send_if_modified(|s| {
                let newer = body.tree_size > *s;
                if newer {
                    *s = body.tree_size;
                }
                newer
            });
        }
        Ok(())
    }

    /// Sets the date the purge goes by, which the Guichet keeps.
    pub fn follow_purge_clock(&self, clock: Arc<crate::db::PurgeClock>) {
        let _ = self.purge_clock.set(clock);
    }

    /// Stores cosignatures of the feed checkpoint `body` by configured
    /// witnesses (each verified), and drops those older than
    /// [`FEED_COSIGNATURES_KEPT_DAYS`].
    pub async fn feed_cosign(&self, body: &FeedCosignBody) -> Result<(), PublishError> {
        let checkpoint = B64.decode(body.checkpoint.trim()).map_err(|_| PublishError::Invalid)?;
        let cp = qxp_core::checkpoint::SignedCheckpoint::decode_unverified(&checkpoint).map_err(|_| PublishError::Invalid)?;
        if body.cosignatures.is_empty() || body.cosignatures.len() > MAX_WITNESSES {
            return Err(PublishError::Invalid);
        }
        let day = i32::try_from(qxp_core::client::day_of(cp.time_ms)).map_err(|_| PublishError::Invalid)?;
        for cosig in &body.cosignatures {
            let witness_key = B64.decode(cosig.witness.trim()).map_err(|_| PublishError::Invalid)?;
            let Some(witness) = self.witnesses.iter().find(|w| qxp_core::kdf::ct_eq(w.bytes(), &witness_key)) else {
                return Err(PublishError::Unknown);
            };
            let one = WitnessPolicy::from_keys(vec![witness.clone()], 1);
            one.check_checkpoint(&cp, std::slice::from_ref(cosig)).map_err(|_| PublishError::Invalid)?;
            let signature = B64.decode(cosig.signature.trim()).map_err(|_| PublishError::Invalid)?;
            sqlx::query(
                "INSERT INTO feed_cosignatures (feed_id, epoch, tree_size, witness_key, time_ms, signature, day)
                 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            )
            .bind(i32::try_from(cp.feed_id).map_err(|_| PublishError::Invalid)?)
            .bind(i64::try_from(cp.epoch).map_err(|_| PublishError::Invalid)?)
            .bind(i64::try_from(cp.tree_size).map_err(|_| PublishError::Invalid)?)
            .bind(&witness_key)
            .bind(i64::try_from(cosig.time_ms).map_err(|_| PublishError::Invalid)?)
            .bind(signature)
            .bind(day)
            .execute(&self.pool)
            .await
            .map_err(|_| PublishError::Internal)?;
        }
        // The signed day may be ahead of the true one.
        let Some(clock) = self.purge_clock.get() else { return Ok(()) };
        let today = i32::try_from(clock.day(now_ms())).map_err(|_| PublishError::Internal)?;
        sqlx::query("DELETE FROM feed_cosignatures WHERE day < $1")
            .bind(today.saturating_sub(FEED_COSIGNATURES_KEPT_DAYS))
            .execute(&self.pool)
            .await
            .map_err(|_| PublishError::Internal)?;
        Ok(())
    }

    /// Cosignatures of a feed checkpoint.
    pub async fn feed_cosignatures(&self, feed_id: u32, epoch: u64, tree_size: u64) -> PlaneResult<Vec<CosignatureJson>> {
        let rows = sqlx::query(
            "SELECT witness_key, time_ms, signature FROM feed_cosignatures
             WHERE feed_id = $1 AND epoch = $2 AND tree_size = $3 LIMIT 16",
        )
        .bind(i32::try_from(feed_id).map_err(|_| PlaneError::State("feed id"))?)
        .bind(i64::try_from(epoch).map_err(|_| PlaneError::State("epoch"))?)
        .bind(i64::try_from(tree_size).map_err(|_| PlaneError::State("size"))?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(CosignatureJson {
                    witness: B64.encode(r.try_get::<Vec<u8>, _>("witness_key")?),
                    time_ms: u64_of(r.try_get("time_ms")?)?,
                    signature: B64.encode(r.try_get::<Vec<u8>, _>("signature")?),
                })
            })
            .collect()
    }

    /// Token key entry of `(context, day)` with its inclusion proof in the
    /// current head.
    pub async fn token_key(&self, context: u8, day: u32) -> PlaneResult<Option<EntryProofJson>> {
        let row = sqlx::query(
            "SELECT idx, entry FROM log_entries WHERE token_context = $1 AND token_day = $2
             ORDER BY token_generation DESC LIMIT 1",
        )
            .bind(i16::from(context))
            .bind(i32::try_from(day).map_err(|_| PlaneError::State("day"))?)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let index = u64_of(row.try_get("idx")?)?;
        let entry: Vec<u8> = row.try_get("entry")?;
        let state = self.state.lock().await;
        if index >= state.head.tree_size {
            return Ok(None);
        }
        // The head always covers the whole tree (signed on every append).
        let proof = state.tree.inclusion(index)?;
        Ok(Some(EntryProofJson {
            index,
            entry: B64.encode(entry),
            proof: encode_hashes(&proof),
            head: HeadJson::from_head(&state.head),
        }))
    }

    /// The `AppRelease` entry of `(platform, version)` below index `below`.
    async fn find_app_release(
        conn: &mut sqlx::PgConnection,
        platform: AppPlatform,
        version: &str,
        below: i64,
    ) -> Result<Option<(u64, Vec<u8>)>, PublishError> {
        // One row per published artifact: a few hundred over the years.
        let rows = sqlx::query("SELECT idx, entry FROM log_entries WHERE get_byte(entry, 0) = $1 AND idx < $2 ORDER BY idx")
            .bind(i32::from(qxp_core::translog::KIND_APP_RELEASE))
            .bind(below)
            .fetch_all(conn)
            .await
            .map_err(|_| PublishError::Internal)?;
        for row in rows {
            let bytes: Vec<u8> = row.try_get("entry").map_err(|_| PublishError::Internal)?;
            if matches!(LogEntry::decode(&bytes), Ok(LogEntry::AppRelease { platform: p, version: v, .. }) if p == platform && v == version) {
                let idx: i64 = row.try_get("idx").map_err(|_| PublishError::Internal)?;
                return Ok(Some((u64::try_from(idx).map_err(|_| PublishError::Internal)?, bytes)));
            }
        }
        Ok(None)
    }

    /// The `AppRelease` entry of `(platform, version)` with its inclusion
    /// proof in the signed head of size `size` (the one a client found
    /// cosigned).
    pub async fn app_release(&self, platform: AppPlatform, version: &str, size: u64) -> PlaneResult<Option<EntryProofJson>> {
        let below = i64::try_from(size).map_err(|_| PlaneError::State("size"))?;
        let head = sqlx::query("SELECT root, time_ms, signature FROM log_heads WHERE tree_size = $1")
            .bind(below)
            .fetch_optional(&self.pool)
            .await?;
        let Some(head) = head else {
            return Ok(None);
        };
        let mut conn = self.pool.acquire().await?;
        let Some((index, entry)) = Self::find_app_release(&mut conn, platform, version, below)
            .await
            .map_err(|_| PlaneError::State("app release lookup"))?
        else {
            return Ok(None);
        };
        let head = LogHead {
            tree_size: size,
            root: head.try_get::<Vec<u8>, _>("root")?.try_into().map_err(|_| PlaneError::State("bad stored root"))?,
            time_ms: u64_of(head.try_get("time_ms")?)?,
            signature: head.try_get("signature")?,
        };
        let state = self.state.lock().await;
        if size > state.tree.len() {
            return Ok(None);
        }
        let proof = state.tree.inclusion_at(index, size)?;
        Ok(Some(EntryProofJson {
            index,
            entry: B64.encode(entry),
            proof: encode_hashes(&proof),
            head: HeadJson::from_head(&head),
        }))
    }

    /// Consistency proof between two sizes (`to` at most the current size).
    pub async fn consistency(&self, from: u64, to: u64) -> PlaneResult<Option<ConsistencyJson>> {
        let state = self.state.lock().await;
        if from == 0 || from > to || to > state.tree.len() {
            return Ok(None);
        }
        let proof = state.tree.consistency_between(from, to)?;
        Ok(Some(ConsistencyJson {
            proof: encode_hashes(&proof),
        }))
    }

    /// Entries `[from, from + count)`.
    pub async fn entries(&self, from: u64, count: u64) -> Vec<String> {
        let state = self.state.lock().await;
        (from..from.saturating_add(count.min(MAX_LIST)).min(state.tree.len()))
            .filter_map(|i| state.tree.get(i).map(|e| B64.encode(e)))
            .collect()
    }

    fn publish_scope(&self, headers: &HeaderMap) -> Option<PublishScope> {
        let value = headers.get("authorization")?.to_str().ok()?;
        let token = B64.decode(value.strip_prefix("Bearer ")?.trim()).ok()?;
        let all = qxp_core::kdf::ct_eq(&token, &self.publish_secret[..]);
        let release = self
            .release_publish_secret
            .as_ref()
            .is_some_and(|secret| qxp_core::kdf::ct_eq(&token, &secret[..]));
        if all {
            Some(PublishScope::All)
        } else if release {
            Some(PublishScope::AppRelease)
        } else {
            None
        }
    }

    fn authorized(&self, headers: &HeaderMap) -> bool {
        self.publish_scope(headers) == Some(PublishScope::All)
    }
}

#[derive(Deserialize)]
struct TokenKeyQuery {
    context: u8,
    day: u32,
}

#[derive(Deserialize)]
struct AppReleaseQuery {
    platform: u8,
    version: String,
    size: u64,
}

#[derive(Deserialize)]
struct AppDelegationQuery {
    /// Hex id of the delegation (`release_delegation_id`).
    id: String,
    size: u64,
}

/// A release delegation or revocation entry, base64.
#[derive(Deserialize)]
struct ReleaseEntryBody {
    entry: String,
}

#[derive(Deserialize)]
struct ConsistencyQuery {
    from: u64,
    to: u64,
}

#[derive(Deserialize)]
struct EntriesQuery {
    from: u64,
    count: u64,
}

#[derive(Deserialize)]
struct HeadQuery {
    #[serde(default)]
    cosigned: u32,
}

/// Days the cosignatures of feed checkpoints are kept: the feed's default
/// retention of 7 days, plus one.
pub const FEED_COSIGNATURES_KEPT_DAYS: i32 = 8;

/// `POST /v2/vitrine/feed-cosign`.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct FeedCosignBody {
    /// Base64 wire body of the checkpoint.
    pub checkpoint: String,
    pub cosignatures: Vec<CosignatureJson>,
}

#[derive(Deserialize)]
struct FeedCosignaturesQuery {
    feed: u32,
    epoch: u64,
    size: u64,
}

#[derive(Deserialize)]
struct PublishBody {
    entries: Vec<String>,
}

/// An entry that passed the checks needing no database.
struct CheckedEntry {
    decoded: LogEntry,
    context: Option<i16>,
    day: Option<i32>,
    generation: Option<i16>,
    backup: Option<BackupColumns>,
    /// A map root: its epoch and the labels it adds.
    kt_epoch: Option<(i64, Vec<Vec<u8>>)>,
    /// A signed release entry and the label to add in the next map epoch.
    kt_pending: Option<ReleasePending>,
}

/// A release label and its map value.
pub type ReleasePending = (StoredLabel, [u8; 32]);

/// Outcome of a release-delegation lookup under a given head.
pub enum DelegationLookup {
    Under(Box<DelegationStatusJson>),
    /// No signed head has the requested size.
    NoHead,
    /// The requested head ends at an older map epoch than the current one.
    EpochMoved,
}

struct BackupColumns {
    log_id: Vec<u8>,
    version: i64,
    signature: Vec<u8>,
}

/// `POST /v2/vitrine/backup-version` (base64 fields).
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct BackupVersionBody {
    /// ML-DSA-44 key of the recovery words.
    pub public_key: String,
    pub version: u64,
    pub blob_sha256: String,
    pub signature: String,
}

/// `POST /v2/vitrine/key-revocation` (base64 fields).
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct KeyRevocationBody {
    /// SLH-DSA public key revoked.
    pub contact_key: String,
    pub signature: String,
}

#[derive(Deserialize)]
struct BackupVersionsQuery {
    /// Log id, base64url without padding.
    log: String,
    size: u64,
}

/// HTTP routes of the Vitrine.
pub fn router(vitrine: Arc<Vitrine>) -> Router {
    // The log is public: any page may read it (GET only, no credentials).
    let public = tower_http::cors::CorsLayer::new()
        .allow_origin(tower_http::cors::Any)
        .allow_methods([axum::http::Method::GET]);
    let reads = Router::new()
        .route("/v2/vitrine/head", get(head_handler))
        .route("/v2/vitrine/token-key", get(token_key_handler))
        .route("/v2/vitrine/app/entry", get(app_release_handler))
        .route("/v2/vitrine/app/delegation", get(app_delegation_handler))
        .route("/v2/vitrine/consistency", get(consistency_handler))
        .route("/v2/vitrine/entries", get(entries_handler))
        .route("/v2/vitrine/feed-cosignatures", get(feed_cosignatures_handler))
        .route("/v2/vitrine/backup-versions", get(backup_versions_handler))
        .route("/v2/vitrine/kt-epoch", get(kt::epoch_handler))
        .route("/v2/vitrine/healthz", get(healthz))
        .layer(public);
    reads
        .route("/v2/vitrine/publish", post(publish_handler))
        .route("/v2/vitrine/app/delegation", post(app_delegation_publish_handler))
        .route("/v2/vitrine/app/revocation", post(app_revocation_publish_handler))
        .route("/v2/vitrine/cosign", post(cosign_handler))
        .route("/v2/vitrine/feed-cosign", post(feed_cosign_handler))
        .route("/v2/vitrine/backup-version", post(backup_version_handler))
        .route("/v2/vitrine/key-revocation", post(key_revocation_handler))
        .route("/v2/vitrine/contact-key", post(kt::put_handler))
        .route("/v2/vitrine/kt-proof", post(kt::proof_handler))
        .with_state(vitrine)
}

impl Vitrine {
    /// A database lookup of a public route, or `None` (counted) when none
    /// was free within [`PUBLIC_LOOKUP_WAIT`].
    /// A request carrying the publication secret (another plane of this
    /// server) takes one of the internal lookups instead, not counted.
    async fn public_lookup(&self, headers: &HeaderMap) -> Option<tokio::sync::SemaphorePermit<'_>> {
        let internal = self.authorized(headers);
        let lookups = if internal { &self.internal_lookups } else { &self.public_lookups };
        let permit = tokio::time::timeout(PUBLIC_LOOKUP_WAIT, lookups.acquire()).await.ok().and_then(Result::ok);
        if permit.is_none() && !internal {
            self.public_lookups_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        permit
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

async fn head_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Query(q): Query<HeadQuery>) -> Response {
    // Its cosignatures come from the database.
    let Some(_lookup) = v.public_lookup(&headers).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match v.head_json(q.cosigned.min(MAX_WITNESSES as u32)).await {
        Ok(Some(head)) => Json(head).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn cosign_handler(State(v): State<Arc<Vitrine>>, Json(body): Json<CosignBody>) -> Response {
    match v.cosign(&body).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(PublishError::Unknown) => StatusCode::FORBIDDEN.into_response(),
        Err(PublishError::Invalid | PublishError::Conflict | PublishError::Revoked) => StatusCode::BAD_REQUEST.into_response(),
        Err(PublishError::Internal) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn feed_cosignatures_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Query(q): Query<FeedCosignaturesQuery>) -> Response {
    let Some(_lookup) = v.public_lookup(&headers).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match v.feed_cosignatures(q.feed, q.epoch, q.size).await {
        Ok(list) => Json(list).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn feed_cosign_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Json(body): Json<FeedCosignBody>) -> Response {
    if !v.authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match v.feed_cosign(&body).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(PublishError::Unknown) => StatusCode::FORBIDDEN.into_response(),
        Err(PublishError::Invalid | PublishError::Conflict | PublishError::Revoked) => StatusCode::BAD_REQUEST.into_response(),
        Err(PublishError::Internal) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn backup_version_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Json(body): Json<BackupVersionBody>) -> Response {
    if !v.authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match v.append_backup_version(&body).await {
        Ok(index) => Json(serde_json::json!({ "index": index })).into_response(),
        Err(PublishError::Invalid | PublishError::Unknown | PublishError::Revoked) => StatusCode::BAD_REQUEST.into_response(),
        Err(PublishError::Conflict) => StatusCode::CONFLICT.into_response(),
        Err(PublishError::Internal) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn key_revocation_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Json(body): Json<KeyRevocationBody>) -> Response {
    if !v.authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match v.revoke_contact_key(&body).await {
        Ok(epoch) => Json(serde_json::json!({ "epoch": epoch })).into_response(),
        Err(PublishError::Invalid | PublishError::Unknown | PublishError::Conflict | PublishError::Revoked) => StatusCode::BAD_REQUEST.into_response(),
        Err(PublishError::Internal) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn backup_versions_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Query(q): Query<BackupVersionsQuery>) -> Response {
    let Some(log_id) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(q.log.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(_lookup) = v.public_lookup(&headers).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match v.backup_versions(&log_id, q.size).await {
        Ok(Some(answer)) => Json(answer).into_response(),
        Ok(None) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn token_key_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Query(q): Query<TokenKeyQuery>) -> Response {
    let Some(_lookup) = v.public_lookup(&headers).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match v.token_key(q.context, q.day).await {
        Ok(Some(answer)) => Json(answer).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn app_release_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Query(q): Query<AppReleaseQuery>) -> Response {
    let (Some(platform), true) = (AppPlatform::from_code(q.platform), qxp_core::translog::valid_version(&q.version)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(_lookup) = v.public_lookup(&headers).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match v.app_release(platform, &q.version, q.size).await {
        Ok(Some(answer)) => Json(answer).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn app_delegation_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Query(q): Query<AppDelegationQuery>) -> Response {
    let Some(_lookup) = v.public_lookup(&headers).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(id) = hex::decode(q.id.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match v.app_delegation(&id, q.size).await {
        Ok(DelegationLookup::Under(answer)) => Json(answer).into_response(),
        Ok(DelegationLookup::NoHead) => StatusCode::NOT_FOUND.into_response(),
        Ok(DelegationLookup::EpochMoved) => StatusCode::CONFLICT.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Logs a release entry, then closes its map epoch so the next cosigned
/// head carries its effect. A failed close is retried by the epoch loop.
async fn publish_release_entry(v: &Vitrine, bytes: &[u8], revocation: bool) -> Result<(u64, u64), PublishError> {
    let index = if revocation {
        v.log_release_revocation(bytes).await?
    } else {
        v.log_release_delegation(bytes).await?
    };
    let epoch = match v.close_kt_epoch().await? {
        Some(epoch) => epoch,
        None => v.kt.lock().await.epoch,
    };
    Ok((index, epoch))
}

async fn app_delegation_publish_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Json(body): Json<ReleaseEntryBody>) -> Response {
    release_publish_response(v, headers, body, false).await
}

async fn app_revocation_publish_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Json(body): Json<ReleaseEntryBody>) -> Response {
    release_publish_response(v, headers, body, true).await
}

async fn release_publish_response(v: Arc<Vitrine>, headers: HeaderMap, body: ReleaseEntryBody, revocation: bool) -> Response {
    if !v.publish_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let scope = v.publish_scope(&headers);
    // The online publishing credential may log the delegation its index
    // needs, never a root revocation. The latter stays an operator action.
    if scope != Some(PublishScope::All) && (revocation || scope != Some(PublishScope::AppRelease)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(bytes) = B64.decode(body.entry.trim()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // The route and the signed entry kind must agree. In particular the
    // release credential cannot smuggle a root revocation through the
    // delegation route, and the general secret cannot swap them either.
    let expected = match LogEntry::decode(&bytes) {
        Ok(LogEntry::ReleaseDelegation { .. }) => !revocation,
        Ok(LogEntry::ReleaseRevocation { .. }) => revocation,
        _ => false,
    };
    if !expected {
        return if scope == Some(PublishScope::AppRelease) {
            StatusCode::UNAUTHORIZED.into_response()
        } else {
            StatusCode::BAD_REQUEST.into_response()
        };
    }
    match publish_release_entry(&v, &bytes, revocation).await {
        Ok((index, epoch)) => Json(serde_json::json!({ "index": index, "epoch": epoch })).into_response(),
        Err(PublishError::Revoked | PublishError::Conflict) => StatusCode::CONFLICT.into_response(),
        Err(PublishError::Invalid | PublishError::Unknown) => StatusCode::BAD_REQUEST.into_response(),
        Err(PublishError::Internal) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn consistency_handler(State(v): State<Arc<Vitrine>>, Query(q): Query<ConsistencyQuery>) -> Response {
    match v.consistency(q.from, q.to).await {
        Ok(Some(answer)) => Json(answer).into_response(),
        Ok(None) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn entries_handler(State(v): State<Arc<Vitrine>>, Query(q): Query<EntriesQuery>) -> Response {
    Json(v.entries(q.from, q.count).await).into_response()
}

async fn publish_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Json(body): Json<PublishBody>) -> Response {
    if !v.publish_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(scope) = v.publish_scope(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if body.entries.is_empty() || body.entries.len() > MAX_BATCH {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(entries) = body.entries.iter().map(|e| B64.decode(e.trim())).collect::<Result<Vec<_>, _>>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if scope == PublishScope::AppRelease
        && !entries
            .iter()
            .all(|entry| matches!(LogEntry::decode(entry), Ok(LogEntry::AppRelease { .. })))
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let published = if scope == PublishScope::AppRelease {
        v.append_app_releases(&entries).await
    } else {
        v.publish_batch(&entries).await
    };
    match published {
        Ok(indices) => Json(serde_json::json!({ "indices": indices })).into_response(),
        Err(PublishError::Invalid | PublishError::Unknown | PublishError::Revoked) => StatusCode::BAD_REQUEST.into_response(),
        Err(PublishError::Conflict) => StatusCode::CONFLICT.into_response(),
        Err(PublishError::Internal) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Client of the publication endpoint, used by the Guichet and the Poste.
pub struct Publisher {
    http: reqwest::Client,
    base: String,
    secret: Zeroizing<[u8; 32]>,
}

impl Publisher {
    pub fn new(vitrine_url: &str, secret: Zeroizing<[u8; 32]>) -> PlaneResult<Self> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|_| PlaneError::Vitrine("http client"))?;
        Ok(Self {
            http,
            base: format!("{}/v2/vitrine", vitrine_url.trim_end_matches('/')),
            secret,
        })
    }

    /// Publishes an entry; `Ok(index)` once it is in a signed head.
    pub async fn publish(&self, entry: &LogEntry) -> PlaneResult<u64> {
        self.publish_batch(std::slice::from_ref(entry))
            .await?
            .first()
            .copied()
            .ok_or(PlaneError::Vitrine("bad answer"))
    }

    /// Publishes entries in order under one signed head (at most
    /// `MAX_BATCH` per request); `Ok(indices)` once they are in it.
    pub async fn publish_batch(&self, entries: &[LogEntry]) -> PlaneResult<Vec<u64>> {
        let mut indices = Vec::with_capacity(entries.len());
        for chunk in entries.chunks(MAX_BATCH) {
            indices.extend(self.publish_chunk(chunk).await?);
        }
        Ok(indices)
    }

    async fn publish_chunk(&self, entries: &[LogEntry]) -> PlaneResult<Vec<u64>> {
        let encoded: Vec<String> = entries.iter().map(|e| B64.encode(e.encode())).collect();
        let response = self
            .http
            .post(format!("{}/publish", self.base))
            .header("authorization", format!("Bearer {}", B64.encode(&self.secret[..])))
            .json(&serde_json::json!({ "entries": encoded }))
            .send()
            .await
            .map_err(|_| PlaneError::Vitrine("unreachable"))?;
        match response.status() {
            StatusCode::OK => {
                let v: serde_json::Value = response.json().await.map_err(|_| PlaneError::Vitrine("bad answer"))?;
                let indices = v
                    .get("indices")
                    .and_then(serde_json::Value::as_array)
                    .ok_or(PlaneError::Vitrine("bad answer"))?
                    .iter()
                    .map(|i| i.as_u64().ok_or(PlaneError::Vitrine("bad answer")))
                    .collect::<PlaneResult<Vec<_>>>()?;
                if indices.len() != entries.len() {
                    return Err(PlaneError::Vitrine("bad answer"));
                }
                Ok(indices)
            }
            StatusCode::CONFLICT => Err(PlaneError::Vitrine("conflicting entry")),
            _ => Err(PlaneError::Vitrine("refused")),
        }
    }
}

impl Publisher {
    /// Forwards a backup version to the Vitrine; `Ok(index)` once it is in
    /// a signed head.
    pub async fn backup_version(&self, body: &BackupVersionBody) -> Result<u64, PublishError> {
        let response = self
            .http
            .post(format!("{}/backup-version", self.base))
            .header("authorization", format!("Bearer {}", B64.encode(&self.secret[..])))
            .json(body)
            .send()
            .await
            .map_err(|_| PublishError::Internal)?;
        match response.status() {
            StatusCode::OK => {
                let v: serde_json::Value = response.json().await.map_err(|_| PublishError::Internal)?;
                v.get("index").and_then(serde_json::Value::as_u64).ok_or(PublishError::Internal)
            }
            StatusCode::BAD_REQUEST => Err(PublishError::Invalid),
            StatusCode::CONFLICT => Err(PublishError::Conflict),
            _ => Err(PublishError::Internal),
        }
    }

    /// Forwards a contact-key revocation to the Vitrine; `Ok(epoch)` once
    /// it waits for the epoch after `epoch`.
    pub async fn key_revocation(&self, body: &KeyRevocationBody) -> Result<u64, PublishError> {
        let response = self
            .http
            .post(format!("{}/key-revocation", self.base))
            .header("authorization", format!("Bearer {}", B64.encode(&self.secret[..])))
            .json(body)
            .send()
            .await
            .map_err(|_| PublishError::Internal)?;
        match response.status() {
            StatusCode::OK => {
                let v: serde_json::Value = response.json().await.map_err(|_| PublishError::Internal)?;
                v.get("epoch").and_then(serde_json::Value::as_u64).ok_or(PublishError::Internal)
            }
            StatusCode::BAD_REQUEST => Err(PublishError::Invalid),
            _ => Err(PublishError::Internal),
        }
    }

    /// Publishes a release delegation or revocation, signed by the root;
    /// `Ok(epoch)` once its map epoch is logged.
    pub async fn release_entry(&self, bytes: &[u8], revocation: bool) -> Result<u64, PublishError> {
        let path = if revocation { "app/revocation" } else { "app/delegation" };
        let response = self
            .http
            .post(format!("{}/{path}", self.base))
            .header("authorization", format!("Bearer {}", B64.encode(&self.secret[..])))
            .json(&serde_json::json!({ "entry": B64.encode(bytes) }))
            .send()
            .await
            .map_err(|_| PublishError::Internal)?;
        match response.status() {
            StatusCode::OK => {
                let v: serde_json::Value = response.json().await.map_err(|_| PublishError::Internal)?;
                v.get("epoch").and_then(serde_json::Value::as_u64).ok_or(PublishError::Internal)
            }
            StatusCode::BAD_REQUEST => Err(PublishError::Invalid),
            StatusCode::CONFLICT => Err(PublishError::Revoked),
            _ => Err(PublishError::Internal),
        }
    }

    /// Forwards a contact-key entry to the Vitrine; `Ok(epoch)` once it
    /// waits for the epoch after `epoch`.
    pub async fn contact_key(&self, body: &ContactKeyBody) -> Result<u64, PublishError> {
        let response = self
            .http
            .post(format!("{}/contact-key", self.base))
            .header("authorization", format!("Bearer {}", B64.encode(&self.secret[..])))
            .json(body)
            .send()
            .await
            .map_err(|_| PublishError::Internal)?;
        match response.status() {
            StatusCode::OK => {
                let v: serde_json::Value = response.json().await.map_err(|_| PublishError::Internal)?;
                v.get("epoch").and_then(serde_json::Value::as_u64).ok_or(PublishError::Internal)
            }
            StatusCode::BAD_REQUEST => Err(PublishError::Invalid),
            StatusCode::CONFLICT => Err(PublishError::Conflict),
            _ => Err(PublishError::Internal),
        }
    }

    /// What the latest key-transparency map holds under a label: its
    /// epoch and the encoded proof.
    pub async fn kt_proof(&self, label: &[u8; 32]) -> PlaneResult<(u64, Vec<u8>)> {
        let response = self
            .http
            .post(format!("{}/kt-proof", self.base))
            .header("authorization", format!("Bearer {}", B64.encode(&self.secret[..])))
            .json(&KtProofQuery { label: B64.encode(label) })
            .send()
            .await
            .map_err(|_| PlaneError::Vitrine("unreachable"))?;
        if response.status() != StatusCode::OK {
            return Err(PlaneError::Vitrine("kt proof refused"));
        }
        let answer: KtProofJson = response.json().await.map_err(|_| PlaneError::Vitrine("bad answer"))?;
        Ok((answer.epoch, B64.decode(answer.proof).map_err(|_| PlaneError::Vitrine("bad answer"))?))
    }

    /// Stores the cosignatures of a feed checkpoint in the Vitrine, within
    /// `timeout_ms`.
    pub async fn feed_cosign(&self, body: &FeedCosignBody, timeout_ms: u64) -> PlaneResult<()> {
        let response = self
            .http
            .post(format!("{}/feed-cosign", self.base))
            .header("authorization", format!("Bearer {}", B64.encode(&self.secret[..])))
            .timeout(std::time::Duration::from_millis(timeout_ms))
            .json(body)
            .send()
            .await
            .map_err(|_| PlaneError::Vitrine("unreachable"))?;
        if response.status() == StatusCode::NO_CONTENT {
            Ok(())
        } else {
            Err(PlaneError::Vitrine("feed cosignatures refused"))
        }
    }
}

async fn healthz(State(vitrine): State<Arc<Vitrine>>, headers: HeaderMap) -> Response {
    let Some(_lookup) = vitrine.public_lookup(&headers).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    crate::health_response(crate::database_answers(&vitrine.pool).await && !vitrine.failing.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{provision, RoleSpec, Schema};
    use qxp_core::translog::{contact_key_revocation, kt_put_label};
    use sqlx::Connection as _;

    /// The path of signed entries sets no label a client or a contact key
    /// owns, and then logs nothing either.
    #[tokio::test]
    async fn a_signed_entry_sets_only_a_label_of_its_kind() {
        let url = std::env::var("QXP_TEST_POSTGRES_URL").expect("this test needs a real PostgreSQL server");
        let (server, _) = url.rsplit_once('/').unwrap();
        let tag: String = qxp_core::kdf::random::<6>().unwrap().iter().map(|b| format!("{b:02x}")).collect();
        let prefix = std::env::var("QXP_TEST_DB_PREFIX").unwrap_or_else(|_| "qxp_test".into());
        let name = format!("{prefix}_{tag}");
        let role = format!("{name}_vitrine");
        let mut admin = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut admin).await.unwrap();
        let mut inside = sqlx::PgConnection::connect(&format!("{server}/{name}")).await.unwrap();
        provision(&mut inside, &name, &[RoleSpec { schema: Schema::Vitrine, role: &role, password: &tag }]).await.unwrap();
        inside.close().await.unwrap();

        let (scheme, rest) = server.split_once("://").unwrap();
        let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
        let keys = VitrineKeys { log: IdentityKey::generate().unwrap(), publish: Zeroizing::new([1; 32]), release_publish: None };
        let vitrine = Vitrine::start(&format!("{scheme}://{role}:{tag}@{host}/{name}"), keys, true, &[], None).await.unwrap();
        let entry = LogEntry::SignedConfig { seq: 1, digest: [7; 32] };
        let append = async |label: StoredLabel| {
            let checked = CheckedEntry {
                decoded: entry.clone(),
                context: None,
                day: None,
                generation: None,
                backup: None,
                kt_epoch: None,
                kt_pending: Some((label, KT_REVOKED)),
            };
            vitrine.append_checked(&[entry.encode()], vec![checked]).await
        };
        for label in [kt_put_label(&[1; 32]), contact_key_revocation(&[1; 32])] {
            assert_eq!(append(label).await, Err(PublishError::Invalid));
            assert_eq!(vitrine.head().await.tree_size, 0);
        }
        assert_eq!(append(release_revoked_label(&[1; 32])).await, Ok(vec![0]));

        vitrine.pool.close().await;
        for statement in [format!("DROP DATABASE {name} WITH (FORCE)"), format!("DROP ROLE {role}")] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(statement)).execute(&mut admin).await.unwrap();
        }
    }
}

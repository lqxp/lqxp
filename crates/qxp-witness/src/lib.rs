//! Witnesses of the three QxChat logs, in the spirit of C2SP
//! `tlog-witness`: a witness remembers the last head it cosigned, accepts a
//! new one only when the log's own signature verifies and a consistency
//! proof shows that it extends that head, and then cosigns it with its own
//! ML-DSA-65 key (no Ed25519). Clients configured with witness
//! keys and a threshold refuse heads without enough cosignatures, so a
//! split view needs the witnesses' collusion, not only the operator's.
//!
//! The same code runs in two places: inside the server as its local
//! witness, and in the `qxp-witness` program that people other than the
//! operator run on their own hosts. Only the second protects clients from
//! a hostile operator, who holds the local witness key.
//!
//! * [`Witness`]: the Vitrine log, pulled from its public API; the
//!   cosignature goes to `POST /v2/vitrine/cosign`. Before it cosigns, the
//!   witness also replays every key-transparency epoch the new entries log
//!   (`KtMap`): it adds the epoch's labels to its own copy of the map,
//!   refuses a label set twice, and checks the logged count and root. So
//!   the map only grows, and a label keeps the value it was first given.
//! * [`FeedWitness`]: feed checkpoints, pushed by the Poste with a
//!   consistency proof from the last one cosigned before the checkpoint
//!   goes out (as in `tlog-witness`, where the log submits to the
//!   witness), so a client that requires the cosignature does not wait
//!   for a poll. [`FeedPusher`] is the Poste's side of that exchange.
//! * [`ChannelWitness`]: heads of the public channel log, cosigned only
//!   on an entry boundary; [`ChannelPuller`] fetches them from the Poste.
//!
//! The state files are written (fsync, then atomic rename) BEFORE a
//! cosignature leaves the process: after a crash the witness never cosigns
//! a head that does not extend one it already cosigned. They hold one head
//! per log and nothing about users.

pub mod node;

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::channel::{ChannelCheckpoint, ChannelCosignature, Leaf};
use qxp_core::checkpoint::{feed_cosigned_message, SignedCheckpoint, FEED_COSIGNATURE_SIG_CONTEXT};
use qxp_core::sig::{MlDsa65Key, MlDsa65Public};
use qxp_core::ktmap::KtMap;
use qxp_core::merkle::{self, CompactRange};
use qxp_core::translog::{self, cosigned_message, ConsistencyJson, CosignatureJson, HeadJson, LogEntry, LogHead, COSIGNATURE_SIG_CONTEXT};
use serde::{Deserialize, Serialize};

/// Errors of a witness. Nothing is cosigned after any of them.
#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("core: {0}")]
    Core(#[from] qxp_core::CoreError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// The log server is unreachable, refused, or shows an inconsistent log.
    #[error("log: {0}")]
    Remote(&'static str),
    /// A witness answered that the checkpoint does not extend the last one
    /// it cosigned.
    #[error("log: checkpoint refused by the witness")]
    Refused,
    #[error("state: {0}")]
    State(&'static str),
}

pub type WitnessResult<T> = Result<T, WitnessError>;

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// `POST /v2/vitrine/cosign`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CosignBody {
    /// Base64 ML-DSA-65 key of the witness.
    pub witness: String,
    pub tree_size: u64,
    pub root: String,
    pub time_ms: u64,
    pub signature: String,
}

/// Answer of `GET /v2/vitrine/kt-epoch`: the entries an epoch added,
/// `label ‖ commitment` base64, ordered by label from `from`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KtEpochJson {
    pub entries: Vec<String>,
}

/// What a witness remembers: the last head it cosigned.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessState {
    pub tree_size: u64,
    pub root: String,
}

/// A witness cosigns an unchanged head again once its last cosignature
/// is this old, so that a reader can tell a quiet log from a view the
/// server stopped updating for it: readers refuse heads whose witnesses
/// all cosigned long ago.
pub const RECOSIGN_MS: u64 = 10 * 60_000;

/// Outcome of one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The head was cosigned (new size).
    Cosigned(u64),
    /// Nothing new since the last cosigned head.
    Unchanged,
}

/// A witness.
pub struct Witness {
    key: MlDsa65Key,
    log_key: Vec<u8>,
    vitrine_url: String,
    state_file: PathBuf,
    http: reqwest::Client,
    /// Offline root of release delegations and revocations.
    release_root: Option<[u8; qxp_core::sig::SLHDSA_PK_LEN]>,
    /// Rebuilt from the whole log after a restart or a refusal.
    kt: tokio::sync::Mutex<Option<KtAudit>>,
    /// The last cosignature this witness posted.
    latest: std::sync::Mutex<Option<CosignBody>>,
    /// `Authorization` of its reads when it runs in the Vitrine's process.
    authorization: Option<String>,
}

/// The log and key-transparency map as far as a witness replayed them.
#[derive(Default)]
struct KtAudit {
    range: CompactRange,
    map: KtMap,
    epoch: u64,
    /// Signed release entries since the last map epoch: label and value.
    release_pending: std::collections::BTreeMap<translog::StoredLabel, [u8; 32]>,
}

/// Loads (or with `create`, makes) the witness key: a 32-byte ML-DSA-65
/// seed in a mode-0600 file.
pub fn load_key(path: &Path, create: bool) -> WitnessResult<MlDsa65Key> {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    match std::fs::metadata(path) {
        Ok(meta) => {
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(WitnessError::State("witness key file readable by group or others"));
            }
            if meta.len() != 32 {
                return Err(WitnessError::State("witness key file of the wrong length"));
            }
            std::fs::File::open(path)?.read_exact(&mut seed[..])?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            seed.copy_from_slice(&qxp_core::kdf::random::<32>()?);
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
            }
            // create_new: never overwrite a key created concurrently.
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
            file.write_all(&seed[..])?;
            file.sync_all()?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(WitnessError::State("witness key file missing")),
        Err(e) => return Err(e.into()),
    }
    Ok(MlDsa65Key::from_seed(&seed))
}

/// Writes `value` to `path`: temporary file, fsync, atomic rename, fsync of
/// the directory.
fn store_json<T: Serialize>(path: &Path, value: &T) -> WitnessResult<()> {
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&serde_json::to_vec(value).map_err(|_| WitnessError::State("json"))?)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            // Best effort: the rename is already durable on most file
            // systems once the file itself was synced.
            let _ = d.sync_all();
        }
    }
    Ok(())
}

impl Witness {
    pub fn new(key: MlDsa65Key, log_key: Vec<u8>, vitrine_url: &str, state_file: PathBuf) -> WitnessResult<Self> {
        Ok(Self {
            key,
            log_key,
            vitrine_url: vitrine_url.trim_end_matches('/').to_owned(),
            state_file,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|_| WitnessError::Remote("http client"))?,
            release_root: None,
            kt: tokio::sync::Mutex::new(None),
            latest: std::sync::Mutex::new(None),
            authorization: None,
        })
    }

    /// Verifies release entries from the offline root. A log containing
    /// one is never cosigned by a witness without this key.
    #[must_use]
    pub fn release_root(mut self, root: [u8; qxp_core::sig::SLHDSA_PK_LEN]) -> Self {
        self.release_root = Some(root);
        self
    }

    /// Reads the log as a plane of the same server (`secret`: the
    /// publication secret): the Vitrine serves it from its internal share,
    /// so a public flood does not delay the local witness.
    #[must_use]
    pub fn internal(mut self, secret: &[u8]) -> Self {
        self.authorization = Some(format!("Bearer {}", B64.encode(secret)));
        self
    }

    /// Base64 public key (what the Vitrine and clients configure).
    #[must_use]
    pub fn public(&self) -> String {
        B64.encode(self.key.public())
    }

    fn load_state(&self) -> WitnessResult<WitnessState> {
        match std::fs::read(&self.state_file) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| WitnessError::State("witness state file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(WitnessState::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn store_state(&self, state: &WitnessState) -> WitnessResult<()> {
        store_json(&self.state_file, state)
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> WitnessResult<T> {
        let mut request = self.http.get(format!("{}{path}", self.vitrine_url));
        if let Some(authorization) = &self.authorization {
            request = request.header("authorization", authorization);
        }
        let response = request
            .send()
            .await
            .map_err(|_| WitnessError::Remote("unreachable"))?;
        if !response.status().is_success() {
            return Err(WitnessError::Remote("refused"));
        }
        response.json().await.map_err(|_| WitnessError::Remote("bad answer"))
    }

    /// Verifies the current head against the last cosigned one and
    /// cosigns it. An inconsistent log is an error and nothing is signed.
    pub async fn step(&self) -> WitnessResult<Step> {
        let answer: HeadJson = self.get("/v2/vitrine/head").await?;
        let head: LogHead = answer.to_head()?;
        head.verify(&self.log_key)?;
        let last = self.load_state()?;
        if head.tree_size < last.tree_size {
            tracing::error!(seen = last.tree_size, shown = head.tree_size, "vitrine log rolled back");
            return Err(WitnessError::Remote("log rolled back"));
        }
        if last.tree_size > 0 {
            let last_root: [u8; 32] = B64
                .decode(&last.root)
                .map_err(|_| WitnessError::State("witness state file"))?
                .try_into()
                .map_err(|_| WitnessError::State("witness state file"))?;
            let proof: ConsistencyJson = if head.tree_size == last.tree_size {
                ConsistencyJson { proof: Vec::new() }
            } else {
                self.get(&format!("/v2/vitrine/consistency?from={}&to={}", last.tree_size, head.tree_size))
                    .await?
            };
            let older = LogHead {
                tree_size: last.tree_size,
                root: last_root,
                time_ms: 0,
                signature: Vec::new(),
            };
            if translog::verify_extends(&older, &head, &proof).is_err()
                || (head.tree_size == last.tree_size && head.root != last_root)
            {
                tracing::error!(size = head.tree_size, "vitrine log fork: not cosigned");
                return Err(WitnessError::Remote("log fork"));
            }
            if head.tree_size == last.tree_size && self.cosigned_since(&answer, now_ms().saturating_sub(RECOSIGN_MS)) {
                return Ok(Step::Unchanged);
            }
        }
        let mut kt = self.kt.lock().await;
        let audit = kt.take().unwrap_or_default();
        *kt = Some(self.audit_kt(audit, &head).await?);
        drop(kt);
        // Remember first, then sign and submit.
        self.store_state(&WitnessState {
            tree_size: head.tree_size,
            root: B64.encode(head.root),
        })?;
        let time_ms = now_ms();
        let signature = self.key.sign(
            &cosigned_message(&self.log_key, head.tree_size, &head.root, time_ms),
            COSIGNATURE_SIG_CONTEXT,
        )?;
        let body = CosignBody {
            witness: self.public(),
            tree_size: head.tree_size,
            root: B64.encode(head.root),
            time_ms,
            signature: B64.encode(signature),
        };
        let response = self
            .http
            .post(format!("{}/v2/vitrine/cosign", self.vitrine_url))
            .json(&body)
            .send()
            .await
            .map_err(|_| WitnessError::Remote("unreachable"))?;
        if !response.status().is_success() {
            return Err(WitnessError::Remote("cosignature refused"));
        }
        if let Ok(mut latest) = self.latest.lock() {
            *latest = Some(body);
        }
        Ok(Step::Cosigned(head.tree_size))
    }

    /// Replays the entries up to `head`: they must hash to its root, and
    /// each map epoch they log must follow the previous one and add only
    /// new labels, ending on the logged count and root.
    async fn audit_kt(&self, mut audit: KtAudit, head: &LogHead) -> WitnessResult<KtAudit> {
        if head.tree_size < audit.range.size() {
            return Err(WitnessError::Remote("log rolled back"));
        }
        while audit.range.size() < head.tree_size {
            let from = audit.range.size();
            let count = (head.tree_size - from).min(translog::MAX_LIST);
            let page: Vec<String> = self.get(&format!("/v2/vitrine/entries?from={from}&count={count}")).await?;
            let entries = translog::decode_entries(&page)?;
            if entries.is_empty() {
                return Err(WitnessError::Remote("entries missing"));
            }
            for entry in entries.iter().take(usize::try_from(count).unwrap_or(usize::MAX)) {
                audit.range.append(merkle::leaf_hash(entry))?;
                match LogEntry::decode(entry) {
                    Ok(LogEntry::ReleaseDelegation { delegation }) => {
                        let root = self.release_root.ok_or(WitnessError::Remote("release root key not configured"))?;
                        translog::release_delegation_entry(&root, &delegation)?;
                        let id = translog::release_delegation_id(&delegation);
                        audit.release_pending.insert(
                            translog::release_delegation_label(&id),
                            translog::release_delegation_digest(&delegation),
                        );
                    }
                    Ok(LogEntry::ReleaseRevocation { id, .. }) => {
                        let root = self.release_root.ok_or(WitnessError::Remote("release root key not configured"))?;
                        let revocation = translog::verify_release_revocation(entry, &root)?;
                        if audit
                            .release_pending
                            .insert(translog::release_revoked_label(&id), translog::release_revocation_digest(&revocation))
                            .is_some()
                        {
                            return Err(WitnessError::Remote("release label logged twice in one epoch"));
                        }
                    }
                    Ok(LogEntry::KtMap { epoch, count, root }) => {
                        self.replay_kt_epoch(&mut audit, epoch, count, &root).await?;
                    }
                    _ => {}
                }
            }
        }
        if audit.range.root() != head.root {
            tracing::error!(size = head.tree_size, "vitrine entries do not match the head: not cosigned");
            return Err(WitnessError::Remote("log fork"));
        }
        Ok(audit)
    }

    async fn replay_kt_epoch(&self, audit: &mut KtAudit, epoch: u64, count: u64, root: &[u8; 32]) -> WitnessResult<()> {
        if epoch != audit.epoch + 1 {
            tracing::error!(epoch, after = audit.epoch, "kt epoch out of sequence: not cosigned");
            return Err(WitnessError::Remote("kt epoch out of sequence"));
        }
        let mut from = 0u64;
        loop {
            let page: KtEpochJson = self.get(&format!("/v2/vitrine/kt-epoch?epoch={epoch}&from={from}")).await?;
            for entry in translog::decode_entries(&page.entries)? {
                let Ok(pair) = <[u8; 64]>::try_from(entry.as_slice()) else {
                    return Err(WitnessError::Remote("bad kt entry"));
                };
                let (label, value) = pair.split_at(32);
                let (Ok(label), Ok(value)) = (<[u8; 32]>::try_from(label), <[u8; 32]>::try_from(value)) else {
                    return Err(WitnessError::Remote("bad kt entry"));
                };
                if audit.map.insert(&label, &value).is_err() {
                    tracing::error!(epoch, "kt label set twice: not cosigned");
                    return Err(WitnessError::Remote("kt label set twice"));
                }
            }
            if (page.entries.len() as u64) < translog::MAX_LIST {
                break;
            }
            from += translog::MAX_LIST;
        }
        if audit.map.len() != count || audit.map.root() != *root {
            tracing::error!(epoch, "kt map root does not match its epoch: not cosigned");
            return Err(WitnessError::Remote("kt map mismatch"));
        }
        for (label, value) in std::mem::take(&mut audit.release_pending) {
            if audit.map.prove(&label).verify(&label, root)? != Some(value) {
                tracing::error!(epoch, "release entry missing from its map epoch: not cosigned");
                return Err(WitnessError::Remote("release entry missing from map epoch"));
            }
        }
        audit.epoch = epoch;
        Ok(())
    }

    /// The last cosignature posted.
    #[must_use]
    pub fn latest(&self) -> Option<CosignBody> {
        self.latest.lock().ok()?.clone()
    }

    /// Whether `head` carries a cosignature of this witness made at `since`
    /// or later.
    fn cosigned_since(&self, head: &HeadJson, since: u64) -> bool {
        let me = self.public();
        head.cosignatures.iter().any(|c| c.witness == me && c.time_ms >= since)
    }

    /// Runs [`Witness::step`] every `interval`, and at once on each new
    /// head size from `heads` (the in-process Vitrine), until the process
    /// exits.
    pub async fn run(&self, interval: Duration, mut heads: Option<tokio::sync::watch::Receiver<u64>>) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let mut closed = false;
            match heads.as_mut() {
                Some(rx) => tokio::select! {
                    _ = ticker.tick() => {}
                    changed = rx.changed() => closed = changed.is_err(),
                },
                None => {
                    ticker.tick().await;
                }
            }
            if closed {
                heads = None;
            }
            match self.step().await {
                Ok(Step::Cosigned(size)) => tracing::info!(size, "head cosigned"),
                Ok(Step::Unchanged) => {}
                Err(e) => tracing::error!(error = %e, "witness step failed"),
            }
        }
    }
}

/// What the feed witness remembers: the last checkpoint it cosigned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedWitnessState {
    pub feed_id: u32,
    pub epoch: u64,
    pub first_seq: u64,
    pub tree_size: u64,
    pub root: [u8; 32],
}

/// Witness of the feed checkpoints, called by the Poste.
pub struct FeedWitness {
    key: MlDsa65Key,
    checkpoint_key: MlDsa65Public,
    state_file: PathBuf,
    last: std::sync::Mutex<Option<FeedWitnessState>>,
}

impl FeedWitness {
    pub fn new(key: MlDsa65Key, checkpoint_key: MlDsa65Public, state_file: PathBuf) -> WitnessResult<Self> {
        let last = match std::fs::read(&state_file) {
            Ok(bytes) => Some(serde_json::from_slice(&bytes).map_err(|_| WitnessError::State("feed witness state file"))?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            key,
            checkpoint_key,
            state_file,
            last: std::sync::Mutex::new(last),
        })
    }

    /// Base64 public key.
    #[must_use]
    pub fn public(&self) -> String {
        B64.encode(self.key.public())
    }

    /// The last checkpoint cosigned.
    pub fn last(&self) -> Option<FeedWitnessState> {
        self.last.lock().ok()?.clone()
    }

    /// Size of the last checkpoint cosigned in `epoch`: the Poste proves
    /// the next one consistent with it.
    pub fn last_size(&self, epoch: u64) -> Option<u64> {
        let last = self.last.lock().ok()?;
        last.as_ref().filter(|l| l.epoch == epoch).map(|l| l.tree_size)
    }

    /// Cosigns `cp` if it is signed by the feed key and extends the last
    /// checkpoint cosigned (`proof`: consistency from that one's size, in
    /// the same epoch). Anything else is refused and nothing is signed.
    pub fn cosign(&self, cp: &SignedCheckpoint, proof: &[[u8; 32]]) -> WitnessResult<CosignatureJson> {
        SignedCheckpoint::verify(&cp.encode()?, &self.checkpoint_key)?;
        let mut last = self.last.lock().map_err(|_| WitnessError::State("feed witness lock"))?;
        if let Some(l) = last.as_ref() {
            extends(l, cp, proof)?;
        }
        let next = FeedWitnessState {
            feed_id: cp.feed_id,
            epoch: cp.epoch,
            first_seq: cp.first_seq,
            tree_size: cp.tree_size,
            root: cp.root,
        };
        // Remember first, then sign.
        store_json(&self.state_file, &next)?;
        *last = Some(next);
        let time_ms = now_ms();
        let signature = self.key.sign(&feed_cosigned_message(cp, time_ms), FEED_COSIGNATURE_SIG_CONTEXT)?;
        Ok(CosignatureJson {
            witness: self.public(),
            time_ms,
            signature: B64.encode(signature),
        })
    }
}

/// `POST /add-checkpoint` of a witness: a feed checkpoint with a
/// consistency proof from `old_size`, the size the Poste believes the
/// witness last cosigned in the checkpoint's epoch (0: none).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddCheckpoint {
    /// Base64 wire body of the signed checkpoint.
    pub checkpoint: String,
    pub old_size: u64,
    pub proof: Vec<String>,
}

/// Answer 409 of `POST /add-checkpoint`: the size the witness last
/// cosigned in that epoch, to prove the next checkpoint from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SizeJson {
    pub size: u64,
}

/// What a witness does with an [`AddCheckpoint`].
#[derive(Debug)]
pub enum Added {
    Cosigned(CosignatureJson),
    /// `old_size` is not what the witness holds: nothing was checked.
    Conflict(u64),
}

impl FeedWitness {
    /// Cosigns a pushed checkpoint (see [`FeedWitness::cosign`]).
    pub fn add_checkpoint(&self, request: &AddCheckpoint) -> WitnessResult<Added> {
        let body = B64.decode(request.checkpoint.trim()).map_err(|_| WitnessError::State("checkpoint not base64"))?;
        let cp = SignedCheckpoint::verify(&body, &self.checkpoint_key)?;
        let held = self.last_size(cp.epoch).unwrap_or(0);
        if request.old_size != held {
            return Ok(Added::Conflict(held));
        }
        let proof = translog::decode_hashes(&request.proof)?;
        Ok(Added::Cosigned(self.cosign(&cp, &proof)?))
    }
}

/// How long the Poste waits for a remote witness: a checkpoint is
/// published with the cosignatures that came back in time.
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// The Poste's side of a remote feed witness: it pushes each checkpoint
/// with a proof from the size the witness last cosigned, learnt from its
/// answers (a 409 after a restart of either side costs one checkpoint).
pub struct FeedPusher {
    url: String,
    http: reqwest::Client,
    /// Epoch and size of the last checkpoint the witness cosigned.
    held: std::sync::Mutex<(u64, u64)>,
    /// When the Poste last offered it what it missed.
    caught_up: std::sync::Mutex<Option<std::time::Instant>>,
}

/// Shortest time between two offers of what a witness missed: one that
/// refuses them too saw a fork, and is not asked again and again.
pub const CATCH_UP_EVERY: Duration = Duration::from_secs(60);

impl FeedPusher {
    /// `url`: base of the witness, e.g. `https://witness.example`.
    pub fn new(url: &str) -> WitnessResult<Self> {
        Ok(Self {
            url: format!("{}/add-checkpoint", url.trim_end_matches('/')),
            http: reqwest::Client::builder().timeout(PUSH_TIMEOUT).build().map_err(|_| WitnessError::Remote("http client"))?,
            held: std::sync::Mutex::new((0, 0)),
            caught_up: std::sync::Mutex::new(None),
        })
    }

    /// Whether to offer the witness what it missed now (then not again
    /// before [`CATCH_UP_EVERY`]).
    pub fn catch_up_due(&self) -> bool {
        let Ok(mut last) = self.caught_up.lock() else { return false };
        let due = last.is_none_or(|at| at.elapsed() >= CATCH_UP_EVERY);
        if due {
            *last = Some(std::time::Instant::now());
        }
        due
    }

    /// The size to prove the next checkpoint of `epoch` from.
    pub fn held_size(&self, epoch: u64) -> u64 {
        self.held.lock().map_or(0, |h| if h.0 == epoch { h.1 } else { 0 })
    }

    fn hold(&self, epoch: u64, size: u64) {
        if let Ok(mut h) = self.held.lock() {
            *h = (epoch, size);
        }
    }

    /// Pushes `cp` with a consistency `proof` from `old_size`.
    pub async fn push(&self, cp: &SignedCheckpoint, old_size: u64, proof: &[[u8; 32]]) -> WitnessResult<CosignatureJson> {
        let request = AddCheckpoint { checkpoint: B64.encode(cp.encode()?), old_size, proof: translog::encode_hashes(proof) };
        let response = self.http.post(&self.url).json(&request).send().await.map_err(|_| WitnessError::Remote("witness unreachable"))?;
        match response.status() {
            reqwest::StatusCode::OK => {
                let cosignature: CosignatureJson = response.json().await.map_err(|_| WitnessError::Remote("bad witness answer"))?;
                self.hold(cp.epoch, cp.tree_size);
                Ok(cosignature)
            }
            reqwest::StatusCode::CONFLICT => {
                let held: SizeJson = response.json().await.map_err(|_| WitnessError::Remote("bad witness answer"))?;
                self.hold(cp.epoch, held.size);
                Err(WitnessError::Remote("witness holds another size"))
            }
            reqwest::StatusCode::FORBIDDEN => Err(WitnessError::Refused),
            _ => Err(WitnessError::Remote("the witness failed")),
        }
    }
}

/// Whether `cp` extends `last`: same feed, a later epoch that starts where
/// it ends, or the same epoch grown with a valid consistency proof.
fn extends(last: &FeedWitnessState, cp: &SignedCheckpoint, proof: &[[u8; 32]]) -> WitnessResult<()> {
    let fork = Err(WitnessError::State("feed checkpoint does not extend the cosigned one"));
    if cp.feed_id != last.feed_id || cp.epoch < last.epoch {
        return fork;
    }
    if cp.epoch > last.epoch {
        // Exactly at the end: positions skipped would be in no cosigned
        // checkpoint, and a deposit acknowledged there could be dropped
        // without any proof of it. The Poste rotates only once the final
        // head of the epoch is published, and cosigned with it.
        return if cp.first_seq == last.first_seq.saturating_add(last.tree_size) { Ok(()) } else { fork };
    }
    if cp.first_seq != last.first_seq || cp.tree_size < last.tree_size {
        return fork;
    }
    if cp.tree_size == last.tree_size {
        return if qxp_core::kdf::ct_eq(&cp.root, &last.root) { Ok(()) } else { fork };
    }
    if last.tree_size == 0 {
        return Ok(());
    }
    qxp_core::merkle::verify_consistency(last.tree_size, &last.root, cp.tree_size, &cp.root, proof).or(fork)
}

/// What the channel witness remembers: the last channel head it cosigned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelWitnessState {
    pub channel: [u8; 32],
    pub tree_size: u64,
    pub root: [u8; 32],
}

/// Witness of the channel checkpoints, called by the Poste.
pub struct ChannelWitness {
    key: MlDsa65Key,
    checkpoint_key: MlDsa65Public,
    state_file: PathBuf,
    last: std::sync::Mutex<Option<ChannelWitnessState>>,
}

impl ChannelWitness {
    pub fn new(key: MlDsa65Key, checkpoint_key: MlDsa65Public, state_file: PathBuf) -> WitnessResult<Self> {
        let last = match std::fs::read(&state_file) {
            Ok(bytes) => Some(serde_json::from_slice(&bytes).map_err(|_| WitnessError::State("channel witness state file"))?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Self { key, checkpoint_key, state_file, last: std::sync::Mutex::new(last) })
    }

    /// A witness of another log under the same key, with its own state.
    pub fn for_log(&self, state_file: PathBuf) -> WitnessResult<Self> {
        Self::new(MlDsa65Key::from_seed(self.key.seed()), self.checkpoint_key.clone(), state_file)
    }

    /// Size of the last head cosigned: the Poste proves the next one
    /// consistent with it.
    pub fn last_size(&self) -> Option<u64> {
        self.last.lock().ok()?.as_ref().map(|l| l.tree_size)
    }

    /// Cosigns `cp` if the Poste key signed it, it extends the last head
    /// cosigned (`proof`: consistency from that head's size) and it ends on
    /// an entry boundary: `last_leaf` is its last leaf with its inclusion
    /// proof, and must be the last part of an entry. A head cut inside an
    /// entry would let the Poste choose which readers see the entry whole.
    pub fn cosign(&self, cp: &ChannelCheckpoint, proof: &[[u8; 32]], last_leaf: Option<(&[u8], &[[u8; 32]])>) -> WitnessResult<ChannelCosignature> {
        ChannelCheckpoint::verify(&cp.encode(), &self.checkpoint_key)?;
        if let Some(last) = cp.tree_size.checked_sub(1) {
            let (leaf, inclusion) = last_leaf.ok_or(WitnessError::State("channel head without its last leaf"))?;
            qxp_core::merkle::verify_inclusion(leaf, last, cp.tree_size, &cp.root, inclusion)
                .map_err(|_| WitnessError::State("channel last leaf not in the head"))?;
            let parsed = Leaf::decode(leaf).map_err(|_| WitnessError::State("channel last leaf malformed"))?;
            if parsed.part + 1 != parsed.parts {
                return Err(WitnessError::State("channel head ends inside an entry"));
            }
        }
        let mut last = self.last.lock().map_err(|_| WitnessError::State("channel witness lock"))?;
        let fork = Err(WitnessError::State("channel checkpoint does not extend the cosigned one"));
        if let Some(l) = last.as_ref() {
            if l.channel != cp.channel.0 || cp.tree_size < l.tree_size {
                return fork;
            }
            let extends = if cp.tree_size == l.tree_size {
                qxp_core::kdf::ct_eq(&cp.root, &l.root)
            } else {
                qxp_core::merkle::verify_consistency(l.tree_size, &l.root, cp.tree_size, &cp.root, proof).is_ok()
            };
            if !extends {
                return fork;
            }
        }
        let next = ChannelWitnessState { channel: cp.channel.0, tree_size: cp.tree_size, root: cp.root };
        store_json(&self.state_file, &next)?;
        *last = Some(next);
        Ok(ChannelCosignature::sign(&self.key, cp, now_ms())?)
    }
}

/// `GET /v2/poste/channel-head`: the latest channel head, with its last
/// leaf and that leaf's inclusion proof (the entry boundary check).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelHeadJson {
    /// Base64 signed checkpoint.
    pub checkpoint: String,
    pub last_leaf: Option<String>,
    pub last_leaf_proof: Vec<String>,
}

/// `POST /v2/poste/channel-cosign`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelCosignBody {
    /// Base64 encoded [`ChannelCosignature`].
    pub cosignature: String,
}

/// Most logs one pull lists: a Poste cannot make a witness keep more
/// state files than this.
pub const MAX_PULLED_LOGS: usize = 4_096;

/// File in the logs directory that names the unlisted logs this witness
/// follows: the Poste never lists them, their owners hand the ids over.
pub const UNLISTED_FILE: &str = "unlisted";

/// One log this witness follows: its state and the checkpoint cosigned
/// last (the Poste signs the head again every heartbeat, each one is
/// cosigned once).
struct Followed {
    witness: ChannelWitness,
    last: Option<Vec<u8>>,
}

/// A channel witness that pulls heads from the Poste's public API and
/// posts its cosignatures back: the default channel, and with
/// [`ChannelPuller::with_logs`] every user-created log the Poste lists.
pub struct ChannelPuller {
    default: tokio::sync::Mutex<Followed>,
    poste_url: String,
    http: reqwest::Client,
    latest: std::sync::Mutex<Option<ChannelCosigned>>,
    /// Directory of the state files of the user-created logs.
    logs_dir: Option<PathBuf>,
    logs: tokio::sync::Mutex<std::collections::HashMap<String, Followed>>,
}

/// A channel head and the cosignature this witness posted for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelCosigned {
    pub checkpoint: String,
    pub cosignature: String,
}

impl ChannelPuller {
    /// `poste_url`: public base of the Poste, e.g. `https://example.org`.
    pub fn new(witness: ChannelWitness, poste_url: &str) -> WitnessResult<Self> {
        Ok(Self {
            default: tokio::sync::Mutex::new(Followed { witness, last: None }),
            poste_url: poste_url.trim_end_matches('/').to_owned(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|_| WitnessError::Remote("http client"))?,
            latest: std::sync::Mutex::new(None),
            logs_dir: None,
            logs: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Also follows the user-created logs, one state file each in `dir`.
    #[must_use]
    pub fn with_logs(mut self, dir: PathBuf) -> Self {
        self.logs_dir = Some(dir);
        self
    }

    /// The last cosignature posted for the default channel.
    #[must_use]
    pub fn latest(&self) -> Option<ChannelCosigned> {
        self.latest.lock().ok()?.clone()
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> WitnessResult<T> {
        let response = self
            .http
            .get(format!("{}{path}", self.poste_url))
            .send()
            .await
            .map_err(|_| WitnessError::Remote("unreachable"))?;
        if !response.status().is_success() {
            return Err(WitnessError::Remote("refused"));
        }
        response.json().await.map_err(|_| WitnessError::Remote("bad answer"))
    }

    /// Fetches the current head of the default channel, checks it as
    /// [`ChannelWitness::cosign`] does and posts the cosignature.
    pub async fn step(&self) -> WitnessResult<Step> {
        let mut default = self.default.lock().await;
        let (step, cosigned) = self.pull(&mut default, None).await?;
        if let (Some(cosigned), Ok(mut latest)) = (cosigned, self.latest.lock()) {
            *latest = Some(cosigned);
        }
        Ok(step)
    }

    /// One pull of every user-created log the Poste lists: how many heads
    /// were cosigned, and how many were refused or could not be had.
    /// Nothing without [`ChannelPuller::with_logs`].
    pub async fn step_logs(&self) -> WitnessResult<(u64, u64)> {
        let Some(dir) = &self.logs_dir else { return Ok((0, 0)) };
        let mut ids: Vec<String> = self.get("/v2/poste/channel-logs").await?;
        // One spelling of an id: it names a state file.
        let valid = |id: &String| id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if ids.len() > MAX_PULLED_LOGS || !ids.iter().all(valid) {
            return Err(WitnessError::Remote("bad answer"));
        }
        // Unlisted logs whose owners gave this witness their id, out of
        // band: one lower-case hex id per line of `<dir>/unlisted`.
        if let Ok(text) = std::fs::read_to_string(dir.join(UNLISTED_FILE)) {
            for id in text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned) {
                if !valid(&id) {
                    return Err(WitnessError::Remote("bad id in the unlisted file"));
                }
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            if ids.len() > MAX_PULLED_LOGS {
                return Err(WitnessError::Remote("too many logs"));
            }
        }
        let mut logs = self.logs.lock().await;
        let (mut cosigned, mut failed) = (0, 0);
        for id in ids {
            if !logs.contains_key(&id) {
                std::fs::create_dir_all(dir)?;
                let witness = self.default.lock().await.witness.for_log(dir.join(format!("{id}.json")))?;
                logs.insert(id.clone(), Followed { witness, last: None });
            }
            let Some(followed) = logs.get_mut(&id) else { continue };
            match self.pull(followed, Some(&id)).await {
                Ok((Step::Cosigned(_), _)) => cosigned += 1,
                Ok((Step::Unchanged, _)) => {}
                Err(e) => {
                    failed += 1;
                    tracing::error!(error = %e, log = %id, "log head not cosigned");
                }
            }
        }
        Ok((cosigned, failed))
    }

    /// One pull of one log (`None`: the default channel).
    async fn pull(&self, followed: &mut Followed, log: Option<&str>) -> WitnessResult<(Step, Option<ChannelCosigned>)> {
        let (first, more) = match log {
            Some(id) => (format!("?channel={id}"), format!("&channel={id}")),
            None => (String::new(), String::new()),
        };
        let head: ChannelHeadJson = self.get(&format!("/v2/poste/channel-head{first}")).await?;
        let bytes = B64.decode(head.checkpoint.trim()).map_err(|_| WitnessError::Remote("bad answer"))?;
        if followed.last.as_deref() == Some(bytes.as_slice()) {
            return Ok((Step::Unchanged, None));
        }
        let witness = &followed.witness;
        let cp = ChannelCheckpoint::verify(&bytes, &witness.checkpoint_key)?;
        // The head of the log asked for, not of another one.
        if log.is_some_and(|id| cp.channel.0.iter().map(|b| format!("{b:02x}")).collect::<String>() != id) {
            return Err(WitnessError::Remote("head of another log"));
        }
        let proof = match witness.last_size() {
            Some(n) if n > 0 && n < cp.tree_size => {
                let answer: ConsistencyJson =
                    self.get(&format!("/v2/poste/channel-consistency?from={n}&to={}{more}", cp.tree_size)).await?;
                translog::decode_hashes(&answer.proof)?
            }
            _ => Vec::new(),
        };
        let leaf = head.last_leaf.as_deref().map(|l| B64.decode(l.trim())).transpose().map_err(|_| WitnessError::Remote("bad answer"))?;
        let inclusion = translog::decode_hashes(&head.last_leaf_proof)?;
        let cosignature = witness.cosign(&cp, &proof, leaf.as_deref().map(|l| (l, inclusion.as_slice())))?;
        let body = ChannelCosignBody { cosignature: B64.encode(cosignature.encode()) };
        let response = self
            .http
            .post(format!("{}/v2/poste/channel-cosign{first}", self.poste_url))
            .json(&body)
            .send()
            .await
            .map_err(|_| WitnessError::Remote("unreachable"))?;
        if !response.status().is_success() {
            return Err(WitnessError::Remote("cosignature refused"));
        }
        followed.last = Some(bytes);
        Ok((Step::Cosigned(cp.tree_size), Some(ChannelCosigned { checkpoint: head.checkpoint, cosignature: body.cosignature })))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use qxp_core::checkpoint::CheckpointSigner;
    use qxp_core::merkle::{leaf_data_from_digest, ProofTree};
    use qxp_core::translog::WitnessPolicy;

    fn tree(n: u64, salt: u8) -> ProofTree {
        let mut t = ProofTree::new();
        for i in 0..n {
            t.push(leaf_data_from_digest(i, &[salt; 32], &[2; 32])).unwrap();
        }
        t
    }

    /// The local witness cosigns what extends the last checkpoint it
    /// cosigned, also after a restart, and refuses a fork, a rollback and
    /// a checkpoint of another key; a client requiring it trusts only the
    /// cosigned ones.
    #[test]
    fn the_feed_witness_cosigns_extensions_only() {
        let dir = std::env::temp_dir().join(format!("qxp-feed-witness-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("feed-witness.json");
        let signer = CheckpointSigner::new(MlDsa65Key::generate().unwrap());
        let feed_key = MlDsa65Public::from_bytes(&signer.public()).unwrap();
        let seed = [9u8; 32];
        let witness = FeedWitness::new(MlDsa65Key::from_seed(&seed), feed_key.clone(), state.clone()).unwrap();
        let policy = WitnessPolicy::new(&[witness.public()], 1).unwrap();

        let (t4, t9) = (tree(4, 1), tree(9, 1));
        let cp4 = signer.sign(1, 0, 0, 4, t4.root(), 10).unwrap();
        let c4 = witness.cosign(&cp4, &[]).unwrap();
        policy.check_checkpoint(&cp4, std::slice::from_ref(&c4)).unwrap();
        assert_eq!(witness.last_size(0), Some(4));
        let cp9 = signer.sign(1, 0, 0, 9, t9.root(), 11).unwrap();
        // Without the proof, or with a proof of another tree: refused.
        assert!(witness.cosign(&cp9, &[]).is_err());
        assert!(witness.cosign(&cp9, &tree(9, 3).consistency_between(4, 9).unwrap()).is_err());
        let c9 = witness.cosign(&cp9, &t9.consistency_between(4, 9).unwrap()).unwrap();
        policy.check_checkpoint(&cp9, &[c9]).unwrap();
        // The cosignature of one checkpoint does not cover another.
        assert!(policy.check_checkpoint(&cp9, &[c4]).is_err());

        // Restarted: the state file holds size 9. A fork of size 9, an
        // older size and an earlier epoch are refused.
        drop(witness);
        let witness = FeedWitness::new(MlDsa65Key::from_seed(&seed), feed_key, state.clone()).unwrap();
        let forked = signer.sign(1, 0, 0, 9, tree(9, 5).root(), 12).unwrap();
        assert!(witness.cosign(&forked, &[]).is_err());
        assert!(witness.cosign(&cp4, &[]).is_err());
        assert!(witness.cosign(&signer.sign(1, 0, 0, 12, tree(12, 5).root(), 12).unwrap(), &tree(12, 5).consistency_between(9, 12).unwrap()).is_err());
        // Another key, another feed: refused.
        let other = CheckpointSigner::new(MlDsa65Key::generate().unwrap());
        assert!(witness.cosign(&other.sign(1, 0, 0, 9, t9.root(), 12).unwrap(), &[]).is_err());
        assert!(witness.cosign(&signer.sign(2, 1, 9, 0, tree(0, 1).root(), 12).unwrap(), &[]).is_err());
        // The same checkpoint again, then a new epoch after it: cosigned.
        witness.cosign(&cp9, &[]).unwrap();
        assert!(witness.cosign(&signer.sign(1, 1, 8, 0, tree(0, 1).root(), 13).unwrap(), &[]).is_err());
        // A new epoch past the end: positions 9.. would be in no cosigned
        // checkpoint.
        assert!(witness.cosign(&signer.sign(1, 1, 10, 0, tree(0, 1).root(), 13).unwrap(), &[]).is_err());
        let next = signer.sign(1, 1, 9, 0, tree(0, 1).root(), 13).unwrap();
        witness.cosign(&next, &[]).unwrap();
        assert_eq!(witness.last_size(1), Some(0));
        assert_eq!(witness.last_size(0), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A witness that missed final heads takes them later, each with its
    /// proof and in order; what it was offered instead of them changes
    /// nothing: a skipped epoch, an older final, a rollback, a fork.
    #[test]
    fn a_late_feed_witness_takes_missed_finals_in_order_only() {
        let dir = std::env::temp_dir().join(format!("qxp-late-witness-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
        std::fs::create_dir_all(&dir).unwrap();
        let signer = CheckpointSigner::new(MlDsa65Key::generate().unwrap());
        let feed_key = MlDsa65Public::from_bytes(&signer.public()).unwrap();
        let witness = FeedWitness::new(MlDsa65Key::from_seed(&[9; 32]), feed_key, dir.join("w.json")).unwrap();
        // Epochs 0 (9 items), 1 (5), 2 (7) and the current one, 3.
        let (t0, t1, t2) = (tree(9, 1), tree(5, 2), tree(7, 3));
        let sign = |epoch, first, t: &ProofTree| signer.sign(1, epoch, first, t.len(), t.root(), 20 + epoch).unwrap();
        let (f0, f1, f2) = (sign(0, 0, &t0), sign(1, 9, &t1), sign(2, 14, &t2));
        let current = sign(3, 21, &tree(2, 4));
        witness.cosign(&signer.sign(1, 0, 0, 4, t0.root_at(4).unwrap(), 10).unwrap(), &[]).unwrap();
        let held = |(epoch, size)| witness.last_size(epoch) == Some(size);
        // Behind in epoch 0: nothing of a later epoch, whatever it is.
        for cp in [&current, &f2, &f1, &sign(1, 9, &tree(0, 2))] {
            assert!(witness.cosign(cp, &[]).is_err(), "epoch {} without the end of epoch 0", cp.epoch);
        }
        assert!(witness.cosign(&f0, &[]).is_err(), "no proof");
        assert!(witness.cosign(&sign(0, 0, &tree(9, 5)), &tree(9, 5).consistency_between(4, 9).unwrap()).is_err(), "fork");
        assert!(witness.cosign(&sign(0, 0, &tree(3, 1)), &[]).is_err(), "rollback");
        assert!(held((0, 4)));
        witness.cosign(&f0, &t0.consistency_between(4, 9).unwrap()).unwrap();
        for cp in [&current, &f2] {
            assert!(witness.cosign(cp, &[]).is_err(), "epoch 1 skipped");
        }
        witness.cosign(&f1, &[]).unwrap();
        assert!(witness.cosign(&f0, &[]).is_err(), "an older final");
        assert!(witness.cosign(&sign(1, 9, &tree(5, 6)), &[]).is_err(), "fork of the final");
        assert!(witness.cosign(&current, &[]).is_err(), "epoch 2 skipped");
        assert!(held((1, 5)));
        witness.cosign(&f2, &[]).unwrap();
        witness.cosign(&current, &[]).unwrap();
        assert!(held((3, 2)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The channel witness cosigns extensions of the last head it cosigned,
    /// also after a restart, that end on an entry boundary, and nothing
    /// else.
    #[test]
    fn the_channel_witness_cosigns_extensions_only() {
        use qxp_core::channel::{ChannelCheckpointSigner, ChannelId, EntryKind, LEAF_MAX_PAYLOAD};
        let dir = std::env::temp_dir().join(format!("qxp-channel-witness-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("channel-witness.json");
        let poste = ChannelCheckpointSigner::new(MlDsa65Key::from_seed(&[5; 32]));
        let poste_key = MlDsa65Public::from_bytes(&MlDsa65Key::from_seed(&[5; 32]).public()).unwrap();
        let witness_key = MlDsa65Public::from_bytes(&MlDsa65Key::from_seed(&[6; 32]).public()).unwrap();
        let channel = ChannelId([1; 32]);
        // One entry of three leaves, then four of one leaf.
        let full = vec![7u8; LEAF_MAX_PAYLOAD];
        let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
        for part in 0..3u8 {
            let payload: &[u8] = if part < 2 { &full } else { &[1, 2, 3] };
            tree.push(Leaf { kind: EntryKind::ModeratorRevoke, part, parts: 3, payload }.encode()).unwrap();
        }
        for i in 3..7u8 {
            tree.push(Leaf { kind: EntryKind::Post, part: 0, parts: 1, payload: &[i; 40] }.encode()).unwrap();
        }
        let last = |size: u64| (tree.get(size - 1).unwrap().clone(), tree.inclusion_at(size - 1, size).unwrap());
        let (l2, p2) = last(2);
        let (l3, p3) = last(3);
        let (l7, p7) = last(7);
        let witness = ChannelWitness::new(MlDsa65Key::from_seed(&[6; 32]), poste_key.clone(), state.clone()).unwrap();
        let cp2 = poste.sign(&channel, 2, tree.root_at(2).unwrap(), 1).unwrap();
        assert!(witness.cosign(&cp2, &[], Some((&l2, &p2))).is_err(), "ends inside an entry");
        let cp3 = poste.sign(&channel, 3, tree.root_at(3).unwrap(), 1).unwrap();
        assert!(witness.cosign(&cp3, &[], None).is_err(), "no last leaf");
        assert!(witness.cosign(&cp3, &[], Some((&l7, &p3))).is_err(), "a leaf not at the end of the head");
        witness.cosign(&cp3, &[], Some((&l3, &p3))).unwrap().verify(&witness_key, &cp3).unwrap();
        let cp7 = poste.sign(&channel, 7, tree.root(), 2).unwrap();
        assert!(witness.cosign(&cp7, &[], Some((&l7, &p7))).is_err(), "no proof");
        let c7 = witness.cosign(&cp7, &tree.consistency_between(3, 7).unwrap(), Some((&l7, &p7))).unwrap();
        c7.verify(&witness_key, &cp7).unwrap();
        drop(witness);
        let witness = ChannelWitness::new(MlDsa65Key::from_seed(&[6; 32]), poste_key, state).unwrap();
        assert_eq!(witness.last_size(), Some(7));
        assert!(witness.cosign(&cp3, &[], Some((&l3, &p3))).is_err(), "rollback");
        let forked = poste.sign(&channel, 7, [9; 32], 3).unwrap();
        assert!(witness.cosign(&forked, &[], Some((&l7, &p7))).is_err(), "fork");
        let other_channel = poste.sign(&ChannelId([2; 32]), 7, tree.root(), 3).unwrap();
        assert!(witness.cosign(&other_channel, &[], Some((&l7, &p7))).is_err(), "other channel");
        let other = ChannelCheckpointSigner::new(MlDsa65Key::from_seed(&[8; 32]));
        assert!(witness.cosign(&other.sign(&channel, 7, tree.root(), 3).unwrap(), &[], Some((&l7, &p7))).is_err(), "other key");
        witness.cosign(&cp7, &[], Some((&l7, &p7))).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

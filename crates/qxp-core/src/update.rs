//! App updater: finds, downloads and checks a new app
//! release, from our server only, through the platform's HTTP seam (Arti
//! in the apps).
//!
//! An artifact reaches the installer only when all of these hold:
//! 1. the index verifies from the pinned root key, neither the index nor
//!    the delegation of its online key has expired (freeze), the delegation
//!    does not end before the last one accepted, and under that delegation
//!    its `seq` is not below the last one accepted (rollback) nor equal to
//!    it with other content (split view);
//! 2. the artifact is newer than the installed version and at least the
//!    index's minimum;
//! 3. under a log head carrying enough witness cosignatures that is at
//!    most a day old by their clocks, and is consistent with the last head
//!    this updater verified (a server showing this client another log is
//!    caught by the witnesses or by this check), the delegation is logged
//!    in the latest key-transparency map of that head and not revoked in
//!    it nor in the entries of that head, and
//!    its `AppRelease` entry is included;
//! 4. the downloaded file has the size and SHA-512 of the index.
//!
//! Downloads go chunk by chunk to a partial file and resume from its
//! length. Every chunk has an exact expected length, so a server can
//! neither send more than the index says nor stretch the download into
//! endless requests.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::client::Platform;
use crate::ktmap::MapProof;
use crate::merkle::{leaf_hash, CompactRange};
use crate::release::{version_newer, AppPlatform, Artifact, ArtifactDigest, Delegation, IndexFault, SignedIndex};
use crate::sig::SLHDSA_PK_LEN;
use crate::translog::{
    decode_entries, release_delegation_digest, release_delegation_id, release_delegation_label, release_revoked_label, verify_entry, verify_release_revocation,
    ConsistencyJson, EntryProofJson, HeadJson, LogEntry, LogHead, WitnessPolicy, MAX_LIST,
};
use crate::{merkle, CoreError};

/// Bytes served per artifact request.
pub const CHUNK: u64 = 1024 * 1024;
/// Persisted state format.
pub const STATE_VERSION: u8 = 1;
/// Oldest witness cosignature a head may carry for an update to be
/// accepted under it: past it, the head may be one from before a
/// revocation that the server kept.
pub const HEAD_MAX_AGE_MS: u64 = 24 * 60 * 60_000;
/// Most log entries read after the map root of a head (those logged since
/// the last map epoch). A server showing more gets nothing accepted.
pub const MAX_MAP_SUFFIX: u64 = 4 * MAX_LIST;

/// Why an update was refused. Each one is counted and reported: the server
/// served something an honest one never would.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UpdateFault {
    Index(IndexFault),
    /// A lower `seq` than one already accepted.
    Rollback,
    /// A delegation ending before the last one accepted: an online key the
    /// root has since replaced.
    StaleDelegation,
    /// The same `seq` with other content.
    SplitIndex,
    /// The delegation of the index is not in the key-transparency map
    /// under the cosigned head: never published, or waiting for a map
    /// epoch.
    DelegationNotLogged,
    /// The root revoked the delegation of the index: the map holds its
    /// revocation, or the cosigned head logs it.
    DelegationRevoked,
    /// What the server answers about the delegation does not verify under
    /// the cosigned head: another map root than the latest one, proofs or
    /// entries that do not match.
    DelegationUnproven,
    /// The witnesses cosigned the head more than [`HEAD_MAX_AGE_MS`]
    /// ago: a server replaying a head from before a revocation.
    HeadStale,
    /// No entry in a witnessed log head matches the artifact.
    NotLogged,
    /// The log head lacks the required witness cosignatures.
    HeadNotWitnessed,
    /// The witnessed head does not extend, or is not a prefix of, the last
    /// head this updater verified.
    LogFork,
    /// More bytes than the index announces.
    Oversize,
    /// The server stopped before the end; the partial file is kept.
    Truncated,
    /// The file is not the one the index names; it is deleted.
    HashMismatch,
}

impl UpdateFault {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Index(IndexFault::Invalid) => "app-index-invalid",
            Self::Index(IndexFault::BadSignature) => "app-index-bad-signature",
            Self::Index(IndexFault::DelegationExpired) => "app-index-delegation-expired",
            Self::Index(IndexFault::Expired) => "app-index-expired",
            Self::Index(IndexFault::BelowMinimum) => "app-index-below-minimum",
            Self::Rollback => "app-index-rollback",
            Self::StaleDelegation => "app-index-stale-delegation",
            Self::SplitIndex => "app-index-split-view",
            Self::DelegationNotLogged => "app-index-delegation-not-logged",
            Self::DelegationRevoked => "app-index-delegation-revoked",
            Self::DelegationUnproven => "app-index-delegation-unproven",
            Self::HeadStale => "app-release-head-stale",
            Self::NotLogged => "app-release-not-logged",
            Self::HeadNotWitnessed => "app-release-head-not-witnessed",
            Self::LogFork => "app-release-log-fork",
            Self::Oversize => "app-download-oversize",
            Self::Truncated => "app-download-truncated",
            Self::HashMismatch => "app-download-hash-mismatch",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError {
    Refused(UpdateFault),
    /// Network or encoding failure: nothing was accepted, retry later.
    Core(CoreError),
    Io(std::io::ErrorKind),
}

impl From<CoreError> for UpdateError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<std::io::Error> for UpdateError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}

pub type UpdateResult<T> = core::result::Result<T, UpdateError>;

/// What survives restarts: the last accepted index and log head.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    /// End of the delegation of the last accepted index. `seq` counts
    /// within one delegation: a newer one starts it again, so an index
    /// with a huge `seq` signed by a stolen online key stops blocking
    /// updates once the root delegates a new key.
    pub delegation_not_after_ms: u64,
    pub seq: u64,
    pub index_digest: [u8; 32],
    pub log_size: u64,
    pub log_root: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct StoredState {
    v: u8,
    #[serde(flatten)]
    state: UpdateState,
}

impl UpdateState {
    pub fn encode(&self) -> crate::Result<Vec<u8>> {
        serde_json::to_vec(&StoredState {
            v: STATE_VERSION,
            state: self.clone(),
        })
        .map_err(|_| CoreError::Serialization)
    }

    pub fn decode(bytes: &[u8]) -> crate::Result<Self> {
        let stored: StoredState = serde_json::from_slice(bytes).map_err(|_| CoreError::Serialization)?;
        if stored.v != STATE_VERSION {
            return Err(CoreError::Unsupported);
        }
        Ok(stored.state)
    }
}

/// Fixed for one installed app.
#[derive(Clone)]
pub struct UpdaterConfig {
    /// Base of the Vitrine HTTP API (`…/v2/vitrine`).
    pub vitrine_url: String,
    /// Offline root key compiled into the app.
    pub root_key: [u8; SLHDSA_PK_LEN],
    /// Transparency log key.
    pub log_key: Vec<u8>,
    pub witnesses: WitnessPolicy,
    pub platform: AppPlatform,
    pub installed_version: String,
}

/// A newer release, verified up to the download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    artifact: Artifact,
    required: bool,
}

impl Offer {
    #[must_use]
    pub fn artifact(&self) -> &Artifact {
        &self.artifact
    }

    /// The installed version is below the index's minimum.
    #[must_use]
    pub fn required(&self) -> bool {
        self.required
    }
}

/// A downloaded file whose size and SHA-512 match a verified offer. Only
/// [`Updater::download`] makes one.
#[derive(Debug)]
pub struct VerifiedArtifact {
    path: PathBuf,
    artifact: Artifact,
}

impl VerifiedArtifact {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn artifact(&self) -> &Artifact {
        &self.artifact
    }
}

/// Installs a verified artifact (desktop: swap the install directory;
/// Android: a `PackageInstaller` session).
pub trait Installer {
    fn install(&mut self, artifact: VerifiedArtifact) -> crate::Result<()>;
}

pub struct Updater {
    config: UpdaterConfig,
    state: UpdateState,
    refused: BTreeMap<UpdateFault, u64>,
}

impl Updater {
    #[must_use]
    pub fn new(config: UpdaterConfig, state: UpdateState) -> Self {
        Self {
            config,
            state,
            refused: BTreeMap::new(),
        }
    }

    /// The state to persist after each call.
    #[must_use]
    pub fn state(&self) -> &UpdateState {
        &self.state
    }

    /// Refusals since start, by fault.
    #[must_use]
    pub fn diagnostics(&self) -> &BTreeMap<UpdateFault, u64> {
        &self.refused
    }

    fn refuse<T>(&mut self, fault: UpdateFault) -> UpdateResult<T> {
        *self.refused.entry(fault).or_insert(0) += 1;
        Err(UpdateError::Refused(fault))
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.config.vitrine_url.trim_end_matches('/'))
    }

    /// Fetches and verifies the index and the log; `None` when nothing
    /// newer exists for this platform.
    pub async fn check(&mut self, net: &dyn Platform) -> UpdateResult<Option<Offer>> {
        let bytes = net.http_get(&self.url("app/index")).await?;
        let Ok(index) = SignedIndex::decode(&bytes) else {
            return self.refuse(UpdateFault::Index(IndexFault::Invalid));
        };
        if let Err(fault) = index.verify(&self.config.root_key, net.now_ms()) {
            return self.refuse(UpdateFault::Index(fault));
        }
        let digest = index.digest();
        let not_after = index.delegation.not_after_ms;
        if not_after < self.state.delegation_not_after_ms {
            return self.refuse(UpdateFault::StaleDelegation);
        }
        if not_after == self.state.delegation_not_after_ms {
            if index.body.seq < self.state.seq {
                return self.refuse(UpdateFault::Rollback);
            }
            if index.body.seq == self.state.seq && self.state.seq != 0 && digest != self.state.index_digest {
                return self.refuse(UpdateFault::SplitIndex);
            }
        }
        self.state.delegation_not_after_ms = not_after;
        self.state.seq = index.body.seq;
        self.state.index_digest = digest;

        let installed = self.config.installed_version.clone();
        let Some(artifact) = index.body.artifact(self.config.platform).cloned() else {
            return Ok(None);
        };
        if !version_newer(&artifact.version, &installed) {
            return Ok(None);
        }
        self.check_logged(net, &artifact, index.online_key_id(), &index.delegation).await?;
        Ok(Some(Offer {
            required: !crate::translog::version_at_least(&installed, &index.body.min_version),
            artifact,
        }))
    }

    async fn check_logged(&mut self, net: &dyn Platform, artifact: &Artifact, key_id: [u8; 32], delegation: &Delegation) -> UpdateResult<()> {
        let threshold = self.config.witnesses.threshold();
        let head_json: HeadJson = get_json(net, &self.url(&format!("head?cosigned={threshold}"))).await?;
        let head = head_json.to_head()?;
        if head.verify(&self.config.log_key).is_err() {
            return self.refuse(UpdateFault::HeadNotWitnessed);
        }
        // The witnesses date the head with their own clocks in their
        // cosignatures; the log key can sign an old root again with a new
        // time of its own.
        let seen_at = if threshold == 0 {
            head.time_ms
        } else {
            match self.config.witnesses.witness_time(&self.config.log_key, &head, &head_json.cosignatures) {
                Ok(at) => at,
                Err(_) => return self.refuse(UpdateFault::HeadNotWitnessed),
            }
        };
        self.check_consistent(net, &head).await?;
        if net.now_ms().saturating_sub(seen_at) > HEAD_MAX_AGE_MS {
            return self.refuse(UpdateFault::HeadStale);
        }
        self.check_delegation(net, &head, delegation).await?;

        let url = self.url(&format!(
            "app/entry?platform={}&version={}&size={}",
            artifact.platform.code(),
            artifact.version,
            head.tree_size
        ));
        let expected = LogEntry::AppRelease {
            platform: artifact.platform,
            version: artifact.version.clone(),
            size: artifact.size,
            sha512: artifact.sha512,
            key_id,
        };
        let answer: Option<EntryProofJson> = match net.http_get(&url).await {
            Ok(bytes) => serde_json::from_slice(&bytes).ok(),
            Err(CoreError::Network(_)) => None,
            Err(e) => return Err(e.into()),
        };
        let logged = answer.and_then(|a| verify_entry(&a, &self.config.log_key).ok()).is_some_and(|(at, entry)| {
            at.tree_size == head.tree_size && crate::kdf::ct_eq(&at.root, &head.root) && entry == expected
        });
        if !logged {
            return self.refuse(UpdateFault::NotLogged);
        }
        self.state.log_size = head.tree_size;
        self.state.log_root = head.root;
        Ok(())
    }

    /// The new head must extend the stored one. The largest cosigned head
    /// of an honest log only grows, so a smaller one is refused as well.
    async fn check_consistent(&mut self, net: &dyn Platform, head: &LogHead) -> UpdateResult<()> {
        let (old_size, old_root) = (self.state.log_size, self.state.log_root);
        let consistent = if old_size == 0 {
            true
        } else if head.tree_size < old_size {
            false
        } else if head.tree_size == old_size {
            crate::kdf::ct_eq(&head.root, &old_root)
        } else {
            let url = self.url(&format!("consistency?from={old_size}&to={}", head.tree_size));
            let proof: ConsistencyJson = get_json(net, &url).await?;
            crate::translog::decode_proof(&proof)
                .is_ok_and(|p| merkle::verify_consistency(old_size, &old_root, head.tree_size, &head.root, &p).is_ok())
        };
        if consistent {
            Ok(())
        } else {
            self.refuse(UpdateFault::LogFork)
        }
    }

    /// Reads what the server holds on the delegation under `head`, with
    /// the entries the head holds after the map root of that answer, and
    /// leaves the verdict to [`verify_delegation_status`].
    async fn check_delegation(&mut self, net: &dyn Platform, head: &LogHead, delegation: &Delegation) -> UpdateResult<()> {
        let id = release_delegation_id(delegation);
        let answer: DelegationStatusJson =
            get_json(net, &self.url(&format!("app/delegation?id={}&size={}", hex::encode(id), head.tree_size))).await?;
        let Some(after) = answer.map.as_ref().and_then(|m| m.index.checked_add(1).and_then(|next| head.tree_size.checked_sub(next))) else {
            return self.refuse(UpdateFault::DelegationNotLogged);
        };
        if after > MAX_MAP_SUFFIX {
            return self.refuse(UpdateFault::DelegationUnproven);
        }
        let mut suffix = Vec::with_capacity(usize::try_from(after).unwrap_or(0));
        let mut from = head.tree_size - after;
        while from < head.tree_size {
            // 128 release-sized entries still fit the platform's 8 MiB
            // HTTP body cap once base64-encoded.
            let count = (head.tree_size - from).min(128);
            let url = self.url(&format!("entries?from={from}&count={count}"));
            let page = get_json::<Vec<String>>(net, &url).await?;
            let Ok(entries) = decode_entries(&page) else {
                return self.refuse(UpdateFault::DelegationUnproven);
            };
            if entries.len() as u64 != count {
                return self.refuse(UpdateFault::DelegationUnproven);
            }
            suffix.extend(entries);
            from += count;
        }
        match verify_delegation_status(&answer, &suffix, head, delegation, &self.config.log_key, &self.config.root_key) {
            Ok(()) => Ok(()),
            Err(fault) => self.refuse(fault),
        }
    }

    /// Downloads `offer` into `partial` (resuming what is there), checks
    /// it, and only then hands it to `installer`.
    pub async fn download(
        &mut self,
        net: &dyn Platform,
        offer: &Offer,
        partial: &Path,
        installer: &mut dyn Installer,
    ) -> UpdateResult<()> {
        let artifact = &offer.artifact;
        let mut have = match std::fs::metadata(partial) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        };
        if have > artifact.size {
            std::fs::remove_file(partial)?;
            return self.refuse(UpdateFault::Oversize);
        }
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(partial)?;
        while have < artifact.size {
            let want = CHUNK.min(artifact.size - have);
            let url = self.url(&format!(
                "app/artifact?platform={}&version={}&offset={have}",
                artifact.platform.code(),
                artifact.version
            ));
            let chunk = net.http_get(&url).await?;
            let got = chunk.len() as u64;
            if got > want {
                drop(file);
                std::fs::remove_file(partial)?;
                return self.refuse(UpdateFault::Oversize);
            }
            if got < want {
                // Kept: the next attempt resumes after what is valid so far
                // (and the hash check catches anything that was not).
                file.write_all(&chunk)?;
                file.sync_all()?;
                return self.refuse(UpdateFault::Truncated);
            }
            file.write_all(&chunk)?;
            have += got;
        }
        file.sync_all()?;
        drop(file);
        if !sha512_file(partial)?.matches(&artifact.sha512) {
            std::fs::remove_file(partial)?;
            return self.refuse(UpdateFault::HashMismatch);
        }
        installer.install(VerifiedArtifact {
            path: partial.to_path_buf(),
            artifact: artifact.clone(),
        })?;
        Ok(())
    }
}

async fn get_json<T: serde::de::DeserializeOwned>(net: &dyn Platform, url: &str) -> UpdateResult<T> {
    let bytes = net.http_get(url).await?;
    serde_json::from_slice(&bytes).map_err(|_| UpdateError::Core(CoreError::Invalid))
}

/// JSON answer of `GET /v2/vitrine/app/delegation?id=`: the map root the
/// head holds, and what that map holds under the two labels of the
/// delegation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationStatusJson {
    /// The latest `KtMap` entry of the head, with its inclusion proof in
    /// it; absent when the log of that head holds no map root.
    pub map: Option<EntryProofJson>,
    /// Frontier of the log right after that entry, the updater recomputes
    /// the head root from it and the entries logged since: the map root is
    /// proven to be the latest one of the head, and no revocation logged
    /// after it can be hidden.
    pub frontier: Vec<String>,
    /// Encoded proofs under the delegation label and under the revocation
    /// label, both against the root of `map`.
    pub delegation: String,
    pub revoked: String,
}

/// Checks what the server answered about `delegation` under `head` (log
/// signature and cosignatures already checked), given `suffix`: the
/// entries the head holds after the map root of the answer. The fault
/// says why nothing may be installed under it.
///
/// The proofs must hold under the root of the latest `KtMap` entry of the
/// head, which the answer carries with its inclusion proof. That it is
/// the latest one is proven by the entries after it: none is a map root,
/// and from the frontier that follows the entry they hash to the head.
/// Without this a server could show the map of an earlier epoch, from
/// before a revocation, under a fresh head. A revocation of this
/// delegation counts as soon as the head logs it, so it takes effect with
/// the next head, not with the next map epoch.
pub fn verify_delegation_status(
    answer: &DelegationStatusJson,
    suffix: &[Vec<u8>],
    head: &LogHead,
    delegation: &Delegation,
    log_key: &[u8],
    root_key: &[u8; SLHDSA_PK_LEN],
) -> core::result::Result<(), UpdateFault> {
    let (not_logged, unproven) = (UpdateFault::DelegationNotLogged, UpdateFault::DelegationUnproven);
    let Some(map) = &answer.map else {
        return Err(not_logged);
    };
    let (at, entry) = verify_entry(map, log_key).map_err(|_| unproven)?;
    if at.tree_size != head.tree_size || !crate::kdf::ct_eq(&at.root, &head.root) {
        return Err(unproven);
    }
    let LogEntry::KtMap { root: map_root, .. } = entry else {
        return Err(unproven);
    };
    let id = release_delegation_id(delegation);
    let proof = |text: &str| B64.decode(text).ok().and_then(|b| MapProof::decode(&b).ok());
    let Some(logged) = proof(&answer.delegation) else {
        return Err(unproven);
    };
    match logged.verify(&release_delegation_label(&id), &map_root) {
        Ok(Some(value)) if value == release_delegation_digest(delegation) => {}
        Ok(_) => return Err(not_logged),
        Err(_) => return Err(unproven),
    }
    let Some(revoked) = proof(&answer.revoked) else {
        return Err(unproven);
    };
    match revoked.verify(&release_revoked_label(&id), &map_root) {
        Ok(None) => {}
        Ok(Some(_)) => return Err(UpdateFault::DelegationRevoked),
        Err(_) => return Err(unproven),
    }
    let next = map.index.checked_add(1).ok_or(unproven)?;
    let after = head.tree_size.checked_sub(next).ok_or(unproven)?;
    if after != suffix.len() as u64 {
        return Err(unproven);
    }
    let frontier = crate::translog::decode_hashes(&answer.frontier).map_err(|_| unproven)?;
    let mut range = CompactRange::from_frontier(next, frontier).map_err(|_| unproven)?;
    for entry in suffix {
        match LogEntry::decode(entry) {
            Ok(LogEntry::KtMap { .. }) => return Err(unproven),
            Ok(LogEntry::ReleaseRevocation { id: revoked_id, .. }) if revoked_id == id => {
                // One that does not verify from the root is a lie in the
                // log, not a revocation: nothing is concluded.
                verify_release_revocation(entry, root_key).map_err(|_| unproven)?;
                return Err(UpdateFault::DelegationRevoked);
            }
            _ => {}
        }
        range.append(leaf_hash(entry)).map_err(|_| unproven)?;
    }
    if !crate::kdf::ct_eq(&range.root(), &head.root) {
        return Err(unproven);
    }
    Ok(())
}

/// SHA-512 of a file, read in 64 KiB blocks.
pub fn sha512_file(path: &Path) -> std::io::Result<ArtifactDigest> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(ArtifactDigest(hasher.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ktmap::KtMap;
    use crate::merkle::ProofTree;
    use crate::sig::IdentityKey;
    use crate::translog::{encode_hashes, release_revocation_digest, sign_release_revocation, HEAD_SIG_CONTEXT};

    #[test]
    fn state_round_trips_and_refuses_other_versions() {
        let state = UpdateState {
            delegation_not_after_ms: 3,
            seq: 7,
            index_digest: [1; 32],
            log_size: 9,
            log_root: [2; 32],
        };
        let bytes = state.encode().unwrap();
        assert_eq!(UpdateState::decode(&bytes).unwrap(), state);
        let text = String::from_utf8(bytes).unwrap().replace("\"v\":1", "\"v\":2");
        assert_eq!(UpdateState::decode(text.as_bytes()), Err(CoreError::Unsupported));
    }

    /// Keys of a scenario: the root signs the delegation, the log key the head.
    struct Keys {
        root: IdentityKey,
        log: IdentityKey,
        delegation: Delegation,
    }

    fn keys() -> Keys {
        let root = IdentityKey::generate().unwrap();
        let log = IdentityKey::generate().unwrap();
        let delegation = Delegation::sign(&root, IdentityKey::generate().unwrap().public(), 5_000).unwrap();
        Keys { root, log, delegation }
    }

    /// A log as the Vitrine writes it: a signed delegation, the map epoch
    /// that takes its label (with `logged` under it, `revoked` under the
    /// revocation label), then `extra`.
    struct Scenario {
        root: [u8; SLHDSA_PK_LEN],
        log_key: [u8; SLHDSA_PK_LEN],
        delegation: Delegation,
        entries: Vec<Vec<u8>>,
        tree: ProofTree<Vec<u8>>,
        head: LogHead,
        map: KtMap,
    }

    fn scenario(keys: &Keys, logged: Option<[u8; 32]>, revoked: bool, extra: &[LogEntry]) -> Scenario {
        let id = release_delegation_id(&keys.delegation);
        let mut map = KtMap::default();
        if let Some(value) = logged {
            map.insert(&release_delegation_label(&id), &value).unwrap();
        }
        if revoked {
            map.insert(&release_revoked_label(&id), &[7; 32]).unwrap();
        }
        let mut entries = vec![
            LogEntry::SignedConfig { seq: 1, digest: [1; 32] }.encode(),
            LogEntry::ReleaseDelegation { delegation: keys.delegation.clone() }.encode(),
            LogEntry::KtMap { epoch: 1, count: map.len(), root: map.root() }.encode(),
        ];
        entries.extend(extra.iter().map(LogEntry::encode));
        let mut tree = ProofTree::new();
        for e in &entries {
            tree.push(e.clone()).unwrap();
        }
        let head = LogHead {
            tree_size: tree.len(),
            root: tree.root(),
            time_ms: 1_000,
            signature: keys.log.sign(&LogHead::signed_message(tree.len(), &tree.root(), 1_000), HEAD_SIG_CONTEXT).unwrap(),
        };
        Scenario { root: keys.root.public(), log_key: keys.log.public(), delegation: keys.delegation.clone(), entries, tree, head, map }
    }

    impl Scenario {
        /// What the Vitrine answers when it shows the entry at `at` as
        /// the map root, with the proofs of `self.map`.
        fn answer(&self, at: usize) -> DelegationStatusJson {
            let id = release_delegation_id(&self.delegation);
            DelegationStatusJson {
                map: Some(EntryProofJson {
                    index: at as u64,
                    entry: B64.encode(&self.entries[at]),
                    proof: encode_hashes(&self.tree.inclusion_at(at as u64, self.head.tree_size).unwrap()),
                    head: HeadJson::from_head(&self.head),
                }),
                frontier: encode_hashes(self.tree.frontier_at(at as u64 + 1).unwrap().peaks()),
                delegation: B64.encode(self.map.prove(&release_delegation_label(&id)).encode()),
                revoked: B64.encode(self.map.prove(&release_revoked_label(&id)).encode()),
            }
        }

        /// The entries of the head after `from`.
        fn suffix(&self, from: usize) -> Vec<Vec<u8>> {
            self.entries[from..].to_vec()
        }

        fn check(&self, answer: &DelegationStatusJson, suffix: &[Vec<u8>]) -> core::result::Result<(), UpdateFault> {
            verify_delegation_status(answer, suffix, &self.head, &self.delegation, &self.log_key, &self.root)
        }
    }

    const LOGGED: UpdateFault = UpdateFault::DelegationNotLogged;
    const REVOKED: UpdateFault = UpdateFault::DelegationRevoked;
    const UNPROVEN: UpdateFault = UpdateFault::DelegationUnproven;

    #[test]
    fn a_delegation_is_accepted_only_logged_and_not_revoked_in_the_map() {
        let k = keys();
        let value = release_delegation_digest(&k.delegation);
        let s = scenario(&k, Some(value), false, &[]);
        assert_eq!(s.check(&s.answer(2), &s.suffix(3)), Ok(()));
        // Absent from the map, or under another value: not logged.
        let absent = scenario(&k, None, false, &[]);
        assert_eq!(absent.check(&absent.answer(2), &absent.suffix(3)), Err(LOGGED));
        let other = scenario(&k, Some([9; 32]), false, &[]);
        assert_eq!(other.check(&other.answer(2), &other.suffix(3)), Err(LOGGED));
        // No map root in the head.
        let none = DelegationStatusJson { map: None, frontier: vec![], delegation: String::new(), revoked: String::new() };
        assert_eq!(s.check(&none, &[]), Err(LOGGED));
        // Revoked in the map.
        let r = scenario(&k, Some(value), true, &[]);
        assert_eq!(r.check(&r.answer(2), &r.suffix(3)), Err(REVOKED));
        // A proof of another label, of another map, or not a proof at all.
        let mut elsewhere = KtMap::default();
        let stranger = release_delegation_label(&[0; 32]);
        elsewhere.insert(&stranger, &value).unwrap();
        for bad in [
            B64.encode(elsewhere.prove(&stranger).encode()),
            B64.encode([0, 0]),
            String::new(),
            "not base64".into(),
        ] {
            let mut a = s.answer(2);
            a.delegation = bad.clone();
            assert_eq!(s.check(&a, &s.suffix(3)), Err(UNPROVEN), "{bad}");
            // The revocation label must be proven absent as well.
            let mut a = s.answer(2);
            a.revoked = bad;
            assert_eq!(s.check(&a, &s.suffix(3)), Err(UNPROVEN));
        }
        // The map entry: another entry of the log, or a proof of another size.
        assert_eq!(s.check(&s.answer(1), &s.suffix(3)), Err(UNPROVEN));
        let mut stale = s.answer(2);
        if let Some(map) = &mut stale.map {
            map.proof = encode_hashes(&s.tree.inclusion_at(1, s.head.tree_size).unwrap());
        }
        assert_eq!(s.check(&stale, &s.suffix(3)), Err(UNPROVEN));
    }

    /// A server showing the map of an earlier epoch under a fresh head:
    /// the entries after that root give it away.
    #[test]
    fn an_older_map_root_under_a_fresh_head_is_not_the_latest_one() {
        let k = keys();
        let value = release_delegation_digest(&k.delegation);
        let later = scenario(&k, Some(value), false, &[LogEntry::KtMap { epoch: 2, count: 1, root: [5; 32] }]);
        assert_eq!(later.check(&later.answer(2), &later.suffix(3)), Err(UNPROVEN));
        // The entries after the map root must be those of the head: one
        // missing, one too many, one changed, a frontier of another size.
        let s = scenario(&k, Some(value), false, &[LogEntry::AdminAuditHead { size: 1, head: [3; 32] }]);
        assert_eq!(s.check(&s.answer(2), &s.suffix(3)), Ok(()));
        assert_eq!(s.check(&s.answer(2), &[]), Err(UNPROVEN));
        assert_eq!(s.check(&s.answer(2), &s.suffix(2)), Err(UNPROVEN));
        let mut twice = s.suffix(3);
        twice.push(s.entries[3].clone());
        assert_eq!(s.check(&s.answer(2), &twice), Err(UNPROVEN));
        let mut changed = s.suffix(3);
        changed[0] = LogEntry::AdminAuditHead { size: 2, head: [3; 32] }.encode();
        assert_eq!(s.check(&s.answer(2), &changed), Err(UNPROVEN));
        let mut hidden = s.answer(2);
        hidden.frontier = encode_hashes(s.tree.frontier_at(4).unwrap().peaks());
        assert_eq!(s.check(&hidden, &s.suffix(3)), Err(UNPROVEN));
        let mut hidden = s.answer(2);
        hidden.frontier.clear();
        assert_eq!(s.check(&hidden, &s.suffix(3)), Err(UNPROVEN));
        // A head of another size than the one the answer proves in.
        let mut other_head = s.head.clone();
        other_head.tree_size -= 1;
        assert_eq!(
            verify_delegation_status(&s.answer(2), &s.suffix(3), &other_head, &k.delegation, &k.log.public(), &k.root.public()),
            Err(UNPROVEN)
        );
    }

    /// A revocation takes effect with the head that logs it, before its
    /// label reaches the map, and only when the root signed it.
    #[test]
    fn a_revocation_logged_after_the_map_root_counts_at_once() {
        let k = keys();
        let id = release_delegation_id(&k.delegation);
        let thief = IdentityKey::generate().unwrap();
        let value = release_delegation_digest(&k.delegation);
        let own = sign_release_revocation(&k.root, &id, 2_000).unwrap();
        let foreign = sign_release_revocation(&k.root, &[8; 32], 2_000).unwrap();
        let forged = LogEntry::ReleaseRevocation {
            id,
            not_before_ms: 2_000,
            root_signature: sign_release_revocation(&thief, &id, 2_000).unwrap().encode()[41..].to_vec(),
        };
        let (a, b, c, d) = (
            scenario(&k, Some(value), false, std::slice::from_ref(&own)),
            scenario(&k, Some(value), false, std::slice::from_ref(&foreign)),
            scenario(&k, Some(value), false, &[forged]),
            scenario(&k, Some(value), false, &[foreign.clone(), own.clone()]),
        );
        assert_eq!(a.check(&a.answer(2), &a.suffix(3)), Err(REVOKED));
        // Another delegation's revocation is nothing to this one.
        assert_eq!(b.check(&b.answer(2), &b.suffix(3)), Ok(()));
        // One the root did not sign is a lie in the log: nothing is concluded.
        assert_eq!(c.check(&c.answer(2), &c.suffix(3)), Err(UNPROVEN));
        assert_eq!(d.check(&d.answer(2), &d.suffix(3)), Err(REVOKED));
        assert_eq!(release_revocation_digest(&own), crate::kdf::sha256(&[&own.encode()]));
    }
}

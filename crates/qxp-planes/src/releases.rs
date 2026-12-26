//! App releases: the release keys, the signed index,
//! and the files the server hands out.
//!
//! The server stores and serves; it is not trusted. The apps check the
//! index from the offline root key, the log entry under the witnesses, and
//! the SHA-512 of the bytes (`qxp_core::update`). Files live in
//! `app_release_dir`: `index.qxri` and one `<platform>-<version>.bin` per
//! artifact.
//!
//! HTTP, public, GET only:
//! * `GET /v2/vitrine/app/index` — the signed index
//! * `GET /v2/vitrine/app/artifact?platform=&version=&offset=` — at most
//!   [`CHUNK`] bytes of an artifact from `offset`

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use qxp_core::release::{AppPlatform, Artifact, Delegation, IndexBody, SignedIndex, MAX_ARTIFACTS, MAX_ARTIFACT_SIZE, MAX_INDEX_LEN};
use qxp_core::sig::SLHDSA_PK_LEN;
use qxp_core::translog::{release_delegation_entry, sign_release_revocation, valid_version, verify_release_revocation, LogEntry};
use qxp_core::update::sha512_file;
use serde::Deserialize;
use tokio::sync::Semaphore;

use crate::config::PlanesConfig;
use crate::keys::{publish_secret, release_key};
use crate::vitrine::{PublishError, Publisher};
use crate::{now_ms, PlaneError, PlaneResult};

pub use qxp_core::update::CHUNK;

pub const INDEX_FILE: &str = "index.qxri";
/// Artifact reads served at once; more wait for a retry (503).
pub const MAX_CONCURRENT_READS: usize = 32;
const DAY_MS: u64 = 86_400_000;

/// File name of an artifact. `version` passed `valid_version`: digits,
/// letters, `.` and `-` only, so the name stays inside the directory.
#[must_use]
pub fn artifact_file(platform: AppPlatform, version: &str) -> String {
    format!("{}-{version}.bin", platform.name())
}

struct Files {
    dir: PathBuf,
    reads: Semaphore,
}

#[derive(Deserialize)]
struct ArtifactQuery {
    platform: u8,
    version: String,
    offset: u64,
}

/// Routes of the release files in `dir`.
pub fn router(dir: PathBuf) -> Router {
    let files = Arc::new(Files {
        dir,
        reads: Semaphore::new(MAX_CONCURRENT_READS),
    });
    Router::new()
        .route("/v2/vitrine/app/index", get(index_handler))
        .route("/v2/vitrine/app/artifact", get(artifact_handler))
        .with_state(files)
}

fn bytes_response(bytes: Vec<u8>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/octet-stream"), (header::CACHE_CONTROL, "no-store")],
        bytes,
    )
        .into_response()
}

async fn index_handler(State(files): State<Arc<Files>>) -> Response {
    let path = files.dir.join(INDEX_FILE);
    match tokio::task::spawn_blocking(move || read_bounded(&path, 0, MAX_INDEX_LEN as u64)).await {
        Ok(Ok(Some(bytes))) => bytes_response(bytes),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn artifact_handler(State(files): State<Arc<Files>>, Query(q): Query<ArtifactQuery>) -> Response {
    let (Some(platform), true) = (AppPlatform::from_code(q.platform), valid_version(&q.version)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(_permit) = files.reads.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let path = files.dir.join(artifact_file(platform, &q.version));
    match tokio::task::spawn_blocking(move || read_bounded(&path, q.offset, CHUNK)).await {
        Ok(Ok(Some(bytes))) => bytes_response(bytes),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// At most `max` bytes of `path` from `offset`; `None` when the file is
/// absent or `offset` lies past its end.
fn read_bounded(path: &Path, offset: u64, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    if offset > len {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut out = Vec::with_capacity(usize::try_from(max.min(len - offset)).unwrap_or(0));
    file.take(max).read_to_end(&mut out)?;
    Ok(Some(out))
}

/// One publisher of the release directory at a time. The lock is advisory,
/// like the forced command itself: every writer in this module takes it.
pub const PUBLISH_LOCK_FILE: &str = ".publish.lock";

struct PublishLock {
    _file: std::fs::File,
}

/// Removes upload directories left by a killed receive and temporary files
/// left by older versions. Called only with the publication lock held, so it
/// cannot remove the staging directory of a live receive.
fn purge_temporaries(dir: &Path) -> PlaneResult<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let orphan = name.strip_prefix(".receive-").is_some_and(|nonce| {
            nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if orphan {
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        } else if name.ends_with(".tmp") && !entry.file_type()?.is_dir() {
            // No served release file has this suffix; do not follow a link.
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn lock_publication(dir: &Path) -> PlaneResult<PublishLock> {
    std::fs::create_dir_all(dir)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(PUBLISH_LOCK_FILE))?;
    file.lock()?;
    purge_temporaries(dir)?;
    Ok(PublishLock { _file: file })
}

/// Writes `path` atomically: a unique, exclusively created temporary file,
/// fsync, rename. Served files are always 0644, independently of the umask
/// of the release account, so the Vitrine can read them.
fn write_atomic(path: &Path, write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>) -> PlaneResult<()> {
    let name = path.file_name().and_then(|n| n.to_str()).ok_or(PlaneError::State("release file name"))?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let nonce = hex::encode(qxp_core::kdf::random::<8>()?);
    let tmp = dir.join(format!(".{name}.{nonce}.tmp"));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        write(&mut file)?;
        file.sync_all()?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// `qxp release keygen`: draws a release key at `path` (mode 0600, never
/// overwritten) and returns its public key.
pub fn keygen(path: &Path) -> PlaneResult<[u8; SLHDSA_PK_LEN]> {
    if path.exists() {
        return Err(PlaneError::State("release key file exists: nothing done"));
    }
    Ok(release_key(path, true)?.public())
}

/// `qxp release delegate`, on the offline machine: the root certifies the
/// online key for `valid_days`.
pub fn delegate(root_key: &Path, online_public: [u8; SLHDSA_PK_LEN], valid_days: u32) -> PlaneResult<Vec<u8>> {
    if valid_days == 0 || valid_days > 400 {
        return Err(PlaneError::State("valid days out of range (1 to 400)"));
    }
    let root = release_key(root_key, false)?;
    Ok(Delegation::sign(&root, online_public, now_ms() + u64::from(valid_days) * DAY_MS)?.encode())
}

/// An artifact given to `qxp release sign`.
pub struct ArtifactFile {
    pub platform: AppPlatform,
    pub version: String,
    pub path: PathBuf,
}

/// `qxp release sign`: hashes the artifacts and signs index `seq` with the
/// online key under its delegation.
pub fn sign_index(
    online_key: &Path,
    delegation: &[u8],
    seq: u64,
    valid_days: u32,
    min_version: &str,
    files: &[ArtifactFile],
) -> PlaneResult<Vec<u8>> {
    if valid_days == 0 || valid_days > 60 {
        return Err(PlaneError::State("valid days out of range (1 to 60)"));
    }
    let delegation = Delegation::decode(delegation).map_err(|_| PlaneError::State("delegation file: invalid"))?;
    let expires_ms = now_ms() + u64::from(valid_days) * DAY_MS;
    if expires_ms > delegation.not_after_ms {
        return Err(PlaneError::State("the index would outlive the delegation of the online key"));
    }
    let mut artifacts = files
        .iter()
        .map(|f| {
            Ok(Artifact {
                platform: f.platform,
                version: f.version.clone(),
                size: std::fs::metadata(&f.path)?.len(),
                sha512: sha512_file(&f.path)?,
            })
        })
        .collect::<PlaneResult<Vec<_>>>()?;
    artifacts.sort_by_key(|a| a.platform);
    let body = IndexBody {
        seq,
        expires_ms,
        min_version: min_version.to_owned(),
        artifacts,
    };
    let online = release_key(online_key, false)?;
    SignedIndex::sign(&online, delegation, body).map_err(|_| PlaneError::State("index refused: versions, sizes or one artifact per platform"))
}

/// `qxp release verify`: checks the index from the offline root before
/// anything is uploaded.
pub fn verify(root_key: &[u8; SLHDSA_PK_LEN], index_bytes: &[u8]) -> PlaneResult<SignedIndex> {
    let index = SignedIndex::decode(index_bytes).map_err(|_| PlaneError::State("index: invalid"))?;
    // Published by a program that skips part of it, an app would miss its file.
    if index.has_unknown() {
        return Err(PlaneError::State("index: made for a server newer than this program"));
    }
    index
        .verify(root_key, now_ms())
        .map_err(|_| PlaneError::State("index: does not verify from this root key, or expired"))?;
    Ok(index)
}

fn publication_refused(error: PublishError) -> PlaneError {
    match error {
        PublishError::Revoked => PlaneError::State("release delegation revoked by the root"),
        PublishError::Conflict => PlaneError::State("release entry conflicts with the log"),
        PublishError::Invalid => PlaneError::State("release entry refused: invalid signature or encoding"),
        PublishError::Unknown => PlaneError::State("app_release_root is not configured"),
        PublishError::Internal => PlaneError::Vitrine("release publication failed"),
    }
}

fn release_publisher(config: &PlanesConfig) -> PlaneResult<Publisher> {
    // The CI account has only vitrine.release. An operator key directory
    // made before that file keeps publishing with the general secret.
    let secret = match crate::keys::release_publish_secret_if_present(&config.key_dir)? {
        Some(secret) => secret,
        None => publish_secret(&config.key_dir, false)?,
    };
    Publisher::new(&config.vitrine_url, secret)
}

/// Logs a delegation the configured root signed and closes its map epoch.
pub async fn publish_delegation(config: &PlanesConfig, delegation: &Delegation) -> PlaneResult<u64> {
    let root = config
        .app_release_root_key()?
        .ok_or(PlaneError::State("app_release_root is not configured"))?;
    let entry = release_delegation_entry(&root, delegation).map_err(|_| PlaneError::State("delegation: does not verify from app_release_root"))?;
    let publisher = release_publisher(config)?;
    publisher.release_entry(&entry.encode(), false).await.map_err(publication_refused)
}

/// `qxp release revoke`, on the offline machine: the root revokes one
/// delegation id as of `not_before_ms`.
pub fn revoke(root_key: &Path, id: &[u8; 32], not_before_ms: u64) -> PlaneResult<Vec<u8>> {
    let root = release_key(root_key, false)?;
    Ok(sign_release_revocation(&root, id, not_before_ms)?.encode())
}

/// `qxp release publish-revocation`, on the Vitrine host: verifies the
/// offline revocation once more, logs it and closes its map epoch.
pub async fn publish_revocation(config: &PlanesConfig, revocation: &[u8]) -> PlaneResult<u64> {
    let root = config
        .app_release_root_key()?
        .ok_or(PlaneError::State("app_release_root is not configured"))?;
    verify_release_revocation(revocation, &root).map_err(|_| PlaneError::State("revocation: does not verify from app_release_root"))?;
    let publisher = Publisher::new(&config.vitrine_url, publish_secret(&config.key_dir, false)?)?;
    publisher.release_entry(revocation, true).await.map_err(publication_refused)
}

/// `qxp release publish`, on the Vitrine host: checks the index from the
/// root key, logs one `AppRelease` entry per artifact, copies the
/// artifacts into `app_release_dir`, and only then replaces the served
/// index.
/// Returns the log indices.
pub async fn publish(config: &PlanesConfig, root_key: &[u8; SLHDSA_PK_LEN], index_bytes: &[u8], files: &[PathBuf]) -> PlaneResult<Vec<u64>> {
    let dir = config.app_release_dir.as_ref().ok_or(PlaneError::State("app_release_dir is not configured"))?;
    // Covers the anti-rollback read, every artifact and the final rename.
    let _lock = lock_publication(dir)?;
    publish_locked(config, root_key, index_bytes, files).await
}

async fn publish_locked(config: &PlanesConfig, root_key: &[u8; SLHDSA_PK_LEN], index_bytes: &[u8], files: &[PathBuf]) -> PlaneResult<Vec<u64>> {
    let dir = config.app_release_dir.as_ref().ok_or(PlaneError::State("app_release_dir is not configured"))?;
    let configured_root = config
        .app_release_root_key()?
        .ok_or(PlaneError::State("app_release_root is not configured"))?;
    if configured_root != *root_key {
        return Err(PlaneError::State("index: root key differs from app_release_root"));
    }
    let index = verify(root_key, index_bytes)?;
    // Clients refuse an older delegation, and a seq not above the last one
    // under the same delegation.
    if let Some(served) = read_bounded(&dir.join(INDEX_FILE), 0, MAX_INDEX_LEN as u64)?.and_then(|b| SignedIndex::decode(&b).ok()) {
        let (old, new) = (served.delegation.not_after_ms, index.delegation.not_after_ms);
        if new < old {
            return Err(PlaneError::State("index: its delegation ends before the served one's"));
        }
        if new == old && served.body.seq >= index.body.seq {
            return Err(PlaneError::State("index: seq not above the served one"));
        }
    }
    let mut hashed = Vec::with_capacity(files.len());
    for path in files {
        hashed.push((path, std::fs::metadata(path)?.len(), sha512_file(path)?));
    }
    // Match each artifact to a distinct input file and use every input.
    // Two identical platform artifacts cannot make an extra file vanish.
    let mut unused = hashed;
    let mut sources = Vec::with_capacity(index.body.artifacts.len());
    for artifact in &index.body.artifacts {
        let found = unused
            .iter()
            .position(|(_, size, digest)| *size == artifact.size && digest.matches(&artifact.sha512))
            .map(|position| unused.remove(position).0)
            .ok_or(PlaneError::State("release files differ from the index"))?;
        sources.push(found);
    }
    if !unused.is_empty() {
        return Err(PlaneError::State("release files differ from the index"));
    }
    let key_id = index.online_key_id();
    let entries: Vec<LogEntry> = index
        .body
        .artifacts
        .iter()
        .map(|a| LogEntry::AppRelease {
            platform: a.platform,
            version: a.version.clone(),
            size: a.size,
            sha512: a.sha512,
            key_id,
        })
        .collect();
    // The delegation itself is public before its artifacts: a fresh
    // install refuses an index whose delegation is not in the map.
    publish_delegation(config, &index.delegation).await?;
    let publisher = release_publisher(config)?;
    // Logged before anything is served: a refused entry (another file
    // under a logged version) leaves the served files untouched, and a
    // rerun after a crash logs nothing twice (identical entries are kept
    // once).
    let indices = publisher.publish_batch(&entries).await?;
    for (artifact, source) in index.body.artifacts.iter().zip(sources) {
        let target = dir.join(artifact_file(artifact.platform, &artifact.version));
        write_atomic(&target, |out| {
            let mut from = std::fs::File::open(source)?;
            std::io::copy(&mut from, out).map(|_| ())
        })?;
    }
    write_atomic(&dir.join(INDEX_FILE), |out| out.write_all(index_bytes))?;
    Ok(indices)
}

/// Padding accepted after the tar end markers. Nonzero trailing bytes are
/// never part of the release archive.
const MAX_RECEIVE_PADDING: u64 = 1024 * 1024;

struct ReceiveDir(PathBuf);

impl Drop for ReceiveDir {
    fn drop(&mut self) {
        // Temporary upload files have no value after the command returns.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Receives the one tar sent by the release job on the forced command's
/// standard input. Extraction stays outside the served directory until the
/// same signature, rollback, log and hash checks as `publish` have passed.
pub async fn receive(config: &PlanesConfig, root_key: &[u8; SLHDSA_PK_LEN], input: impl std::io::Read) -> PlaneResult<Vec<u64>> {
    fn invalid(message: &'static str) -> PlaneError {
        PlaneError::State(message)
    }

    let served = config.app_release_dir.as_ref().ok_or(PlaneError::State("app_release_dir is not configured"))?;
    // Serialize extraction as well as publication: the startup purge under
    // this lock can then never remove another receive's live directory.
    let _lock = lock_publication(served)?;
    let nonce = hex::encode(qxp_core::kdf::random::<16>()?);
    let path = served.join(format!(".receive-{nonce}"));
    let mut builder = std::fs::DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(&path)?;
    let temporary = ReceiveDir(path);

    let mut archive = tar::Archive::new(input);
    let entries = archive.entries().map_err(|_| invalid("release archive: invalid"))?;
    let mut names = std::collections::BTreeSet::new();
    let mut index_path = None;
    let mut artifacts = Vec::new();
    let mut total = 0_u64;
    for entry in entries {
        let entry = entry.map_err(|_| invalid("release archive: invalid"))?;
        if !entry.header().entry_type().is_file() {
            return Err(invalid("release archive: not a regular file"));
        }
        let path = entry.path().map_err(|_| invalid("release archive: unsafe name"))?;
        let mut components = path.components();
        let name = match (components.next(), components.next(), components.next()) {
            (Some(std::path::Component::Normal(name)), None, None)
            | (Some(std::path::Component::CurDir), Some(std::path::Component::Normal(name)), None) => name,
            _ => return Err(invalid("release archive: unsafe name")),
        };
        let name = name.to_str().ok_or_else(|| invalid("release archive: unsafe name"))?;
        if name.is_empty()
            || name.len() > 255
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(invalid("release archive: unsafe name"));
        }
        if !names.insert(name.to_owned()) {
            return Err(invalid("release archive: duplicate name"));
        }
        let is_index = name == INDEX_FILE;
        if !is_index && artifacts.len() >= MAX_ARTIFACTS {
            return Err(invalid("release archive: too many files"));
        }
        let limit = if is_index { MAX_INDEX_LEN as u64 } else { MAX_ARTIFACT_SIZE };
        let size = entry.header().size().map_err(|_| invalid("release archive: invalid"))?;
        if size > limit || total.checked_add(size).is_none_or(|n| n > MAX_INDEX_LEN as u64 + MAX_ARTIFACTS as u64 * MAX_ARTIFACT_SIZE) {
            return Err(invalid("release archive: too large"));
        }
        total += size;
        let output = temporary.0.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(output.as_path())?;
        let copied = std::io::copy(&mut entry.take(limit + 1), &mut file).map_err(|_| invalid("release archive: unreadable"))?;
        if copied != size {
            return Err(invalid("release archive: truncated"));
        }
        drop(file);
        if is_index {
            index_path = Some(output);
        } else {
            artifacts.push(output);
        }
    }
    let trailing = archive.into_inner();
    let mut padding = Vec::new();
    trailing.take(MAX_RECEIVE_PADDING + 1).read_to_end(&mut padding)?;
    // tar accepts EOF at a header boundary. A release archive must instead
    // contain its two zero end blocks; the reader consumed the first one.
    if padding.len() < 512 {
        return Err(invalid("release archive: no end marker"));
    }
    if padding.len() as u64 > MAX_RECEIVE_PADDING || padding.iter().any(|b| *b != 0) {
        return Err(invalid("release archive: trailing data"));
    }

    let index_path = index_path.ok_or_else(|| invalid("release archive: missing index"))?;
    let index_bytes = std::fs::read(index_path)?;
    let index = verify(root_key, &index_bytes)?;
    if artifacts.len() != index.body.artifacts.len() {
        return Err(invalid("release archive: files differ from the index"));
    }
    publish_locked(config, root_key, &index_bytes, &artifacts).await
}

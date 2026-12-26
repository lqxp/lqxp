//! `source = "release"`: signed, content-addressed web bundles.
//!
//! Layout under `<web dir>/releases/`:
//!
//! ```text
//! <archive sha256>/release.tar          verified archive, kept for offline re-verification
//! <archive sha256>/release.tar.minisig  its minisign signature
//! <archive sha256>/release.tar.slhsig   its SLH-DSA signature (`pqsig`)
//! <archive sha256>/install.json         version and install time (rotation, lookup)
//! <archive sha256>/site/                extracted files, manifest.json at the root
//! floor.json                            highest minVersion declared by a verified release
//! ```
//!
//! Every start re-verifies the cached release against the configured keys:
//! both signatures over `release.tar`, `site/manifest.json` byte-identical to the
//! manifest inside that archive, every file against the manifest. Rotating
//! the key therefore revokes every release signed with the old one.

use std::{
    cmp::Ordering,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::{ReleaseKeys, ReleaseSettings};

use super::{
    archive::{self, MAX_ARCHIVE_BYTES},
    bundle::Bundle,
    manifest::{self, load_verified_files, sha256_hex, Manifest, VerifiedManifest, MANIFEST_FILE},
    version, WebError, WebFailureKind,
};

pub const RELEASES_DIR: &str = "releases";
const ARCHIVE_FILE: &str = "release.tar";
const SIGNATURE_FILE: &str = "release.tar.minisig";
const SLH_SIGNATURE_FILE: &str = "release.tar.slhsig";
const INSTALL_FILE: &str = "install.json";
const SITE_DIR: &str = "site";
const FLOOR_FILE: &str = "floor.json";
const STAGING_PREFIX: &str = ".staging-";
const TRASH_PREFIX: &str = ".trash-";
const MAX_SIGNATURE_BYTES: u64 = 16 * 1024;
const MAX_STATE_BYTES: u64 = 64 * 1024;
const STALE_STAGING: Duration = Duration::from_secs(3600);
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstallRecord {
    version: String,
    archive_sha256: String,
    manifest_sha256: String,
    installed_at_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FloorState {
    min_version: String,
}

/// What an archive must satisfy to be installed.
#[derive(Debug, Clone, Default)]
pub struct Expectation {
    /// Exact release version (startup download).
    pub version: Option<String>,
    /// Exact archive digest, checked before extraction.
    pub sha256: Option<String>,
    /// `(version, sha256)` pin that applies only if the archive has that version.
    pub pin_for_version: Option<(String, String)>,
}

#[derive(Debug)]
pub struct LoadedRelease {
    pub bundle: Bundle,
    pub dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub version: String,
    pub archive_sha256: String,
    pub manifest_sha256: String,
    pub min_version: Option<String>,
    pub dir: PathBuf,
}

fn integrity(stage: &str, detail: impl AsRef<str>) -> WebError {
    WebError::simple(WebFailureKind::Integrity, stage, detail)
}

fn system(stage: &str, detail: impl std::fmt::Display) -> WebError {
    WebError::simple(WebFailureKind::System, stage, detail.to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

fn is_sha256_name(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Reads at most `limit` bytes; a longer file is an error, not a truncation.
fn read_capped(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds its size limit",
        ));
    }
    Ok(bytes)
}

/// The two detached signatures of a release archive (minisign and
/// SLH-DSA, see [`super::pqsig`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSignatures {
    pub minisign: String,
    pub slh: String,
}

/// Both signatures must verify.
fn verify_signature(archive: &[u8], signatures: &ReleaseSignatures, keys: &ReleaseKeys) -> Result<(), WebError> {
    verify_minisign(archive, &signatures.minisign, &keys.minisign)?;
    super::pqsig::verify(archive, &signatures.slh, &keys.slh).map_err(|err| {
        integrity("signature verification", format!("post-quantum archive signature rejected ({err})"))
    })
}

fn verify_minisign(archive: &[u8], signature_text: &str, public_key: &str) -> Result<(), WebError> {
    let key = PublicKey::from_base64(public_key)
        .map_err(|_| WebError::simple(WebFailureKind::Configuration, "signature verification", "invalid public key"))?;
    let signature = Signature::decode(signature_text)
        .map_err(|_| integrity("signature verification", "malformed minisign signature"))?;
    // Prehashed (BLAKE2b) signatures only: legacy mode is refused.
    key.verify(archive, &signature, false).map_err(|err| {
        integrity(
            "signature verification",
            format!("archive signature rejected ({err})"),
        )
    })
}

/// Returns the bytes of one top-level member of a (signed) archive, parsed
/// with the same raw-mode rules as the extraction.
fn read_archive_member(archive_bytes: &[u8], wanted: &str) -> Result<Vec<u8>, String> {
    let mut tar = tar::Archive::new(Cursor::new(archive_bytes));
    let entries = tar
        .entries()
        .map_err(|err| format!("unreadable archive: {err}"))?
        .raw(true);
    for entry in entries {
        let mut entry = entry.map_err(|err| format!("corrupt archive: {err}"))?;
        if entry.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        if entry.path_bytes().as_ref() == wanted.as_bytes() {
            if entry.size() > manifest::MAX_MANIFEST_BYTES {
                return Err("archive member too large".to_owned());
            }
            let mut bytes = Vec::new();
            entry
                .read_to_end(&mut bytes)
                .map_err(|err| format!("corrupt archive: {err}"))?;
            return Ok(bytes);
        }
    }
    Err(format!("archive has no {wanted}"))
}

fn read_floor(releases: &Path) -> Result<Option<String>, WebError> {
    let path = releases.join(FLOOR_FILE);
    let bytes = match read_capped(&path, MAX_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(system("release floor", err)),
    };
    // Fail closed: an unreadable floor must not silently allow a rollback.
    let state: FloorState = serde_json::from_slice(&bytes)
        .map_err(|_| integrity("release floor", format!("{} is corrupt", path.display())))?;
    version::normalize(&state.min_version)
        .filter(|normalized| *normalized == state.min_version)
        .map(Some)
        .ok_or_else(|| integrity("release floor", format!("{} is corrupt", path.display())))
}

fn raise_floor(releases: &Path, candidate: &str) -> Result<(), WebError> {
    if let Some(current) = read_floor(releases)? {
        if version::compare(candidate, &current) != Ordering::Greater {
            return Ok(());
        }
    }
    let state = FloorState {
        min_version: candidate.to_owned(),
    };
    let tmp = releases.join(format!(".floor-{}", uuid::Uuid::new_v4()));
    let bytes = serde_json::to_vec(&state).map_err(|err| system("release floor", err))?;
    std::fs::write(&tmp, bytes).map_err(|err| system("release floor", err))?;
    std::fs::rename(&tmp, releases.join(FLOOR_FILE)).map_err(|err| {
        let _ = std::fs::remove_file(&tmp);
        system("release floor", err)
    })?;
    info!(min_version = candidate, "web release floor raised");
    Ok(())
}

fn check_floor(version_to_serve: &str, floor: Option<&str>) -> Result<(), WebError> {
    if let Some(floor) = floor {
        if version::compare(version_to_serve, floor) == Ordering::Less {
            return Err(integrity(
                "release floor",
                format!(
                    "version {version_to_serve} is below the minimum version {floor} declared by a \
                     verified release (delete releases/{FLOOR_FILE} only to deliberately allow it)"
                ),
            ));
        }
    }
    Ok(())
}

/// Verifies an archive and installs it under `releases/<sha256>/`.
/// Blocking: call from `spawn_blocking`.
pub fn install_blocking(
    releases: &Path,
    archive_bytes: &[u8],
    signatures: &ReleaseSignatures,
    keys: &ReleaseKeys,
    expect: &Expectation,
) -> Result<(InstallReport, Bundle), WebError> {
    if archive_bytes.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(integrity("archive verification", "archive too large"));
    }
    verify_signature(archive_bytes, signatures, keys)?;
    let archive_sha256 = sha256_hex(archive_bytes);
    if let Some(expected) = &expect.sha256 {
        if *expected != archive_sha256 {
            return Err(integrity(
                "archive verification",
                format!("archive sha256 {archive_sha256} does not match the pinned {expected}"),
            ));
        }
    }

    std::fs::create_dir_all(releases).map_err(|err| system("release staging", err))?;
    let staging = releases.join(format!("{STAGING_PREFIX}{}", uuid::Uuid::new_v4()));
    create_private_dir(&staging).map_err(|err| system("release staging", err))?;
    let result = stage_release(&staging, archive_bytes, signatures, &archive_sha256, expect)
        .and_then(|(report, bundle, min_version)| {
            let target = releases.join(&archive_sha256);
            publish_dir(releases, &staging, &target)?;
            if let Some(min_version) = &min_version {
                raise_floor(releases, min_version)?;
            }
            Ok((
                InstallReport {
                    dir: target,
                    ..report
                },
                bundle,
            ))
        });
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result
}

fn stage_release(
    staging: &Path,
    archive_bytes: &[u8],
    signatures: &ReleaseSignatures,
    archive_sha256: &str,
    expect: &Expectation,
) -> Result<(InstallReport, Bundle, Option<String>), WebError> {
    let site = staging.join(SITE_DIR);
    std::fs::create_dir(&site).map_err(|err| system("release staging", err))?;
    archive::extract(archive_bytes, &site).map_err(|err| integrity("archive extraction", err))?;

    let manifest_bytes = read_capped(&site.join(MANIFEST_FILE), manifest::MAX_MANIFEST_BYTES)
        .map_err(|_| integrity("manifest verification", "archive has no readable manifest.json"))?;
    let manifest = Manifest::parse(&manifest_bytes)
        .and_then(|parsed| parsed.validate(&manifest_bytes))
        .map_err(|err| integrity("manifest verification", err))?;
    check_expectations(&manifest, archive_sha256, expect)?;
    let floor = read_floor(staging.parent().unwrap_or(staging))?;
    check_floor(&manifest.version, floor.as_deref())?;

    let contents =
        load_verified_files(&site, &manifest).map_err(|err| integrity("manifest verification", err))?;
    let bundle = Bundle::from_release(&manifest, contents, archive_sha256)
        .map_err(|err| integrity("manifest verification", err))?;

    std::fs::write(staging.join(ARCHIVE_FILE), archive_bytes)
        .and_then(|_| std::fs::write(staging.join(SIGNATURE_FILE), &signatures.minisign))
        .and_then(|_| std::fs::write(staging.join(SLH_SIGNATURE_FILE), &signatures.slh))
        .and_then(|_| {
            let record = InstallRecord {
                version: manifest.version.clone(),
                archive_sha256: archive_sha256.to_owned(),
                manifest_sha256: manifest.sha256.clone(),
                installed_at_ms: now_ms(),
            };
            std::fs::write(
                staging.join(INSTALL_FILE),
                serde_json::to_vec_pretty(&record).unwrap_or_default(),
            )
        })
        .map_err(|err| system("release staging", err))?;

    Ok((
        InstallReport {
            version: manifest.version.clone(),
            archive_sha256: archive_sha256.to_owned(),
            manifest_sha256: manifest.sha256.clone(),
            min_version: manifest.min_version.clone(),
            dir: staging.to_path_buf(),
        },
        bundle,
        manifest.min_version.clone(),
    ))
}

fn check_expectations(
    manifest: &VerifiedManifest,
    archive_sha256: &str,
    expect: &Expectation,
) -> Result<(), WebError> {
    if let Some(expected) = &expect.version {
        if manifest.version != *expected {
            return Err(integrity(
                "manifest verification",
                format!(
                    "archive holds version {} but version {expected} is configured",
                    manifest.version
                ),
            ));
        }
    }
    if let Some((pin_version, pin_sha)) = &expect.pin_for_version {
        if manifest.version == *pin_version && archive_sha256 != pin_sha {
            return Err(integrity(
                "archive verification",
                format!(
                    "archive sha256 {archive_sha256} does not match the sha256 pinned for {pin_version}"
                ),
            ));
        }
    }
    Ok(())
}

/// Creates `path` readable by the server user only.
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Atomically moves the verified staging directory into place. An existing
/// directory with the same digest (reinstall, or a corrupt copy) is replaced.
fn publish_dir(releases: &Path, staging: &Path, target: &Path) -> Result<(), WebError> {
    match std::fs::rename(staging, target) {
        Ok(()) => Ok(()),
        Err(_) if target.exists() => {
            let trash = releases.join(format!("{TRASH_PREFIX}{}", uuid::Uuid::new_v4()));
            std::fs::rename(target, &trash).map_err(|err| system("release publication", err))?;
            let renamed = std::fs::rename(staging, target);
            let _ = std::fs::remove_dir_all(&trash);
            renamed.map_err(|err| system("release publication", err))
        }
        Err(err) => Err(system("release publication", err)),
    }
}

/// Re-verifies an installed release and loads it. Blocking.
pub fn load_installed(
    dir: &Path,
    keys: &ReleaseKeys,
    expected_version: &str,
) -> Result<Bundle, WebError> {
    let name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_sha256_name(name))
        .ok_or_else(|| integrity("cached release", "release directory is not named by its digest"))?;
    let archive_bytes = read_capped(&dir.join(ARCHIVE_FILE), MAX_ARCHIVE_BYTES)
        .map_err(|err| integrity("cached release", format!("archive unreadable: {err}")))?;
    if sha256_hex(&archive_bytes) != name {
        return Err(integrity("cached release", "archive digest does not match its directory"));
    }
    let read_text = |file: &str| -> Result<String, WebError> {
        let bytes = read_capped(&dir.join(file), MAX_SIGNATURE_BYTES)
            .map_err(|err| integrity("cached release", format!("signature unreadable: {err}")))?;
        String::from_utf8(bytes).map_err(|_| integrity("cached release", "signature is not UTF-8"))
    };
    let signatures = ReleaseSignatures {
        minisign: read_text(SIGNATURE_FILE)?,
        slh: read_text(SLH_SIGNATURE_FILE)?,
    };
    verify_signature(&archive_bytes, &signatures, keys)?;

    let signed_manifest = read_archive_member(&archive_bytes, MANIFEST_FILE)
        .map_err(|err| integrity("cached release", err))?;
    let site = dir.join(SITE_DIR);
    let disk_manifest = read_capped(&site.join(MANIFEST_FILE), manifest::MAX_MANIFEST_BYTES)
        .map_err(|err| integrity("cached release", format!("manifest unreadable: {err}")))?;
    if disk_manifest != signed_manifest {
        return Err(integrity("cached release", "extracted manifest differs from the signed archive"));
    }
    let manifest = Manifest::parse(&signed_manifest)
        .and_then(|parsed| parsed.validate(&signed_manifest))
        .map_err(|err| integrity("cached release", err))?;
    if manifest.version != expected_version {
        return Err(integrity(
            "cached release",
            format!("cached archive holds version {}", manifest.version),
        ));
    }
    let contents = load_verified_files(&site, &manifest).map_err(|err| integrity("cached release", err))?;
    Bundle::from_release(&manifest, contents, name).map_err(|err| integrity("cached release", err))
}

fn read_record(dir: &Path) -> Option<InstallRecord> {
    let bytes = read_capped(&dir.join(INSTALL_FILE), MAX_STATE_BYTES).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Installed release directories, newest install first.
fn installed(releases: &Path) -> Vec<(String, InstallRecord)> {
    let Ok(entries) = std::fs::read_dir(releases) else {
        return Vec::new();
    };
    let mut found: Vec<(String, InstallRecord)> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_sha256_name(name))
        .filter_map(|name| read_record(&releases.join(&name)).map(|record| (name, record)))
        .collect();
    found.sort_by(|a, b| b.1.installed_at_ms.cmp(&a.1.installed_at_ms).then(a.0.cmp(&b.0)));
    found
}

fn candidates(releases: &Path, settings: &ReleaseSettings) -> Vec<PathBuf> {
    match &settings.sha256 {
        Some(pin) => {
            let dir = releases.join(pin);
            if dir.is_dir() {
                vec![dir]
            } else {
                Vec::new()
            }
        }
        None => installed(releases)
            .into_iter()
            .filter(|(_, record)| record.version == settings.version)
            .map(|(name, _)| releases.join(name))
            .collect(),
    }
}

/// Keeps the `keep` most recently installed releases plus every protected
/// one (the release in use is always protected), and clears stale staging.
pub fn rotate(releases: &Path, keep: usize, protected: &[&str]) {
    for (index, (name, _)) in installed(releases).iter().enumerate() {
        if index < keep || protected.contains(&name.as_str()) {
            continue;
        }
        match std::fs::remove_dir_all(releases.join(name)) {
            Ok(()) => info!(release = %name, "removed old web release"),
            Err(err) => warn!(release = %name, error = %err, "could not remove old web release"),
        }
    }
    remove_stale_staging(releases);
}

fn remove_stale_staging(releases: &Path) {
    let Ok(entries) = std::fs::read_dir(releases) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with(STAGING_PREFIX) || name.starts_with(TRASH_PREFIX)) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .map(|age| age > STALE_STAGING)
            .unwrap_or(true);
        if stale {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// URL without credentials or query string, for logs.
pub fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(url) => format!(
            "{}://{}{}",
            url.scheme(),
            url.host_str().unwrap_or(""),
            url.path()
        ),
        Err(_) => "<invalid url>".to_owned(),
    }
}

fn signature_url(archive_url: &str, extension: &str) -> Result<String, WebError> {
    let mut url = url::Url::parse(archive_url).map_err(|_| {
        WebError::simple(WebFailureKind::Configuration, "release download", "invalid releaseUrl")
    })?;
    let path = format!("{}.{extension}", url.path());
    url.set_path(&path);
    Ok(url.to_string())
}

fn is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Redirects go to HTTPS, and to this host only from a download that
/// started there: an external server must not point the download at
/// local services.
fn may_follow(previous: &[url::Url], next: &url::Url) -> bool {
    if is_loopback(next) {
        previous.first().is_some_and(is_loopback)
    } else {
        next.scheme() == "https"
    }
}

pub(super) fn download_client() -> Result<reqwest::Client, WebError> {
    reqwest::Client::builder()
        .user_agent("qxp-web-release/1")
        .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
        .timeout(DOWNLOAD_TIMEOUT)
        .no_gzip()
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if may_follow(attempt.previous(), attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("redirect to a non-HTTPS URL")
            }
        }))
        .build()
        .map_err(|err| system("release download", err))
}

pub(super) async fn fetch_capped(
    client: &reqwest::Client,
    url: &str,
    limit: u64,
) -> Result<Vec<u8>, WebError> {
    let external = |detail: String| WebError::simple(WebFailureKind::External, "release download", detail);
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|err| external(format!("{}: {}", redact_url(url), err.without_url())))?;
    if !response.status().is_success() {
        return Err(external(format!("{}: HTTP {}", redact_url(url), response.status())));
    }
    if response.content_length().is_some_and(|length| length > limit) {
        return Err(external(format!("{}: response exceeds {limit} bytes", redact_url(url))));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| external(format!("{}: {}", redact_url(url), err.without_url())))?
    {
        if body.len() as u64 + chunk.len() as u64 > limit {
            return Err(external(format!("{}: response exceeds {limit} bytes", redact_url(url))));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Downloads an archive, its `.minisig` and its `.slhsig` (bounded size
/// and time).
pub async fn download(archive_url: &str) -> Result<(Vec<u8>, ReleaseSignatures), WebError> {
    let client = download_client()?;
    let archive = fetch_capped(&client, archive_url, MAX_ARCHIVE_BYTES).await?;
    let mut texts = Vec::with_capacity(2);
    for extension in ["minisig", "slhsig"] {
        let bytes = fetch_capped(&client, &signature_url(archive_url, extension)?, MAX_SIGNATURE_BYTES).await?;
        texts.push(String::from_utf8(bytes).map_err(|_| integrity("release download", "signature is not UTF-8"))?);
    }
    let slh = texts.pop().unwrap_or_default();
    let minisign = texts.pop().unwrap_or_default();
    Ok((archive, ReleaseSignatures { minisign, slh }))
}

async fn blocking<T: Send + 'static>(
    stage: &'static str,
    task: impl FnOnce() -> Result<T, WebError> + Send + 'static,
) -> Result<T, WebError> {
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|err| system(stage, err))?
}

/// Startup: serve the configured release from the cache when it verifies,
/// otherwise download, verify and install it.
pub async fn prepare_release(
    settings: &ReleaseSettings,
    web_dir: &Path,
) -> Result<LoadedRelease, WebError> {
    let releases = web_dir.join(RELEASES_DIR);
    {
        let releases = releases.clone();
        blocking("release store", move || {
            std::fs::create_dir_all(&releases).map_err(|err| system("release store", err))
        })
        .await?;
    }
    let floor = {
        let releases = releases.clone();
        blocking("release floor", move || read_floor(&releases)).await?
    };
    check_floor(&settings.version, floor.as_deref())?;

    let cached = {
        let releases = releases.clone();
        let settings = settings.clone();
        blocking("cached release", move || {
            for dir in candidates(&releases, &settings) {
                match load_installed(&dir, &settings.keys, &settings.version) {
                    Ok(bundle) => return Ok(Some((dir, bundle))),
                    Err(err) => warn!(release = %dir.display(), cause = %err, "cached web release rejected"),
                }
            }
            Ok(None)
        })
        .await?
    };
    if let Some((dir, bundle)) = cached {
        info!(
            version = %bundle.info.version,
            archive_sha256 = bundle.info.archive_sha256.as_deref().unwrap_or(""),
            manifest_sha256 = %bundle.info.manifest_sha256,
            files = bundle.len(),
            "web release served from the local cache"
        );
        finish_rotation(&releases, settings.keep, &dir).await;
        return Ok(LoadedRelease { bundle, dir });
    }

    let Some(url) = settings.archive_url() else {
        return Err(WebError::simple(
            WebFailureKind::Configuration,
            "release lookup",
            format!(
                "web release {} is not installed and [web].releaseUrl is not set; install it \
                 with `qxp web install <archive>`",
                settings.version
            ),
        ));
    };
    info!(url = %redact_url(&url), version = %settings.version, "downloading web release");
    let (archive_bytes, signatures) = download(&url).await?;
    let expect = Expectation {
        version: Some(settings.version.clone()),
        sha256: settings.sha256.clone(),
        pin_for_version: None,
    };
    let keys = settings.keys.clone();
    let (report, bundle) = {
        let releases = releases.clone();
        blocking("release installation", move || {
            install_blocking(&releases, &archive_bytes, &signatures, &keys, &expect)
        })
        .await?
    };
    info!(
        version = %report.version,
        archive_sha256 = %report.archive_sha256,
        manifest_sha256 = %report.manifest_sha256,
        files = bundle.len(),
        "web release downloaded, verified and installed"
    );
    finish_rotation(&releases, settings.keep, &report.dir).await;
    Ok(LoadedRelease {
        bundle,
        dir: report.dir,
    })
}

async fn finish_rotation(releases: &Path, keep: usize, in_use: &Path) {
    let releases = releases.to_path_buf();
    let in_use = in_use
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let _ = tokio::task::spawn_blocking(move || rotate(&releases, keep, &[in_use.as_str()])).await;
}

/// `qxp web install`: verifies a local archive exactly like a
/// download (both signatures with the configured keys, configured pin,
/// archive structure, manifest, floor) and installs it.
pub async fn install_offline(
    keys: &ReleaseKeys,
    keep: usize,
    configured: Option<&ReleaseSettings>,
    web_dir: &Path,
    archive_path: &Path,
    signature_paths: (&Path, &Path),
) -> Result<InstallReport, WebError> {
    let releases = web_dir.join(RELEASES_DIR);
    let archive_path = archive_path.to_path_buf();
    let signature_paths = (signature_paths.0.to_path_buf(), signature_paths.1.to_path_buf());
    let keys = keys.clone();
    let expect = Expectation {
        version: None,
        sha256: None,
        pin_for_version: configured.and_then(|settings| {
            settings
                .sha256
                .clone()
                .map(|sha| (settings.version.clone(), sha))
        }),
    };
    let protected_version = configured.map(|settings| settings.version.clone());
    blocking("release installation", move || {
        let archive_bytes = read_capped(&archive_path, MAX_ARCHIVE_BYTES).map_err(|err| {
            WebError::simple(
                WebFailureKind::System,
                "release installation",
                format!("cannot read {}: {err}", archive_path.display()),
            )
        })?;
        let read_text = |path: &Path| -> Result<String, WebError> {
            let bytes = read_capped(path, MAX_SIGNATURE_BYTES).map_err(|err| {
                WebError::simple(
                    WebFailureKind::System,
                    "release installation",
                    format!("cannot read {}: {err}", path.display()),
                )
            })?;
            String::from_utf8(bytes).map_err(|_| integrity("release installation", "signature is not UTF-8"))
        };
        let signatures = ReleaseSignatures {
            minisign: read_text(&signature_paths.0)?,
            slh: read_text(&signature_paths.1)?,
        };
        let (report, _bundle) =
            install_blocking(&releases, &archive_bytes, &signatures, &keys, &expect)?;
        // Never remove what a running server may be configured to serve.
        let mut protected: Vec<String> = vec![report.archive_sha256.clone()];
        if let Some(version) = &protected_version {
            protected.extend(
                installed(&releases)
                    .into_iter()
                    .filter(|(_, record)| record.version == *version)
                    .map(|(name, _)| name),
            );
        }
        let protected: Vec<&str> = protected.iter().map(String::as_str).collect();
        rotate(&releases, keep, &protected);
        Ok(report)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::may_follow;

    /// A download from an external URL never follows a redirect to this
    /// host (its local services would answer); a local release server
    /// may redirect locally.
    #[test]
    fn external_downloads_never_redirect_to_loopback() {
        let url = |s: &str| url::Url::parse(s).unwrap();
        let external = [url("https://releases.example/v1.tar")];
        for target in ["http://127.0.0.1:5432/", "https://localhost/admin", "http://[::1]/", "http://example.org/"] {
            assert!(!may_follow(&external, &url(target)), "{target}");
        }
        assert!(may_follow(&external, &url("https://cdn.example/v1.tar")));
        let local = [url("http://127.0.0.1:9000/v1.tar")];
        assert!(may_follow(&local, &url("http://127.0.0.1:9000/v1-final.tar")));
        assert!(!may_follow(&local, &url("http://example.org/v1.tar")));
    }
}

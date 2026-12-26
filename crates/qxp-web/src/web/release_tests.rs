//! Release installation tests: real archives, real minisign signatures,
//! real downloads from a local HTTP server, real filesystem.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

use crate::config::ReleaseSettings;

use super::{
    manifest::sha256_hex,
    release::{self, install_blocking, install_offline, load_installed, prepare_release, Expectation, ReleaseSignatures},
    test_support::{tar_of, RawEntry, Signer, Site, TempDir, APP_JS},
    WebFailureKind,
};

/// Minimal release host: serves whatever files the test registered.
struct ReleaseHost {
    base: String,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    hits: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

type HostState = (Arc<Mutex<HashMap<String, Vec<u8>>>>, Arc<Mutex<Vec<String>>>);

async fn host_file(State((files, hits)): State<HostState>, AxumPath(name): AxumPath<String>) -> Response {
    hits.lock().unwrap().push(name.clone());
    match files.lock().unwrap().get(&name) {
        Some(bytes) => bytes.clone().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

impl ReleaseHost {
    async fn start() -> Self {
        let files = Arc::new(Mutex::new(HashMap::new()));
        let hits = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route("/releases/{name}", get(host_file))
            .with_state((files.clone(), hits.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        Self {
            base,
            files,
            hits,
            task,
        }
    }

    fn publish(&self, version: &str, archive: Vec<u8>, signatures: ReleaseSignatures) {
        let mut files = self.files.lock().unwrap();
        files.insert(format!("qxchat-web-{version}.tar"), archive);
        files.insert(format!("qxchat-web-{version}.tar.minisig"), signatures.minisign.into_bytes());
        files.insert(format!("qxchat-web-{version}.tar.slhsig"), signatures.slh.into_bytes());
    }

    fn url_template(&self) -> String {
        format!("{}/releases/qxchat-web-{{version}}.tar", self.base)
    }

    fn downloads(&self) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|name| name.ends_with(".tar"))
            .count()
    }
}

impl Drop for ReleaseHost {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn settings(signer: &Signer, version: &str, url: Option<String>) -> ReleaseSettings {
    ReleaseSettings {
        version: version.to_owned(),
        sha256: None,
        keys: signer.keys.clone(),
        keep: 3,
        release_url: url,
    }
}

fn releases_dir(web: &Path) -> PathBuf {
    web.join(release::RELEASES_DIR)
}

fn installed_dirs(web: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(releases_dir(web))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.len() == 64)
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn install_local(web: &Path, signer: &Signer, archive: &[u8]) -> Result<String, super::WebError> {
    install_blocking(
        &releases_dir(web),
        archive,
        &signer.sign(archive),
        &signer.keys,
        &Expectation::default(),
    )
    .map(|(report, _)| report.archive_sha256)
}

#[tokio::test]
async fn download_install_then_offline_restart_serves_the_cache() {
    let web = TempDir::new("release-download");
    let signer = Signer::new();
    let host = ReleaseHost::start().await;
    let site = Site::new("1.0.0");
    let archive = site.archive();
    host.publish("1.0.0", archive.clone(), signer.sign(&archive));
    let config = settings(&signer, "1.0.0", Some(host.url_template()));

    let first = prepare_release(&config, web.path()).await.expect("download and install");
    assert_eq!(first.bundle.info.version, "1.0.0");
    assert_eq!(first.bundle.info.archive_sha256.as_deref(), Some(sha256_hex(&archive).as_str()));
    assert_eq!(first.dir, releases_dir(web.path()).join(sha256_hex(&archive)));
    assert_eq!(
        first.bundle.get(APP_JS).unwrap().body.as_ref(),
        site.files[APP_JS].bytes.as_slice()
    );
    assert!(first.dir.join("site/manifest.json").is_file());
    assert!(first.dir.join("release.tar").is_file());
    assert_eq!(host.downloads(), 1);

    // Offline: the release host is gone, the cache alone must be enough.
    drop(host);
    let second = prepare_release(&config, web.path()).await.expect("served from cache");
    assert_eq!(second.dir, first.dir);
    assert_eq!(second.bundle.info.manifest_sha256, first.bundle.info.manifest_sha256);
}

#[tokio::test]
async fn pinned_sha256_is_enforced() {
    let web = TempDir::new("release-pin");
    let signer = Signer::new();
    let host = ReleaseHost::start().await;
    let archive = Site::new("1.0.0").archive();
    host.publish("1.0.0", archive.clone(), signer.sign(&archive));

    let mut wrong = settings(&signer, "1.0.0", Some(host.url_template()));
    wrong.sha256 = Some("0".repeat(64));
    let error = prepare_release(&wrong, web.path()).await.expect_err("pin mismatch");
    assert_eq!(error.kind(), WebFailureKind::Integrity);
    assert!(installed_dirs(web.path()).is_empty());

    let mut right = settings(&signer, "1.0.0", Some(host.url_template()));
    right.sha256 = Some(sha256_hex(&archive));
    prepare_release(&right, web.path()).await.expect("pin matches");
}

/// Each refused install leaves the previously installed release intact and
/// still loadable.
#[tokio::test]
async fn refused_archives_never_replace_the_installed_release() {
    let web = TempDir::new("release-refusals");
    let signer = Signer::new();
    let good = Site::new("1.0.0").archive();
    let good_sha = install_local(web.path(), &signer, &good).expect("baseline install");

    let next = Site::new("1.1.0");
    let next_archive = next.archive();
    let other_signer = Signer::new();

    // Bad signature: signature of other bytes.
    let error = install_blocking(
        &releases_dir(web.path()),
        &next_archive,
        &signer.sign(b"something else"),
        &signer.keys,
        &Expectation::default(),
    )
    .expect_err("bad signature");
    assert_eq!(error.kind(), WebFailureKind::Integrity);

    // Valid signature from another key.
    let error = install_blocking(
        &releases_dir(web.path()),
        &next_archive,
        &other_signer.sign(&next_archive),
        &signer.keys,
        &Expectation::default(),
    )
    .expect_err("wrong key");
    assert_eq!(error.kind(), WebFailureKind::Integrity);

    // Garbage signature.
    assert!(install_blocking(
        &releases_dir(web.path()),
        &next_archive,
        &ReleaseSignatures {
            minisign: "untrusted comment: x\nnot base64\n".into(),
            slh: signer.sign(&next_archive).slh,
        },
        &signer.keys,
        &Expectation::default(),
    )
    .is_err());

    // A valid minisign signature is not enough: the post-quantum one is
    // required (missing, from another key, or of other bytes).
    for (what, slh) in [
        ("missing", String::new()),
        ("other key", other_signer.sign(&next_archive).slh),
        ("other bytes", signer.sign(b"something else").slh),
    ] {
        let error = install_blocking(
            &releases_dir(web.path()),
            &next_archive,
            &ReleaseSignatures {
                minisign: signer.sign_minisign(&next_archive),
                slh,
            },
            &signer.keys,
            &Expectation::default(),
        )
        .expect_err(what);
        assert_eq!(error.kind(), WebFailureKind::Integrity, "{what}");
        assert!(error.to_string().contains("post-quantum"), "{what}: {error}");
    }

    // Correctly signed, but a file differs from its manifest entry.
    let mut tampered = next.clone();
    let manifest = tampered.manifest_json();
    tampered.files.get_mut(APP_JS).unwrap().bytes = b"alert('tampered')".to_vec();
    let mut entries = vec![RawEntry::file("manifest.json", manifest)];
    entries.extend(
        tampered
            .files
            .iter()
            .map(|(path, file)| RawEntry::file(path, file.bytes.clone())),
    );
    let error = install_local(web.path(), &signer, &tar_of(&entries)).expect_err("tampered file");
    assert_eq!(error.kind(), WebFailureKind::Integrity);

    // Correctly signed, but the archive holds a file the manifest does not list.
    let mut extra = next.entries();
    extra.push(("assets/extra.js".to_owned(), b"evil()".to_vec()));
    let extra = tar_of(
        &extra
            .into_iter()
            .map(|(path, bytes)| RawEntry::file(&path, bytes))
            .collect::<Vec<_>>(),
    );
    assert!(install_local(web.path(), &signer, &extra).is_err());

    // Correctly signed hostile structures.
    let base_entries: Vec<RawEntry> = next
        .entries()
        .into_iter()
        .map(|(path, bytes)| RawEntry::file(&path, bytes))
        .collect();
    let hostile: Vec<(&str, RawEntry)> = vec![
        ("parent traversal", RawEntry::file("../escape.js", b"x".to_vec())),
        ("nested traversal", RawEntry::file("assets/../../escape.js", b"x".to_vec())),
        ("absolute path", RawEntry::file("/tmp/escape.js", b"x".to_vec())),
        ("backslash", RawEntry::file("assets\\..\\escape.js", b"x".to_vec())),
        ("dot component", RawEntry::file("./assets/x.js", b"x".to_vec())),
        ("hidden file", RawEntry::file(".htaccess", b"x".to_vec())),
        ("symlink", RawEntry::of_kind("assets/link.js", b'2', "/etc/passwd")),
        ("hardlink", RawEntry::of_kind("assets/hard.js", b'1', "index.html")),
        ("char device", RawEntry::of_kind("dev", b'3', "")),
        ("fifo", RawEntry::of_kind("fifo", b'6', "")),
        ("pax header", {
            let mut pax = RawEntry::file("PaxHeader/x", b"30 path=../../../../etc/x\n".to_vec());
            pax.kind = b'x';
            pax
        }),
        ("gnu long name", {
            let mut long = RawEntry::file("././@LongLink", b"../../escape.js\0".to_vec());
            long.kind = b'L';
            long
        }),
        ("duplicate path", RawEntry::file("index.html", b"<p>shadow</p>".to_vec())),
        ("case collision", RawEntry::file("INDEX.HTML", b"x".to_vec())),
        ("non-utf8 name", RawEntry {
            name: vec![b'a', 0xff, b'.', b'j', b's'],
            kind: b'0',
            link: Vec::new(),
            data: b"x".to_vec(),
            declared_size: None,
        }),
        ("oversize file", RawEntry {
            declared_size: Some(super::manifest::MAX_FILE_BYTES + 1),
            ..RawEntry::file("assets/huge.bin", Vec::new())
        }),
    ];
    for (label, entry) in hostile {
        let mut entries = base_entries.clone();
        entries.push(entry);
        let archive = tar_of(&entries);
        let error = install_local(web.path(), &signer, &archive).expect_err(label);
        assert_eq!(error.kind(), WebFailureKind::Integrity, "{label}: {error}");
        assert!(!web.path().join("escape.js").exists(), "{label}");
        assert!(!releases_dir(web.path()).join("escape.js").exists(), "{label}");
    }

    // Nothing but the baseline was ever installed, and it still verifies.
    assert_eq!(installed_dirs(web.path()), vec![good_sha.clone()]);
    let bundle = load_installed(
        &releases_dir(web.path()).join(&good_sha),
        &signer.keys,
        "1.0.0",
    )
    .expect("baseline still served");
    assert_eq!(bundle.info.version, "1.0.0");
    // No staging leftovers either.
    let leftovers: Vec<_> = std::fs::read_dir(releases_dir(web.path()))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[tokio::test]
async fn downloaded_archive_must_hold_the_configured_version() {
    let web = TempDir::new("release-downgrade");
    let signer = Signer::new();
    let host = ReleaseHost::start().await;
    // A compromised host serves an older, validly signed release under the
    // URL of the configured version.
    let old = Site::new("1.0.0").archive();
    host.publish("2.0.0", old.clone(), signer.sign(&old));
    let error = prepare_release(&settings(&signer, "2.0.0", Some(host.url_template())), web.path())
        .await
        .expect_err("version substitution refused");
    assert_eq!(error.kind(), WebFailureKind::Integrity);
    assert!(installed_dirs(web.path()).is_empty());
}

#[tokio::test]
async fn min_version_floor_blocks_rollback_to_revoked_releases() {
    let web = TempDir::new("release-floor");
    let signer = Signer::new();
    install_local(web.path(), &signer, &Site::new("1.0.0").archive()).unwrap();
    let mut fixed = Site::new("2.0.0");
    fixed.min_version = Some("2.0.0".to_owned());
    install_local(web.path(), &signer, &fixed.archive()).unwrap();

    // 1.0.0 is cached and correctly signed, but a later release revoked it.
    let error = prepare_release(&settings(&signer, "1.0.0", None), web.path())
        .await
        .expect_err("below the floor");
    assert_eq!(error.kind(), WebFailureKind::Integrity);
    // Installing it again is refused too.
    assert!(install_local(web.path(), &signer, &Site::new("1.5.0").archive()).is_err());
    prepare_release(&settings(&signer, "2.0.0", None), web.path())
        .await
        .expect("the floor version itself is fine");
}

#[tokio::test]
async fn rotation_keeps_three_newest_and_the_release_in_use() {
    let web = TempDir::new("release-rotation");
    let signer = Signer::new();
    let archive = Site::new("1.0.0").archive();
    let in_use = install_local(web.path(), &signer, &archive).unwrap();
    let configured = settings(&signer, "1.0.0", None);
    let dir = TempDir::new("release-rotation-src");

    let mut installed = Vec::new();
    for minor in 1..=4 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let version = format!("1.{minor}.0");
        let archive = Site::new(&version).archive();
        let archive_path = dir.path().join(format!("qxchat-web-{version}.tar"));
        std::fs::write(&archive_path, &archive).unwrap();
        let signature_path = dir.path().join(format!("qxchat-web-{version}.tar.minisig"));
        let slh_path = dir.path().join(format!("qxchat-web-{version}.tar.slhsig"));
        let signatures = signer.sign(&archive);
        std::fs::write(&signature_path, signatures.minisign).unwrap();
        std::fs::write(&slh_path, signatures.slh).unwrap();
        let report = install_offline(
            &signer.keys,
            3,
            Some(&configured),
            web.path(),
            &archive_path,
            (&signature_path, &slh_path),
        )
        .await
        .expect("offline install");
        installed.push(report.archive_sha256);
    }

    let remaining = installed_dirs(web.path());
    // 3 newest + the configured (in use) 1.0.0, never removed.
    assert_eq!(remaining.len(), 4, "{remaining:?}");
    assert!(remaining.contains(&in_use));
    assert!(!remaining.contains(&installed[0]));
    for sha in &installed[1..] {
        assert!(remaining.contains(sha));
    }
    prepare_release(&configured, web.path())
        .await
        .expect("release in use still verifies");
}

#[tokio::test]
async fn tampered_cache_is_rejected_and_redownloaded() {
    let web = TempDir::new("release-tamper-cache");
    let signer = Signer::new();
    let host = ReleaseHost::start().await;
    let site = Site::new("1.0.0");
    let archive = site.archive();
    host.publish("1.0.0", archive.clone(), signer.sign(&archive));
    let config = settings(&signer, "1.0.0", Some(host.url_template()));
    let first = prepare_release(&config, web.path()).await.unwrap();

    // Someone edits a served file on disk after installation.
    std::fs::write(first.dir.join("site").join(APP_JS), b"alert(1)").unwrap();
    let second = prepare_release(&config, web.path()).await.expect("re-downloaded");
    assert_eq!(host.downloads(), 2);
    assert_eq!(
        second.bundle.get(APP_JS).unwrap().body.as_ref(),
        site.files[APP_JS].bytes.as_slice()
    );

    // Without a release URL, a tampered cache is fatal rather than served.
    std::fs::write(second.dir.join("site/manifest.json"), b"{}").unwrap();
    let error = prepare_release(&settings(&signer, "1.0.0", None), web.path())
        .await
        .expect_err("tampered manifest");
    assert_eq!(error.kind(), WebFailureKind::Configuration);
}

#[tokio::test]
async fn key_rotation_revokes_cached_releases() {
    let web = TempDir::new("release-key-rotation");
    let old_key = Signer::new();
    install_local(web.path(), &old_key, &Site::new("1.0.0").archive()).unwrap();
    let new_key = Signer::new();
    let error = prepare_release(&settings(&new_key, "1.0.0", None), web.path())
        .await
        .expect_err("old signature no longer trusted");
    assert_eq!(error.kind(), WebFailureKind::Configuration);
}

#[tokio::test]
async fn oversized_download_is_cut_off() {
    let signer = Signer::new();
    let host = ReleaseHost::start().await;
    host.publish("1.0.0", vec![7u8; 64 * 1024], signer.sign(b"x"));
    let url = host.url_template().replace("{version}", "1.0.0");
    let client = release::download_client().unwrap();
    let error = release::fetch_capped(&client, &url, 1024)
        .await
        .expect_err("over the limit");
    assert_eq!(error.kind(), WebFailureKind::External);
    let within = release::fetch_capped(&client, &url, 64 * 1024).await.unwrap();
    assert_eq!(within.len(), 64 * 1024);
    let missing = release::fetch_capped(&client, &format!("{}/releases/none.tar", host.base), 1024)
        .await
        .expect_err("404");
    assert_eq!(missing.kind(), WebFailureKind::External);
}

//! Black-box tests of the web commands of the `qxp` binary: `web install`
//! of a signed release archive, then `web serve` from the offline cache.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    collections::BTreeMap,
    io::Cursor,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_qxp");

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("lqxp-cli-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(path.join("files")).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// A minimal valid release: manifest.json, index.html, one hashed asset.
fn release_archive(version: &str) -> Vec<u8> {
    let mut files = BTreeMap::new();
    files.insert(
        "index.html",
        (format!("<!doctype html><title>{version}</title>").into_bytes(), "text/html; charset=utf-8", false),
    );
    files.insert(
        "assets/app-Ab12Cd34.js",
        (b"console.log(1)".to_vec(), "text/javascript; charset=utf-8", true),
    );
    let mut listing = serde_json::Map::new();
    for (path, (bytes, content_type, immutable)) in &files {
        let mut entry = serde_json::json!({
            "sha256": sha256_hex(bytes),
            "size": bytes.len(),
            "type": content_type,
        });
        if *immutable {
            entry["immutable"] = true.into();
        }
        listing.insert((*path).to_owned(), entry);
    }
    let manifest = serde_json::json!({
        "format": "qxchat-web-manifest",
        "formatVersion": 1,
        "name": "qxchat-web",
        "version": version,
        "index": "index.html",
        "files": listing,
    });
    let mut builder = tar::Builder::new(Vec::new());
    let mut append = |path: &str, bytes: &[u8]| {
        let mut header = tar::Header::new_ustar();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, path, bytes).unwrap();
    };
    append("manifest.json", &serde_json::to_vec(&manifest).unwrap());
    for (path, (bytes, _, _)) in &files {
        append(path, bytes);
    }
    builder.into_inner().unwrap()
}

/// Release keys: minisign, and SLH-DSA made by `qxp-web web
/// release-keygen` (the secret key file lives in `dir`).
struct Key {
    pair: minisign::KeyPair,
    slh_secret: PathBuf,
    slh_public: String,
}

impl Key {
    fn new(dir: &Path, name: &str) -> Self {
        let slh_secret = dir.join(format!("{name}.slhkey"));
        let output = Command::new(BIN)
            .args(["web", "release-keygen", "--secret-key"])
            .arg(&slh_secret)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "{stdout}{}", String::from_utf8_lossy(&output.stderr));
        let slh_public = stdout
            .lines()
            .find_map(|l| l.strip_prefix("slhPublicKey = \""))
            .and_then(|l| l.strip_suffix('"'))
            .unwrap()
            .to_owned();
        assert!(stdout.contains("key id"), "{stdout}");
        // An existing key file is never overwritten.
        let again = Command::new(BIN).args(["web", "release-keygen", "--secret-key"]).arg(&slh_secret).output().unwrap();
        assert!(!again.status.success());
        Self {
            pair: minisign::KeyPair::generate_unencrypted_keypair().unwrap(),
            slh_secret,
            slh_public,
        }
    }

    fn public(&self) -> String {
        self.pair.pk.to_base64()
    }

    /// Writes `<archive>.minisig` and `<archive>.slhsig` (the latter with
    /// `qxp web release-sign`).
    fn sign_file(&self, archive_path: &Path) {
        let data = std::fs::read(archive_path).unwrap();
        let minisig = minisign::sign(Some(&self.pair.pk), &self.pair.sk, Cursor::new(&data), None, None)
            .unwrap()
            .to_string();
        let mut path = archive_path.as_os_str().to_owned();
        path.push(".minisig");
        std::fs::write(PathBuf::from(path), minisig).unwrap();
        let status = Command::new(BIN)
            .args(["web", "release-sign", "--secret-key"])
            .arg(&self.slh_secret)
            .arg(archive_path)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
}

fn write_config(root: &Path, key: &Key, version: &str, port: u16) {
    std::fs::write(
        root.join("files/config.custom.toml"),
        format!(
            "[api]\nport = {port}\n\n[web]\nsource = \"release\"\nversion = \"{version}\"\n\
             publicKey = \"{}\"\nslhPublicKey = \"{}\"\nkeep = 3\n",
            key.public(),
            key.slh_public
        ),
    )
    .unwrap();
}

fn qxp_web(root: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .env("QXP_ROOT", root)
        .env_remove("PRODUCTION")
        .env_remove("LQXP_SKIP_WEB_PREPARE")
        .env("RUST_LOG", "warn");
    command
}

#[test]
fn help_lists_subcommands() {
    let output = Command::new(BIN).arg("--help").output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(text.contains("serve") && text.contains("web") && text.contains("db-init"), "{text}");
    let output = Command::new(BIN).args(["web", "install", "--help"]).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("--signature") && text.contains("--slh-signature"), "{text}");
    let output = Command::new(BIN).args(["web", "--help"]).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("release-keygen") && text.contains("release-sign"), "{text}");
}

#[test]
fn web_install_verifies_like_a_download() {
    let root = TempDir::new("install");
    let key = Key::new(&root.0, "release");
    write_config(&root.0, &key, "1.0.0", 4560);
    let archive = release_archive("1.0.0");
    let archive_path = root.0.join("qxchat-web-1.0.0.tar");
    std::fs::write(&archive_path, &archive).unwrap();
    key.sign_file(&archive_path);

    let output = qxp_web(&root.0).args(["web", "install"]).arg(&archive_path).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("installed qxchat-web 1.0.0"), "{stdout}");
    let digest = sha256_hex(&archive);
    assert!(stdout.contains(&digest));
    assert!(root.0.join("web/releases").join(&digest).join("site/index.html").is_file());

    // Tampered archive with the original signature: refused, nothing installed.
    let mut tampered = archive.clone();
    let position = tampered.windows(14).position(|w| w == b"console.log(1)").unwrap();
    tampered[position] = b'C';
    let tampered_path = root.0.join("tampered.tar");
    std::fs::write(&tampered_path, &tampered).unwrap();
    let output = qxp_web(&root.0)
        .args(["web", "install"])
        .arg(&tampered_path)
        .arg("--signature")
        .arg(root.0.join("qxchat-web-1.0.0.tar.minisig"))
        .arg("--slh-signature")
        .arg(root.0.join("qxchat-web-1.0.0.tar.slhsig"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("signature"));
    assert!(!root.0.join("web/releases").join(sha256_hex(&tampered)).exists());

    // Signed by other keys: refused.
    let other = Key::new(&root.0, "other");
    let foreign = release_archive("1.1.0");
    let foreign_path = root.0.join("foreign.tar");
    std::fs::write(&foreign_path, &foreign).unwrap();
    other.sign_file(&foreign_path);
    let output = qxp_web(&root.0).args(["web", "install"]).arg(&foreign_path).output().unwrap();
    assert!(!output.status.success());

    // A valid minisign signature with the SLH-DSA signature of another
    // key: refused (both are required).
    key.sign_file(&foreign_path);
    std::fs::copy(root.0.join("qxchat-web-1.0.0.tar.slhsig"), root.0.join("foreign.tar.slhsig")).unwrap();
    let output = qxp_web(&root.0).args(["web", "install"]).arg(&foreign_path).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("post-quantum"));
    assert!(!root.0.join("web/releases").join(sha256_hex(&foreign)).exists());
}

/// `N` distinct free ports for a server started later, chosen below the
/// kernel's ephemeral range: a port from `bind(0)` is free again once
/// its listener drops, and until the server binds it (tens of seconds
/// under load) any other process that binds port 0 or connects can be
/// given it, as the other test processes under nextest do all the time.
/// The kernel never hands out ports below the range on its own.
fn free_ports<const N: usize>() -> [u16; N] {
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap();
    let low: u16 = range.split_whitespace().next().unwrap().parse().unwrap();
    assert!(low > 20_000, "ephemeral ports start at {low}");
    let mut held = Vec::with_capacity(N);
    for _ in 0..1_000 {
        let port = 10_000 + (uuid::Uuid::new_v4().as_u128() % u128::from(low - 10_000)) as u16;
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            held.push(listener);
        }
        if held.len() == N {
            return std::array::from_fn(|i| held[i].local_addr().unwrap().port());
        }
    }
    panic!("no {N} free ports below {low}");
}

/// A `qxp` server process; what it writes on stderr is kept in `log` and
/// shown when it fails to start.
struct Server {
    child: Child,
    log: PathBuf,
}

impl Server {
    fn spawn(mut command: Command, log: PathBuf) -> Self {
        let stderr = std::fs::File::create(&log).unwrap();
        let child = command.stdout(Stdio::null()).stderr(stderr).spawn().unwrap();
        Self { child, log }
    }

    /// Panics, with the server's log, once it exited or `deadline` passed.
    fn still_starting(&mut self, deadline: Instant, what: &str) {
        let exited = self.child.try_wait().unwrap();
        if exited.is_some() || Instant::now() >= deadline {
            panic!("{what} (exit status {exited:?}):\n{}", std::fs::read_to_string(&self.log).unwrap_or_default());
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn serve_uses_the_installed_release_offline() {
    let root = TempDir::new("serve");
    let key = Key::new(&root.0, "release");
    let [port] = free_ports();
    write_config(&root.0, &key, "2.0.0", port);
    let archive = release_archive("2.0.0");
    let archive_path = root.0.join("qxchat-web-2.0.0.tar");
    std::fs::write(&archive_path, &archive).unwrap();
    key.sign_file(&archive_path);
    let status = qxp_web(&root.0).args(["web", "install"]).arg(&archive_path).status().unwrap();
    assert!(status.success());

    // No releaseUrl configured: the server can only use the local cache.
    let mut serve = qxp_web(&root.0);
    serve.args(["web", "serve"]).env("PRODUCTION", "1");
    let mut server = Server::spawn(serve, root.0.join("serve.log"));
    let deadline = Instant::now() + Duration::from_secs(30);
    let url = format!("http://127.0.0.1:{port}/app/.well-known/qxchat-web.json");
    let body = loop {
        if let Ok(response) = http_probe::get(&url) {
            break response;
        }
        server.still_starting(deadline, "server did not start");
        std::thread::sleep(Duration::from_millis(100));
    };
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["version"], "2.0.0");
    assert_eq!(json["archiveSha256"], sha256_hex(&archive));
    assert_eq!(json["source"], "release");
    drop(server);
}

/// One binary, one service. `qxp db-init` creates the one
/// database with a schema and a role per plane, `qxp keygen` the
/// keys, and one `qxp serve --web` process serves the three planes and the
/// signed web client on one listener. PostgreSQL required
/// (`QXP_TEST_POSTGRES_URL`, a role that may create databases and roles).
#[test]
fn one_process_serves_the_planes_and_the_web_client() {
    let admin = std::env::var("QXP_TEST_POSTGRES_URL")
        .expect("QXP_TEST_POSTGRES_URL is not set: this test needs a real PostgreSQL server");
    let root = TempDir::new("one");
    let key = Key::new(&root.0, "release");
    let [port, vitrine_port] = free_ports();
    write_config(&root.0, &key, "3.0.0", port);
    let archive = release_archive("3.0.0");
    let archive_path = root.0.join("qxchat-web-3.0.0.tar");
    std::fs::write(&archive_path, &archive).unwrap();
    key.sign_file(&archive_path);
    assert!(qxp_web(&root.0).args(["web", "install"]).arg(&archive_path).status().unwrap().success());

    let tag = uuid::Uuid::new_v4().simple().to_string()[..12].to_owned();
    let database = format!("qxp_one_{tag}");
    let prefix = format!("one_{tag}");
    let secrets = root.0.join("secrets");
    let output = Command::new(BIN)
        .args(["db-init", "--admin-url", &admin, "--database", &database, "--role-prefix", &prefix, "--password-dir"])
        .arg(&secrets)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{stdout}{}", String::from_utf8_lossy(&output.stderr));
    assert!(!stdout.contains(&std::fs::read_to_string(secrets.join("pg_poste")).unwrap()), "password printed");
    // Refuses to touch an existing database.
    let again = Command::new(BIN)
        .args(["db-init", "--admin-url", &admin, "--database", &database, "--role-prefix", &prefix, "--password-dir"])
        .arg(&secrets)
        .output()
        .unwrap();
    assert!(!again.status.success());
    let keys = root.0.join("keys");
    assert!(Command::new(BIN).args(["keygen", "--key-dir"]).arg(&keys).stdout(Stdio::null()).status().unwrap().success());
    // `keygen` draws the release CI secret. A deployment made before it has
    // none, and must keep starting from its read-only keys.
    assert!(keys.join("vitrine.release").exists());
    std::fs::remove_file(keys.join("vitrine.release")).unwrap();
    // As in the container deployment: the keys read-only, the witness state
    // in a directory of its own.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o500)).unwrap();
    let witness_state = root.0.join("witness");
    std::fs::create_dir(&witness_state).unwrap();
    let (scheme, rest) = admin.split_once("://").unwrap();
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h).rsplit_once('/').unwrap().0.to_owned();
    let url = |plane: &str| {
        let pw = std::fs::read_to_string(secrets.join(format!("pg_{plane}"))).unwrap();
        format!("{scheme}://{prefix}_{plane}:{}@{host}/{database}", pw.trim())
    };
    let planes = root.0.join("planes.toml");
    std::fs::write(
        &planes,
        format!(
            "key_dir = \"{}\"\nwitness_state_dir = \"{}\"\nguichet_db = \"{}\"\nposte_db = \"{}\"\nvitrine_db = \"{}\"\n\
             vitrine_url = \"http://127.0.0.1:{vitrine_port}\"\nissuer = \"guichet.qxp.test\"\norigin = \"poste.qxp.test\"\n",
            keys.display(),
            witness_state.display(),
            url("guichet"),
            url("poste"),
            url("vitrine")
        ),
    )
    .unwrap();
    let client_config = Command::new(BIN)
        .args(["client-config", "--config"])
        .arg(&planes)
        .args(["--ws-base", "ws://127.0.0.1", "--vitrine-base", "http://127.0.0.1", "--invite-base", "x"])
        .output()
        .unwrap();
    assert!(client_config.status.success(), "{}", String::from_utf8_lossy(&client_config.stderr));
    let client_config: serde_json::Value = serde_json::from_slice(&client_config.stdout).unwrap();
    assert_eq!(client_config["witnessThreshold"], 1);
    let mut serve = qxp_web(&root.0);
    serve
        .args(["serve", "--config"])
        .arg(&planes)
        .args(["--web", "--listen", &format!("127.0.0.1:{port}"), "--vitrine-listen", &format!("127.0.0.1:{vitrine_port}")])
        .env("PRODUCTION", "1");
    let mut server = Server::spawn(serve, root.0.join("serve.log"));
    let deadline = Instant::now() + Duration::from_secs(90);
    let get = |path: &str| http_probe::get(&format!("http://127.0.0.1:{port}{path}"));
    let body = loop {
        if let Ok(body) = get("/app/.well-known/qxchat-web.json") {
            break body;
        }
        server.still_starting(deadline, "qxp serve --web did not start");
        std::thread::sleep(Duration::from_millis(200));
    };
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["version"], "3.0.0");
    // The same listener, the same process: every plane and the web client.
    for path in ["/v2/guichet/healthz", "/v2/poste/healthz", "/v2/vitrine/healthz", "/healthz"] {
        assert_eq!(get(path).unwrap().trim(), "ok", "{path}");
    }
    // The log head is cosigned every 5 s, an empty feed's checkpoint every 10 s.
    let deadline = Instant::now() + Duration::from_secs(60);
    for state in ["local-witness-log.json", "local-witness-feed.json"] {
        while !witness_state.join(state).exists() {
            assert!(Instant::now() < deadline, "the local witness wrote no {state}");
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(!keys.join(state).exists());
    }
    assert!(!keys.join("vitrine.release").exists(), "serve and client-config create no secret");
    drop(server);
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut psql = Command::new("psql");
    psql.arg(&admin).arg("-q").args(["-c", &format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)")]);
    for plane in ["guichet", "poste", "vitrine"] {
        psql.args(["-c", &format!("DROP ROLE IF EXISTS {prefix}_{plane}")]);
    }
    let status = psql.status();
    if !status.is_ok_and(|s| s.success()) {
        eprintln!("cleanup: drop {database} and the {prefix}_* roles by hand");
    }
}

mod http_probe {
    /// Tiny blocking HTTP GET (std only), enough for a readiness probe.
    pub fn get(url: &str) -> std::io::Result<String> {
        use std::io::{Read, Write};
        let rest = url.trim_start_matches("http://");
        let (host, path) = rest.split_once('/').unwrap();
        let mut stream = std::net::TcpStream::connect(host)?;
        write!(stream, "GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        let (head, body) = response
            .split_once("\r\n\r\n")
            .ok_or_else(|| std::io::Error::other("no body"))?;
        if !head.starts_with("HTTP/1.1 200") {
            return Err(std::io::Error::other(head.to_owned()));
        }
        Ok(body.to_owned())
    }
}

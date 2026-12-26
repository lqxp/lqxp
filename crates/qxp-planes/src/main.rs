//! `qxp`: the one binary and service of QxChat: the three
//! qxp.2 planes (Guichet, Poste, Vitrine) and the web client in one
//! process; each plane keeps its own module, keys and database role.
//!
//! ```text
//! qxp keygen --key-dir DIR
//! qxp db-init --admin-url postgres://admin@host/postgres --database qxp --password-dir DIR
//! qxp serve --config planes.toml [--web] [--listen 127.0.0.1:8090] [--vitrine-listen 127.0.0.1:8091]
//! qxp client-config --config planes.toml --ws-base wss://host --vitrine-base https://host
//! qxp rotate-issuer-keys --config planes.toml [--context all|deposit|subscribe|object-put|object-get|call]
//! qxp confirm-date --config planes.toml [--date YYYY-MM-DD]
//! qxp sign-config | log-release …
//! qxp web serve | install | release-keygen | release-sign …
//! qxp release keygen | delegate | sign | verify | publish | receive | revoke | publish-revocation …
//! qxp channel root-keygen | moderator-keygen | sign-genesis | sign-cert | sign-revoke | sign-retract | sign-post | show | append …
//! qxp witness keygen --key-file witness.key
//! qxp witness run --key-file witness.key --state-file witness.json \
//!                 --vitrine-url https://host --log-key BASE64 [--interval-secs 60] [--once]
//!
//! Independent witnesses of all three logs run the `qxp-witness` program.
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use qxp_planes::guichet::Guichet;
use qxp_planes::keys::{publish_secret, GuichetKeys, PinnedKeys, PosteKeys, VitrineKeys};
use qxp_planes::poste::Poste;
use qxp_planes::vitrine::{Publisher, Vitrine};
use qxp_core::tokens::Context;
use qxp_planes::witness;
use qxp_planes::{PlaneError, PlaneResult, PlanesConfig};

#[derive(Parser)]
#[command(name = "qxp", about = "QxChat server: qxp.2 planes and web client")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Creates every key file (mode 0600) and prints the pinned public keys.
    Keygen {
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Creates the database of the planes: one schema and one login role
    /// per plane. Passwords are read from
    /// `<password-dir>/pg_<plane>` (created, mode 0600, when absent); the
    /// planes' database URLs are printed without them.
    DbInit {
        /// Administrator URL (a maintenance database, e.g. `postgres`).
        #[arg(long)]
        admin_url: String,
        #[arg(long, default_value = "qxp")]
        database: String,
        #[arg(long)]
        password_dir: PathBuf,
        /// Role name prefix: roles are `<prefix>_guichet`, ….
        #[arg(long, default_value = "qxp")]
        role_prefix: String,
    },
    /// Serves the three planes (and with `--web` the web client) in one
    /// process.
    Serve {
        #[arg(long)]
        config: PathBuf,
        /// Public listener: Guichet, Poste, Vitrine, and the web client.
        #[arg(long, default_value = "127.0.0.1:8090")]
        listen: SocketAddr,
        /// Internal listener of the Vitrine (publication by the planes).
        #[arg(long, default_value = "127.0.0.1:8091")]
        vitrine_listen: SocketAddr,
        /// Also serve the web client (configuration under `QXP_ROOT`)
        /// on the public listener.
        #[arg(long)]
        web: bool,
        /// Admin listener (signed requests only; started when `admin_keys`
        /// is set). Keep it on loopback and reach it through SSH.
        #[arg(long, default_value = "127.0.0.1:8092")]
        admin_listen: SocketAddr,
    },
    /// The web client: serve it alone, install a signed release, release
    /// keys.
    #[command(subcommand)]
    Web(qxp_web::cli::WebCommand),
    /// Prints the public client configuration (JSON) for the runtime
    /// configuration of the web app.
    ClientConfig {
        #[arg(long)]
        config: PathBuf,
        /// Base of the WebSocket endpoints, e.g. `wss://example.org`.
        #[arg(long)]
        ws_base: String,
        /// Base of the Vitrine HTTP API, e.g. `https://example.org`.
        #[arg(long)]
        vitrine_base: String,
        #[arg(long, default_value = "")]
        invite_base: String,
    },
    /// Emergency rotation of the token issuer keys of today and tomorrow:
    /// a new generation is logged; the Guichet issues under
    /// it at once, the Poste refuses older tokens within a minute.
    RotateIssuerKeys {
        #[arg(long)]
        config: PathBuf,
        /// `all`, or one context name.
        #[arg(long, default_value = "all")]
        context: String,
    },
    /// After a jump of the server's date by more than 30 days:
    /// shows the date and what the purges will delete once they follow it,
    /// and with `--date`, the date shown, makes them follow it.
    ConfirmDate {
        #[arg(long)]
        config: PathBuf,
        /// Today's true date, `YYYY-MM-DD`: refused unless the server has it.
        #[arg(long)]
        date: Option<String>,
    },
    /// Signs the client configuration (JSON of `client-config`) with the
    /// log key, logs it, and writes the signed file served to clients
    /// (every new configuration takes a higher `--seq`).
    SignConfig {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        client_config: PathBuf,
        #[arg(long)]
        seq: u64,
        #[arg(long, default_value_t = 30)]
        valid_days: u32,
        #[arg(long)]
        out: PathBuf,
    },
    /// Logs a web release: its version, the SHA-256 of its manifest
    /// and of its SLH-DSA release public key (`qxp web release-keygen`).
    LogRelease {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        version: String,
        /// Hex SHA-256 of `manifest.json`.
        #[arg(long)]
        manifest_sha256: String,
        /// Hex SHA-256 of the SLH-DSA release public key.
        #[arg(long)]
        slh_key_id: String,
    },
    /// Draws the key pair of the operator database backups
    /// if absent: the private key is printed ONCE, here, and never stored;
    /// the server keeps only `<key-dir>/db-backup.pub`. Also done by
    /// `keygen`.
    DbBackupKey {
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Writes one encrypted dump per schema (each with its plane role) into
    /// `--out-dir`, readable only with the private backup key, and deletes
    /// backups older than 30 days there.
    DbBackup {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Restores an encrypted dump into its schema (replacing it). The
    /// private key is read from `--key-file`, or from standard input.
    DbRestore {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Operator keys and signed requests of the admin API.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Independent witness of the Vitrine log.
    Witness {
        #[command(subcommand)]
        command: WitnessCommand,
    },
    /// The default public channel: offline root, moderator keys, signed
    /// entries, appends.
    Channel {
        #[command(subcommand)]
        command: qxp_planes::channel_admin::ChannelCommand,
    },
    /// App releases: keys, signed index, publication.
    Release {
        #[command(subcommand)]
        command: ReleaseCommand,
    },
}

#[derive(Subcommand)]
enum ReleaseCommand {
    /// Draws a release key (root on the offline machine, or online) at
    /// `--key-file` (mode 0600) and prints its public key.
    Keygen {
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Offline: the root key certifies the online key for `--valid-days`.
    Delegate {
        #[arg(long)]
        root_key: PathBuf,
        /// Base64 public key printed by `keygen` for the online key.
        #[arg(long)]
        online_public: String,
        #[arg(long, default_value_t = 180)]
        valid_days: u32,
        #[arg(long)]
        out: PathBuf,
        /// With this server configuration, also log the delegation.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Signs index `--seq` over the artifacts with the online key.
    Sign {
        #[arg(long)]
        online_key: PathBuf,
        #[arg(long)]
        delegation: PathBuf,
        #[arg(long)]
        seq: u64,
        #[arg(long, default_value_t = 14)]
        valid_days: u32,
        #[arg(long)]
        min_version: String,
        /// `platform:version:path`, once per artifact (platforms:
        /// linux-x86_64, linux-aarch64, windows-x86_64, windows-aarch64,
        /// macos-aarch64, macos-x86_64, android-arm64, android-x86_64).
        #[arg(long, required = true)]
        artifact: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// On the Vitrine host: copies the artifacts, logs them, then serves
    /// the index.
    Publish {
        #[arg(long)]
        config: PathBuf,
        /// Base64 root public key; defaults to `app_release_root`.
        #[arg(long)]
        root_public: Option<String>,
        #[arg(long)]
        index: PathBuf,
        #[arg(long, required = true)]
        artifact: Vec<PathBuf>,
    },
    /// On the Vitrine host: reads one tar (index and artifacts) on standard
    /// input, then performs the same publication as `publish`. SSH forced command.
    Receive {
        #[arg(long)]
        config: PathBuf,
    },
    /// Checks an index from the root key, before any upload.
    Verify {
        /// Base64 root public key the index must verify from.
        #[arg(long)]
        root_public: String,
        #[arg(long)]
        index: PathBuf,
    },
    /// Offline: the root revokes one delegation, named by hex `--id` or by
    /// its `--delegation` file.
    Revoke {
        #[arg(long)]
        root_key: PathBuf,
        #[arg(long, conflicts_with = "delegation")]
        id: Option<String>,
        #[arg(long, conflicts_with = "id")]
        delegation: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// On the Vitrine host: logs a root revocation and closes its map epoch.
    PublishRevocation {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        revocation: PathBuf,
    },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Creates an operator key (32-byte seed, mode 0600) and prints its
    /// public key for `admin_keys`.
    Keygen {
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Sends one signed request and prints the answer.
    Request {
        #[arg(long)]
        key_file: PathBuf,
        /// Base of the admin listener, e.g. `http://127.0.0.1:8092`.
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "GET")]
        method: String,
        /// Path and query, e.g. `/admin/v1/overview`.
        #[arg(long)]
        path: String,
        /// JSON body.
        #[arg(long, default_value = "")]
        body: String,
    },
}

#[derive(Subcommand)]
enum WitnessCommand {
    /// Creates the witness key (mode 0600) and prints its public key.
    Keygen {
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Verifies and cosigns the Vitrine heads.
    Run {
        #[arg(long)]
        key_file: PathBuf,
        /// Last cosigned head (created on first run).
        #[arg(long)]
        state_file: PathBuf,
        /// Public base of the Vitrine, e.g. `https://example.org`.
        #[arg(long)]
        vitrine_url: String,
        /// Pinned log key (base64), from `client-config` or `keygen`.
        #[arg(long)]
        log_key: String,
        /// Offline release root (base64): required to witness release entries.
        #[arg(long)]
        release_root: Option<String>,
        #[arg(long, default_value_t = 60)]
        interval_secs: u64,
        /// One step, then exit (non-zero on an inconsistent log).
        #[arg(long)]
        once: bool,
    },
}

fn release_public(text: &str) -> PlaneResult<[u8; qxp_core::sig::SLHDSA_PK_LEN]> {
    B64.decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(PlaneError::State("not a base64 SLH-DSA-SHA2-128s public key"))
}

fn write_new(path: &std::path::Path, bytes: &[u8]) -> PlaneResult<()> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

async fn release(command: ReleaseCommand) -> PlaneResult<()> {
    use qxp_planes::releases;
    match command {
        ReleaseCommand::Keygen { key_file } => {
            println!("{}", B64.encode(releases::keygen(&key_file)?));
            Ok(())
        }
        ReleaseCommand::Delegate {
            root_key,
            online_public,
            valid_days,
            out,
            config,
        } => {
            let bytes = releases::delegate(&root_key, release_public(&online_public)?, valid_days)?;
            write_new(&out, &bytes)?;
            if let Some(config) = config {
                let delegation = qxp_core::release::Delegation::decode(&bytes)
                    .map_err(|_| PlaneError::State("delegation: invalid"))?;
                let epoch = releases::publish_delegation(&load_config(&config)?, &delegation).await?;
                println!("delegation logged, map epoch {epoch}");
            }
            Ok(())
        }
        ReleaseCommand::Sign {
            online_key,
            delegation,
            seq,
            valid_days,
            min_version,
            artifact,
            out,
        } => {
            let files = artifact
                .iter()
                .map(|spec| {
                    let mut parts = spec.splitn(3, ':');
                    let (Some(platform), Some(version), Some(path)) = (parts.next(), parts.next(), parts.next()) else {
                        return Err(PlaneError::State("--artifact: platform:version:path"));
                    };
                    Ok(releases::ArtifactFile {
                        platform: qxp_core::release::AppPlatform::from_name(platform)
                            .ok_or(PlaneError::State("--artifact: unknown platform"))?,
                        version: version.to_owned(),
                        path: PathBuf::from(path),
                    })
                })
                .collect::<PlaneResult<Vec<_>>>()?;
            let delegation = std::fs::read(&delegation)?;
            write_new(&out, &releases::sign_index(&online_key, &delegation, seq, valid_days, &min_version, &files)?)
        }
        ReleaseCommand::Publish {
            config,
            root_public,
            index,
            artifact,
        } => {
            let config = load_config(&config)?;
            let root = match root_public {
                Some(root) => release_public(&root)?,
                None => config
                    .app_release_root_key()?
                    .ok_or(PlaneError::State("app_release_root is not configured"))?,
            };
            let bytes = std::fs::read(&index)?;
            let indices = releases::publish(&config, &root, &bytes, &artifact).await?;
            println!("index published, artifacts logged at {indices:?}");
            Ok(())
        }
        ReleaseCommand::Receive { config } => {
            let config = load_config(&config)?;
            let root = config
                .app_release_root_key()?
                .ok_or(PlaneError::State("app_release_root is not configured"))?;
            let indices = releases::receive(&config, &root, std::io::stdin().lock()).await?;
            println!("index received, artifacts logged at {indices:?}");
            Ok(())
        }
        ReleaseCommand::Verify { root_public, index } => {
            let index = releases::verify(&release_public(&root_public)?, &std::fs::read(index)?)?;
            println!(
                "index seq {} expires {}, {} artifact(s); delegation id {}",
                index.body.seq,
                index.body.expires_ms,
                index.body.artifacts.len(),
                hex::encode(qxp_core::translog::release_delegation_id(&index.delegation))
            );
            Ok(())
        }
        ReleaseCommand::Revoke { root_key, id, delegation, out } => {
            let id = match (id, delegation) {
                (Some(id), None) => hex::decode(id.trim())
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or(PlaneError::State("--id: not a 32-byte hex delegation id"))?,
                (None, Some(path)) => {
                    let bytes = std::fs::read(path)?;
                    let delegation = qxp_core::release::Delegation::decode(&bytes)
                        .map_err(|_| PlaneError::State("--delegation: invalid"))?;
                    qxp_core::translog::release_delegation_id(&delegation)
                }
                _ => return Err(PlaneError::State("give exactly one of --id and --delegation")),
            };
            write_new(&out, &releases::revoke(&root_key, &id, qxp_planes::now_ms())?)?;
            println!("revocation written for delegation {}", hex::encode(id));
            Ok(())
        }
        ReleaseCommand::PublishRevocation { config, revocation } => {
            let bytes = std::fs::read(revocation)?;
            let epoch = releases::publish_revocation(&load_config(&config)?, &bytes).await?;
            println!("revocation logged, map epoch {epoch}");
            Ok(())
        }
    }
}

fn load_config(path: &std::path::Path) -> PlaneResult<PlanesConfig> {
    PlanesConfig::load(path)
}

/// How often the local witness looks for a new log head to cosign when
/// no publication woke it.
const LOCAL_LOG_WITNESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

fn log_key(config: &PlanesConfig) -> PlaneResult<Vec<u8>> {
    if let Some(k) = &config.vitrine_log_key {
        return B64.decode(k.trim()).map_err(|_| PlaneError::State("vitrine_log_key"));
    }
    Ok(VitrineKeys::load(&config.key_dir, false)?.log.public().to_vec())
}

/// How long a stop waits for feed connections to hand out their resume
/// tokens.
const FEED_STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Resolves on SIGTERM or SIGINT (container stop, systemd, Ctrl-C).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    tracing::info!("shutdown requested");
}

/// Stops accepting connections on a signal. Deposits are transactional:
/// an interrupted one is retried by its client with the same id.
async fn serve_router(listener: tokio::net::TcpListener, router: axum::Router) -> PlaneResult<()> {
    // Feed items and replies are small writes; with Nagle each one would
    // wait for the ACK of the previous one (up to the peer's delayed-ACK
    // timer, 40 ms on Linux).
    use axum::serve::ListenerExt;
    let listener = listener.tap_io(|tcp| {
        if let Err(e) = tcp.set_nodelay(true) {
            tracing::warn!(error = %e, "TCP_NODELAY not set");
        }
    });
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(PlaneError::Io)
}

async fn admin(command: AdminCommand) -> PlaneResult<()> {
    match command {
        AdminCommand::Keygen { key_file } => {
            let key = witness::load_key(&key_file, true)?;
            println!("{}", B64.encode(key.public()));
            Ok(())
        }
        AdminCommand::Request {
            key_file,
            url,
            method,
            path,
            body,
        } => admin_request(&key_file, &url, &method, &path, body).await,
    }
}

/// Sends one request signed by the operator key and prints the answer.
async fn admin_request(key_file: &std::path::Path, url: &str, method: &str, path: &str, body: String) -> PlaneResult<()> {
    let key = witness::load_key(key_file, false)?;
    let headers = qxp_planes::admin::auth::sign_request(&key, method, path, body.as_bytes(), qxp_planes::now_ms(), 60_000)?;
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| PlaneError::State("method"))?;
    let mut request = reqwest::Client::new()
        .request(method, format!("{}{path}", url.trim_end_matches('/')))
        .header("content-type", "application/json")
        .body(body);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request.send().await.map_err(|e| PlaneError::Web(e.to_string()))?;
    let status = response.status();
    let text = response.text().await.map_err(|e| PlaneError::Web(e.to_string()))?;
    println!("{status}\n{text}");
    if status.is_success() {
        Ok(())
    } else {
        Err(PlaneError::State("admin request refused"))
    }
}

async fn serve(config: PlanesConfig, listen: SocketAddr, vitrine_listen: SocketAddr, web: bool, admin_listen: SocketAddr) -> PlaneResult<()> {
    for plane in ["guichet", "poste", "vitrine"] {
        config.database_of(plane).map_err(PlaneError::State)?;
    }
    let mut tasks = Vec::new();
    // The Vitrine first: the other planes publish their keys to it.
    let keys = VitrineKeys::load(&config.key_dir, false)?;
    let vitrine = Vitrine::start(&config.vitrine_db, keys, config.vitrine_publish_enabled, &config.witness_keys()?, config.app_release_root_key()?).await?;
    let vitrine_router = qxp_planes::vitrine::router(vitrine.clone());
    let listener = tokio::net::TcpListener::bind(vitrine_listen).await?;
    tracing::info!(addr = %vitrine_listen, "vitrine listening (internal)");
    tasks.push(tokio::spawn(serve_router(listener, vitrine_router.clone())));
    tokio::spawn(vitrine.clone().run_kt_epochs());
    // A publication returns once the local witness cosigned its head (or
    // after a bounded wait), so the planes hand out keys and configurations
    // that clients requiring that cosignature can already check. Started
    // before the planes publish anything.
    let log_witness = witness::Witness::new(
        witness::local_key(&config.key_dir)?,
        log_key(&config)?,
        &config.vitrine_url,
        config.witness_state_dir().join(witness::LOCAL_LOG_WITNESS_STATE),
    )?;
    let log_witness = match config.app_release_root_key()? {
        Some(root) => log_witness.release_root(root),
        None => log_witness,
    }
    .internal(&publish_secret(&config.key_dir, false)?[..]);
    let heads = vitrine.attach_local_witness(&witness::local_key(&config.key_dir)?.public()).await?;
    // Not joined: it runs until the process exits.
    tokio::spawn(async move { log_witness.run(LOCAL_LOG_WITNESS_INTERVAL, Some(heads)).await });

    let guichet = Guichet::start(&config, GuichetKeys::load(&config.key_dir, false)?).await?;
    vitrine.follow_purge_clock(guichet.purge_clock.clone());
    guichet.ensure_issuer_keys().await?;
    guichet.publish_keys().await?;
    guichet.spawn_tasks();
    let poste = Poste::start(&config, PosteKeys::load(&config.key_dir, false)?, log_key(&config)?, guichet.purge_clock.clone()).await?;
    let publisher = Publisher::new(&config.vitrine_url, publish_secret(&config.key_dir, false)?)?;
    poste.publish_keys(&publisher).await?;
    // The local witness also cosigns every anchor and
    // final feed checkpoint before it goes out.
    let feed_witness = witness::FeedWitness::new(
        witness::local_key(&config.key_dir)?,
        poste.checkpoint_public()?,
        config.witness_state_dir().join(witness::LOCAL_FEED_WITNESS_STATE),
    )?;
    poste
        .attach_feed_witness(
            std::sync::Arc::new(feed_witness),
            Publisher::new(&config.vitrine_url, publish_secret(&config.key_dir, false)?)?,
            config.feed_witnesses.iter().map(|url| witness::FeedPusher::new(url)).collect::<Result<_, _>>()?,
            config.client_witnesses()?,
        )
        .await?;
    let media = match &config.media {
        Some(media) => Some(start_media(media).await?),
        None => None,
    };
    let studio = qxp_planes::studio::Studio::new(poste.clone(), config.allowed_origins.clone(), Default::default(), media);
    let mut router = qxp_planes::guichet::router(guichet.clone())
        .merge(qxp_planes::poste::router(poste.clone()))
        .merge(qxp_planes::studio::router(studio.clone()))
        .merge(vitrine_router);
    if !config.admin_keys.is_empty() {
        let admin = qxp_planes::admin::Admin::new(&config, guichet.clone(), poste.clone(), vitrine, studio)?;
        admin.spawn_tasks();
        if !admin_listen.ip().is_loopback() {
            tracing::warn!("admin listener is not on loopback");
        }
        let listener = tokio::net::TcpListener::bind(admin_listen).await?;
        tracing::info!("admin listening");
        tasks.push(tokio::spawn(serve_router(listener, qxp_planes::admin::router(admin))));
    } else {
        // No admin any more: nobody reads reports.
        poste.keep_report_readers(&[]).await?;
    }
    if let Some(dir) = &config.app_release_dir {
        router = router.merge(qxp_planes::releases::router(dir.clone()));
    }
    if web {
        let app = qxp_web::cli::web_router().await.map_err(|e| PlaneError::Web(e.to_string()))?;
        router = router.merge(app);
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, web, "planes listening");
    tasks.push(tokio::spawn(serve_router(listener, router)));
    // Feed connections are upgraded sockets, which the listeners' graceful
    // shutdown does not wait for: they are told to go on the same signal.
    let stopper = tokio::spawn({
        let poste = poste.clone();
        async move {
            shutdown_signal().await;
            poste.stop_feeds(FEED_STOP_WAIT).await
        }
    });
    let served = join(tasks).await;
    let left = poste.stop_feeds(FEED_STOP_WAIT).await;
    stopper.abort();
    if left > 0 {
        tracing::warn!(left, "feed connections still open at exit");
    }
    // A stop loses no session: what waits for its window is written now.
    guichet.flush_account_writes().await?;
    served
}

/// Starts Pons on its UDP socket. It logs nothing (no address, no call).
async fn start_media(media: &qxp_planes::config::MediaConfig) -> PlaneResult<qxp_planes::studio::StudioMedia> {
    let secret = std::fs::read(&media.turn_secret_file)?;
    let turn_secret = qxp_pons::turn::TurnSecret::new(secret.trim_ascii().to_vec())
        .map_err(|_| PlaneError::KeyFile(media.turn_secret_file.display().to_string(), "TURN secret shorter than 32 bytes"))?;
    let socket = tokio::net::UdpSocket::bind(media.udp_listen).await?;
    let relay = qxp_pons::PonsConfig {
        public_addr: media.public_addr,
        max_calls: media.max_calls,
        max_members: media.max_members,
        max_members_per_call: media.max_members_per_call,
        budget_kbps: media.budget_kbps,
    };
    let pons = qxp_pons::udp::spawn(socket, relay)?;
    if let Some(addr) = media.native_listen {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tokio::spawn(accept_native(listener, pons.clone()));
    }
    tracing::info!(budget_kbps = media.budget_kbps, native = media.native_listen.is_some(), "media relay started");
    // Counts only (no address, no call): what an operator needs to see
    // that media flows and why packets were not forwarded.
    let watched = pons.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            tick.tick().await;
            match watched.counters().await {
                Ok(c) if c.members > 0 => tracing::info!(counters = ?c, "media relay"),
                Ok(_) => {}
                Err(_) => return,
            }
        }
    });
    Ok(qxp_planes::studio::StudioMedia { pons, turn_secret, turn_urls: media.turn_urls.join(" ") })
}

/// Hands every connection of the front's native media route to Pons. The
/// peer address (the front's own) is never read.
async fn accept_native(listener: tokio::net::TcpListener, pons: qxp_pons::udp::PonsHandle) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                // Small frames every 20 ms: no Nagle delay.
                stream.set_nodelay(true).ok();
                // Past the bound Pons closes the oldest waiting stream and counts it.
                pons.serve_native(stream);
            }
            // Out of descriptors: wait instead of spinning.
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}

/// Draws the database backup key if absent and prints its private part
/// once, on standard error, for the operator to keep offline.
fn print_backup_key(key_dir: &std::path::Path) -> PlaneResult<()> {
    match qxp_planes::dbbackup::init_key(key_dir)? {
        Some(secret) => {
            eprintln!("=== PRIVATE KEY OF THE DATABASE BACKUPS (shown once, never stored) ===");
            eprintln!("{}", secret.as_str());
            eprintln!("=== keep it offline: without it the backups cannot be restored ===");
        }
        None => eprintln!("database backup key: {} exists, nothing done", key_dir.join(qxp_planes::dbbackup::PUBLIC_FILE).display()),
    }
    Ok(())
}

/// `qxp db-init`: one database, a schema and a role per plane.
async fn db_init(admin_url: &str, database: &str, password_dir: &std::path::Path, prefix: &str) -> PlaneResult<()> {
    use qxp_planes::db::{RoleSpec, Schema};
    use sqlx::Connection as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::create_dir_all(password_dir)?;
    let mut passwords = Vec::new();
    for schema in Schema::ALL {
        let path = password_dir.join(format!("pg_{}", schema.name()));
        let password = match std::fs::read_to_string(&path) {
            Ok(text) => text.trim().to_owned(),
            Err(_) => {
                let password: String = qxp_core::kdf::random::<24>()?.iter().map(|b| format!("{b:02x}")).collect();
                use std::io::Write as _;
                let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
                file.write_all(password.as_bytes())?;
                password
            }
        };
        passwords.push((schema, format!("{prefix}_{}", schema.name()), password));
    }
    let mut admin = sqlx::PgConnection::connect(admin_url).await?;
    let exists = sqlx::query("SELECT 1 FROM pg_database WHERE datname = $1").bind(database).fetch_optional(&mut admin).await?.is_some();
    if exists {
        return Err(PlaneError::State("database exists already: nothing done"));
    }
    // Checked identifier (lowercase letters, digits, `_`) in provision_sql.
    qxp_planes::db::provision_sql(database, &[])?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}"))).execute(&mut admin).await?;
    let (base, _) = admin_url.rsplit_once('/').ok_or(PlaneError::State("admin URL without a database"))?;
    let mut db = sqlx::PgConnection::connect(&format!("{base}/{database}")).await?;
    let specs: Vec<RoleSpec<'_>> = passwords
        .iter()
        .map(|(schema, role, password)| RoleSpec { schema: *schema, role, password })
        .collect();
    qxp_planes::db::provision(&mut db, database, &specs).await?;
    let (scheme, rest) = base.split_once("://").ok_or(PlaneError::State("admin URL"))?;
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    for (schema, role, _) in &passwords {
        println!("{}_db = \"{scheme}://{role}:<{}/pg_{}>@{host}/{database}\"", schema.name(), password_dir.display(), schema.name());
    }
    Ok(())
}

async fn join(tasks: Vec<tokio::task::JoinHandle<PlaneResult<()>>>) -> PlaneResult<()> {
    for task in tasks {
        task.await.map_err(|_| PlaneError::State("server task failed"))??;
    }
    Ok(())
}

async fn run(cli: Cli) -> PlaneResult<()> {
    match cli.command {
        Command::Keygen { key_dir } => {
            let guichet = GuichetKeys::load(&key_dir, true)?;
            let poste = PosteKeys::load(&key_dir, true)?;
            let vitrine = VitrineKeys::load(&key_dir, true)?;
            // Created here too: `serve` and `client-config` may only get the
            // key directory read-only.
            witness::local_key(&key_dir)?;
            let pinned = PinnedKeys::new(&guichet, &poste, &vitrine);
            println!("{}", serde_json::to_string_pretty(&pinned).map_err(|_| PlaneError::State("json"))?);
            print_backup_key(&key_dir)
        }
        Command::DbBackupKey { key_dir } => print_backup_key(&key_dir),
        Command::DbBackup { config, out_dir } => {
            let config = load_config(&config)?;
            let urls = [
                (qxp_planes::db::Schema::Guichet, config.guichet_db.as_str()),
                (qxp_planes::db::Schema::Poste, config.poste_db.as_str()),
                (qxp_planes::db::Schema::Vitrine, config.vitrine_db.as_str()),
            ];
            for path in qxp_planes::dbbackup::backup(&urls, &config.key_dir, &out_dir)? {
                println!("{}", path.display());
            }
            Ok(())
        }
        Command::DbRestore { config, file, key_file } => {
            let config = load_config(&config)?;
            let secret = zeroize::Zeroizing::new(match key_file {
                Some(path) => std::fs::read_to_string(path)?,
                None => {
                    let mut text = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)?;
                    text
                }
            });
            let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let url = if name.starts_with("guichet-") {
                config.guichet_db.as_str()
            } else if name.starts_with("poste-") {
                config.poste_db.as_str()
            } else if name.starts_with("vitrine-") {
                config.vitrine_db.as_str()
            } else {
                return Err(PlaneError::State("backup file name must start with the schema"));
            };
            let schema = qxp_planes::dbbackup::restore(&secret, &file, url)?;
            println!("restored schema {schema}");
            Ok(())
        }
        Command::DbInit {
            admin_url,
            database,
            password_dir,
            role_prefix,
        } => db_init(&admin_url, &database, &password_dir, &role_prefix).await,
        Command::Serve {
            config,
            listen,
            vitrine_listen,
            web,
            admin_listen,
        } => serve(load_config(&config)?, listen, vitrine_listen, web, admin_listen).await,
        Command::Web(command) => qxp_web::cli::run(command).await.map_err(|e| PlaneError::Web(e.to_string())),
        Command::ClientConfig {
            config,
            ws_base,
            vitrine_base,
            invite_base,
        } => {
            let config = load_config(&config)?;
            let pinned = PinnedKeys::new(
                &GuichetKeys::load(&config.key_dir, false)?,
                &PosteKeys::load(&config.key_dir, false)?,
                &VitrineKeys::load(&config.key_dir, false)?,
            );
            let ws = ws_base.trim_end_matches('/');
            let (witnesses, threshold) = config.client_witnesses()?;
            let mut out = serde_json::json!({
                "guichetUrl": format!("{ws}/v2/guichet/rpc"),
                "posteRpcUrl": format!("{ws}/v2/poste/rpc"),
                "posteFeedUrl": format!("{ws}/v2/poste/feed"),
                "vitrineUrl": format!("{}/v2/vitrine", vitrine_base.trim_end_matches('/')),
                "guichetStatic": pinned.guichet_static,
                "posteStatic": pinned.poste_static,
                "checkpointKey": pinned.checkpoint_key,
                "logKey": pinned.log_key,
                "issuer": config.issuer,
                "origin": config.origin,
                "feedId": config.feed_id,
                "slotMs": config.slot_ms,
                "rotationWindowMs": config.rotation_window_ms,
                "bucketBitsSmall": config.bucket_bits_small,
                "bucketBitsLargeExtra": config.bucket_bits_large_extra,
                "largeClassDevices": config.large_class_devices,
                "bucketBitsSinceSlot": config.bucket_bits_since_slot,
                "previousBucketBitsSmall": config.previous_bucket_bits_small,
                "anchorMs": config.checkpoint_push_ms,
                "witnessAnchorMs": config.witness_anchor_ms()?,
                "inviteBase": invite_base,
                // The same witnesses and threshold for the log, the feed and
                // the channel (never fewer than one).
                "witnesses": witnesses,
                "witnessThreshold": threshold,
            });
            if let Some(root) = &config.channel_root {
                let http = ws.replacen("wss://", "https://", 1).replacen("ws://", "http://", 1);
                out["channel"] = serde_json::json!({
                    "root": root,
                    "feedId": config.channel_feed_id,
                    "cosignaturesUrl": format!("{http}/v2/poste/channel-cosignatures"),
                    "witnessThreshold": threshold,
                });
            }
            if config.user_channels > 0 {
                let http = ws.replacen("wss://", "https://", 1).replacen("ws://", "http://", 1);
                out["userChannels"] = serde_json::json!({
                    "feedId": config.channel_feed_id,
                    "rootUrl": format!("{http}/v2/poste/channel-root"),
                    "cosignaturesUrl": format!("{http}/v2/poste/channel-cosignatures"),
                    "witnessThreshold": threshold,
                });
            }
            println!("{}", serde_json::to_string_pretty(&out).map_err(|_| PlaneError::State("json"))?);
            Ok(())
        }
        Command::RotateIssuerKeys { config, context } => {
            let config = load_config(&config)?;
            let contexts: Vec<Context> = if context == "all" {
                Context::ALL.to_vec()
            } else {
                vec![Context::ALL
                    .into_iter()
                    .find(|c| c.name() == context)
                    .ok_or(PlaneError::State("unknown context"))?]
            };
            let guichet = Guichet::start(&config, GuichetKeys::load(&config.key_dir, false)?).await?;
            let today = qxp_planes::today();
            for (context, day, generation) in guichet.rotate_issuer_keys(&contexts, &[today, today + 1]).await? {
                println!("{} day {day}: generation {generation} published", context.name());
            }
            Ok(())
        }
        Command::ConfirmDate { config, date } => {
            println!("{}", qxp_planes::confirm_date::run(&load_config(&config)?, date.as_deref()).await?);
            Ok(())
        }
        Command::SignConfig {
            config,
            client_config,
            seq,
            valid_days,
            out,
        } => {
            let config = load_config(&config)?;
            let json = std::fs::read(client_config)?;
            let signed = qxp_planes::signing::sign_config(&config, &json, seq, valid_days).await?;
            std::fs::write(&out, &signed)?;
            println!(
                "signed configuration {seq} logged, {} bytes, sha256 {}",
                signed.len(),
                hex32(&qxp_core::signedconfig::digest(&signed))
            );
            Ok(())
        }
        Command::LogRelease {
            config,
            version,
            manifest_sha256,
            slh_key_id,
        } => {
            let config = load_config(&config)?;
            let index = qxp_planes::signing::log_release(
                &config,
                &version,
                parse_hex32(&manifest_sha256)?,
                parse_hex32(&slh_key_id)?,
            )
            .await?;
            println!("release {version} logged at index {index}");
            Ok(())
        }
        Command::Release { command } => release(command).await,
        Command::Channel { command } => qxp_planes::channel_admin::run(command).await,
        Command::Admin { command } => admin(command).await,
        Command::Witness { command } => match command {
            WitnessCommand::Keygen { key_file } => {
                let key = witness::load_key(&key_file, true)?;
                println!("{}", B64.encode(key.public()));
                Ok(())
            }
            WitnessCommand::Run {
                key_file,
                state_file,
                vitrine_url,
                log_key,
                release_root,
                interval_secs,
                once,
            } => {
                let log_key = B64.decode(log_key.trim()).map_err(|_| PlaneError::State("log key"))?;
                let mut w = witness::Witness::new(witness::load_key(&key_file, false)?, log_key, &vitrine_url, state_file)?;
                if let Some(root) = release_root {
                    w = w.release_root(release_public(&root)?);
                }
                if once {
                    match w.step().await? {
                        witness::Step::Cosigned(size) => println!("cosigned size {size}"),
                        witness::Step::Unchanged => println!("unchanged"),
                    }
                    return Ok(());
                }
                w.run(std::time::Duration::from_secs(interval_secs.max(5)), None).await;
                Ok(())
            }
        },
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex32(text: &str) -> PlaneResult<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PlaneError::State("expected 64 hex digits"));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| PlaneError::State("hex"))?;
    }
    Ok(out)
}

fn main() -> ExitCode {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer;
    let directives = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into());
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                // Logs on stderr: stdout carries command output (keys, reports).
                .with_writer(std::io::stderr)
                .with_filter(qxp_planes::log_filter(&directives)),
        )
        .init();
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

//! Command line of the web server, run by the `qxp` binary
//! (one binary, one service):
//!
//! ```text
//! qxp web serve                                        the web client alone (development)
//! qxp web install ARCHIVE [--signature F] [--slh-signature F]
//! qxp web release-keygen --secret-key FILE
//! qxp web release-sign --secret-key FILE ARCHIVE
//! qxp serve --config planes.toml --web                 planes and web client, one process
//! ```
//!
//! Configuration: `files/config.custom.toml`, else `files/config.{dev,prod}.toml`,
//! else `files/config.example.toml`, relative to `QXP_ROOT`.

use std::{ffi::OsString, path::PathBuf, sync::Arc};

use axum::Router;
use base64::Engine as _;
use clap::Subcommand;
use tokio::net::TcpListener;
use tracing::info;

use crate::{
    config::{load_config, project_root},
    server::router,
    startup::startup_preflight,
    web::{
        pqsig::{self, ReleaseSigningKey},
        WebState,
    },
};

pub type CliResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug, Subcommand)]
pub enum WebCommand {
    /// Serve the web client alone (development; production serves it in
    /// `qxp serve --web`, with the planes).
    Serve,
    /// Verify and install a signed web release archive, offline.
    ///
    /// The archive is checked exactly like a download: minisign signature
    /// against [web].publicKey, SLH-DSA signature against
    /// [web].slhPublicKey, pinned sha256 for the configured version,
    /// archive structure, manifest and every file.
    Install {
        /// Release archive (qxchat-web-<version>.tar).
        archive: PathBuf,
        /// Minisign signature file [default: <ARCHIVE>.minisig].
        #[arg(long, value_name = "FILE")]
        signature: Option<PathBuf>,
        /// SLH-DSA signature file [default: <ARCHIVE>.slhsig].
        #[arg(long, value_name = "FILE")]
        slh_signature: Option<PathBuf>,
    },
    /// Create an SLH-DSA-SHA2-128s release signing key (on the release
    /// machine, never on the server). Prints the public key for
    /// [web].slhPublicKey and its key id for `qxp log-release`.
    ReleaseKeygen {
        /// Secret key file to create (mode 0600, refused if it exists).
        #[arg(long, value_name = "FILE")]
        secret_key: PathBuf,
    },
    /// Write the SLH-DSA signature <ARCHIVE>.slhsig of a release archive.
    ReleaseSign {
        #[arg(long, value_name = "FILE")]
        secret_key: PathBuf,
        archive: PathBuf,
    },
}

/// Runs a `qxp web …` command.
pub async fn run(command: WebCommand) -> CliResult {
    match command {
        WebCommand::Serve => run_serve().await,
        WebCommand::Install {
            archive,
            signature,
            slh_signature,
        } => run_web_install(archive, signature, slh_signature).await,
        WebCommand::ReleaseKeygen { secret_key } => run_release_keygen(&secret_key),
        WebCommand::ReleaseSign { secret_key, archive } => run_release_sign(&secret_key, &archive),
    }
}

/// The web client's router, after the startup checks (verified release
/// or development directory), to serve next to the planes (`qxp serve --web`).
pub async fn web_router() -> Result<Router, Box<dyn std::error::Error + Send + Sync>> {
    let config = load_config().await?;
    let (config, web_content) = startup_preflight(config, &project_root()).await?;
    let web = Arc::new(WebState::new(config, web_content)?);
    Ok(router(web))
}

async fn run_serve() -> CliResult {
    let config = load_config().await?;
    let (config, web_content) = startup_preflight(config, &project_root()).await?;
    let web = Arc::new(WebState::new(config.clone(), web_content)?);
    let app = router(web);
    let bind_host = if config.api.domain.trim().is_empty() {
        "0.0.0.0".to_owned()
    } else {
        config.api.domain.clone()
    };
    let listener = TcpListener::bind((bind_host.as_str(), config.api.port)).await?;
    info!("web client listening on {}:{}", bind_host, config.api.port);
    // No ConnectInfo: no handler can read a client address.
    axum::serve(listener, app.into_make_service())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Resolves on SIGTERM or SIGINT: stop accepting connections and let
/// in-flight HTTP requests finish (container stop, systemd, Ctrl-C).
pub async fn shutdown_signal() {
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
    info!("shutdown requested");
}

fn with_extension(archive: &std::path::Path, extension: &str) -> PathBuf {
    let mut path = OsString::from(archive.as_os_str());
    path.push(extension);
    PathBuf::from(path)
}

fn run_release_keygen(secret_key: &std::path::Path) -> CliResult {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let key = ReleaseSigningKey::generate()?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(secret_key)?;
    file.write_all(key.to_text().as_bytes())?;
    file.sync_all()?;
    let public = key.public_key();
    println!("slhPublicKey = \"{}\"", base64::engine::general_purpose::STANDARD.encode(public));
    println!("key id (qxp log-release --slh-key-id): {}", hex(&pqsig::key_id(&public)));
    Ok(())
}

fn run_release_sign(secret_key: &std::path::Path, archive: &std::path::Path) -> CliResult {
    let key = ReleaseSigningKey::from_text(&zeroize::Zeroizing::new(std::fs::read_to_string(secret_key)?))?;
    let bytes = std::fs::read(archive)?;
    let signature = key.sign(&bytes)?;
    // Checked before it is written: a corrupted key never yields a file.
    pqsig::verify(&bytes, &signature, &key.public_key())?;
    let out = with_extension(archive, ".slhsig");
    std::fs::write(&out, signature)?;
    println!("wrote {}", out.display());
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn run_web_install(archive: PathBuf, signature: Option<PathBuf>, slh_signature: Option<PathBuf>) -> CliResult {
    let config = load_config().await?;
    let root = project_root();
    let web_dir = config.web.checkout_path(&root)?;
    let configured = config.web.release_settings()?;
    let signature = signature.unwrap_or_else(|| with_extension(&archive, ".minisig"));
    let slh_signature = slh_signature.unwrap_or_else(|| with_extension(&archive, ".slhsig"));

    let report = crate::web::release::install_offline(
        &configured.keys,
        configured.keep,
        Some(&configured),
        &web_dir,
        &archive,
        (&signature, &slh_signature),
    )
    .await?;

    println!("installed qxchat-web {}", report.version);
    println!("  archive sha256:  {}", report.archive_sha256);
    println!("  manifest sha256: {}", report.manifest_sha256);
    if let Some(min_version) = &report.min_version {
        println!("  min version:     {min_version}");
    }
    println!("  directory:       {}", report.dir.display());
    println!(
        "serve it with [web] source = \"release\", version = \"{}\" (optional pin: sha256 = \"{}\")",
        report.version, report.archive_sha256
    );
    Ok(())
}

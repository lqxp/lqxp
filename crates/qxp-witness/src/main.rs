//! `qxp-witness`: an independent witness of a QxChat server.
//!
//! ```text
//! qxp-witness keygen --key-file witness.key
//! qxp-witness run --key-file witness.key --state-dir state [--listen 127.0.0.1:8095]
//!                 [--vitrine-url https://host --log-key BASE64]
//!                 [--feed-key BASE64]
//!                 [--poste-url https://host --channel-key BASE64]
//!                 [--interval-secs 60]
//! ```
//!
//! Each log is witnessed only when its keys are given. The public key
//! printed by `keygen` goes into the server's `witnesses` and, through the
//! signed client configuration, into every client.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use qxp_core::sig::MlDsa65Public;
use qxp_witness::node::Node;
use qxp_witness::{load_key, ChannelPuller, ChannelWitness, FeedWitness, Witness, WitnessError, WitnessResult};

#[derive(Parser)]
#[command(name = "qxp-witness", about = "Independent witness of a QxChat server")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Creates the witness key (mode 0600) and prints its public key.
    Keygen {
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Witnesses the logs whose keys are given.
    Run {
        #[arg(long)]
        key_file: PathBuf,
        /// One state file per log: the last head cosigned.
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8095")]
        listen: SocketAddr,
        /// Public base of the Vitrine, e.g. `https://example.org`.
        #[arg(long, requires = "log_key")]
        vitrine_url: Option<String>,
        /// Pinned SLH-DSA key of the log heads (base64).
        #[arg(long, requires = "vitrine_url")]
        log_key: Option<String>,
        /// Offline release root (base64): required to witness release entries.
        #[arg(long, requires = "vitrine_url")]
        release_root: Option<String>,
        /// ML-DSA-65 key of the feed checkpoints (base64): accepts pushes.
        #[arg(long)]
        feed_key: Option<String>,
        /// Public base of the Poste, for the channel heads.
        #[arg(long, requires = "channel_key")]
        poste_url: Option<String>,
        /// ML-DSA-65 key of the channel checkpoints (base64).
        #[arg(long, requires = "poste_url")]
        channel_key: Option<String>,
        #[arg(long, default_value_t = 60)]
        interval_secs: u64,
    },
}

fn b64(text: &str, what: &'static str) -> WitnessResult<Vec<u8>> {
    B64.decode(text.trim()).map_err(|_| WitnessError::State(what))
}

fn ml_dsa(text: &str, what: &'static str) -> WitnessResult<MlDsa65Public> {
    Ok(MlDsa65Public::from_bytes(&b64(text, what)?)?)
}

#[allow(clippy::too_many_arguments)]
async fn run(
    key_file: &Path,
    state_dir: &Path,
    listen: SocketAddr,
    log: Option<(String, String)>,
    feed_key: Option<String>,
    channel: Option<(String, String)>,
    release_root: Option<String>,
    interval: Duration,
) -> WitnessResult<()> {
    std::fs::create_dir_all(state_dir)?;
    let key = || load_key(key_file, false);
    let log = match log {
        Some((url, log_key)) => {
            let mut log = Witness::new(key()?, b64(&log_key, "log key")?, &url, state_dir.join("log.json"))?;
            if let Some(root) = release_root {
                let root = b64(&root, "release root")?
                    .try_into()
                    .map_err(|_| WitnessError::State("release root key length"))?;
                log = log.release_root(root);
            }
            Some(log)
        }
        None => None,
    };
    let feed = match feed_key {
        Some(k) => Some(FeedWitness::new(key()?, ml_dsa(&k, "feed key")?, state_dir.join("feed.json"))?),
        None => None,
    };
    let channel = match channel {
        Some((url, k)) => {
            let witness = ChannelWitness::new(key()?, ml_dsa(&k, "channel key")?, state_dir.join("channel.json"))?;
            Some(ChannelPuller::new(witness, &url)?.with_logs(state_dir.join("logs")))
        }
        None => None,
    };
    if log.is_none() && feed.is_none() && channel.is_none() {
        return Err(WitnessError::State("nothing to witness: give at least one log"));
    }
    let node = Node::new(log, feed, channel);
    tokio::spawn(node.clone().run_pulls(interval));
    let listener = tokio::net::TcpListener::bind(listen).await?;
    // The bound address, so that port 0 shows the port chosen.
    let listen = listener.local_addr()?;
    tracing::info!(%listen, public = %B64.encode(key()?.public()), "witness listening");
    axum::serve(listener, node.router())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let result = match Cli::parse().command {
        Command::Keygen { key_file } => load_key(&key_file, true).map(|key| println!("{}", B64.encode(key.public()))),
        Command::Run { key_file, state_dir, listen, vitrine_url, log_key, release_root, feed_key, poste_url, channel_key, interval_secs } => {
            run(
                &key_file,
                &state_dir,
                listen,
                vitrine_url.zip(log_key),
                feed_key,
                poste_url.zip(channel_key),
                release_root,
                Duration::from_secs(interval_secs.max(5)),
            )
            .await
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qxp-witness: {e}");
            ExitCode::FAILURE
        }
    }
}

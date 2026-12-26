//! `qxp channel …`: the operator's tools for the default public channel.
//!
//! The root key never leaves an offline machine: there it is generated,
//! sealed to a passphrase, and signs entry files (genesis, moderator
//! certificates, revocations, removals). The files are carried to the
//! server and appended with `qxp channel append`, which goes through
//! `CHANNEL_APPEND` of the running Poste, so they are checked exactly as
//! any other append. Moderators keep their own sealed key and sign posts.

use std::io::Write as _;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use clap::{Subcommand, ValueEnum};
use futures::future::LocalBoxFuture;
use futures::{SinkExt as _, StreamExt as _};
use qxp_core::channel::{
    seal_moderator, seal_root, ChannelId, ChannelText, DisplayName, EntryBody, Genesis, KeyFile, KeyFileKind,
    ModeratorCert, ModeratorId, ModeratorRevoke, Post, RevokeReason, RootRetract, SignedEntry, DEFAULT_COSTS,
    KEY_FILE_MAGIC,
};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::transport::{Platform, Socket};
use qxp_core::sig::{IdentityKey, MlDsa44Key, MLDSA44_PK_LEN};
use qxp_core::CoreError;
use qxp_wire::body::{ChannelAppendAck, ErrorCode};
use qxp_wire::{op, Plane};
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use crate::{PlaneError, PlaneResult};

#[derive(Subcommand)]
pub enum ChannelCommand {
    /// Creates the channel root (offline machine): prints the public key
    /// for `channel_root` and the channel id.
    RootKeygen {
        #[arg(long)]
        out: PathBuf,
        /// File holding the passphrase (at least 12 characters; one
        /// trailing newline is ignored). `/dev/stdin` reads it from a pipe.
        #[arg(long)]
        passphrase_file: PathBuf,
    },
    /// Creates a moderator key: the sealed key in `--out`, the public key
    /// (base64) in `<out>.pub`, the file the root owner certifies.
    ModeratorKeygen {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
    /// Root: the first entry of the channel.
    SignGenesis {
        #[command(flatten)]
        root: RootArgs,
        #[arg(long)]
        name: String,
        #[arg(long)]
        description: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Root: certifies a moderator key for a range of days. A new
    /// certificate of the same key needs a higher serial.
    SignCert {
        #[command(flatten)]
        root: RootArgs,
        /// The moderator's `.pub` file (or its sealed key file).
        #[arg(long)]
        mod_pk: PathBuf,
        /// Name shown on the moderator's posts.
        #[arg(long)]
        name: String,
        /// First and last valid day, `YYYY-MM-DD` (UTC).
        #[arg(long)]
        not_before: String,
        #[arg(long)]
        not_after: String,
        #[arg(long, default_value_t = 1)]
        serial: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Root: ends a moderator. Its posts and removals numbered above
    /// `--last-valid-seq` stop counting, wherever they are in the log.
    SignRevoke {
        #[command(flatten)]
        root: RootArgs,
        #[arg(long)]
        mod_pk: PathBuf,
        #[arg(long)]
        last_valid_seq: u64,
        #[arg(long, value_enum)]
        reason: Reason,
        #[arg(long)]
        out: PathBuf,
    },
    /// Root: removes the post at leaf `--target`.
    SignRetract {
        #[command(flatten)]
        root: RootArgs,
        #[arg(long)]
        target: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Moderator: signs post number `--seq` (1 for its first post).
    SignPost {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        passphrase_file: PathBuf,
        /// The channel's root public key (base64), as in `channel_root`.
        #[arg(long)]
        root_public: String,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        text: String,
        /// Leaf index of the post answered.
        #[arg(long)]
        reply_to: Option<NonZeroU64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Prints what an entry or key file holds, to check it before it is
    /// carried to the server.
    Show { file: PathBuf },
    /// Appends entry files, in order, through the running Poste.
    Append {
        #[arg(long)]
        config: PathBuf,
        /// WebSocket base of the Poste, e.g. `ws://127.0.0.1:8090`.
        #[arg(long, default_value = "ws://127.0.0.1:8090")]
        url: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

#[derive(clap::Args)]
pub struct RootArgs {
    /// Sealed root key file (`root-keygen`).
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    passphrase_file: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Reason {
    Compromised,
    Retired,
}

fn read_passphrase(path: &Path) -> PlaneResult<Zeroizing<String>> {
    let bytes = Zeroizing::new(std::fs::read(path)?);
    let text = std::str::from_utf8(&bytes).map_err(|_| PlaneError::State("the passphrase is not UTF-8"))?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    Ok(Zeroizing::new(text.strip_suffix('\r').unwrap_or(text).to_owned()))
}

/// Writes a file that must not exist yet.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> PlaneResult<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn open_root(args: &RootArgs) -> PlaneResult<IdentityKey> {
    let bytes = std::fs::read(&args.root)?;
    let key = KeyFile::decode(&bytes)?.open_root(&read_passphrase(&args.passphrase_file)?)?;
    Ok(key)
}

/// A moderator's public key from its `.pub` file or its sealed key file.
fn moderator_public(path: &Path) -> PlaneResult<[u8; MLDSA44_PK_LEN]> {
    let bytes = std::fs::read(path)?;
    let public = if bytes.starts_with(KEY_FILE_MAGIC) {
        let file = KeyFile::decode(&bytes)?;
        if file.kind != KeyFileKind::Moderator {
            return Err(PlaneError::State("not a moderator key file"));
        }
        file.public.to_vec()
    } else {
        let text = std::str::from_utf8(&bytes).map_err(|_| PlaneError::State("moderator public key: not base64"))?;
        B64.decode(text.trim()).map_err(|_| PlaneError::State("moderator public key: not base64"))?
    };
    public.try_into().map_err(|_| PlaneError::State("not an ML-DSA-44 public key"))
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date (proleptic Gregorian,
/// H. Hinnant's `days_from_civil`).
pub fn day_of_date(text: &str) -> PlaneResult<u32> {
    let bad = PlaneError::State("dates are YYYY-MM-DD");
    let mut parts = text.split('-');
    let (Some(y), Some(m), Some(d), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(bad);
    };
    if y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return Err(bad);
    }
    let (Ok(y), Ok(m), Ok(d)) = (y.parse::<i64>(), m.parse::<i64>(), d.parse::<i64>()) else {
        return Err(bad);
    };
    if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return Err(bad);
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u32::try_from(era * 146_097 + doe - 719_468).map_err(|_| PlaneError::State("dates before 1970 are refused"))
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => 31,
    }
}

/// `YYYY-MM-DD` of a day number (`civil_from_days`).
#[must_use]
pub fn date_of_day(day: u32) -> String {
    let z = i64::from(day) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn display_name(name: String) -> PlaneResult<DisplayName> {
    DisplayName::new(name).map_err(|_| PlaneError::State("names are 1 to 64 bytes of printable text"))
}

fn channel_text(text: String) -> PlaneResult<ChannelText> {
    ChannelText::new(text).map_err(|_| PlaneError::State("texts are 1 to 1 400 bytes of printable text"))
}

fn write_entry(out: &Path, entry: &SignedEntry) -> PlaneResult<()> {
    write_new(out, &entry.encode(), 0o644)?;
    println!("{}", describe(entry));
    Ok(())
}

/// One line per entry: what it does, never a secret.
#[must_use]
pub fn describe(entry: &SignedEntry) -> String {
    let id = |m: &ModeratorId| hex32(&m.0);
    match &entry.body {
        EntryBody::Genesis(g) => format!("genesis: {:?}, {:?}, created {}", g.name.as_str(), g.description.as_str(), date_of_day(g.created_day)),
        EntryBody::ModeratorCert(c) => format!(
            "moderator certificate: {} {:?}, serial {}, valid {} to {}",
            id(&c.moderator()),
            c.display_name.as_str(),
            c.serial,
            date_of_day(c.not_before_day),
            date_of_day(c.not_after_day)
        ),
        EntryBody::ModeratorRevoke(r) => {
            format!("moderator revocation: {}, last valid seq {}, {:?}", id(&r.moderator), r.last_valid_seq, r.reason)
        }
        EntryBody::Post(p) => format!("post: {} seq {}, {}, {:?}", id(&p.moderator), p.seq, date_of_day(p.day), p.text.as_str()),
        EntryBody::Retract(r) => format!("removal by moderator {} seq {} of leaf {}", id(&r.moderator), r.seq, r.target),
        EntryBody::RootRetract(r) => format!("removal by the root of leaf {}", r.target),
        EntryBody::Sealed(s) => format!("sealed entry {} of moderator {}, {} bytes", s.seq, hex32(&s.moderator.0), s.sealed.as_bytes().len()),
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Runs a `qxp channel …` command.
pub async fn run(command: ChannelCommand) -> PlaneResult<()> {
    match command {
        ChannelCommand::RootKeygen { out, passphrase_file } => {
            let passphrase = read_passphrase(&passphrase_file)?;
            let root = IdentityKey::generate()?;
            write_new(&out, &seal_root(&root, &passphrase, DEFAULT_COSTS)?, 0o600)?;
            println!("channel_root = \"{}\"", B64.encode(root.public()));
            println!("channel id: {}", hex32(&ChannelId::of_root(&root.public()).0));
        }
        ChannelCommand::ModeratorKeygen { out, passphrase_file } => {
            let passphrase = read_passphrase(&passphrase_file)?;
            let key = MlDsa44Key::generate()?;
            let mut public_file = out.clone().into_os_string();
            public_file.push(".pub");
            let public = B64.encode(key.public());
            write_new(&out, &seal_moderator(&key, &passphrase, DEFAULT_COSTS)?, 0o600)?;
            write_new(Path::new(&public_file), format!("{public}\n").as_bytes(), 0o644)?;
            println!("moderator id: {}", hex32(&key.key_id()));
        }
        ChannelCommand::SignGenesis { root, name, description, out } => {
            let body = EntryBody::Genesis(Genesis {
                created_day: crate::today(),
                name: display_name(name)?,
                description: channel_text(description)?,
                listed: false,
            });
            write_entry(&out, &SignedEntry::sign_root(body, &open_root(&root)?)?)?;
        }
        ChannelCommand::SignCert { root, mod_pk, name, not_before, not_after, serial, out } => {
            let body = EntryBody::ModeratorCert(Box::new(ModeratorCert {
                public: moderator_public(&mod_pk)?,
                serial,
                not_before_day: day_of_date(&not_before)?,
                not_after_day: day_of_date(&not_after)?,
                display_name: display_name(name)?,
            }));
            write_entry(&out, &SignedEntry::sign_root(body, &open_root(&root)?)?)?;
        }
        ChannelCommand::SignRevoke { root, mod_pk, last_valid_seq, reason, out } => {
            let body = EntryBody::ModeratorRevoke(ModeratorRevoke {
                moderator: ModeratorId(qxp_core::kdf::sha256(&[&moderator_public(&mod_pk)?])),
                last_valid_seq,
                reason: match reason {
                    Reason::Compromised => RevokeReason::Compromised,
                    Reason::Retired => RevokeReason::Retired,
                },
            });
            write_entry(&out, &SignedEntry::sign_root(body, &open_root(&root)?)?)?;
        }
        ChannelCommand::SignRetract { root, target, out } => {
            let body = EntryBody::RootRetract(RootRetract { target });
            write_entry(&out, &SignedEntry::sign_root(body, &open_root(&root)?)?)?;
        }
        ChannelCommand::SignPost { key, passphrase_file, root_public, seq, text, reply_to, out } => {
            let bytes = std::fs::read(&key)?;
            let moderator = KeyFile::decode(&bytes)?.open_moderator(&read_passphrase(&passphrase_file)?)?;
            let root: [u8; 32] = B64
                .decode(root_public.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or(PlaneError::State("--root-public: not an SLH-DSA-SHA2-128s public key"))?;
            let body = EntryBody::Post(Post {
                moderator: ModeratorId(moderator.key_id()),
                seq,
                day: crate::today(),
                reply_to,
                text: channel_text(text)?,
            });
            write_entry(&out, &SignedEntry::sign_moderator(body, &ChannelId::of_root(&root), &moderator)?)?;
        }
        ChannelCommand::Show { file } => {
            let bytes = std::fs::read(&file)?;
            if bytes.starts_with(KEY_FILE_MAGIC) {
                let key = KeyFile::decode(&bytes)?;
                match key.kind {
                    KeyFileKind::Root => {
                        let public: [u8; 32] = key.public.try_into().map_err(|_| PlaneError::State("root key file"))?;
                        println!("sealed root key: channel_root = \"{}\", channel id {}", B64.encode(public), hex32(&ChannelId::of_root(&public).0));
                    }
                    KeyFileKind::Moderator => println!("sealed moderator key: id {}", hex32(&qxp_core::kdf::sha256(&[key.public]))),
                }
            } else {
                let entry = SignedEntry::decode(&bytes).map_err(|_| PlaneError::State("not a channel entry"))?;
                println!("{}", describe(&entry));
            }
        }
        ChannelCommand::Append { config, url, files } => {
            let config = crate::config::PlanesConfig::load(&config)?;
            let poste = crate::keys::PosteKeys::load(&config.key_dir, false)?.noise.public();
            let endpoint = format!("{}/v2/poste/rpc", url.trim_end_matches('/'));
            let mut rpc = Rpc::open(&Native, &endpoint, Plane::Poste, &poste).await?;
            for file in files {
                let entry = std::fs::read(&file)?;
                let outcome = rpc.call(op::CHANNEL_APPEND, &entry).await;
                let ack = match outcome.and_then(|r| ChannelAppendAck::decode(&r.body).map_err(CoreError::from)) {
                    Ok(ack) => ack,
                    Err(e) => {
                        rpc.close().await;
                        match e {
                            CoreError::Remote(code) => match ErrorCode::from_u16(code) {
                                Some(code) => eprintln!("{}: refused: {code:?}", file.display()),
                                None => eprintln!("{}: refused: {e}", file.display()),
                            },
                            e => eprintln!("{}: refused: {e}", file.display()),
                        }
                        return Err(PlaneError::State("an entry was refused; the ones before it are appended"));
                    }
                };
                println!("{}: appended at leaf {} ({} leaves)", file.display(), ack.first_index, ack.leaves);
            }
            rpc.close().await;
        }
    }
    Ok(())
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct WsSocket(Ws);

#[async_trait(?Send)]
impl Socket for WsSocket {
    async fn send(&mut self, frame: Vec<u8>) -> qxp_core::Result<()> {
        self.0.send(Message::Binary(frame)).await.map_err(|_| CoreError::Network("send"))
    }

    async fn recv(&mut self, timeout_ms: u64) -> qxp_core::Result<Option<Vec<u8>>> {
        loop {
            let next = tokio::time::timeout(Duration::from_millis(timeout_ms), self.0.next())
                .await
                .map_err(|_| CoreError::Timeout)?;
            return match next {
                None | Some(Ok(Message::Close(_))) => Ok(None),
                Some(Ok(Message::Binary(b))) => Ok(Some(b)),
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Text(_))) => Err(CoreError::Network("text frame")),
                Some(Err(_)) => Err(CoreError::Network("receive")),
            };
        }
    }

    async fn close(&mut self) {
        if let Err(e) = self.0.close(None).await {
            tracing::debug!(error = %e, "closing the request connection");
        }
    }
}

/// Plain WebSocket to the Poste's own listener (the operator runs this on
/// the server; TLS ends at the proxy in front of it).
struct Native;

#[async_trait(?Send)]
impl Platform for Native {
    async fn connect(&self, url: &str) -> qxp_core::Result<Box<dyn Socket>> {
        let mut request = url.into_client_request().map_err(|_| CoreError::Network("url"))?;
        let subprotocol = qxp_wire::SUBPROTOCOL.parse().map_err(|_| CoreError::Network("subprotocol"))?;
        request.headers_mut().insert("sec-websocket-protocol", subprotocol);
        let (ws, _) = tokio_tungstenite::connect_async(request).await.map_err(|_| CoreError::Network("connect"))?;
        Ok(Box::new(WsSocket(ws)))
    }

    async fn http_get(&self, _url: &str) -> qxp_core::Result<Vec<u8>> {
        Err(CoreError::Network("no HTTP from the channel tool"))
    }

    fn now_ms(&self) -> u64 {
        crate::now_ms()
    }

    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(ms)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_day_numbers_round_trip() {
        assert_eq!(day_of_date("1970-01-01").unwrap(), 0);
        assert_eq!(day_of_date("2000-03-01").unwrap(), 11_017);
        assert_eq!(day_of_date("2026-11-01").unwrap(), 20_758);
        for day in (0..40_000).step_by(7) {
            assert_eq!(day_of_date(&date_of_day(day)).unwrap(), day);
        }
        assert_eq!(date_of_day(day_of_date("2028-02-29").unwrap()), "2028-02-29");
        for bad in ["2027-02-29", "2026-13-01", "2026-00-10", "2026-1-01", "1969-12-31", "2026-11-01-", "26-11-01", "x"] {
            assert!(day_of_date(bad).is_err(), "{bad}");
        }
    }
}

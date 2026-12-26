//! Test tool: plays the owner and one moderator of the default public
//! channel against a running Poste, so a browser end-to-end test can read
//! moderator posts. Not for production: the keys sit unencrypted in `--dir`.
//!
//! ```text
//! channel_post keygen --dir D                  # prints the root key for `channel_root`
//! channel_post init --dir D --rpc URL --poste-static B64 --name N --description T --moderator M
//! channel_post post --dir D --rpc URL --poste-static B64 --seq N --text T
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures::future::LocalBoxFuture;
use futures::{SinkExt as _, StreamExt as _};
use qxp_core::channel::{ChannelId, ChannelText, DisplayName, EntryBody, Genesis, ModeratorCert, ModeratorId, Post, SignedEntry};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::transport::{Platform, Socket};
use qxp_core::noise::StaticPublic;
use qxp_core::sig::{IdentityKey, MlDsa44Key};
use qxp_core::{CoreError, Result};
use qxp_wire::body::ChannelAppendAck;
use qxp_wire::{op, Plane};
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::Message;

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct WsSocket(Ws);

#[async_trait(?Send)]
impl Socket for WsSocket {
    async fn send(&mut self, frame: Vec<u8>) -> Result<()> {
        self.0.send(Message::Binary(frame)).await.map_err(|_| CoreError::Network("send"))
    }

    async fn recv(&mut self, timeout_ms: u64) -> Result<Option<Vec<u8>>> {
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
        // The process exits right after; a failed close changes nothing.
        let _ = self.0.close(None).await;
    }
}

struct Native;

#[async_trait(?Send)]
impl Platform for Native {
    async fn connect(&self, url: &str) -> Result<Box<dyn Socket>> {
        let mut request = url.into_client_request().map_err(|_| CoreError::Network("url"))?;
        request
            .headers_mut()
            .insert("sec-websocket-protocol", qxp_wire::SUBPROTOCOL.parse().unwrap());
        let (ws, _) = tokio_tungstenite::connect_async(request).await.map_err(|_| CoreError::Network("connect"))?;
        Ok(Box::new(WsSocket(ws)))
    }

    async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
        Err(CoreError::Network("not used"))
    }

    fn now_ms(&self) -> u64 {
        qxp_planes::now_ms()
    }

    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(ms)))
    }
}

fn root_key(dir: &Path) -> IdentityKey {
    IdentityKey::from_bytes(&std::fs::read(dir.join("root.key")).expect("root.key")).expect("root key")
}

fn moderator_key(dir: &Path) -> MlDsa44Key {
    let seed: [u8; 32] = std::fs::read(dir.join("moderator.seed")).expect("moderator.seed").try_into().expect("32-byte seed");
    MlDsa44Key::from_seed(&seed)
}

async fn append(args: &HashMap<String, String>, entry: &SignedEntry) -> u64 {
    let key = StaticPublic::from_bytes(&B64.decode(&args["--poste-static"]).expect("poste static base64")).expect("poste static key");
    let mut rpc = Rpc::open(&Native, &args["--rpc"], Plane::Poste, &key).await.expect("rpc open");
    let outcome = rpc.call(op::CHANNEL_APPEND, &entry.encode()).await;
    rpc.close().await;
    ChannelAppendAck::decode(&outcome.expect("CHANNEL_APPEND refused").body).expect("ack").first_index
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut argv = std::env::args().skip(1);
    let command = argv.next().expect("command: keygen, init or post");
    let rest: Vec<String> = argv.collect();
    let args: HashMap<String, String> = rest.chunks(2).map(|pair| (pair[0].clone(), pair.get(1).cloned().expect("value"))).collect();
    let dir = PathBuf::from(&args["--dir"]);
    let today = qxp_planes::today();
    match command.as_str() {
        "keygen" => {
            std::fs::create_dir_all(&dir).unwrap();
            let root = IdentityKey::generate().unwrap();
            std::fs::write(dir.join("root.key"), root.to_bytes().as_slice()).unwrap();
            std::fs::write(dir.join("moderator.seed"), MlDsa44Key::generate().unwrap().seed()).unwrap();
            println!("{}", B64.encode(root.public()));
        }
        "init" => {
            let root = root_key(&dir);
            let genesis = EntryBody::Genesis(Genesis {
                created_day: today,
                name: DisplayName::new(args["--name"].clone()).unwrap(),
                description: ChannelText::new(args["--description"].clone()).unwrap(),
                listed: false,
            });
            append(&args, &SignedEntry::sign_root(genesis, &root).unwrap()).await;
            let cert = EntryBody::ModeratorCert(Box::new(ModeratorCert {
                public: moderator_key(&dir).public(),
                serial: 1,
                not_before_day: today - 1,
                not_after_day: today + 30,
                display_name: DisplayName::new(args["--moderator"].clone()).unwrap(),
            }));
            let index = append(&args, &SignedEntry::sign_root(cert, &root).unwrap()).await;
            println!("channel initialized, certificate at leaf {index}");
        }
        "post" => {
            let moderator = moderator_key(&dir);
            let id = ChannelId::of_root(&root_key(&dir).public());
            let post = Post {
                moderator: ModeratorId(moderator.key_id()),
                seq: args["--seq"].parse().expect("--seq"),
                day: today,
                reply_to: None,
                text: ChannelText::new(args["--text"].clone()).unwrap(),
            };
            let index = append(&args, &SignedEntry::sign_moderator(EntryBody::Post(post), &id, &moderator).unwrap()).await;
            println!("posted at leaf {index}");
        }
        other => panic!("unknown command {other}"),
    }
}

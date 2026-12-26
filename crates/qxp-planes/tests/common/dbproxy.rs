//! A TCP proxy in front of the real PostgreSQL that loses the outcome of
//! one chosen commit: what a restart of the database, or a cut between
//! two hosts, does to a transaction at the worst moment. The server is
//! shared by every test and is never restarted for that.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What happens to the chosen commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// It reaches the server, which commits; the connection closes before
    /// the answer.
    LoseReply,
    /// The connection closes before it reaches the server: rolled back.
    LoseCommit,
    /// It reaches the server; the answer comes only after this long.
    DelayReply(Duration),
    /// It reaches the server only after this long.
    HoldCommit(Duration),
}

/// Which commit: the next one, or that of the next statement holding this
/// text (its own end when it runs outside a transaction).
struct Armed {
    fault: Fault,
    of: Option<&'static [u8]>,
}

#[derive(Default)]
struct Shared {
    armed: Mutex<Option<Armed>>,
    fired: AtomicU64,
    down: AtomicBool,
    wake: tokio::sync::Notify,
}

pub struct DbProxy {
    addr: std::net::SocketAddr,
    shared: Arc<Shared>,
}

fn holds(bytes: &[u8], text: &[u8]) -> bool {
    bytes.windows(text.len()).any(|w| w == text)
}

impl DbProxy {
    /// A proxy to the server of `url`.
    pub async fn start(url: &str) -> Self {
        let host = url.rsplit_once('@').unwrap().1.split('/').next().unwrap().to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Shared::default());
        let of_proxy = shared.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                if of_proxy.down.load(Ordering::SeqCst) {
                    continue;
                }
                let (host, shared) = (host.clone(), of_proxy.clone());
                tokio::spawn(async move {
                    if let Ok(server) = TcpStream::connect(host).await {
                        let _ = Self::relay(client, server, &shared).await;
                    }
                });
            }
        });
        Self { addr, shared }
    }

    async fn relay(mut client: TcpStream, mut server: TcpStream, shared: &Shared) -> std::io::Result<()> {
        let (mut up, mut down) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
        let (mut in_tx, mut marked) = (false, false);
        loop {
            tokio::select! {
                () = shared.wake.notified() => {
                    if shared.down.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                }
                n = client.read(&mut up) => {
                    let n = n?;
                    if n == 0 || shared.down.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    let bytes = &up[..n];
                    if holds(bytes, b"BEGIN\0") {
                        in_tx = true;
                    }
                    let commit = holds(bytes, b"COMMIT\0");
                    let fault = {
                        let mut armed = shared.armed.lock().unwrap();
                        let hit = match armed.as_ref().map(|a| a.of) {
                            None => false,
                            Some(None) => commit,
                            // The statement is prepared in one exchange
                            // and runs in the next.
                            Some(Some(_)) if marked => commit || !in_tx,
                            Some(Some(text)) => {
                                marked = holds(bytes, text);
                                false
                            }
                        };
                        if hit { armed.take().map(|a| a.fault) } else { None }
                    };
                    if commit {
                        in_tx = false;
                    }
                    match fault {
                        None => server.write_all(bytes).await?,
                        Some(Fault::LoseCommit) => {
                            shared.fired.fetch_add(1, Ordering::SeqCst);
                            return Ok(());
                        }
                        Some(Fault::LoseReply) => {
                            server.write_all(bytes).await?;
                            let _ = server.read(&mut down).await?;
                            shared.fired.fetch_add(1, Ordering::SeqCst);
                            return Ok(());
                        }
                        Some(Fault::DelayReply(wait)) => {
                            server.write_all(bytes).await?;
                            shared.fired.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(wait).await;
                        }
                        Some(Fault::HoldCommit(wait)) => {
                            shared.fired.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(wait).await;
                            server.write_all(bytes).await?;
                        }
                    }
                }
                n = server.read(&mut down) => {
                    let n = n?;
                    if n == 0 {
                        return Ok(());
                    }
                    client.write_all(&down[..n]).await?;
                }
            }
        }
    }

    /// `url` through the proxy.
    pub fn url(&self, url: &str) -> String {
        let (user, rest) = url.rsplit_once('@').unwrap();
        let database = rest.split_once('/').unwrap().1;
        format!("{user}@{}/{database}?sslmode=disable", self.addr)
    }

    /// The next commit of any connection meets `fault`.
    pub fn next_commit(&self, fault: Fault) {
        *self.shared.armed.lock().unwrap() = Some(Armed { fault, of: None });
    }

    /// The commit of the next statement holding `text`, prepared for the
    /// first time on its connection, meets `fault`.
    pub fn commit_of(&self, text: &'static str, fault: Fault) {
        *self.shared.armed.lock().unwrap() = Some(Armed { fault, of: Some(text.as_bytes()) });
    }

    /// Faults that happened.
    pub fn fired(&self) -> u64 {
        self.shared.fired.load(Ordering::SeqCst)
    }

    /// Closes every connection and refuses new ones while `down`.
    pub fn down(&self, down: bool) {
        self.shared.down.store(down, Ordering::SeqCst);
        self.shared.wake.notify_waiters();
    }
}

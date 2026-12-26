//! A Poste request channel run by a hostile operator for file transfers:
//! Noise is terminated with the Poste's own key, so the relay sees what
//! the operator sees (connection, operation, object id, time, size) and
//! records it. It can also cut the transfer after a number of puts or gets
//! (refusing new connections until told otherwise), answer gets with
//! `NotFound` without asking the Poste, serve other bytes in place of an
//! object (after letting a number of gets through), and refuse deposits.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use futures::{SinkExt, StreamExt};
use qxp_core::noise::{Initiator, Responder, StaticKeys};
use qxp_wire::body::{Deposit, ErrorCode, Object, ObjectDelete, ObjectGet, ObjectPut, OBJECT_MAX_LEN};
use qxp_wire::{decode_message, op, Direction, Plane};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;

use super::raw_connect;

/// One object operation as the operator sees it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub conn: u32,
    pub op: u8,
    pub id: [u8; 32],
    pub ms: u64,
    /// Length of the request message (its tier).
    pub tier: usize,
}

#[derive(Default)]
struct State {
    connections: AtomicU32,
    seen: Mutex<Vec<Seen>>,
    /// Message tiers of `OBJECT` answers.
    object_tiers: Mutex<Vec<usize>>,
    /// Noise frame bytes per connection, (client → Poste, Poste → client).
    bytes: Mutex<HashMap<u32, (u64, u64)>>,
    refuse: AtomicBool,
    puts: AtomicU32,
    gets: AtomicU32,
    /// Cut everything at the put or get after this many (0: never).
    cut_after_puts: AtomicU32,
    cut_after_gets: AtomicU32,
    withhold_gets: AtomicU32,
    substitute: Mutex<Option<(u32, Vec<u8>)>>,
    /// Gets passed on untouched before withholding or substituting.
    pass_gets: AtomicU32,
    /// Gets (connection, request id) that withholding or substituting may
    /// touch.
    hostile: Mutex<HashSet<(u32, u64)>>,
    fail_deposits: AtomicU32,
    /// Ids of every deposit request seen.
    deposits: Mutex<Vec<Vec<u8>>>,
}

pub struct ObjectRelay {
    pub url: String,
    state: Arc<State>,
}

impl ObjectRelay {
    /// Relays to `upstream` (a `ws://…/v2/poste/rpc` URL) with the Poste's
    /// static key pair.
    pub async fn start(upstream: String, keys: StaticKeys) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v2/poste/rpc", listener.local_addr().unwrap());
        let state = Arc::new(State::default());
        let keys = Arc::new(keys);
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                if st.refuse.load(Ordering::SeqCst) {
                    drop(stream);
                    continue;
                }
                let conn = st.connections.fetch_add(1, Ordering::SeqCst);
                let (upstream, keys, st) = (upstream.clone(), keys.clone(), st.clone());
                tokio::spawn(async move {
                    // None: the connection ended (either side, or a cut).
                    let _ = relay(stream, &upstream, &keys, &st, conn).await;
                });
            }
        });
        Self { url, state }
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    pub fn object_tiers(&self) -> Vec<usize> {
        self.state.object_tiers.lock().unwrap().clone()
    }

    /// Noise frame bytes of every connection, (up, down).
    pub fn bytes(&self) -> HashMap<u32, (u64, u64)> {
        self.state.bytes.lock().unwrap().clone()
    }

    pub fn connections(&self) -> u32 {
        self.state.connections.load(Ordering::SeqCst)
    }

    /// Cuts every connection at the put after the next `n`, and refuses
    /// new ones until [`ObjectRelay::restore`].
    pub fn cut_after_puts(&self, n: u32) {
        self.state.puts.store(0, Ordering::SeqCst);
        self.state.cut_after_puts.store(n, Ordering::SeqCst);
    }

    pub fn cut_after_gets(&self, n: u32) {
        self.state.gets.store(0, Ordering::SeqCst);
        self.state.cut_after_gets.store(n, Ordering::SeqCst);
    }

    pub fn restore(&self) {
        self.state.cut_after_puts.store(0, Ordering::SeqCst);
        self.state.cut_after_gets.store(0, Ordering::SeqCst);
        self.state.refuse.store(false, Ordering::SeqCst);
    }

    /// Answers the next `n` gets `NotFound` without passing them on.
    pub fn withhold_gets(&self, n: u32) {
        self.state.withhold_gets.store(n, Ordering::SeqCst);
    }

    /// Serves `content` in place of the next `times` objects.
    pub fn substitute(&self, times: u32, content: Vec<u8>) {
        *self.state.substitute.lock().unwrap() = Some((times, content));
    }

    /// Lets the next `n` gets through before `withhold_gets` or
    /// `substitute` act.
    pub fn pass_gets(&self, n: u32) {
        self.state.pass_gets.store(n, Ordering::SeqCst);
    }

    /// Answers the next `n` deposits `Invalid` without passing them on.
    pub fn fail_deposits(&self, n: u32) {
        self.state.fail_deposits.store(n, Ordering::SeqCst);
    }

    /// Request ids of the deposits seen (a retry repeats its id).
    pub fn deposit_ids(&self) -> Vec<Vec<u8>> {
        self.state.deposits.lock().unwrap().clone()
    }
}

fn now_ms() -> u64 {
    qxp_planes::now_ms()
}

fn take(counter: &AtomicU32) -> bool {
    let mut left = counter.load(Ordering::SeqCst);
    while let Some(next) = left.checked_sub(1) {
        match counter.compare_exchange(left, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(now) => left = now,
        }
    }
    false
}

/// What to do with one client message.
enum Up {
    Forward,
    Answer(Vec<u8>),
    Cut,
}

fn inspect_request(plain: &[u8], st: &State, conn: u32) -> Up {
    let Ok(parsed) = decode_message(plain, Direction::ClientToServer) else { return Up::Forward };
    for record in parsed.records() {
        if record.op == op::DEPOSIT {
            if let Ok(d) = Deposit::decode(record.body) {
                st.deposits.lock().unwrap().push(d.id.to_vec());
            }
            if take(&st.fail_deposits) {
                return Up::Answer(qxp_planes::ws::error_message(record.rid, ErrorCode::Invalid, 0));
            }
            continue;
        }
        let (id, counter, cut) = match record.op {
            op::OBJECT_PUT => match ObjectPut::decode(record.body) {
                Ok(p) => (p.id, &st.puts, &st.cut_after_puts),
                Err(_) => continue,
            },
            op::OBJECT_GET => match ObjectGet::decode(record.body) {
                Ok(g) => (g.id, &st.gets, &st.cut_after_gets),
                Err(_) => continue,
            },
            op::OBJECT_DELETE => match ObjectDelete::decode(record.body) {
                Ok(d) => (d.id, &st.puts, &AtomicU32::new(0)),
                Err(_) => continue,
            },
            _ => continue,
        };
        let limit = cut.load(Ordering::SeqCst);
        if limit > 0 && counter.fetch_add(1, Ordering::SeqCst) >= limit {
            st.refuse.store(true, Ordering::SeqCst);
            return Up::Cut;
        }
        st.seen.lock().unwrap().push(Seen {
            conn,
            op: record.op,
            id: id.try_into().unwrap(),
            ms: now_ms(),
            tier: plain.len(),
        });
        if record.op == op::OBJECT_GET && !take(&st.pass_gets) {
            st.hostile.lock().unwrap().insert((conn, record.rid));
            if take(&st.withhold_gets) {
                return Up::Answer(qxp_planes::ws::error_message(record.rid, ErrorCode::NotFound, 0));
            }
        }
    }
    Up::Forward
}

fn rewrite_answer(plain: Vec<u8>, st: &State, conn: u32) -> Vec<u8> {
    let Ok(parsed) = decode_message(&plain, Direction::ServerToClient) else { return plain };
    let Some(record) = parsed.first() else { return plain };
    if record.op != op::OBJECT {
        return plain;
    }
    st.object_tiers.lock().unwrap().push(plain.len());
    if !st.hostile.lock().unwrap().remove(&(conn, record.rid)) {
        return plain;
    }
    let mut slot = st.substitute.lock().unwrap();
    let Some((times, content)) = slot.as_mut() else { return plain };
    let Ok(object) = Object::decode(record.body) else { return plain };
    let mut out = vec![0u8; OBJECT_MAX_LEN];
    let len = Object { id: object.id, class: object.class, content }.encode(&mut out).unwrap();
    out.truncate(len);
    let changed = qxp_planes::ws::reply(op::OBJECT, record.rid, &out).unwrap();
    *times -= 1;
    if *times == 0 {
        *slot = None;
    }
    changed
}

async fn relay(stream: tokio::net::TcpStream, upstream: &str, keys: &StaticKeys, st: &State, conn: u32) -> Option<()> {
    #[allow(clippy::result_large_err)]
    let accept = |_: &Request, mut response: Response| {
        response
            .headers_mut()
            .insert("sec-websocket-protocol", qxp_wire::SUBPROTOCOL.parse().unwrap());
        Ok(response)
    };
    let mut client = tokio_tungstenite::accept_hdr_async(stream, accept).await.ok()?;
    let mut server = raw_connect(upstream, None, true).await.ok()?;
    let plane = qxp_core::client::rpc::plane_name(Plane::Poste);
    let Some(Ok(Message::Binary(first))) = client.next().await else { return None };
    let mut responder = Responder::new(plane, keys).ok()?;
    let hello = responder.read_first(&first).ok()?;
    let mut initiator = Initiator::new(plane, &keys.public()).ok()?;
    server.send(Message::Binary(initiator.write_first(&hello).ok()?)).await.ok()?;
    let Some(Ok(Message::Binary(second))) = server.next().await else { return None };
    let (welcome, mut up) = initiator.read_second(&second).ok()?;
    let (second, mut down) = responder.write_second(&welcome).ok()?;
    client.send(Message::Binary(second)).await.ok()?;
    let count = |up_bytes: usize, down_bytes: usize| {
        let mut bytes = st.bytes.lock().unwrap();
        let entry = bytes.entry(conn).or_default();
        entry.0 += up_bytes as u64;
        entry.1 += down_bytes as u64;
    };
    loop {
        tokio::select! {
            msg = client.next() => {
                let Some(Ok(Message::Binary(frame))) = msg else { return None };
                count(frame.len(), 0);
                let plain = down.open(&frame).ok()?;
                match inspect_request(&plain, st, conn) {
                    Up::Forward => server.send(Message::Binary(up.seal(&plain).ok()?)).await.ok()?,
                    Up::Answer(answer) => {
                        let sealed = down.seal(&answer).ok()?;
                        count(0, sealed.len());
                        client.send(Message::Binary(sealed)).await.ok()?;
                    }
                    Up::Cut => return None,
                }
            }
            msg = server.next() => {
                let Some(Ok(Message::Binary(frame))) = msg else { return None };
                let plain = rewrite_answer(up.open(&frame).ok()?, st, conn);
                let sealed = down.seal(&plain).ok()?;
                count(0, sealed.len());
                client.send(Message::Binary(sealed)).await.ok()?;
            }
        }
    }
}

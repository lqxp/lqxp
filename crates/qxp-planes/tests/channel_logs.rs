//! User-created public channels on the real Poste: many signed logs,
//! each named by the hash of its root key, created with channel-create
//! tokens and appended to with deposit tokens, read over anonymous feed
//! connections. Appends that
//! break a rule are refused, one log never costs another its budget, logs
//! leave memory and come back, and no column links a log to anyone
//! (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::process::ServerProcess;
use common::{raw_connect, NativePlatform, NativeWs, Options, Planes};
use futures::{SinkExt, StreamExt};
use qxp_core::channel::{
    leaf_of_envelope, ChannelCheckpoint, ChannelEvent, ChannelId, ChannelText, ChannelTrust, ChannelUpdate,
    ChannelVerifier, DisplayName, EntryBody, Genesis, ModeratorCert, ModeratorId, ModeratorRevoke, Post, RevokeReason,
    SignedEntry, LEAF_MAX_LEN,
};
use qxp_core::client::rpc::{hello_message, Rpc};
use qxp_core::client::Client;
use qxp_core::noise::StaticPublic;
use qxp_core::sig::{IdentityKey, MlDsa44Key, MlDsa65Public};
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_wire::body::{
    ChannelAppendAck, Checkpoint, ErrorBody, ErrorCode, Item, LogAppend, LogSubscribe, Subscribed, LOG_APPEND_MAX_LEN,
    LOG_SUBSCRIBE_LEN, TOKEN_LEN,
};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane};
use sqlx::Row;
use tokio_tungstenite::tungstenite::Message;

const PG: &str = "QXP_TEST_POSTGRES_URL";
const WAIT: Duration = Duration::from_secs(15);
const CHANNEL_FEED: u32 = 2;

fn today() -> u32 {
    qxp_planes::today()
}

fn remote(code: ErrorCode) -> CoreError {
    CoreError::Remote(code as u16)
}

/// A user's channel: its root key and one moderator key.
struct Owned {
    root: IdentityKey,
    id: ChannelId,
    moderator: MlDsa44Key,
}

impl Owned {
    fn new() -> Self {
        let root = IdentityKey::generate().unwrap();
        let id = ChannelId::of_root(&root.public());
        Self { root, id, moderator: MlDsa44Key::generate().unwrap() }
    }

    /// A listed channel's genesis.
    fn genesis(&self, name: &str) -> SignedEntry {
        self.genesis_listed(name, true)
    }

    fn genesis_listed(&self, name: &str, listed: bool) -> SignedEntry {
        let body = Genesis {
            created_day: today(),
            name: DisplayName::new(name.into()).unwrap(),
            description: ChannelText::new("A channel made by a user.".into()).unwrap(),
            listed,
        };
        SignedEntry::sign_root(EntryBody::Genesis(body), &self.root).unwrap()
    }

    fn cert(&self, key: &MlDsa44Key, name: &str) -> SignedEntry {
        let body = ModeratorCert {
            public: key.public(),
            serial: 1,
            not_before_day: today() - 1,
            not_after_day: today() + 30,
            display_name: DisplayName::new(name.into()).unwrap(),
        };
        SignedEntry::sign_root(EntryBody::ModeratorCert(Box::new(body)), &self.root).unwrap()
    }

    fn revoke(&self, key: &MlDsa44Key, last_valid_seq: u64) -> SignedEntry {
        let body = ModeratorRevoke { moderator: ModeratorId(key.key_id()), last_valid_seq, reason: RevokeReason::Retired };
        SignedEntry::sign_root(EntryBody::ModeratorRevoke(body), &self.root).unwrap()
    }

    fn post_by(&self, key: &MlDsa44Key, seq: u64, day: u32, text: &str) -> SignedEntry {
        let post = Post { moderator: ModeratorId(key.key_id()), seq, day, reply_to: None, text: ChannelText::new(text.into()).unwrap() };
        SignedEntry::sign_moderator(EntryBody::Post(post), &self.id, key).unwrap()
    }

    fn post(&self, seq: u64, text: &str) -> SignedEntry {
        self.post_by(&self.moderator, seq, today(), text)
    }
}

/// Tokens of one new account.
struct Wallet(Vec<Vec<u8>>);

impl Wallet {
    async fn new(planes: &Planes, context: Context, n: usize) -> Self {
        Self::with_config(planes.client_config(), context, n).await
    }

    async fn with_config(config: qxp_core::client::ClientConfig, context: Context, n: usize) -> Self {
        let mut c = Client::new(config, NativePlatform::boxed(), None).unwrap();
        let login = format!("user{}", hex::encode(qxp_core::kdf::random::<4>().unwrap()));
        c.register(&login, "a long enough password", "U").await.unwrap();
        let held = |c: &Client| c.state().tokens.iter().filter(|t| t.context == context.code()).count();
        if context == Context::ChannelCreate {
            // The login takes the day's two; when its refill was left to
            // the background, ask once: never more than the cap.
            // (A key just published may wait for the witnesses: retried.)
            let started = std::time::Instant::now();
            while held(&c) < n {
                let got = c.refill_tokens(context, today(), u32::try_from(n - held(&c)).unwrap()).await;
                if !matches!(got, Ok(k) if k > 0) {
                    let days: Vec<u32> = c.state().tokens.iter().filter(|t| t.context == context.code()).map(|t| t.day).collect();
                    assert!(started.elapsed() < WAIT, "no channel-create token: {got:?}, held for days {days:?}, today {}", today());
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            assert!(held(&c) >= n, "the day's channel-create tokens");
        }
        while held(&c) < n {
            c.refill_tokens(context, today(), 32).await.unwrap();
        }
        Self(c.state().tokens.iter().filter(|t| t.context == context.code()).map(|t| t.token.clone()).collect())
    }

    fn take(&mut self) -> Vec<u8> {
        self.0.pop().expect("a token left")
    }
}

/// `n` channel-create tokens, from as many new accounts as the daily
/// cap needs (a new account takes its two at its first login).
async fn create_tokens(planes: &Planes, n: usize) -> Wallet {
    create_tokens_with(planes.client_config(), n).await
}

async fn create_tokens_with(config: qxp_core::client::ClientConfig, n: usize) -> Wallet {
    let mut tokens = Vec::new();
    while tokens.len() < n {
        tokens.extend(Wallet::with_config(config.clone(), Context::ChannelCreate, 2).await.0);
    }
    tokens.truncate(n);
    Wallet(tokens)
}

/// A Poste request connection opened again before the Poste's limit of
/// operations on one connection (32), as the client rotates its own.
struct PosteRpc {
    rpc: Option<Rpc>,
    url: String,
    key: StaticPublic,
    ops: u32,
}

impl PosteRpc {
    async fn call(&mut self, code: u8, body: &[u8]) -> Result<qxp_core::client::rpc::Response, CoreError> {
        if self.ops >= 30 {
            if let Some(old) = self.rpc.take() {
                old.close().await;
            }
            self.ops = 0;
        }
        if self.rpc.is_none() {
            self.rpc = Some(Rpc::open(NativePlatform::boxed().as_ref(), &self.url, Plane::Poste, &self.key).await?);
        }
        self.ops += 1;
        self.rpc.as_mut().expect("opened above").call(code, body).await
    }

    async fn close(mut self) {
        if let Some(rpc) = self.rpc.take() {
            rpc.close().await;
        }
    }
}

async fn rpc(planes: &Planes) -> PosteRpc {
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    PosteRpc { rpc: None, url: format!("{}/v2/poste/rpc", planes.ws_base), key, ops: 0 }
}

async fn log_append_raw(rpc: &mut PosteRpc, root: &[u8; 32], token: &[u8], entry: &[u8]) -> Result<ChannelAppendAck, CoreError> {
    let mut body = [0u8; LOG_APPEND_MAX_LEN];
    let n = LogAppend { root, token, entry }.encode(&mut body).unwrap();
    let response = rpc.call(op::LOG_APPEND, &body[..n]).await?;
    assert_eq!(response.op, op::CHANNEL_APPEND_ACK);
    Ok(ChannelAppendAck::decode(&response.body).unwrap())
}

async fn log_append(rpc: &mut PosteRpc, ch: &Owned, wallet: &mut Wallet, entry: &SignedEntry) -> Result<ChannelAppendAck, CoreError> {
    log_append_raw(rpc, &ch.root.public(), &wallet.take(), &entry.encode()).await
}

/// Creates the channel with its genesis and its moderator's certificate,
/// spending the given creation token; returns its size in leaves.
async fn create_with_token(rpc: &mut PosteRpc, ch: &Owned, wallet: &mut Wallet, name: &str, token: Vec<u8>) -> u64 {
    let genesis = log_append_raw(rpc, &ch.root.public(), &token, &ch.genesis(name).encode()).await.unwrap();
    assert_eq!(genesis.first_index, 0);
    let cert = log_append(rpc, ch, wallet, &ch.cert(&ch.moderator, "Owner")).await.unwrap();
    cert.first_index + u64::from(cert.leaves)
}

async fn create(rpc: &mut PosteRpc, planes: &Planes, ch: &Owned, wallet: &mut Wallet, name: &str) -> u64 {
    create_with_token(rpc, ch, wallet, name, create_tokens(planes, 1).await.take()).await
}

type Record = (u8, u64, Vec<u8>);

async fn next_records(ws: &mut NativeWs) -> Option<Vec<Record>> {
    loop {
        match tokio::time::timeout(WAIT, ws.next()).await.expect("server silent") {
            Some(Ok(Message::Binary(b))) => {
                let parsed = decode_message(&b, Direction::ServerToClient).unwrap();
                return Some(parsed.records().map(|r| (r.op, r.rid, r.body.to_vec())).collect());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Text(_))) => panic!("text frame"),
            None | Some(Ok(Message::Close(_)) | Err(_)) => return None,
        }
    }
}

/// `LOG_SUBSCRIBE` on a new feed connection; the first records back.
async fn subscribe(planes: &Planes, id: &ChannelId, from_seq: u64, token: &[u8]) -> (NativeWs, Vec<Record>) {
    let mut ws = raw_connect(&format!("{}/v2/poste/feed", planes.ws_base), None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    assert_eq!(next_records(&mut ws).await.unwrap()[0].0, op::WELCOME);
    let mut body = [0u8; LOG_SUBSCRIBE_LEN];
    LogSubscribe { log: &id.0, from_seq, token }.encode(&mut body).unwrap();
    let mut b = MessageBuilder::new(Direction::ClientToServer);
    b.push(op::LOG_SUBSCRIBE, Flags::NONE, 1, &body).unwrap();
    ws.send(Message::Binary(b.finish().unwrap())).await.unwrap();
    let records = next_records(&mut ws).await.expect("an answer to LOG_SUBSCRIBE");
    (ws, records)
}

async fn reader(planes: &Planes, id: &ChannelId, from_seq: u64, token: &[u8]) -> (NativeWs, Subscribed) {
    let (ws, records) = subscribe(planes, id, from_seq, token).await;
    assert_eq!(records[0].0, op::SUBSCRIBED, "{records:?}");
    (ws, Subscribed::decode(&records[0].2).unwrap())
}

struct Read {
    leaves: Vec<(u64, Vec<u8>)>,
    checkpoint: Vec<u8>,
}

/// Reads until the checkpoint of `size` leaves. Every item must carry
/// the label of `id`: a reader of one log is never sent another's leaf.
async fn read_until(ws: &mut NativeWs, id: &ChannelId, size: u64) -> Read {
    let mut leaves = Vec::new();
    loop {
        for (code, _, body) in next_records(ws).await.expect("reader closed") {
            match code {
                op::ITEM => {
                    let item = Item::decode(&body).unwrap();
                    assert_eq!(item.label, &id.0[..], "a leaf of another log");
                    let envelope: &[u8; LEAF_MAX_LEN] = item.envelope.try_into().unwrap();
                    leaves.push((item.seq, leaf_of_envelope(envelope).unwrap().to_vec()));
                }
                op::CHECKPOINT => {
                    let cp = Checkpoint::decode(&body).unwrap();
                    assert_eq!((cp.feed_id, cp.epoch, cp.first_seq), (CHANNEL_FEED, 0, 0));
                    // Bound to this log by its signature.
                    ChannelCheckpoint::from_wire(id, CHANNEL_FEED, &body).unwrap();
                    if cp.tree_size == size {
                        return Read { leaves, checkpoint: body };
                    }
                    assert!(cp.tree_size < size, "checkpoint beyond {size}");
                }
                other => panic!("unexpected op {other:#x} on a log connection"),
            }
        }
    }
}

/// The root key the Poste gives for `id`, checked against the id.
async fn fetch_root(planes: &Planes, id: &ChannelId) -> [u8; 32] {
    let url = format!("{}/v2/poste/channel-root?channel={}", planes.http_base, hex::encode(id.0));
    let text: String = reqwest::get(url).await.unwrap().json().await.unwrap();
    let root: [u8; 32] = B64.decode(text).unwrap().try_into().unwrap();
    assert_eq!(ChannelId::of_root(&root), *id);
    root
}

fn trust(planes: &Planes, root: [u8; 32]) -> ChannelTrust {
    let witness = qxp_planes::witness::local_key(&planes.key_dir).unwrap();
    ChannelTrust {
        root,
        checkpoint_key: MlDsa65Public::from_bytes(&B64.decode(&planes.pinned.checkpoint_key).unwrap()).unwrap(),
        witnesses: vec![MlDsa65Public::from_bytes(&witness.public()).unwrap()],
        threshold: 1,
    }
}

async fn cosignatures(planes: &Planes, id: &ChannelId, size: u64) -> Vec<Vec<u8>> {
    let url = format!("{}/v2/poste/channel-cosignatures?size={size}&channel={}", planes.http_base, hex::encode(id.0));
    let list: Vec<String> = reqwest::get(url).await.unwrap().json().await.unwrap();
    list.iter().map(|c| B64.decode(c).unwrap()).collect()
}

async fn verify(planes: &Planes, id: &ChannelId, verifier: &mut ChannelVerifier, read: &Read) -> Vec<ChannelEvent> {
    let cp = ChannelCheckpoint::from_wire(id, CHANNEL_FEED, &read.checkpoint).unwrap();
    let cosignatures = cosignatures(planes, id, cp.tree_size).await;
    let leaves: Vec<Vec<u8>> = read.leaves.iter().map(|(_, l)| l.clone()).collect();
    verifier.update(&ChannelUpdate { checkpoint: &cp.encode(), cosignatures: &cosignatures, leaves: &leaves }).unwrap()
}

fn posts(events: &[ChannelEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            ChannelEvent::Post { text, .. } => Some(text.as_str().to_owned()),
            _ => None,
        })
        .collect()
}

/// A new reader's verified view of the whole log.
async fn read_all(planes: &Planes, id: &ChannelId, size: u64, token: &[u8]) -> Vec<ChannelEvent> {
    let (mut ws, subscribed) = reader(planes, id, 0, token).await;
    assert_eq!(subscribed.head_seq, size);
    let read = read_until(&mut ws, id, size).await;
    let mut verifier = ChannelVerifier::new(trust(planes, fetch_root(planes, id).await)).unwrap();
    let events = verify(planes, id, &mut verifier, &read).await;
    ws.close(None).await.unwrap();
    events
}

async fn rows(planes: &Planes, sql: &'static str) -> i64 {
    let mut db = planes.poste_db().await;
    sqlx::query(sql).fetch_one(&mut db).await.unwrap().get(0)
}

async fn start(options: Options) -> Planes {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    Planes::start(options).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_creates_a_channel_posts_and_readers_follow_it() {
    let default_root = IdentityKey::generate().unwrap();
    let planes = start(Options { channel_root: Some(default_root.public()), ..Options::default() }).await;
    let mut wallet = Wallet::new(&planes, Context::Deposit, 12).await;
    let mut readers = Wallet::new(&planes, Context::Subscribe, 6).await;
    let mut rpc = rpc(&planes).await;
    let (a, b) = (Owned::new(), Owned::new());
    let mut size_a = create(&mut rpc, &planes, &a, &mut wallet, "Alice's channel").await;
    let size_b = create(&mut rpc, &planes, &b, &mut wallet, "Bob's channel").await;
    assert_eq!(planes.poste.logs.count(), 2);
    assert_eq!(planes.poste.logs.stats.created(), 2);

    // A reader of A, open before the post, verifies it live.
    let (mut live, subscribed) = reader(&planes, &a.id, 0, &readers.take()).await;
    assert_eq!((subscribed.slot, subscribed.head_seq), (0, size_a));
    let mut view = ChannelVerifier::new(trust(&planes, fetch_root(&planes, &a.id).await)).unwrap();
    let read = read_until(&mut live, &a.id, size_a).await;
    let events = verify(&planes, &a.id, &mut view, &read).await;
    assert!(matches!(&events[0], ChannelEvent::Genesis { index: 0, name, .. } if name.as_str() == "Alice's channel"));
    let ack = log_append(&mut rpc, &a, &mut wallet, &a.post(1, "First post")).await.unwrap();
    assert_eq!((ack.first_index, ack.leaves), (size_a, 1));
    size_a += 1;

    // B posts while A's reader is open: that reader gets A's post and
    // head, and nothing of B (`read_until` refuses any other label).
    log_append(&mut rpc, &b, &mut wallet, &b.post(1, "Bob's post")).await.unwrap();
    let read = read_until(&mut live, &a.id, size_a).await;
    assert_eq!(posts(&verify(&planes, &a.id, &mut view, &read).await), ["First post"]);
    log_append(&mut rpc, &a, &mut wallet, &a.post(2, "Second post")).await.unwrap();
    size_a += 1;
    let read = read_until(&mut live, &a.id, size_a).await;
    assert_eq!(read.leaves.len(), 1, "only the leaf of A's second post");
    assert_eq!(posts(&verify(&planes, &a.id, &mut view, &read).await), ["Second post"]);

    // A late reader of each catches up from leaf 0 and sees its own log only.
    assert_eq!(posts(&read_all(&planes, &a.id, size_a, &readers.take()).await), ["First post", "Second post"]);
    assert_eq!(posts(&read_all(&planes, &b.id, size_b + 1, &readers.take()).await), ["Bob's post"]);

    // A head of A does not verify as a head of B: the signature covers the id.
    let key = MlDsa65Public::from_bytes(&B64.decode(&planes.pinned.checkpoint_key).unwrap()).unwrap();
    let as_a = ChannelCheckpoint::from_wire(&a.id, CHANNEL_FEED, &read.checkpoint).unwrap();
    assert!(ChannelCheckpoint::verify(&as_a.encode(), &key).is_ok());
    let as_b = ChannelCheckpoint::from_wire(&b.id, CHANNEL_FEED, &read.checkpoint).unwrap();
    assert!(ChannelCheckpoint::verify(&as_b.encode(), &key).is_err());

    // The default channel is still there, empty, and takes no LOG_APPEND.
    let default = planes.poste.channel.as_ref().unwrap();
    assert_eq!(default.size().await, 0);
    let genesis = SignedEntry::sign_root(a.genesis("x").body, &default_root).unwrap();
    assert_eq!(log_append_raw(&mut rpc, &default_root.public(), &wallet.take(), &genesis.encode()).await, Err(remote(ErrorCode::Invalid)));
    assert_eq!(default.size().await, 0);

    // An unknown log: no reader, no root, and the token is spent.
    let unknown = Owned::new();
    let token = readers.take();
    let (_, records) = subscribe(&planes, &unknown.id, 0, &token).await;
    assert_eq!(ErrorBody::decode(&records[0].2).unwrap().code, ErrorCode::NotFound as u16);
    let (_, records) = subscribe(&planes, &a.id, 0, &token).await;
    assert_eq!(ErrorBody::decode(&records[0].2).unwrap().code, ErrorCode::DoubleSpend as u16);
    let url = format!("{}/v2/poste/channel-root?channel={}", planes.http_base, hex::encode(unknown.id.0));
    assert_eq!(reqwest::get(url).await.unwrap().status(), 404);
    // One spelling of an id: upper-case hex and other lengths are refused.
    for bad in [hex::encode_upper(a.id.0), hex::encode(&a.id.0[1..]), format!("{}00", hex::encode(a.id.0))] {
        let url = format!("{}/v2/poste/channel-root?channel={bad}", planes.http_base);
        assert_eq!(reqwest::get(url).await.unwrap().status(), 400, "{bad}");
    }
    // A subscription without a valid token opens nothing.
    let (_, records) = subscribe(&planes, &a.id, 0, &[7u8; TOKEN_LEN]).await;
    assert_eq!(records[0].0, op::ERROR);

    // The list names every log whose genesis asks for it.
    let ids: Vec<String> = reqwest::get(format!("{}/v2/poste/channel-logs", planes.http_base)).await.unwrap().json().await.unwrap();
    let mut expected = vec![hex::encode(a.id.0), hex::encode(b.id.0)];
    expected.sort();
    assert_eq!(ids, expected);
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn appends_that_break_a_rule_are_refused_and_cost_their_token() {
    let planes = start(Options::default()).await;
    let mut wallet = Wallet::new(&planes, Context::Deposit, 40).await;
    let mut rpc = rpc(&planes).await;
    let (a, b) = (Owned::new(), Owned::new());

    // Creation without a token, with a forged one, with a spent one.
    let genesis = a.genesis("A").encode();
    // Without a token, the bytes after the root read as a token, which
    // does not verify.
    let short = [a.root.public().as_slice(), &genesis].concat();
    assert_eq!(rpc.call(op::LOG_APPEND, &short).await.err(), Some(remote(ErrorCode::Unauthorized)));
    assert_eq!(rpc.call(op::LOG_APPEND, &a.root.public()[..20]).await.err(), Some(remote(ErrorCode::Invalid)));
    assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &[9u8; TOKEN_LEN], &genesis).await, Err(remote(ErrorCode::Unauthorized)));
    assert_eq!(planes.poste.logs.count(), 0);
    // A subscription token does not pay for a channel.
    let other_context = Wallet::new(&planes, Context::Subscribe, 1).await.take();
    assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &other_context, &genesis).await, Err(remote(ErrorCode::Unauthorized)));
    // A log whose first entry is not a genesis, or whose genesis another
    // root signed (the id is the hash of the key named: it cannot match).
    let mut creation = create_tokens(&planes, 2).await;
    let token = creation.take();
    assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &token, &a.cert(&a.moderator, "M").encode()).await, Err(remote(ErrorCode::NotFound)));
    assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &token, &genesis).await, Err(remote(ErrorCode::DoubleSpend)));
    assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &creation.take(), &b.genesis("B as A").encode()).await, Err(remote(ErrorCode::Unauthorized)));
    assert_eq!(planes.poste.logs.count(), 0);
    assert_eq!(rows(&planes, "SELECT count(*) FROM logs").await, 0);

    let size_a = create(&mut rpc, &planes, &a, &mut wallet, "A").await;
    let size_b = create(&mut rpc, &planes, &b, &mut wallet, "B").await;
    // The spent token of a creation creates nothing more; a second genesis neither.
    assert_eq!(log_append(&mut rpc, &a, &mut wallet, &a.genesis("again")).await, Err(remote(ErrorCode::Conflict)));

    let stranger = MlDsa44Key::generate().unwrap();
    let refused = |e: Result<ChannelAppendAck, CoreError>, code: ErrorCode, what: &str| assert_eq!(e, Err(remote(code)), "{what}");
    // A key no certificate names.
    refused(log_append(&mut rpc, &a, &mut wallet, &a.post_by(&stranger, 1, today(), "hi")).await, ErrorCode::Unauthorized, "non-moderator");
    // B's moderator, certified by B's root, posts to A: under A's id, and under B's.
    refused(log_append(&mut rpc, &a, &mut wallet, &a.post_by(&b.moderator, 1, today(), "hi")).await, ErrorCode::Unauthorized, "moderator of another log");
    refused(log_append(&mut rpc, &a, &mut wallet, &b.post(1, "hi")).await, ErrorCode::Unauthorized, "post signed for another log");
    // A certificate signed by B's root, sent to A.
    refused(log_append(&mut rpc, &a, &mut wallet, &b.cert(&stranger, "S")).await, ErrorCode::Unauthorized, "certificate of another root");
    // A post dated outside yesterday..tomorrow.
    refused(log_append(&mut rpc, &a, &mut wallet, &a.post_by(&a.moderator, 1, today() + 2, "late")).await, ErrorCode::Invalid, "day after tomorrow");
    refused(log_append(&mut rpc, &a, &mut wallet, &a.post_by(&a.moderator, 1, today() - 2, "early")).await, ErrorCode::Invalid, "two days ago");
    // A sequence gap, then the real post, then its replay.
    refused(log_append(&mut rpc, &a, &mut wallet, &a.post(2, "gap")).await, ErrorCode::Conflict, "gap");
    let first = a.post(1, "First");
    log_append(&mut rpc, &a, &mut wallet, &first).await.unwrap();
    refused(log_append(&mut rpc, &a, &mut wallet, &first).await, ErrorCode::Conflict, "replayed entry");
    // A second moderator, revoked: its posts stop.
    let carol = MlDsa44Key::generate().unwrap();
    log_append(&mut rpc, &a, &mut wallet, &a.cert(&carol, "Carol")).await.unwrap();
    log_append(&mut rpc, &a, &mut wallet, &a.post_by(&carol, 1, today(), "Carol's post")).await.unwrap();
    log_append(&mut rpc, &a, &mut wallet, &a.revoke(&carol, 1)).await.unwrap();
    refused(log_append(&mut rpc, &a, &mut wallet, &a.post_by(&carol, 2, today(), "after")).await, ErrorCode::Unauthorized, "revoked moderator");
    // The revoked key cannot be certified again.
    refused(log_append(&mut rpc, &a, &mut wallet, &a.cert(&carol, "Carol")).await, ErrorCode::Unauthorized, "certificate of a revoked key");

    // Hostile encodings: one canonical form.
    let good = a.post(2, "Second").encode();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut version = good.clone();
    version[0] = 2;
    let mut kind = good.clone();
    kind[1] = 9;
    let mut flipped = good.clone();
    *flipped.last_mut().unwrap() ^= 1;
    for (bytes, code, what) in [
        (&good[..good.len() - 1], ErrorCode::Invalid, "truncated"),
        (&trailing[..], ErrorCode::Invalid, "trailing byte"),
        (&version[..], ErrorCode::Invalid, "unknown version"),
        (&kind[..], ErrorCode::Invalid, "unknown kind"),
        (&flipped[..], ErrorCode::Unauthorized, "signature bit flipped"),
        (&[1u8][..], ErrorCode::Invalid, "one byte"),
    ] {
        refused(log_append_raw(&mut rpc, &a.root.public(), &wallet.take(), bytes).await, code, what);
    }
    let before = rows(&planes, "SELECT count(*) FROM log_leaves").await;
    log_append_raw(&mut rpc, &a.root.public(), &wallet.take(), &good).await.unwrap();
    assert_eq!(rows(&planes, "SELECT count(*) FROM log_leaves").await, before + 1);

    // What readers see: the two posts of the owner and Carol's one, nothing refused.
    let mut readers = Wallet::new(&planes, Context::Subscribe, 2).await;
    let size = planes.poste.logs.get(&a.id).await.unwrap().unwrap().size().await;
    assert!(size > size_a);
    assert_eq!(posts(&read_all(&planes, &a.id, size, &readers.take()).await), ["First", "Carol's post", "Second"]);
    assert_eq!(posts(&read_all(&planes, &b.id, size_b, &readers.take()).await), Vec::<String>::new());
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_creator_fills_only_its_own_log_and_the_cap_holds() {
    let default_root = IdentityKey::generate().unwrap();
    let planes = start(Options {
        channel_root: Some(default_root.public()),
        user_channels: 2,
        user_channel_max_leaves: 24,
        ..Options::default()
    })
    .await;
    let mut hostile = Wallet::new(&planes, Context::Deposit, 90).await;
    let mut honest = Wallet::new(&planes, Context::Deposit, 12).await;
    let mut rpc = rpc(&planes).await;
    let (mine, theirs) = (Owned::new(), Owned::new());
    let mut size = create(&mut rpc, &planes, &mine, &mut hostile, "Mine").await;
    let their_size = create(&mut rpc, &planes, &theirs, &mut honest, "Theirs").await;

    // The server-wide cap: a third log is refused, and its token is gone.
    let third = Owned::new();
    let token = create_tokens(&planes, 1).await.take();
    assert_eq!(log_append_raw(&mut rpc, &third.root.public(), &token, &third.genesis("Third").encode()).await, Err(remote(ErrorCode::Quota)));
    assert_eq!(log_append_raw(&mut rpc, &third.root.public(), &token, &third.genesis("Third").encode()).await, Err(remote(ErrorCode::DoubleSpend)));
    assert_eq!((planes.poste.logs.count(), planes.poste.logs.stats.refused_full()), (2, 1));
    assert_eq!(rows(&planes, "SELECT count(*) FROM logs").await, 2);

    // The hostile owner fills its log: 24 leaves, 3 kept for its root.
    let mut seq = 0;
    let full = loop {
        seq += 1;
        match log_append(&mut rpc, &mine, &mut hostile, &mine.post(seq, "spam")).await {
            Ok(_) => size += 1,
            Err(e) => break e,
        }
        // Below the moderator's burst of 16 appends, refilled at 4 a second.
        tokio::time::sleep(Duration::from_millis(60)).await;
    };
    assert_eq!(full, remote(ErrorCode::Quota));
    assert_eq!(size, 24 - 3, "moderators stop where the root's reserve starts");
    // Then junk at its own log until that log's rate is spent.
    let junk = mine.post_by(&MlDsa44Key::generate().unwrap(), 1, today(), "junk").encode();
    let mut throttled = false;
    for _ in 0..40 {
        match log_append_raw(&mut rpc, &mine.root.public(), &hostile.take(), &junk).await {
            Err(e) if e == remote(ErrorCode::Unauthorized) => {}
            Err(e) if e == remote(ErrorCode::Quota) => {
                throttled = true;
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(throttled, "the log's own append rate was never reached");

    // Right then, the other log takes a post, and so does the default channel
    // (its unauthenticated limit is its own).
    let ack = log_append(&mut rpc, &theirs, &mut honest, &theirs.post(1, "Still here")).await.unwrap();
    assert_eq!(ack.first_index, their_size);
    let genesis = SignedEntry::sign_root(theirs.genesis("Default").body, &default_root).unwrap();
    let response = rpc.call(op::CHANNEL_APPEND, &genesis.encode()).await.unwrap();
    assert_eq!(response.op, op::CHANNEL_APPEND_ACK);
    let theirs_hub = planes.poste.logs.get(&theirs.id).await.unwrap().unwrap();
    assert_eq!(theirs_hub.stats.throttled(), 0);
    let mine_hub = planes.poste.logs.get(&mine.id).await.unwrap().unwrap();
    assert!(mine_hub.stats.throttled() >= 2);
    // The root still revokes in its full log (the reserve).
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    log_append(&mut rpc, &mine, &mut hostile, &mine.revoke(&mine.moderator, 1)).await.unwrap();

    // What the hostile log holds on disk is bounded by its limits.
    let bytes = rows(&planes, "SELECT coalesce(sum(length(leaf)), 0)::bigint FROM log_leaves").await;
    assert!(bytes <= 2 * 24 * LEAF_MAX_LEN as i64, "{bytes}");
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_byte_limit_bounds_a_log() {
    // 64 KiB (the least allowed) and 32 leaves, of which the root keeps 4
    // leaves' worth: the genesis and certificate take about 18 KiB, a
    // full post about 3.9, so bytes run out at about 13 leaves.
    let planes = start(Options { user_channel_max_leaves: 32, user_channel_max_bytes: 65_536, ..Options::default() }).await;
    let mut wallet = Wallet::new(&planes, Context::Deposit, 40).await;
    let mut rpc = rpc(&planes).await;
    let ch = Owned::new();
    create(&mut rpc, &planes, &ch, &mut wallet, "Small").await;
    let text = "x".repeat(1_400);
    let mut seq = 0;
    let stopped = loop {
        seq += 1;
        if let Err(e) = log_append(&mut rpc, &ch, &mut wallet, &ch.post(seq, &text)).await {
            break e;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    };
    assert_eq!(stopped, remote(ErrorCode::Quota));
    let leaves = rows(&planes, "SELECT count(*) FROM log_leaves").await;
    assert!(leaves < 32 - 4, "the byte limit stops the log before its leaf limit ({leaves} leaves)");
    let bytes = rows(&planes, "SELECT sum(length(leaf))::bigint FROM log_leaves").await;
    assert!(bytes <= 65_536 - 4 * LEAF_MAX_LEN as i64, "{bytes}");
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logs_leave_memory_and_come_back_whole() {
    let planes = start(Options { channel_logs_in_memory: 2, ..Options::default() }).await;
    let mut wallet = Wallet::new(&planes, Context::Deposit, 30).await;
    let mut readers = Wallet::new(&planes, Context::Subscribe, 8).await;
    let mut rpc = rpc(&planes).await;
    let channels: Vec<Owned> = (0..5).map(|_| Owned::new()).collect();
    let mut sizes = Vec::new();
    for (i, ch) in channels.iter().enumerate() {
        let size = create(&mut rpc, &planes, ch, &mut wallet, &format!("Channel {i}")).await;
        log_append(&mut rpc, ch, &mut wallet, &ch.post(1, &format!("Post of {i}"))).await.unwrap();
        sizes.push(size + 1);
    }
    let logs = &planes.poste.logs;
    assert_eq!(logs.count(), 5);
    assert_eq!(logs.in_memory(), 2, "only two idle logs stay in memory");
    assert_eq!(logs.stats.dropped(), 3);
    assert_eq!(logs.stats.loads(), 0);

    // The first log left memory: a reader brings it back and verifies it.
    assert_eq!(posts(&read_all(&planes, &channels[0].id, sizes[0], &readers.take()).await), ["Post of 0"]);
    assert_eq!(logs.stats.loads(), 1);
    // An append to another one that left continues at the right index.
    let ack = log_append(&mut rpc, &channels[1], &mut wallet, &channels[1].post(2, "Second of 1")).await.unwrap();
    assert_eq!(ack.first_index, sizes[1]);
    assert_eq!(posts(&read_all(&planes, &channels[1].id, sizes[1] + 1, &readers.take()).await), ["Post of 1", "Second of 1"]);
    // Its moderator's sequence survived: a replay is still refused.
    assert_eq!(log_append(&mut rpc, &channels[1], &mut wallet, &channels[1].post(2, "Again")).await, Err(remote(ErrorCode::Conflict)));

    // A log somebody reads stays, whatever else is loaded.
    let (mut held, _) = reader(&planes, &channels[2].id, 0, &readers.take()).await;
    read_until(&mut held, &channels[2].id, sizes[2]).await;
    for ch in [&channels[3], &channels[4], &channels[0]] {
        logs.get(&ch.id).await.unwrap().unwrap();
    }
    log_append(&mut rpc, &channels[2], &mut wallet, &channels[2].post(2, "Live")).await.unwrap();
    let read = read_until(&mut held, &channels[2].id, sizes[2] + 1).await;
    assert_eq!(read.leaves.len(), 1, "the open reader got the post live");
    held.close(None).await.unwrap();

    // A head signed again while its log is out of memory is cosigned
    // and verifies: readers of a quiet channel never see a stale head.
    assert!(logs.in_memory() <= 3);
    let quiet = &channels[4];
    logs.get(&channels[0].id).await.unwrap();
    logs.get(&channels[1].id).await.unwrap();
    logs.get(&channels[3].id).await.unwrap();
    let loads = logs.stats.loads();
    async fn stored_head(planes: &Planes, id: ChannelId, size: u64) -> ChannelCheckpoint {
        {
            let mut db = planes.poste_db().await;
            let bytes: Vec<u8> = sqlx::query("SELECT checkpoint FROM log_heads WHERE log = $1 AND tree_size = $2")
                .bind(&id.0[..])
                .bind(i64::try_from(size).unwrap())
                .fetch_one(&mut db)
                .await
                .unwrap()
                .get("checkpoint");
            ChannelCheckpoint::decode(&bytes).unwrap()
        }
    }
    let before = stored_head(&planes, quiet.id, sizes[4]).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    logs.heartbeat().await.unwrap();
    assert_eq!(logs.stats.loads(), loads, "the heartbeat loaded no log");
    let after = stored_head(&planes, quiet.id, sizes[4]).await;
    assert!(after.time_ms > before.time_ms && after.root == before.root);
    let cosigned = cosignatures(&planes, &quiet.id, sizes[4]).await;
    let witness = MlDsa65Public::from_bytes(&qxp_planes::witness::local_key(&planes.key_dir).unwrap().public()).unwrap();
    let cosignature = qxp_core::channel::ChannelCosignature::decode(&cosigned[0]).unwrap();
    cosignature.verify(&witness, &after).unwrap();
    assert_eq!(posts(&read_all(&planes, &quiet.id, sizes[4], &readers.take()).await), ["Post of 4"]);

    // Memory of a loaded log: 64 bytes a leaf.
    let hub = logs.get(&channels[1].id).await.unwrap().unwrap();
    assert_eq!(hub.tree_bytes().await, 64 * (sizes[1] + 1));
    rpc.close().await;
    planes.cleanup().await;
}

/// The log tables hold public bytes only. Every column is
/// listed here; none names an account, a session, a token or a
/// connection, none is a time, and creating, posting and reading write
/// nothing but the log itself and the spent tokens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_log_column_links_a_channel_to_anyone() {
    let planes = start(Options::default()).await;
    let mut admin = planes.database.admin().await;
    let columns: Vec<String> = sqlx::query(
        "SELECT table_name || '.' || column_name || ' ' || data_type AS c FROM information_schema.columns \
         WHERE table_schema = 'poste' AND (table_name = 'logs' OR table_name LIKE 'log\\_%') ORDER BY 1",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("c"))
    .collect();
    assert_eq!(
        columns,
        [
            "log_cosignatures.cosignature bytea",
            "log_cosignatures.log bytea",
            "log_cosignatures.tree_size bigint",
            "log_cosignatures.witness bytea",
            "log_heads.checkpoint bytea",
            "log_heads.log bytea",
            "log_heads.tree_size bigint",
            "log_leaves.idx bigint",
            "log_leaves.leaf bytea",
            "log_leaves.log bytea",
            "logs.id bytea",
            "logs.last_proof bytea",
            "logs.listed boolean",
            "logs.root bytea",
        ]
    );
    for column in &columns {
        for word in ["account", "session", "token", "conn", "login", "device", "owner", "creator", "day", "hour", "time", "addr"] {
            assert!(!column.contains(word), "{column}");
        }
    }

    // Two accounts, each with its channel. Whatever the first one's
    // tokens and session are, no log row holds a byte string of them.
    let mut creator = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    creator.register("creator-of-a-channel", "a long enough password", "C").await.unwrap();
    creator.refill_tokens(Context::Deposit, today(), 8).await.unwrap();
    let of = |c: &Client, context: Context| -> Vec<Vec<u8>> {
        c.state().tokens.iter().filter(|t| t.context == context.code()).map(|t| t.token.clone()).collect()
    };
    let mut tokens = of(&creator, Context::Deposit);
    let creation = of(&creator, Context::ChannelCreate).pop().unwrap();
    let mut spent: Vec<Vec<u8>> = tokens[tokens.len() - 2..].to_vec();
    spent.push(creation.clone());
    let mut wallet = Wallet(std::mem::take(&mut tokens));
    let mut rpc = rpc(&planes).await;
    let ch = Owned::new();
    log_append_raw(&mut rpc, &ch.root.public(), &creation, &ch.genesis("Linked to nobody").encode()).await.unwrap();
    let cert = log_append(&mut rpc, &ch, &mut wallet, &ch.cert(&ch.moderator, "Owner")).await.unwrap();
    let size = cert.first_index + u64::from(cert.leaves);
    log_append(&mut rpc, &ch, &mut wallet, &ch.post(1, "A post")).await.unwrap();
    let mut readers = Wallet::new(&planes, Context::Subscribe, 1).await;
    assert_eq!(posts(&read_all(&planes, &ch.id, size + 1, &readers.take()).await), ["A post"]);

    let mut db = planes.poste_db().await;
    let mut stored: Vec<Vec<u8>> = Vec::new();
    for (table, cols) in [("logs", "id || root || last_proof"), ("log_leaves", "log || leaf"), ("log_heads", "log || checkpoint"), ("log_cosignatures", "log || witness || cosignature")] {
        for row in sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {cols} AS b FROM {table}"))).fetch_all(&mut db).await.unwrap() {
            stored.push(row.get("b"));
        }
    }
    assert!(stored.len() >= 8);
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for token in &spent {
        // The token's nonce and its signature.
        needles.push(token[2..34].to_vec());
        needles.push(token[token.len() - 32..].to_vec());
    }
    needles.push(b"creator-of-a-channel".to_vec());
    for needle in &needles {
        assert!(!stored.iter().any(|row| contains(row, needle)), "a log row holds bytes of its creator");
    }
    // The logs table has one row and three columns of public bytes.
    assert_eq!(rows(&planes, "SELECT count(*) FROM logs").await, 1);
    // The Guichet schema knows nothing of channels.
    let guichet: Vec<String> = sqlx::query(
        "SELECT table_name::text AS c FROM information_schema.columns WHERE table_schema = 'guichet' AND (column_name LIKE '%log%' AND column_name NOT LIKE '%login%' OR column_name LIKE '%channel%')",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("c"))
    .collect();
    assert_eq!(guichet, Vec::<String>::new());
    rpc.close().await;
    planes.cleanup().await;
}

/// A `logs` row changed in the database (another root key under the same
/// id) is refused when the log is loaded: the id is the hash of the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_log_whose_root_does_not_hash_to_its_id_is_refused() {
    let planes = start(Options { channel_logs_in_memory: 1, ..Options::default() }).await;
    let mut wallet = Wallet::new(&planes, Context::Deposit, 8).await;
    let mut rpc = rpc(&planes).await;
    let (a, b) = (Owned::new(), Owned::new());
    let size = create(&mut rpc, &planes, &a, &mut wallet, "A").await;
    // Creating B drops A from memory (one idle log is kept).
    create(&mut rpc, &planes, &b, &mut wallet, "B").await;
    assert!(planes.poste.logs.in_memory() <= 1);
    let mut db = planes.poste_db().await;
    sqlx::query("UPDATE logs SET root = $2 WHERE id = $1").bind(&a.id.0[..]).bind(&b.root.public()[..]).execute(&mut db).await.unwrap();
    assert!(planes.poste.logs.get(&a.id).await.is_err());
    let mut readers = Wallet::new(&planes, Context::Subscribe, 2).await;
    let (_, records) = subscribe(&planes, &a.id, 0, &readers.take()).await;
    assert_eq!(ErrorBody::decode(&records[0].2).unwrap().code, ErrorCode::Unavailable as u16);
    // Put back, it loads again.
    sqlx::query("UPDATE logs SET root = $2 WHERE id = $1").bind(&a.id.0[..]).bind(&a.root.public()[..]).execute(&mut db).await.unwrap();
    assert_eq!(read_all(&planes, &a.id, size, &readers.take()).await.len(), 2);
    rpc.close().await;
    planes.cleanup().await;
}

/// Creating a log takes a `channel-create` token, a hard cap of
/// eight per account and day at the Guichet; deposit tokens only append.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s1_a_genesis_paid_with_a_deposit_token_is_refused() {
    let planes = start(Options::default()).await;
    let mut deposits = Wallet::new(&planes, Context::Deposit, 4).await;
    let mut rpc = rpc(&planes).await;
    let a = Owned::new();
    let genesis = a.genesis("A").encode();
    let token = deposits.take();
    assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &token, &genesis).await, Err(remote(ErrorCode::Unauthorized)));
    assert_eq!((planes.poste.logs.count(), rows(&planes, "SELECT count(*) FROM logs").await), (0, 0));
    // Refused before it was spent: it still pays an append once the log exists.
    let mut creation = create_tokens(&planes, 1).await;
    log_append_raw(&mut rpc, &a.root.public(), &creation.take(), &genesis).await.unwrap();
    log_append_raw(&mut rpc, &a.root.public(), &token, &a.cert(&a.moderator, "M").encode()).await.unwrap();
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s1_a_ninth_channel_create_token_in_a_day_is_refused() {
    let planes = start(Options::default()).await;
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("one-account", "a long enough password", "U").await.unwrap();
    let held = |c: &Client, day: u32| c.state().tokens.iter().filter(|t| t.context == Context::ChannelCreate.code() && t.day == day).count();
    // The login took this device's two; a modified app can take what is
    // left for the account's other devices.
    assert_eq!(held(&c, today()), 2);
    assert_eq!(c.refill_tokens(Context::ChannelCreate, today(), 6).await.unwrap(), 6);
    // A ninth one today: refused (the client asks a proof of work when told
    // to, and would get it for any other context).
    assert_eq!(c.refill_tokens(Context::ChannelCreate, today(), 1).await.unwrap(), 0);
    assert_eq!(held(&c, today()), 8);
    // Tomorrow's: eight, and a request that goes past is refused whole.
    assert_eq!(c.refill_tokens(Context::ChannelCreate, today() + 1, 7).await.unwrap(), 7);
    assert_eq!(c.refill_tokens(Context::ChannelCreate, today() + 1, 2).await.unwrap(), 0);
    assert_eq!(c.refill_tokens(Context::ChannelCreate, today() + 1, 1).await.unwrap(), 1);
    assert_eq!(c.refill_tokens(Context::ChannelCreate, today() + 1, 1).await.unwrap(), 0);
    assert_eq!(held(&c, today() + 1), 8);
    // The other contexts are not held back by it.
    assert!(c.refill_tokens(Context::Deposit, today(), 32).await.unwrap() > 0);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s1_a_channel_create_token_creates_one_log_only() {
    let planes = start(Options::default()).await;
    let mut rpc = rpc(&planes).await;
    let (a, b) = (Owned::new(), Owned::new());
    let token = create_tokens(&planes, 1).await.take();
    log_append_raw(&mut rpc, &a.root.public(), &token, &a.genesis("A").encode()).await.unwrap();
    assert_eq!(log_append_raw(&mut rpc, &b.root.public(), &token, &b.genesis("B").encode()).await, Err(remote(ErrorCode::DoubleSpend)));
    assert_eq!(planes.poste.logs.count(), 1);
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s1_tokens_of_another_context_are_refused() {
    let planes = start(Options::default()).await;
    let mut rpc = rpc(&planes).await;
    let (a, b) = (Owned::new(), Owned::new());
    let mut creation = create_tokens(&planes, 2).await;
    for context in [Context::Subscribe, Context::ObjectPut, Context::Signal, Context::Call] {
        let token = Wallet::new(&planes, context, 1).await.take();
        assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &token, &a.genesis("A").encode()).await, Err(remote(ErrorCode::Unauthorized)), "{context:?}");
    }
    log_append_raw(&mut rpc, &a.root.public(), &creation.take(), &a.genesis("A").encode()).await.unwrap();
    // A creation token does not pay an append to an existing log.
    assert_eq!(
        log_append_raw(&mut rpc, &a.root.public(), &creation.take(), &a.cert(&a.moderator, "M").encode()).await,
        Err(remote(ErrorCode::Unauthorized))
    );
    // Nor, through the Poste, any other paid operation: a feed subscription.
    let token = create_tokens(&planes, 1).await.take();
    let (_, records) = subscribe(&planes, &a.id, 0, &token).await;
    assert_eq!(records[0].0, op::ERROR);
    assert_eq!(planes.poste.logs.count(), 1);
    let _ = b;
    rpc.close().await;
    planes.cleanup().await;
}

/// Only a log whose root-signed genesis asks for it is listed. A Kêr
/// state log (unlisted genesis, sealed entries) is never listed, and no
/// endpoint gives the id of an unlisted log to someone who lacks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s2_unlisted_and_ker_logs_are_never_listed_or_leaked() {
    let planes = start(Options::default()).await;
    let mut wallet = Wallet::new(&planes, Context::Deposit, 12).await;
    let mut creation = create_tokens(&planes, 3).await;
    let mut rpc = rpc(&planes).await;
    let (listed, unlisted, ker) = (Owned::new(), Owned::new(), Owned::new());
    for (ch, flag) in [(&listed, true), (&unlisted, false), (&ker, false)] {
        log_append_raw(&mut rpc, &ch.root.public(), &creation.take(), &ch.genesis_listed("C", flag).encode()).await.unwrap();
        log_append(&mut rpc, ch, &mut wallet, &ch.cert(&ch.moderator, "M")).await.unwrap();
    }
    let sealed = qxp_core::channel::Sealed {
        moderator: ModeratorId(ker.moderator.key_id()),
        seq: 1,
        day: today(),
        sealed: qxp_core::channel::SealedBytes::new(vec![7; 300]).unwrap(),
    };
    let entry = SignedEntry::sign_moderator(EntryBody::Sealed(sealed), &ker.id, &ker.moderator).unwrap();
    log_append(&mut rpc, &ker, &mut wallet, &entry).await.unwrap();
    log_append(&mut rpc, &unlisted, &mut wallet, &unlisted.post(1, "quiet")).await.unwrap();
    // A reader of the listed log is connected while every log's head is
    // signed again: nothing it is sent names another log.
    let mut readers = Wallet::new(&planes, Context::Subscribe, 1).await;
    let (mut ws, mut seen) = subscribe(&planes, &listed.id, 0, &readers.take()).await;
    planes.poste.logs.heartbeat().await.unwrap();
    while seen.iter().filter(|r| r.0 == op::CHECKPOINT).count() < 2 {
        seen.extend(next_records(&mut ws).await.expect("reader closed"));
    }
    for (_, _, body) in &seen {
        for id in [&unlisted.id.0, &ker.id.0] {
            assert!(!body.windows(32).any(|w| w == &id[..]), "a reader of the listed log was sent an unlisted id");
        }
    }
    drop(ws);

    let ids: Vec<String> = reqwest::get(format!("{}/v2/poste/channel-logs", planes.http_base)).await.unwrap().json().await.unwrap();
    assert_eq!(ids, [hex::encode(listed.id.0)]);
    // Nothing a client can reach without the id names it: the public
    // endpoints with no id or the default id, and the metrics.
    let secrets = [hex::encode(unlisted.id.0), hex::encode(ker.id.0), B64.encode(unlisted.id.0), B64.encode(ker.id.0)];
    for path in ["/v2/poste/channel-logs", "/v2/poste/channel-head", "/v2/poste/channel-cosignatures?size=1", "/v2/poste/channel-root", "/metrics", "/v2/poste/config"] {
        let body = reqwest::get(format!("{}{path}", planes.http_base)).await.unwrap().text().await.unwrap();
        for secret in &secrets {
            assert!(!body.contains(secret.as_str()), "{path} names an unlisted log");
        }
    }
    // Error bodies are status codes only: an unknown id and a known
    // unlisted one answer the same way to a request it cannot name.
    let unknown = hex::encode(Owned::new().id.0);
    for path in ["channel-head", "channel-root", "channel-cosignatures?size=1&x=1", "channel-consistency?from=1&to=2&x=1"] {
        let (base, sep) = path.split_once('?').map_or((path, "?"), |(b, _)| (b, "?"));
        let query = path.split_once('?').map_or(String::new(), |(_, q)| format!("{q}&"));
        let r = reqwest::get(format!("{}/v2/poste/{base}{sep}{query}channel={unknown}", planes.http_base)).await.unwrap();
        assert_eq!(r.status(), 404, "{path}");
        assert!(r.text().await.unwrap().is_empty(), "{path}");
    }
    // With the id, its owner and the witnesses it chose reach it as any other.
    let r = reqwest::get(format!("{}/v2/poste/channel-head?channel={}", planes.http_base, hex::encode(unlisted.id.0))).await.unwrap();
    assert_eq!(r.status(), 200);
    rpc.close().await;
    planes.cleanup().await;
}

/// The listed flag is the root's. A genesis under another key, or a
/// root-signed genesis with the flag flipped, is refused; a later entry
/// cannot change it; a `logs` row flipped in the database stops the log
/// from loading instead of listing it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s2_the_listed_flag_is_set_by_the_root_only() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let mut server = ServerProcess::start(Options::default()).await;
    let (a, forger) = (Owned::new(), Owned::new());
    let size;
    {
        let planes = server.planes();
        let mut rpc = rpc(planes).await;
        let mut creation = create_tokens(planes, 3).await;
        let mut wallet = Wallet::new(planes, Context::Deposit, 4).await;
        // Listed, signed by another root: refused.
        let forged = SignedEntry::sign_root(a.genesis_listed("A", true).body, &forger.root).unwrap();
        assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &creation.take(), &forged.encode()).await, Err(remote(ErrorCode::Unauthorized)));
        // The root's unlisted genesis with its flag byte flipped: refused.
        let mut flipped = a.genesis_listed("A", false).encode();
        let at = 2 + 4 + 1 + 1 + 2 + "A channel made by a user.".len();
        assert_eq!(flipped[at], 0);
        flipped[at] = 1;
        assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &creation.take(), &flipped).await, Err(remote(ErrorCode::Unauthorized)));
        flipped[at] = 2;
        assert_eq!(log_append_raw(&mut rpc, &a.root.public(), &create_tokens(planes, 1).await.take(), &flipped).await, Err(remote(ErrorCode::Invalid)));
        // The real one; a second genesis listing it later is refused.
        log_append_raw(&mut rpc, &a.root.public(), &creation.take(), &a.genesis_listed("A", false).encode()).await.unwrap();
        assert_eq!(log_append(&mut rpc, &a, &mut wallet, &a.genesis_listed("A", true)).await, Err(remote(ErrorCode::Conflict)));
        size = log_append(&mut rpc, &a, &mut wallet, &a.cert(&a.moderator, "M")).await.unwrap().first_index + 1;
        assert!(planes.poste.logs.listed().is_empty());
        rpc.close().await;
    }
    let (database, key_dir, ports) = server.stop().await;
    {
        let mut db = database.connect(qxp_planes::db::Schema::Poste).await;
        sqlx::query("UPDATE logs SET listed = TRUE WHERE id = $1").bind(&a.id.0[..]).execute(&mut db).await.unwrap();
    }
    server = ServerProcess::start(Options { existing: Some((database, key_dir)), ports: Some(ports), ..Options::default() }).await;
    let planes = server.planes();
    // The changed row loads nothing: the genesis says otherwise.
    assert!(planes.poste.logs.get(&a.id).await.is_err());
    let _ = size;
    let (database, key_dir, _) = server.stop().await;
    database.drop().await;
    let _ = std::fs::remove_dir_all(key_dir);
}

/// The witness endpoints load no log and verify no entry, whatever
/// is asked: unknown ids, ids of logs out of memory, hostile ranges, junk
/// cosignatures, thousands of requests. Memory stays within the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_witness_endpoints_do_bounded_work() {
    let planes = start(Options { channel_logs_in_memory: 1, ..Options::default() }).await;
    let mut wallet = Wallet::new(&planes, Context::Deposit, 12).await;
    let mut rpc = rpc(&planes).await;
    let (a, b) = (Owned::new(), Owned::new());
    let mut size_a = create(&mut rpc, &planes, &a, &mut wallet, "A").await;
    for seq in 1..=3 {
        log_append(&mut rpc, &a, &mut wallet, &a.post(seq, "p")).await.unwrap();
        size_a += 1;
    }
    create(&mut rpc, &planes, &b, &mut wallet, "B").await;
    let logs = &planes.poste.logs;
    assert_eq!(logs.in_memory(), 1, "A left memory");
    let loads = logs.stats.loads();
    let http = reqwest::Client::new();
    let base = format!("{}/v2/poste", planes.http_base);
    let a_hex = hex::encode(a.id.0);

    // A consistency proof of a log out of memory, from its stored leaf hashes.
    let proof: qxp_core::translog::ConsistencyJson =
        http.get(format!("{base}/channel-consistency?from=2&to={size_a}&channel={a_hex}")).send().await.unwrap().json().await.unwrap();
    let mut tree = qxp_core::merkle::HashTree::new();
    let mut db = planes.poste_db().await;
    for row in sqlx::query("SELECT leaf FROM log_leaves WHERE log = $1 ORDER BY idx").bind(&a.id.0[..]).fetch_all(&mut db).await.unwrap() {
        tree.push_hash(qxp_core::merkle::leaf_hash(&row.get::<Vec<u8>, _>("leaf"))).unwrap();
    }
    assert_eq!(qxp_core::translog::decode_hashes(&proof.proof).unwrap(), tree.consistency_between(2, size_a).unwrap());
    // Hostile ranges: refused, nothing loaded.
    for (from, to) in [(0, size_a), (size_a, 1), (1, size_a + 1), (1, u64::MAX), (u64::MAX, u64::MAX)] {
        let r = http.get(format!("{base}/channel-consistency?from={from}&to={to}&channel={a_hex}")).send().await.unwrap();
        assert!(r.status() == 404 || r.status() == 400, "{from}..{to}: {}", r.status());
    }
    // A junk cosignature (no configured witness): refused before any work.
    let r = http.post(format!("{base}/channel-cosign?channel={a_hex}")).json(&serde_json::json!({ "cosignature": B64.encode([0u8; 3350]) })).send().await.unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    // Thousands of requests naming distinct unknown ids, and the known one.
    let mut tasks = Vec::new();
    for i in 0..10_000u32 {
        let http = http.clone();
        let base = base.clone();
        let id = if i % 10 == 0 { a_hex.clone() } else { hex::encode(qxp_core::kdf::sha256(&[&i.to_be_bytes()])) };
        let path = match i % 4 {
            0 => format!("channel-head?channel={id}"),
            1 => format!("channel-consistency?from=1&to=2&channel={id}"),
            2 => format!("channel-cosignatures?size=2&channel={id}"),
            _ => format!("channel-root?channel={id}"),
        };
        tasks.push(tokio::spawn(async move { http.get(format!("{base}/{path}")).send().await.map(|r| r.status().as_u16()).unwrap_or(0) }));
        if tasks.len() == 64 {
            for t in tasks.drain(..) {
                assert!([200, 404, 503].contains(&t.await.unwrap()));
            }
        }
    }
    for t in tasks {
        assert!([200, 404, 503].contains(&t.await.unwrap()));
    }
    assert_eq!(logs.stats.loads(), loads, "no witness request loaded a log");
    assert!(logs.in_memory() <= 1);
    // A paid reader loads it once; the cap still holds afterwards.
    let mut readers = Wallet::new(&planes, Context::Subscribe, 1).await;
    assert_eq!(posts(&read_all(&planes, &a.id, size_a, &readers.take()).await), ["p", "p", "p"]);
    assert_eq!(logs.stats.loads(), loads + 1);
    assert!(logs.in_memory() <= 1);
    rpc.close().await;
    planes.cleanup().await;
}

/// Independent witnesses cosign every listed log, and the unlisted ones
/// whose owner gave them the id (the `unlisted` file); a log out of
/// memory is cosigned without being loaded. A witness never learns an
/// unlisted id from the Poste.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_witnesses_cosign_listed_logs_and_the_unlisted_ones_they_were_given() {
    use qxp_planes::witness::{ChannelPuller, ChannelWitness};
    let dir = std::env::temp_dir().join(format!("qxp-log-witness-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let key = qxp_planes::witness::load_key(&dir.join("w.key"), true).unwrap();
    // Two witness keys: this one and one that never cosigns.
    let planes = start(Options {
        witnesses: vec![B64.encode(key.public()), common::idle_witness()],
        // Hourly anchors, which a client requiring one witness accepts.
        witness_anchor_ms: Some(3_600_000),
        channel_logs_in_memory: 1,
        ..Options::default()
    })
    .await;
    let channel_key = MlDsa65Public::from_bytes(&qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap().channel.public()).unwrap();
    let witness = ChannelWitness::new(qxp_planes::witness::load_key(&dir.join("w.key"), false).unwrap(), channel_key.clone(), dir.join("default.json")).unwrap();
    let puller = ChannelPuller::new(witness, &planes.http_base).unwrap().with_logs(dir.join("logs"));
    // The same witness cosigns the key log, which the wallets' clients
    // require; the log grows as token keys are published, so it keeps up.
    let key_log = qxp_planes::witness::Witness::new(
        qxp_planes::witness::load_key(&dir.join("w.key"), false).unwrap(),
        planes.vitrine.log_key().to_vec(),
        &planes.vitrine_base,
        dir.join("keylog.json"),
    )
    .unwrap();
    key_log.step().await.unwrap();
    let cosigning = tokio::spawn(async move {
        loop {
            if let Err(e) = key_log.step().await {
                eprintln!("key log witness: {e}");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let mut config = planes.client_config();
    config.witnesses = vec![B64.encode(key.public())];
    config.witness_threshold = 1;
    let mut wallet = Wallet::with_config(config.clone(), Context::Deposit, 8).await;
    let mut creation = create_tokens_with(config.clone(), 2).await;
    let mut rpc = rpc(&planes).await;
    let (listed, unlisted) = (Owned::new(), Owned::new());
    let mut sizes = Vec::new();
    for (ch, flag) in [(&listed, true), (&unlisted, false)] {
        log_append_raw(&mut rpc, &ch.root.public(), &creation.take(), &ch.genesis_listed("C", flag).encode()).await.unwrap();
        let ack = log_append(&mut rpc, ch, &mut wallet, &ch.cert(&ch.moderator, "M")).await.unwrap();
        sizes.push(ack.first_index + u64::from(ack.leaves));
    }
    let public = MlDsa65Public::from_bytes(&key.public()).unwrap();
    let cosigned_by_it = |list: &[Vec<u8>]| list.iter().any(|c| qxp_core::channel::ChannelCosignature::decode(c).is_ok_and(|c| c.witness == public.key_id()));
    let loads = planes.poste.logs.stats.loads();

    // The listed log is cosigned (it left memory: no load for it).
    assert_eq!(puller.step_logs().await.unwrap(), (1, 0));
    assert!(cosigned_by_it(&cosignatures(&planes, &listed.id, sizes[0]).await));
    assert!(!cosigned_by_it(&cosignatures(&planes, &unlisted.id, sizes[1]).await));
    // Its owner hands the unlisted id over: the next pull cosigns it too.
    std::fs::write(dir.join("logs").join(qxp_planes::witness::UNLISTED_FILE), format!("{}\n", hex::encode(unlisted.id.0))).unwrap();
    assert_eq!(puller.step_logs().await.unwrap(), (1, 0), "the listed head did not change");
    assert!(cosigned_by_it(&cosignatures(&planes, &unlisted.id, sizes[1]).await));
    // A new head of the log out of memory: consistency from the stored leaves.
    log_append(&mut rpc, &unlisted, &mut wallet, &unlisted.post(1, "after")).await.unwrap();
    let evicting_token = create_tokens_with(config.clone(), 1).await.take();
    create_with_token(&mut rpc, &Owned::new(), &mut wallet, "pushes the others out", evicting_token).await;
    assert_eq!(puller.step_logs().await.unwrap(), (2, 0));
    assert!(cosigned_by_it(&cosignatures(&planes, &unlisted.id, sizes[1] + 1).await));
    assert!(planes.poste.logs.stats.loads() <= loads + 1, "only the append loaded a log");
    // A malformed id in the file stops the pull rather than naming a file.
    std::fs::write(dir.join("logs").join(qxp_planes::witness::UNLISTED_FILE), "../../etc\n").unwrap();
    assert!(puller.step_logs().await.is_err());
    cosigning.abort();
    rpc.close().await;
    planes.cleanup().await;
    let _ = std::fs::remove_dir_all(dir);
}

/// Reads a followed channel until `done`.
async fn read_followed(c: &mut Client, id: &ChannelId, done: impl Fn(&Client) -> bool) {
    use qxp_core::client::feedconn::FeedStatus;
    let deadline = std::time::Instant::now() + WAIT;
    let mut conn = None;
    while !done(c) {
        assert!(std::time::Instant::now() < deadline, "not read in time: {:?}", c.channel_status_of(Some(id)));
        let mut open = match conn.take() {
            Some(open) => open,
            None => c.open_channel_of(Some(id)).await.unwrap(),
        };
        match c.sync_channel(&mut open, 100).await.unwrap() {
            FeedStatus::Continue => conn = Some(open),
            FeedStatus::Reconnect => c.close_channel(open).await,
        }
    }
    if let Some(open) = conn {
        c.close_channel(open).await;
    }
}

fn texts(c: &Client, id: &ChannelId) -> Vec<String> {
    c.channel_posts_of(Some(id), None, 200).unwrap().posts.iter().filter(|p| p.removed.is_none()).map(|p| p.text.clone()).collect()
}

/// The core client end to end: Alice creates an unlisted channel and
/// posts; Bob follows it by link and reads; Alice certifies Bob's
/// moderator key, Bob posts; Alice revokes him, his later post is refused;
/// Alice removes a post. Only owners and moderators can write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_core_client_creates_follows_posts_and_moderates() {
    let planes = start(Options::default()).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice-channel", "a long enough password", "Alice").await.unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    bob.register("bob-channel", "a long enough password", "Bob").await.unwrap();

    let id = alice.create_channel("Alice's news", "Things Alice says.", false).await.unwrap();
    assert_eq!(alice.channel_role(&id), Some(true));
    let link = alice.channel_link(&id).unwrap();
    assert!(link.contains("/ch/#channel="), "{link}");
    let ids: Vec<String> = reqwest::get(format!("{}/v2/poste/channel-logs", planes.http_base)).await.unwrap().json().await.unwrap();
    assert!(ids.is_empty(), "unlisted");
    alice.channel_post(&id, "Hello", None).await.unwrap();

    // Bob cannot post before he is a moderator, follows by link and reads.
    assert_eq!(bob.channel_post(&id, "Not mine", None).await.err(), Some(CoreError::State("no key for this channel")));
    assert_eq!(qxp_core::client::channel::parse_channel_link("https://x/ch/#channel=AAAA").err(), Some(CoreError::Invalid));
    bob.follow_channel(&link).await.unwrap();
    read_followed(&mut bob, &id, |c| texts(c, &id) == ["Hello"]).await;
    let status = bob.channel_status_of(Some(&id)).unwrap();
    assert_eq!(status.name.as_deref(), Some("Alice's news"));

    // A moderator key of Bob's, certified by Alice.
    let key = bob.channel_moderator_key(&id).unwrap();
    assert_eq!(bob.channel_add_moderator(&id, &key, "Bob").await.err(), Some(CoreError::State("no key for this channel")), "only the root certifies");
    alice.channel_add_moderator(&id, &key, "Bob").await.unwrap();
    bob.channel_post(&id, "Bob here", None).await.unwrap();
    alice.follow_channel(&link).await.unwrap();
    read_followed(&mut alice, &id, |c| texts(c, &id) == ["Hello", "Bob here"]).await;
    // Each sees which posts are its own (only those it may retract
    // without the root key).
    let mine = |c: &Client| c.channel_posts_of(Some(&id), None, 10).unwrap().posts.iter().map(|p| (p.text.clone(), p.mine)).collect::<Vec<_>>();
    assert_eq!(mine(&alice), [("Hello".to_owned(), true), ("Bob here".to_owned(), false)]);
    let moderators = alice.channel_moderators(&id).unwrap();
    let bob_id = moderators.iter().find(|m| m.name == "Bob").unwrap().moderator.clone();

    // Alice revokes Bob: his next post is refused, his earlier one stays.
    let bob_raw: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&bob_id).unwrap().try_into().unwrap();
    alice.channel_revoke_moderator(&id, bob_raw).await.unwrap();
    assert_eq!(bob.channel_post(&id, "After", None).await.err(), Some(CoreError::Remote(ErrorCode::Unauthorized as u16)));
    // Alice removes Bob's post with the root key.
    read_followed(&mut alice, &id, |c| c.channel_moderators(&id).unwrap().iter().any(|m| m.name == "Bob" && m.revoked)).await;
    let index = alice.channel_posts_of(Some(&id), None, 10).unwrap().posts.iter().find(|p| p.text == "Bob here").unwrap().index;
    alice.channel_retract(&id, index).await.unwrap();
    read_followed(&mut bob, &id, |c| texts(c, &id) == ["Hello"]).await;

    // The root key exports under a passphrase; unfollowing forgets the posts.
    assert!(!alice.export_channel_root_key(&id, "a long passphrase here").unwrap().is_empty());
    assert_eq!(bob.export_channel_root_key(&id, "a long passphrase here").err(), Some(CoreError::State("no key for this channel")));
    bob.unfollow_channel(&id).unwrap();
    assert!(bob.followed_channels().is_empty());
    // State round trip keeps followed channels and keys.
    let state = alice.export_state().unwrap();
    let restored = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&state)).unwrap();
    assert_eq!(restored.followed_channels().len(), 1);
    assert_eq!(restored.channel_role(&id), Some(true));
    planes.cleanup().await;
}

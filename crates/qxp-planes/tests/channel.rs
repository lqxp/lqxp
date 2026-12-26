//! The default public channel on the real Poste: appends authorised only by
//! the entry's signature, readers following it live and catching up over
//! anonymous feed connections, nothing stored about them, hostile inputs
//! refused (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{raw_connect, NativePlatform, NativeWs, Options, Planes};
use futures::{SinkExt, StreamExt};
use qxp_core::channel::{
    leaf_of_envelope, ChannelCheckpoint, ChannelEvent, ChannelId, ChannelText, ChannelTrust, ChannelUpdate,
    ChannelVerifier, DisplayName, EntryBody, EntryError, Genesis, ModeratorCert, ModeratorId, ModeratorRevoke, Post,
    RevokeReason, SignedEntry, LEAF_MAX_LEN,
};
use qxp_core::client::rpc::{hello_message, plane_name, Rpc};
use qxp_core::client::Client;
use qxp_core::merkle::verify_consistency;
use qxp_core::noise::{Initiator, StaticPublic};
use qxp_core::sig::{IdentityKey, MlDsa44Key, MlDsa65Public};
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_wire::body::{
    ChannelAppendAck, Checkpoint, ErrorBody, ErrorCode, Item, Proof, ProofReq, Subscribe, Subscribed,
    FROM_LATEST_CHECKPOINT, PROOF_CONSISTENCY, SUBSCRIBE_CHANNEL, SUBSCRIBE_LEN,
};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane};
use sqlx::Row;
use tokio_tungstenite::tungstenite::Message;

const PG: &str = "QXP_TEST_POSTGRES_URL";
const WAIT: Duration = Duration::from_secs(15);
const CHANNEL_FEED: u32 = 2;

type Record = (u8, u64, Vec<u8>);

struct Channel {
    planes: Planes,
    root: IdentityKey,
    id: ChannelId,
}

impl Channel {
    async fn start() -> Self {
        assert!(std::env::var(PG).is_ok(), "{PG} must be set");
        let root = IdentityKey::generate().unwrap();
        let planes = Planes::start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
        let id = ChannelId::of_root(&root.public());
        Self { planes, root, id }
    }

    fn root_entry(&self, body: EntryBody) -> SignedEntry {
        SignedEntry::sign_root(body, &self.root).unwrap()
    }

    fn genesis(&self) -> SignedEntry {
        self.root_entry(EntryBody::Genesis(Genesis {
            created_day: today(),
            name: DisplayName::new("QxChat announcements".into()).unwrap(),
            description: ChannelText::new("News from the QxChat team.".into()).unwrap(),
            listed: false,
        }))
    }

    fn cert(&self, key: &MlDsa44Key, days: (u32, u32), name: &str) -> SignedEntry {
        self.root_entry(EntryBody::ModeratorCert(Box::new(ModeratorCert {
            public: key.public(),
            serial: 1,
            not_before_day: days.0,
            not_after_day: days.1,
            display_name: DisplayName::new(name.into()).unwrap(),
        })))
    }

    fn post(&self, key: &MlDsa44Key, seq: u64, day: u32, text: &str) -> SignedEntry {
        post_for(&self.id, key, seq, day, text)
    }

    fn trust(&self) -> ChannelTrust {
        let witness = qxp_planes::witness::local_key(&self.planes.key_dir).unwrap();
        ChannelTrust {
            root: self.root.public(),
            checkpoint_key: MlDsa65Public::from_bytes(&B64.decode(&self.planes.pinned.checkpoint_key).unwrap()).unwrap(),
            witnesses: vec![MlDsa65Public::from_bytes(&witness.public()).unwrap()],
            threshold: 1,
        }
    }

    async fn rpc(&self) -> Rpc {
        let key = StaticPublic::from_bytes(&B64.decode(&self.planes.pinned.poste_static).unwrap()).unwrap();
        let url = format!("{}/v2/poste/rpc", self.planes.ws_base);
        Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Poste, &key).await.unwrap()
    }

    async fn leaves_stored(&self) -> i64 {
        let mut db = self.planes.poste_db().await;
        sqlx::query("SELECT count(*) AS n FROM log_leaves").fetch_one(&mut db).await.unwrap().get("n")
    }

    async fn cosignatures(&self, size: u64) -> Vec<Vec<u8>> {
        let url = format!("{}/v2/poste/channel-cosignatures?size={size}", self.planes.http_base);
        let list: Vec<String> = reqwest::get(url).await.unwrap().json().await.unwrap();
        list.iter().map(|c| B64.decode(c).unwrap()).collect()
    }

    /// Applies what a reader received to its verifier.
    async fn verify(&self, verifier: &mut ChannelVerifier, read: &Read) -> Vec<ChannelEvent> {
        let cp = ChannelCheckpoint::from_wire(&self.id, CHANNEL_FEED, &read.checkpoint).unwrap();
        let cosignatures = self.cosignatures(cp.tree_size).await;
        let leaves: Vec<Vec<u8>> = read.leaves.iter().map(|(_, l)| l.clone()).collect();
        verifier.update(&ChannelUpdate { checkpoint: &cp.encode(), cosignatures: &cosignatures, leaves: &leaves }).unwrap()
    }
}

fn today() -> u32 {
    qxp_planes::today()
}

fn post_for(channel: &ChannelId, key: &MlDsa44Key, seq: u64, day: u32, text: &str) -> SignedEntry {
    let post = Post { moderator: ModeratorId(key.key_id()), seq, day, reply_to: None, text: ChannelText::new(text.into()).unwrap() };
    SignedEntry::sign_moderator(EntryBody::Post(post), channel, key).unwrap()
}

async fn append(rpc: &mut Rpc, entry: &SignedEntry) -> Result<ChannelAppendAck, CoreError> {
    append_bytes(rpc, &entry.encode()).await
}

async fn append_bytes(rpc: &mut Rpc, entry: &[u8]) -> Result<ChannelAppendAck, CoreError> {
    let response = rpc.call(op::CHANNEL_APPEND, entry).await?;
    assert_eq!(response.op, op::CHANNEL_APPEND_ACK);
    Ok(ChannelAppendAck::decode(&response.body).unwrap())
}

fn remote(code: ErrorCode) -> CoreError {
    CoreError::Remote(code as u16)
}

async fn tokens(planes: &Planes, context: Context, n: u32) -> Vec<Vec<u8>> {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let login = format!("reader{}", hex::encode(qxp_core::kdf::random::<3>().unwrap()));
    c.register(&login, "a long enough password", "R").await.unwrap();
    c.refill_tokens(context, today(), n).await.unwrap();
    let tokens: Vec<Vec<u8>> =
        c.state().tokens.iter().filter(|t| t.context == context.code()).map(|t| t.token.clone()).collect();
    assert!(tokens.len() >= n as usize, "{} tokens", tokens.len());
    tokens
}

fn message(records: &[(u8, u64, &[u8])]) -> Vec<u8> {
    let mut b = MessageBuilder::new(Direction::ClientToServer);
    for (code, rid, body) in records {
        b.push(*code, Flags::NONE, *rid, body).unwrap();
    }
    b.finish().unwrap()
}

/// The next server message's records; `None` when the connection closed.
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

/// A feed connection after `HELLO`/`WELCOME`.
async fn feed(planes: &Planes) -> NativeWs {
    let mut ws = raw_connect(&format!("{}/v2/poste/feed", planes.ws_base), None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    let welcome = next_records(&mut ws).await.unwrap();
    assert_eq!(welcome[0].0, op::WELCOME);
    ws
}

async fn send_subscribe(ws: &mut NativeWs, feed_id: u32, from_seq: u64, token: &[u8]) {
    let mut body = [0u8; SUBSCRIBE_LEN];
    Subscribe { feed_id, mode: SUBSCRIBE_CHANNEL, slot: 0, from_seq, token }.encode(&mut body).unwrap();
    ws.send(Message::Binary(message(&[(op::SUBSCRIBE, 1, &body)]))).await.unwrap();
}

/// A channel reader subscribed from `from_seq`, with its `SUBSCRIBED`.
async fn reader(planes: &Planes, from_seq: u64, token: &[u8]) -> (NativeWs, Subscribed) {
    let mut ws = feed(planes).await;
    send_subscribe(&mut ws, CHANNEL_FEED, from_seq, token).await;
    let records = next_records(&mut ws).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, op::SUBSCRIBED, "{records:?}");
    (ws, Subscribed::decode(&records[0].2).unwrap())
}

/// Leaves and the checkpoint a reader received.
struct Read {
    leaves: Vec<(u64, Vec<u8>)>,
    checkpoint: Vec<u8>,
}

/// Reads until the checkpoint of `size` leaves.
async fn read_until(ws: &mut NativeWs, channel: &ChannelId, size: u64) -> Read {
    let mut leaves = Vec::new();
    loop {
        for (code, _, body) in next_records(ws).await.expect("reader closed") {
            match code {
                op::ITEM => {
                    let item = Item::decode(&body).unwrap();
                    assert_eq!(item.label, &channel.0[..], "label of a channel item");
                    let envelope: &[u8; LEAF_MAX_LEN] = item.envelope.try_into().unwrap();
                    leaves.push((item.seq, leaf_of_envelope(envelope).unwrap().to_vec()));
                }
                op::CHECKPOINT => {
                    let cp = Checkpoint::decode(&body).unwrap();
                    assert_eq!((cp.feed_id, cp.epoch, cp.first_seq), (CHANNEL_FEED, 0, 0));
                    if cp.tree_size == size {
                        return Read { leaves, checkpoint: body };
                    }
                    assert!(cp.tree_size < size, "checkpoint beyond {size}");
                }
                other => panic!("unexpected op {other:#x} on a channel connection"),
            }
        }
    }
}

fn posts(events: &[ChannelEvent]) -> Vec<(u64, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            ChannelEvent::Post { seq, text, .. } => Some((*seq, text.as_str().to_owned())),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moderator_posts_reach_readers_live_and_on_catch_up() {
    let ch = Channel::start().await;
    let alice = MlDsa44Key::generate().unwrap();
    let mut rpc = ch.rpc().await;
    let genesis = append(&mut rpc, &ch.genesis()).await.unwrap();
    assert_eq!(genesis.first_index, 0);
    let cert = append(&mut rpc, &ch.cert(&alice, (today() - 1, today() + 30), "Alice")).await.unwrap();
    assert_eq!(cert.first_index, u64::from(genesis.leaves));
    let mut size = cert.first_index + u64::from(cert.leaves);
    let toks = tokens(&ch.planes, Context::Subscribe, 4).await;

    // A reader with the channel open from the start.
    let (mut live, subscribed) = reader(&ch.planes, 0, &toks[0]).await;
    assert_eq!((subscribed.slot, subscribed.head_seq), (0, size));
    let mut live_view = ChannelVerifier::new(ch.trust()).unwrap();
    let read = read_until(&mut live, &ch.id, size).await;
    assert_eq!(read.leaves.iter().map(|(i, _)| *i).collect::<Vec<_>>(), (0..size).collect::<Vec<_>>());
    let events = ch.verify(&mut live_view, &read).await;
    assert!(matches!(events[0], ChannelEvent::Genesis { index: 0, .. }));
    assert!(matches!(events[1], ChannelEvent::ModeratorCertified { .. }));

    // A post reaches it, covered by a cosigned checkpoint, within 10 s.
    let sent = Instant::now();
    let ack = append(&mut rpc, &ch.post(&alice, 1, today(), "First post")).await.unwrap();
    assert_eq!((ack.first_index, ack.leaves), (size, 1));
    size += 1;
    let read = read_until(&mut live, &ch.id, size).await;
    assert_eq!(read.leaves.len(), 1);
    assert_eq!(posts(&ch.verify(&mut live_view, &read).await), [(1, "First post".to_owned())]);
    let delay = sent.elapsed();
    eprintln!("post to verified reader: {} ms", delay.as_millis());
    assert!(delay < Duration::from_secs(10), "{delay:?}");

    // A reader opening the channel now catches up from 0.
    let (mut late, _) = reader(&ch.planes, 0, &toks[1]).await;
    let mut late_view = ChannelVerifier::new(ch.trust()).unwrap();
    let read = read_until(&mut late, &ch.id, size).await;
    assert_eq!(posts(&ch.verify(&mut late_view, &read).await), [(1, "First post".to_owned())]);
    late.close(None).await.unwrap();

    // Posted while that reader has the channel closed: the open one gets
    // it live, the closed one on its next opening, from where it stopped.
    append(&mut rpc, &ch.post(&alice, 2, today(), "Second post")).await.unwrap();
    size += 1;
    let read = read_until(&mut live, &ch.id, size).await;
    assert_eq!(posts(&ch.verify(&mut live_view, &read).await), [(2, "Second post".to_owned())]);
    let (mut late, subscribed) = reader(&ch.planes, late_view.tree_size(), &toks[2]).await;
    assert_eq!((subscribed.slot, subscribed.head_seq), (0, size));
    let read = read_until(&mut late, &ch.id, size).await;
    assert_eq!(read.leaves.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [size - 1]);
    assert_eq!(posts(&ch.verify(&mut late_view, &read).await), [(2, "Second post".to_owned())]);

    // Gossip: a consistency proof between two heads on the connection.
    let req = ProofReq { kind: PROOF_CONSISTENCY, feed_id: CHANNEL_FEED, epoch: 0, size_a: size - 1, size_b: size };
    late.send(Message::Binary(message(&[(op::PROOF_REQ, 7, &req.encode())]))).await.unwrap();
    let records = next_records(&mut late).await.unwrap();
    assert_eq!((records[0].0, records[0].1), (op::PROOF, 7));
    let hashes: Vec<[u8; 32]> = Proof::decode(&records[0].2).unwrap().hashes.iter().collect();
    let old = ChannelCheckpoint::from_wire(&ch.id, CHANNEL_FEED, &read_head(&ch, size - 1).await).unwrap();
    let new = late_view.head().unwrap();
    verify_consistency(old.tree_size, &old.root, new.tree_size, &new.root, &hashes).unwrap();
    late_view.check_gossip(&old.encode(), &hashes).unwrap();
    // Another feed or an epoch other than 0: not this log.
    let other = ProofReq { epoch: 1, ..req };
    late.send(Message::Binary(message(&[(op::PROOF_REQ, 8, &other.encode())]))).await.unwrap();
    let records = next_records(&mut late).await.unwrap();
    assert_eq!(ErrorBody::decode(&records[0].2).unwrap().code, ErrorCode::NotFound as u16);

    // From the latest head: the head alone, no leaf.
    let (mut head_only, subscribed) = reader(&ch.planes, FROM_LATEST_CHECKPOINT, &toks[3]).await;
    assert_eq!((subscribed.slot, subscribed.head_seq), (0, size));
    let read = read_until(&mut head_only, &ch.id, size).await;
    assert!(read.leaves.is_empty());

    // A page on another origin reads the cosignatures too.
    let answer = reqwest::Client::new()
        .get(format!("{}/v2/poste/channel-cosignatures?size={size}", ch.planes.http_base))
        .header("origin", "http://web.example")
        .send()
        .await
        .unwrap();
    assert_eq!(answer.headers().get("access-control-allow-origin").and_then(|v| v.to_str().ok()), Some("*"));

    let hub = ch.planes.poste.channel.as_ref().unwrap();
    assert_eq!(hub.stats.appended(), 4);
    assert_eq!(hub.size().await, size);
    assert_eq!(ch.leaves_stored().await, i64::try_from(size).unwrap());
    rpc.close().await;
    ch.planes.cleanup().await;
}

/// The stored checkpoint of `size` leaves, in its wire form.
async fn read_head(ch: &Channel, size: u64) -> Vec<u8> {
    let mut db = ch.planes.poste_db().await;
    let bytes: Vec<u8> = sqlx::query("SELECT checkpoint FROM log_heads WHERE tree_size = $1")
        .bind(i64::try_from(size).unwrap())
        .fetch_one(&mut db)
        .await
        .unwrap()
        .get("checkpoint");
    ChannelCheckpoint::decode(&bytes).unwrap().to_wire(CHANNEL_FEED).unwrap().to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn appends_that_break_the_rules_are_refused_and_store_nothing() {
    let ch = Channel::start().await;
    let (alice, bob, dave) = (MlDsa44Key::generate().unwrap(), MlDsa44Key::generate().unwrap(), MlDsa44Key::generate().unwrap());
    let mut rpc = ch.rpc().await;
    // Before the genesis nothing else is appended.
    assert_eq!(append(&mut rpc, &ch.post(&alice, 1, today(), "early")).await.unwrap_err(), remote(ErrorCode::Unauthorized));
    append(&mut rpc, &ch.genesis()).await.unwrap();
    let days = (today() - 1, today() + 30);
    append(&mut rpc, &ch.cert(&alice, days, "Alice")).await.unwrap();
    append(&mut rpc, &ch.cert(&bob, days, "Bob")).await.unwrap();
    // Dave's certificate ended yesterday.
    append(&mut rpc, &ch.cert(&dave, (today() - 10, today() - 1), "Dave")).await.unwrap();
    append(&mut rpc, &ch.post(&alice, 1, today(), "valid")).await.unwrap();
    append(&mut rpc, &ch.post(&bob, 1, today(), "before the revocation")).await.unwrap();
    append(&mut rpc, &ch.root_entry(EntryBody::ModeratorRevoke(ModeratorRevoke {
        moderator: ModeratorId(bob.key_id()),
        last_valid_seq: 1,
        reason: RevokeReason::Compromised,
    })))
    .await
    .unwrap();
    let stored = ch.leaves_stored().await;

    let mut forged = ch.post(&alice, 2, today(), "forged").encode();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let elsewhere = post_for(&ChannelId::of_root(&IdentityKey::generate().unwrap().public()), &alice, 2, today(), "elsewhere");
    let cases: Vec<(&str, Vec<u8>, ErrorCode, EntryError)> = vec![
        ("forged signature", forged, ErrorCode::Unauthorized, EntryError::BadSignature),
        ("signed for another channel", elsewhere.encode(), ErrorCode::Unauthorized, EntryError::BadSignature),
        ("not a moderator", ch.post(&MlDsa44Key::generate().unwrap(), 1, today(), "x").encode(), ErrorCode::Unauthorized, EntryError::UnknownModerator),
        ("revoked", ch.post(&bob, 2, today(), "after").encode(), ErrorCode::Unauthorized, EntryError::Revoked),
        ("expired certificate", ch.post(&dave, 1, today() - 1, "late").encode(), ErrorCode::Unauthorized, EntryError::OutsideValidity),
        ("replayed", ch.post(&alice, 1, today(), "valid").encode(), ErrorCode::Conflict, EntryError::SeqReplay),
        ("dated in three days", ch.post(&alice, 2, today() + 3, "x").encode(), ErrorCode::Invalid, EntryError::WrongDay),
        ("dated two days ago", ch.post(&alice, 2, today() - 2, "x").encode(), ErrorCode::Invalid, EntryError::WrongDay),
        ("dated in two days", ch.post(&alice, 2, today() + 2, "x").encode(), ErrorCode::Invalid, EntryError::WrongDay),
        ("garbage", vec![1, 4, 0, 0], ErrorCode::Invalid, EntryError::Malformed),
    ];
    let hub = ch.planes.poste.channel.as_ref().unwrap();
    for (what, entry, code, error) in &cases {
        let before = hub.stats.refused(*error);
        assert_eq!(append_bytes(&mut rpc, entry).await.unwrap_err(), remote(*code), "{what}");
        assert_eq!(hub.stats.refused(*error), before + 1, "{what} counted");
    }
    assert_eq!(ch.leaves_stored().await, stored, "nothing stored");
    // The log goes on after the refusals; a day either side of the
    // Poste's day is accepted (readers' clocks and time zones differ).
    let ack = append(&mut rpc, &ch.post(&alice, 2, today() - 1, "yesterday")).await.unwrap();
    assert_eq!(ack.first_index, u64::try_from(stored).unwrap());
    append(&mut rpc, &ch.post(&alice, 3, today() + 1, "tomorrow")).await.unwrap();
    rpc.close().await;
    ch.planes.cleanup().await;
}

/// Every row of every table of the Poste schema, by table.
async fn poste_rows(planes: &Planes) -> BTreeMap<String, Vec<String>> {
    let mut admin = planes.database.admin().await;
    let tables: Vec<String> = sqlx::query(
        "SELECT table_name::text AS t FROM information_schema.tables WHERE table_schema = 'poste' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("t"))
    .collect();
    let mut out = BTreeMap::new();
    for table in tables {
        // Names from the catalogue, quoted.
        let query = format!("SELECT t::text AS row FROM poste.\"{table}\" t ORDER BY 1");
        let rows = sqlx::query(sqlx::AssertSqlSafe(query)).fetch_all(&mut admin).await.unwrap();
        out.insert(table, rows.iter().map(|r| r.get("row")).collect());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_readers_leave_nothing_in_the_database() {
    let ch = Channel::start().await;
    let alice = MlDsa44Key::generate().unwrap();
    let mut rpc = ch.rpc().await;
    for entry in [ch.genesis(), ch.cert(&alice, (today(), today() + 1), "Alice"), ch.post(&alice, 1, today(), "hello")] {
        append(&mut rpc, &entry).await.unwrap();
    }
    rpc.close().await;
    let size = ch.planes.poste.channel.as_ref().unwrap().size().await;
    let toks = tokens(&ch.planes, Context::Subscribe, 3).await;

    // The channel tables have exactly these columns.
    let mut admin = ch.planes.database.admin().await;
    let columns: Vec<String> = sqlx::query(
        "SELECT table_name || '.' || column_name AS c FROM information_schema.columns \
         WHERE table_schema = 'poste' AND table_name LIKE 'channel%' ORDER BY 1",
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
            "channel_cosignatures.cosignature",
            "channel_cosignatures.tree_size",
            "channel_cosignatures.witness",
            "channel_heads.checkpoint",
            "channel_heads.tree_size",
            "channel_leaves.idx",
            "channel_leaves.leaf",
        ]
    );
    let spent_columns: Vec<String> = sqlx::query(
        "SELECT column_name::text AS c FROM information_schema.columns WHERE table_schema = 'poste' AND table_name = 'spent_tokens' ORDER BY 1",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("c"))
    .collect();
    assert_eq!(spent_columns, ["day", "nonce"]);

    let before = poste_rows(&ch.planes).await;
    for token in &toks[..3] {
        let (mut ws, _) = reader(&ch.planes, 0, token).await;
        read_until(&mut ws, &ch.id, size).await;
        ws.close(None).await.unwrap();
    }
    let after = poste_rows(&ch.planes).await;
    // The feed's heartbeat checkpoints are signed whatever happens.
    let changed: Vec<&String> =
        after.keys().filter(|t| before.get(*t) != after.get(*t) && t.as_str() != "checkpoints").collect();
    assert_eq!(changed, ["spent_tokens"], "only the three spent tokens");
    assert_eq!(after["spent_tokens"].len(), before["spent_tokens"].len() + 3);
    for table in ["logs", "log_leaves", "log_heads", "log_cosignatures"] {
        assert_eq!(before[table], after[table], "{table}");
    }
    ch.planes.cleanup().await;
}

/// A Noise channel to the Poste request plane, after the handshake.
async fn poste_noise(planes: &Planes) -> (NativeWs, qxp_core::noise::Channel) {
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    let mut ws = raw_connect(&format!("{}/v2/poste/rpc", planes.ws_base), None, true).await.unwrap();
    let mut initiator = Initiator::new(plane_name(Plane::Poste), &key).unwrap();
    ws.send(Message::Binary(initiator.write_first(&hello_message(Plane::Poste).unwrap()).unwrap())).await.unwrap();
    let Some(Ok(Message::Binary(second))) = ws.next().await else { panic!("no handshake answer") };
    let (_welcome, channel) = initiator.read_second(&second).unwrap();
    (ws, channel)
}

/// A `CHANNEL_APPEND` record with a body one byte over the limit, padded
/// to the 16 384 tier by hand (the builder refuses it).
fn oversized_append() -> Vec<u8> {
    let body_len = qxp_wire::body::CHANNEL_APPEND_MAX_LEN + 1;
    let mut msg = vec![op::CHANNEL_APPEND, 0, 1];
    let mut len = [0u8; 10];
    let n = qxp_wire::encode_varint(body_len as u64, &mut len).unwrap();
    msg.extend_from_slice(&len[..n]);
    msg.resize(msg.len() + body_len, 7);
    let cover = 16_384 - msg.len() - 3 - 2;
    msg.extend_from_slice(&[op::COVER, 0, 0]);
    let n = qxp_wire::encode_varint(cover as u64, &mut len).unwrap();
    assert_eq!(n, 2);
    msg.extend_from_slice(&len[..n]);
    msg.resize(16_384, 0);
    msg
}

/// True when the server closes without sending anything.
async fn closed_silently(ws: &mut NativeWs) -> bool {
    next_records(ws).await.is_none()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_channel_inputs_are_refused() {
    let ch = Channel::start().await;
    let alice = MlDsa44Key::generate().unwrap();
    let entry = ch.post(&alice, 1, today(), "x").encode();
    let append_msg = message(&[(op::CHANNEL_APPEND, 1, &entry)]);
    let planes = &ch.planes;

    // Before HELLO, on both endpoints: closed, nothing answered.
    for path in ["feed", "rpc"] {
        let mut ws = raw_connect(&format!("{}/v2/poste/{path}", planes.ws_base), None, true).await.unwrap();
        ws.send(Message::Binary(append_msg.clone())).await.unwrap();
        assert!(closed_silently(&mut ws).await, "{path}");
    }
    // On the feed connection instead of SUBSCRIBE: refused, closed.
    let mut ws = feed(planes).await;
    ws.send(Message::Binary(append_msg.clone())).await.unwrap();
    let records = next_records(&mut ws).await.unwrap();
    assert_eq!(ErrorBody::decode(&records[0].2).unwrap().code, ErrorCode::Invalid as u16);
    assert!(closed_silently(&mut ws).await);
    // On the Guichet: another plane's op, the connection ends.
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap();
    let url = format!("{}/v2/guichet/rpc", planes.ws_base);
    let mut guichet = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Guichet, &key).await.unwrap();
    assert!(matches!(guichet.call(op::CHANNEL_APPEND, &entry).await, Err(CoreError::Network(_))));
    // One byte over the limit inside Noise: closed before the body is read.
    let (mut ws, mut noise) = poste_noise(planes).await;
    ws.send(Message::Binary(noise.seal(&oversized_append()).unwrap())).await.unwrap();
    assert!(closed_silently(&mut ws).await);
    // An empty body.
    let mut rpc = ch.rpc().await;
    assert_eq!(append_bytes(&mut rpc, &[]).await.unwrap_err(), remote(ErrorCode::Invalid));
    assert_eq!(ch.leaves_stored().await, 0);

    // A deposit token does not open the channel; another feed id is unknown.
    let deposit = tokens(planes, Context::Deposit, 1).await;
    let mut ws = feed(planes).await;
    send_subscribe(&mut ws, CHANNEL_FEED, 0, &deposit[0]).await;
    let records = next_records(&mut ws).await.unwrap();
    assert_eq!(ErrorBody::decode(&records[0].2).unwrap().code, ErrorCode::Unauthorized as u16);
    let subscribe = tokens(planes, Context::Subscribe, 1).await;
    let mut ws = feed(planes).await;
    send_subscribe(&mut ws, 3, 0, &subscribe[0]).await;
    let records = next_records(&mut ws).await.unwrap();
    assert_eq!(ErrorBody::decode(&records[0].2).unwrap().code, ErrorCode::NotFound as u16);
    // A reader that sends an append is cut (the unknown feed id above did
    // not spend the token).
    let (mut ws, _) = reader(planes, 0, &subscribe[0]).await;
    ws.send(Message::Binary(append_msg)).await.unwrap();
    assert!(closed_silently(&mut ws).await);
    ch.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_poste_without_a_channel_root_serves_no_channel() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    assert!(planes.poste.channel.is_none());
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    let url = format!("{}/v2/poste/rpc", planes.ws_base);
    let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Poste, &key).await.unwrap();
    assert_eq!(append_bytes(&mut rpc, &[1, 4, 0]).await.unwrap_err(), remote(ErrorCode::NotFound));
    let subscribe = tokens(&planes, Context::Subscribe, 1).await;
    let mut ws = feed(&planes).await;
    send_subscribe(&mut ws, CHANNEL_FEED, 0, &subscribe[0]).await;
    let records = next_records(&mut ws).await.unwrap();
    assert_eq!(ErrorBody::decode(&records[0].2).unwrap().code, ErrorCode::NotFound as u16);
    let status = reqwest::get(format!("{}/v2/poste/channel-cosignatures?size=1", planes.http_base)).await.unwrap().status();
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    planes.cleanup().await;
}

/// A hub started on the planes' database and keys, as after a restart.
async fn restarted_hub(ch: &Channel) -> qxp_planes::PlaneResult<std::sync::Arc<qxp_planes::poste::channel::ChannelHub>> {
    let keys = qxp_planes::keys::PosteKeys::load(&ch.planes.key_dir, false).unwrap();
    let pool = qxp_planes::db::connect(&ch.planes.config.poste_db, qxp_planes::db::Schema::Poste, 2).await.unwrap();
    let settings = qxp_planes::poste::channel::LogSettings { max_logs: 0, in_memory: 1, limits: Default::default() };
    let store =
        qxp_planes::poste::channel::LogStore::start(pool, CHANNEL_FEED, Some(ch.root.public()), keys.channel, ch.planes.key_dir.clone(), Vec::new(), settings)
            .await?;
    Ok(store.default_channel().unwrap().clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_poste_checks_the_stored_log_again() {
    let ch = Channel::start().await;
    let alice = MlDsa44Key::generate().unwrap();
    let mut rpc = ch.rpc().await;
    for entry in [ch.genesis(), ch.cert(&alice, (today(), today() + 1), "Alice"), ch.post(&alice, 1, today(), "hello")] {
        append(&mut rpc, &entry).await.unwrap();
    }
    rpc.close().await;
    let size = ch.planes.poste.channel.as_ref().unwrap().size().await;
    let hub = restarted_hub(&ch).await.unwrap();
    assert_eq!(hub.size().await, size);
    // The restarted log refuses what the running one already holds.
    assert_eq!(hub.append(&ch.post(&alice, 1, today(), "hello").encode()).await.unwrap_err().0, ErrorCode::Conflict);

    // One byte of a stored post changed: the Poste does not start.
    let mut db = ch.planes.poste_db().await;
    sqlx::query("UPDATE log_leaves SET leaf = set_byte(leaf, 100, get_byte(leaf, 100) # 1) WHERE idx = $1")
        .bind(i64::try_from(size - 1).unwrap())
        .execute(&mut db)
        .await
        .unwrap();
    assert!(restarted_hub(&ch).await.is_err());
    ch.planes.cleanup().await;
}

/// Entries anyone can send (unknown keys, forged root entries, posts that
/// claim a moderator's id with a bad signature) use up the global limit;
/// moderators still post, each within a budget of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn junk_appends_do_not_starve_moderators() {
    use qxp_planes::poste::channel::{APPEND_BURST, MODERATOR_APPEND_BURST};
    let ch = Channel::start().await;
    let (alice, bob) = (MlDsa44Key::generate().unwrap(), MlDsa44Key::generate().unwrap());
    let hub = ch.planes.poste.channel.as_ref().unwrap();
    for entry in [ch.genesis(), ch.cert(&alice, (today(), today() + 1), "Alice"), ch.cert(&bob, (today(), today() + 1), "Bob")] {
        hub.append(&entry.encode()).await.unwrap();
    }
    let stranger = MlDsa44Key::generate().unwrap();
    let mut claims_alice = ch.post(&alice, 1, today(), "not from Alice").encode();
    let last = claims_alice.len() - 1;
    claims_alice[last] ^= 1;
    let mut forged_root = ch.genesis().encode();
    let last = forged_root.len() - 1;
    forged_root[last] ^= 1;
    let junk = [ch.post(&stranger, 1, today(), "junk").encode(), claims_alice, forged_root];
    let mut throttled = 0;
    for i in 0..(4 * APPEND_BURST as usize) {
        if hub.append(&junk[i % junk.len()]).await.unwrap_err().0 == ErrorCode::Quota {
            throttled += 1;
        }
    }
    assert!(throttled >= 2 * APPEND_BURST as usize, "{throttled} junk appends throttled");

    // The global limit is spent; the moderators are not delayed.
    hub.append(&ch.post(&alice, 1, today(), "still posting").encode()).await.unwrap();
    hub.append(&ch.post(&bob, 1, today(), "me too").encode()).await.unwrap();
    // A moderator past its own burst waits; the other does not.
    let mut alice_quota = None;
    for seq in 2..(MODERATOR_APPEND_BURST as u64 + 64) {
        if let Err((code, _)) = hub.append(&ch.post(&alice, seq, today(), "burst").encode()).await {
            alice_quota = Some((seq, code));
            break;
        }
    }
    let (seq, code) = alice_quota.expect("Alice's burst is bounded");
    assert_eq!(code, ErrorCode::Quota);
    assert!(seq > MODERATOR_APPEND_BURST as u64, "throttled at seq {seq}");
    hub.append(&ch.post(&bob, 2, today(), "unaffected").encode()).await.unwrap();
    ch.planes.cleanup().await;
}

/// `client-config` names the served channel; `sign-config` signs only a
/// configuration that names that same channel with valid keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_configurations_name_the_served_channel() {
    let ch = Channel::start().await;
    let config = ch.planes.client_config();
    let channel = config.channel.clone().unwrap();
    assert_eq!((channel.root.as_str(), channel.feed_id), (B64.encode(ch.root.public()).as_str(), CHANNEL_FEED));
    let sign = |config: &qxp_core::client::ClientConfig, seq: u64| {
        let json = serde_json::to_vec(config).unwrap();
        let planes_config = ch.planes.config.clone();
        async move { qxp_planes::signing::sign_config(&planes_config, &json, seq, 30).await }
    };
    let signed = sign(&config, 1).await.unwrap();
    let client = Client::from_signed_config(&signed, NativePlatform::boxed(), None).unwrap();
    assert_eq!(client.channel_status().unwrap().channel, base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ch.id.0));

    let other_root = qxp_core::client::ClientConfig {
        channel: Some(qxp_core::client::ChannelConfig { root: B64.encode([9u8; 32]), ..channel.clone() }),
        ..config.clone()
    };
    let no_channel = qxp_core::client::ClientConfig { channel: None, ..config.clone() };
    let bad_threshold = qxp_core::client::ClientConfig {
        channel: Some(qxp_core::client::ChannelConfig { witness_threshold: 2, ..channel.clone() }),
        ..config.clone()
    };
    for (what, refused) in [("another root", other_root), ("no channel", no_channel), ("threshold above the witnesses", bad_threshold)] {
        assert!(sign(&refused, 2).await.is_err(), "{what}");
    }
    ch.planes.cleanup().await;
}

/// A reader far behind is sent heads on the way, each at most
/// `catch_up_window` leaves past the previous one: a verifier takes at
/// most `MAX_UPDATE_LEAVES` leaves per update, so a reader sent every
/// leaf and then only the latest head would never catch up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_far_behind_catches_up_head_by_head() {
    use qxp_planes::poste::channel::ChannelLimits;
    const WINDOW: u64 = 4;
    let ch = Channel::start().await;
    let alice = MlDsa44Key::generate().unwrap();
    let mut rpc = ch.rpc().await;
    append(&mut rpc, &ch.genesis()).await.unwrap();
    append(&mut rpc, &ch.cert(&alice, (today(), today() + 1), "Alice")).await.unwrap();
    for seq in 1..=8 {
        append(&mut rpc, &ch.post(&alice, seq, today(), "news")).await.unwrap();
    }
    rpc.close().await;
    let hub = ch.planes.poste.channel.as_ref().unwrap();
    let size = hub.size().await;
    assert!(size > 2 * WINDOW);
    hub.set_limits(ChannelLimits { catch_up_window: WINDOW, ..ChannelLimits::default() }).await;

    let toks = tokens(&ch.planes, Context::Subscribe, 1).await;
    let (mut ws, _) = reader(&ch.planes, 0, &toks[0]).await;
    let mut view = ChannelVerifier::new(ch.trust()).unwrap();
    let mut seen = Vec::new();
    let mut leaves = Vec::new();
    while view.tree_size() < size {
        for (code, _, body) in next_records(&mut ws).await.expect("reader closed") {
            match code {
                op::ITEM => {
                    let item = Item::decode(&body).unwrap();
                    let envelope: &[u8; LEAF_MAX_LEN] = item.envelope.try_into().unwrap();
                    leaves.push((item.seq, leaf_of_envelope(envelope).unwrap().to_vec()));
                }
                op::CHECKPOINT => {
                    let cp = Checkpoint::decode(&body).unwrap();
                    assert!(cp.tree_size - view.tree_size() <= WINDOW, "head {} after {}", cp.tree_size, view.tree_size());
                    let read = Read { leaves: std::mem::take(&mut leaves), checkpoint: body };
                    seen.extend(posts(&ch.verify(&mut view, &read).await));
                }
                other => panic!("unexpected op {other:#x}"),
            }
        }
    }
    assert_eq!(seen.len(), 8);
    ch.planes.cleanup().await;
}

/// A moderator appends a bounded number of leaves a day, and the last
/// leaves of the log are kept for the root: a hostile moderator cannot
/// fill the log, and the root can still revoke it once the log is full
/// for moderators.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_moderator_cannot_fill_the_channel() {
    use qxp_planes::poste::channel::ChannelLimits;
    let ch = Channel::start().await;
    let (alice, bob) = (MlDsa44Key::generate().unwrap(), MlDsa44Key::generate().unwrap());
    let hub = ch.planes.poste.channel.as_ref().unwrap();
    for entry in [ch.genesis(), ch.cert(&alice, (today(), today() + 1), "Alice"), ch.cert(&bob, (today(), today() + 1), "Bob")] {
        hub.append(&entry.encode()).await.unwrap();
    }
    let limits = ChannelLimits { moderator_leaves_per_day: 2, ..ChannelLimits::default() };
    hub.set_limits(limits).await;
    for seq in 1..=2 {
        hub.append(&ch.post(&alice, seq, today(), "one").encode()).await.unwrap();
    }
    let third = hub.append(&ch.post(&alice, 3, today(), "too many").encode()).await;
    assert_eq!(third.map_err(|e| e.0), Err(ErrorCode::Quota), "a third leaf the same day");

    // Room left only for the root: Bob is refused, the root revokes Alice.
    let size = hub.size().await;
    hub.set_limits(ChannelLimits { max_leaves: size + 4, root_reserve: 4, ..limits }).await;
    let bob_post = hub.append(&ch.post(&bob, 1, today(), "full").encode()).await;
    assert_eq!(bob_post.map_err(|e| e.0), Err(ErrorCode::Quota));
    let revoke = ch.root_entry(EntryBody::ModeratorRevoke(ModeratorRevoke {
        moderator: ModeratorId(alice.key_id()),
        last_valid_seq: 2,
        reason: RevokeReason::Compromised,
    }));
    let ack = hub.append(&revoke.encode()).await.unwrap();
    assert_eq!(ack.first_index, size);
    ch.planes.cleanup().await;
}

/// Independent witnesses pull channel heads from the Poste's public API
/// and post their cosignatures back: with two of three answering, every
/// head is cosigned by two of them; a cosignature of an unknown key or of
/// an older head is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_witnesses_pull_and_cosign_channel_heads() {
    use qxp_planes::witness::{ChannelCosignBody, ChannelPuller, ChannelWitness, Step};
    let dir = std::env::temp_dir().join(format!("qxp-channel-witnesses-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let keys: Vec<_> = (0..3).map(|i| qxp_planes::witness::load_key(&dir.join(format!("w{i}.key")), true).unwrap()).collect();
    let root = IdentityKey::generate().unwrap();
    let planes = Planes::start(Options {
        channel_root: Some(root.public()),
        witnesses: keys.iter().map(|k| B64.encode(k.public())).collect(),
        ..Options::default()
    })
    .await;
    let ch = Channel { id: ChannelId::of_root(&root.public()), planes, root };
    let channel_key = MlDsa65Public::from_bytes(&qxp_planes::keys::PosteKeys::load(&ch.planes.key_dir, false).unwrap().channel.public()).unwrap();
    // Witness 2 is down: it never pulls.
    let pullers: Vec<ChannelPuller> = (0..2)
        .map(|i| {
            let w = ChannelWitness::new(qxp_planes::witness::load_key(&dir.join(format!("w{i}.key")), false).unwrap(), channel_key.clone(), dir.join(format!("w{i}.json"))).unwrap();
            ChannelPuller::new(w, &ch.planes.http_base).unwrap()
        })
        .collect();
    let alice = MlDsa44Key::generate().unwrap();
    let mut rpc = ch.rpc().await;
    let mut seq = 0;
    for entry in [ch.genesis(), ch.cert(&alice, (today(), today() + 1), "Alice"), ch.post(&alice, 1, today(), "first")] {
        append(&mut rpc, &entry).await.unwrap();
    }
    let independent = |cp: &ChannelCheckpoint, cosignatures: &[Vec<u8>]| {
        keys.iter()
            .filter(|k| {
                let public = MlDsa65Public::from_bytes(&k.public()).unwrap();
                cosignatures.iter().any(|c| qxp_core::channel::ChannelCosignature::decode(c).is_ok_and(|c| c.verify(&public, cp).is_ok()))
            })
            .count()
    };
    for round in 0..2 {
        if round == 1 {
            seq += 2;
            append(&mut rpc, &ch.post(&alice, seq, today(), "second")).await.unwrap();
        }
        let head: qxp_planes::witness::ChannelHeadJson =
            reqwest::get(format!("{}/v2/poste/channel-head", ch.planes.http_base)).await.unwrap().json().await.unwrap();
        let cp = qxp_core::channel::ChannelCheckpoint::verify(&B64.decode(&head.checkpoint).unwrap(), &channel_key).unwrap();
        assert_eq!(independent(&cp, &ch.cosignatures(cp.tree_size).await), 0, "before any pull");
        pullers[0].step().await.unwrap();
        assert_eq!(independent(&cp, &ch.cosignatures(cp.tree_size).await), 1, "below the threshold of 2");
        assert_eq!(pullers[1].step().await.unwrap(), Step::Cosigned(cp.tree_size));
        assert_eq!(pullers[1].step().await.unwrap(), Step::Unchanged);
        assert_eq!(independent(&cp, &ch.cosignatures(cp.tree_size).await), 2, "round {round}");
    }
    // A key that is not configured, and a cosignature of an older head.
    let stranger = qxp_core::sig::MlDsa65Key::generate().unwrap();
    let head: qxp_planes::witness::ChannelHeadJson =
        reqwest::get(format!("{}/v2/poste/channel-head", ch.planes.http_base)).await.unwrap().json().await.unwrap();
    let cp = qxp_core::channel::ChannelCheckpoint::verify(&B64.decode(&head.checkpoint).unwrap(), &channel_key).unwrap();
    let post = |c: qxp_core::channel::ChannelCosignature| {
        let url = format!("{}/v2/poste/channel-cosign", ch.planes.http_base);
        async move { reqwest::Client::new().post(url).json(&ChannelCosignBody { cosignature: B64.encode(c.encode()) }).send().await.unwrap().status() }
    };
    assert_eq!(post(qxp_core::channel::ChannelCosignature::sign(&stranger, &cp, 1).unwrap()).await, 403);
    let older = qxp_core::channel::ChannelCheckpoint { tree_size: cp.tree_size - 1, ..cp.clone() };
    assert_eq!(post(qxp_core::channel::ChannelCosignature::sign(&keys[2], &older, 1).unwrap()).await, 409);
    rpc.close().await;
    ch.planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

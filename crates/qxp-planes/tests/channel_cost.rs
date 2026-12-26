//! What the default channel costs a reader, measured on the real Poste and
//! the real client core: bytes per post pushed to an open reader, and the
//! catch-up of a new account from leaf 0 once the log holds 1 000 and then
//! 10 000 posts (bytes on its reader connection, time until verified, size
//! of its saved state). Results are printed (`--nocapture`) and bounded by
//! what the wire format allows (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::process::ServerProcess;
use common::{FeedMeter, NativePlatform, Options};
use qxp_core::channel::{ChannelCosignature, ChannelId, ChannelLog, ChannelText, DisplayName, EntryBody, Genesis, ModeratorCert, ModeratorId, Post, SignedEntry};
use qxp_core::client::channel::ChannelConn;
use qxp_core::client::feedconn::FeedStatus;
use qxp_core::client::rpc::Rpc;
use qxp_core::client::{Client, ClientConfig};
use qxp_core::merkle::ProofTree;
use qxp_core::noise::StaticPublic;
use qxp_core::sig::{IdentityKey, MlDsa44Key};
use qxp_planes::db::Schema;
use qxp_wire::body::ChannelAppendAck;
use qxp_wire::{op, Plane};
use sqlx::Row;

const PG: &str = "QXP_TEST_POSTGRES_URL";
/// Wire tiers (WebSocket payload) of an `ITEM` holding one 4 096-byte
/// leaf and of a `CHECKPOINT` (its ML-DSA-65 signature is 3 309 bytes).
const ITEM_TIER: u64 = 4_608;
const CHECKPOINT_TIER: u64 = 4_608;
const HEAD_EVERY: u64 = 100;

fn today() -> u32 {
    qxp_planes::today()
}

fn post(channel: &ChannelId, key: &MlDsa44Key, seq: u64) -> SignedEntry {
    let text = format!("Post {seq}: {}", "x".repeat(200));
    let body = Post { moderator: ModeratorId(key.key_id()), seq, day: today(), reply_to: None, text: ChannelText::new(text).unwrap() };
    SignedEntry::sign_moderator(EntryBody::Post(body), channel, key).unwrap()
}

async fn append(server: &ServerProcess, entry: &SignedEntry) -> ChannelAppendAck {
    let planes = server.planes();
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    let url = format!("{}/v2/poste/rpc", planes.ws_base);
    let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Poste, &key).await.unwrap();
    let response = rpc.call(op::CHANNEL_APPEND, &entry.encode()).await.unwrap();
    rpc.close().await;
    ChannelAppendAck::decode(&response.body).unwrap()
}

async fn reader(config: ClientConfig, meter: &FeedMeter, login: &str) -> Client {
    let mut c = Client::new(config, NativePlatform::metered(meter.clone(), None), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    c
}

/// Reads until `size` leaves are verified; returns the reader
/// connections opened (each spends a subscribe token).
async fn read_until(c: &mut Client, conn: &mut Option<ChannelConn>, size: u64, wait: Duration) -> u32 {
    let deadline = Instant::now() + wait;
    let mut opened = 0;
    while c.channel_status().unwrap().tree_size < size {
        assert!(Instant::now() < deadline, "not read in time: {:?} {:?}", c.channel_status().unwrap(), c.diagnostics().channel);
        let mut open = match conn.take() {
            Some(open) => open,
            None => {
                opened += 1;
                c.open_channel().await.unwrap()
            }
        };
        match c.sync_channel(&mut open, 100).await.unwrap() {
            FeedStatus::Continue => *conn = Some(open),
            FeedStatus::Reconnect => c.close_channel(open).await,
        }
    }
    opened
}

/// Bytes of the cosignature list a reader fetches for the head of `size`.
async fn cosignature_bytes(server: &ServerProcess, size: u64) -> u64 {
    let url = format!("{}/v2/poste/channel-cosignatures?size={size}", server.planes().http_base);
    reqwest::get(url).await.unwrap().bytes().await.unwrap().len() as u64
}

/// Appends posts `seqs` straight into the stopped Poste's tables, with
/// heads signed and cosigned by the Poste's keys every `HEAD_EVERY` posts
/// and at the end: the moderator budget (4 a second) would take 40 minutes
/// for 10 000 posts. The live Poste stores a head per append; heads further
/// apart only make the catch-up harder. The restarted Poste checks every
/// entry and the last head again before it serves them.
async fn store_posts(database: &common::Database, key_dir: &std::path::Path, root: &[u8; 32], key: &MlDsa44Key, seqs: std::ops::RangeInclusive<u64>) {
    let mut db = database.connect(Schema::Poste).await;
    let id = qxp_core::channel::ChannelId::of_root(root);
    let rows = sqlx::query("SELECT leaf FROM log_leaves WHERE log = $1 ORDER BY idx").bind(&id.0[..]).fetch_all(&mut db).await.unwrap();
    let leaves: Vec<Vec<u8>> = rows.iter().map(|r| r.get("leaf")).collect();
    let mut log = ChannelLog::replay(*root, leaves.iter().map(Vec::as_slice)).unwrap();
    let mut tx = sqlx::Connection::begin(&mut db).await.unwrap();
    let signer = qxp_planes::keys::PosteKeys::load(key_dir, false).unwrap().channel;
    let witness = qxp_planes::witness::local_key(key_dir).unwrap();
    let mut tree = ProofTree::new();
    for leaf in &leaves {
        tree.push(leaf.clone()).unwrap();
    }
    let last = *seqs.end();
    for seq in seqs {
        let accepted = log.check(&post(&log.channel(), key, seq).encode(), today()).unwrap();
        for (index, leaf) in (accepted.first_index..).zip(&accepted.leaves) {
            sqlx::query("INSERT INTO log_leaves (log, idx, leaf) VALUES ($1, $2, $3)")
                .bind(&id.0[..])
                .bind(i64::try_from(index).unwrap())
                .bind(leaf)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        for leaf in &accepted.leaves {
            tree.push(leaf.clone()).unwrap();
        }
        log.commit(accepted).unwrap();
        if seq % HEAD_EVERY != 0 && seq != last {
            continue;
        }
        let cp = signer.sign(&log.channel(), tree.len(), tree.root(), qxp_planes::now_ms()).unwrap();
        let cosignature = ChannelCosignature::sign(&witness, &cp, qxp_planes::now_ms()).unwrap();
        sqlx::query("INSERT INTO log_heads (log, tree_size, checkpoint) VALUES ($1, $2, $3)")
            .bind(&id.0[..])
            .bind(i64::try_from(cp.tree_size).unwrap())
            .bind(cp.encode())
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO log_cosignatures (log, tree_size, witness, cosignature) VALUES ($1, $2, $3, $4)")
            .bind(&id.0[..])
            .bind(i64::try_from(cp.tree_size).unwrap())
            .bind(&cosignature.witness[..])
            .bind(cosignature.encode())
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_bytes_per_post_and_catch_up_from_leaf_zero() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let root = IdentityKey::generate().unwrap();
    let alice = MlDsa44Key::generate().unwrap();
    let channel = ChannelId::of_root(&root.public());
    let options = || Options { channel_root: Some(root.public()), ..Options::default() };
    let mut server = ServerProcess::start(options()).await;
    let genesis = EntryBody::Genesis(Genesis {
        created_day: today(),
        name: DisplayName::new("QxChat announcements".into()).unwrap(),
        description: ChannelText::new("News from the QxChat team.".into()).unwrap(),
        listed: false,
    });
    append(&server, &SignedEntry::sign_root(genesis, &root).unwrap()).await;
    let cert = EntryBody::ModeratorCert(Box::new(ModeratorCert {
        public: alice.public(),
        serial: 1,
        not_before_day: today() - 1,
        not_after_day: today() + 30,
        display_name: DisplayName::new("Alice".into()).unwrap(),
    }));
    let ack = append(&server, &SignedEntry::sign_root(cert, &root).unwrap()).await;
    let mut size = ack.first_index + u64::from(ack.leaves);

    // Live: what one post costs a reader with the channel open.
    let meter = FeedMeter::default();
    let mut live = reader(server.planes().client_config(), &meter, "live-reader").await;
    let mut conn = None;
    read_until(&mut live, &mut conn, size, Duration::from_secs(30)).await;
    // Within one moderator burst (16).
    const LIVE_POSTS: u64 = 12;
    let before = meter.lock().unwrap().clone();
    for seq in 1..=LIVE_POSTS {
        let entry = post(&channel, &alice, seq);
        let ack = append(&server, &entry).await;
        assert_eq!(ack.leaves, 1, "a post is one leaf");
        size += 1;
        read_until(&mut live, &mut conn, size, Duration::from_secs(30)).await;
    }
    let after = meter.lock().unwrap().clone();
    let (items, item_bytes) = (after.op(op::ITEM).0 - before.op(op::ITEM).0, after.op(op::ITEM).1 - before.op(op::ITEM).1);
    let (heads, head_bytes) = (after.op(op::CHECKPOINT).0 - before.op(op::CHECKPOINT).0, after.op(op::CHECKPOINT).1 - before.op(op::CHECKPOINT).1);
    let all = after.received_bytes - before.received_bytes;
    let cosignatures = cosignature_bytes(&server, size).await;
    let entry_len = post(&channel, &alice, 1).encode().len();
    println!(
        "live: {LIVE_POSTS} posts ({entry_len} B signed entry each): {items} ITEM = {item_bytes} B, {heads} CHECKPOINT = {head_bytes} B, \
         all messages {all} B = {} B per post; + {cosignatures} B cosignature list over HTTP per head",
        all / LIVE_POSTS
    );
    assert_eq!((items, item_bytes), (LIVE_POSTS, LIVE_POSTS * ITEM_TIER));
    assert!(heads <= LIVE_POSTS && head_bytes == heads * CHECKPOINT_TIER, "{heads} heads, {head_bytes} B");
    assert!(all <= LIVE_POSTS * (ITEM_TIER + CHECKPOINT_TIER), "{all} B for {LIVE_POSTS} posts");
    live.close_channel(conn.take().unwrap()).await;

    // Catch-up of a new account from leaf 0.
    let mut seq = LIVE_POSTS;
    for (i, total) in [1_000u64, 10_000].into_iter().enumerate() {
        let (database, key_dir, ports) = server.stop().await;
        let stored = Instant::now();
        store_posts(&database, &key_dir, &root.public(), &alice, seq + 1..=total).await;
        let stored = stored.elapsed();
        size += total - seq;
        seq = total;
        let restarted = Instant::now();
        server = ServerProcess::start(Options { existing: Some((database, key_dir)), ports: Some(ports), ..options() }).await;
        let restarted = restarted.elapsed();

        let meter = FeedMeter::default();
        let mut fresh = reader(server.planes().client_config(), &meter, &format!("new-reader-{i}")).await;
        let started = Instant::now();
        let mut conn = None;
        let opened = read_until(&mut fresh, &mut conn, size, Duration::from_secs(600)).await;
        let took = started.elapsed();
        let m = meter.lock().unwrap().clone();
        let state = fresh.export_state().unwrap().len();
        let counts = fresh.diagnostics().channel;
        println!(
            "catch-up from leaf 0 at {total} posts ({size} leaves): {} B in {} messages ({} ITEM = {} B, {} CHECKPOINT), \
             verified in {took:?} (debug={}); saved client state {state} B; Poste restart (re-checks the log) {restarted:?}; \
             test store {stored:?}",
            m.received_bytes,
            m.received_messages,
            m.op(op::ITEM).0,
            m.op(op::ITEM).1,
            m.op(op::CHECKPOINT).0,
            cfg!(debug_assertions),
        );
        assert_eq!(opened, 1, "caught up on one connection");
        assert_eq!(m.op(op::ITEM), (size, size * ITEM_TIER), "one ITEM per leaf, nothing replayed");
        assert_eq!((counts.refused_updates, counts.rejected_entries, counts.split_views), (0, 0, 0), "{counts:?}");
        fresh.close_channel(conn.take().unwrap()).await;
    }
    server.cleanup().await;
}

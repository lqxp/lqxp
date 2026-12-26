//! A write whose outcome the server never learns: PostgreSQL commits and
//! the connection drops before the answer, or the request is dropped
//! while it waits. What the planes hold in memory (the feed, the logs of
//! the channels, the transparency log) must follow the database again by
//! itself, and nothing may be signed over a tree that differs from it.
//!
//! PostgreSQL required (see `common`); the faults come from a proxy.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::dbproxy::{DbProxy, Fault};
use common::{pair, received, send, sync_until, Deposit, Options, Planes};
use qxp_core::channel::{split_into_leaves, ChannelId, ChannelText, DisplayName, EntryBody, Genesis, ModeratorCert, ModeratorId, Post, SignedEntry};
use qxp_core::kdf;
use qxp_core::merkle::{leaf_data_from_digest, ProofTree};
use qxp_core::sig::{IdentityKey, MlDsa44Key};
use qxp_core::translog::LogEntry;
use qxp_wire::body::ErrorCode;
use sqlx::Row;

/// Planes whose Poste and Vitrine reach the database through a proxy each.
async fn start(options: Options) -> (Planes, DbProxy, DbProxy) {
    let (mut database, key_dir) = Planes::create_migrated_databases().await;
    let (poste, vitrine) = (DbProxy::start(&database.poste).await, DbProxy::start(&database.vitrine).await);
    database.poste = poste.url(&database.poste);
    database.vitrine = vitrine.url(&database.vitrine);
    let planes = Planes::start(Options { existing: Some((database, key_dir)), ..options }).await;
    // The purge that runs at start commits too.
    tokio::time::sleep(Duration::from_millis(500)).await;
    (planes, poste, vitrine)
}

/// Waits until a signed checkpoint of the current epoch covers `end`, and
/// checks every stored checkpoint of the epoch against the stored items.
async fn checkpoints_match_the_items(planes: &Planes, end: u64) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let covered = loop {
        let now = planes.poste.hub.snapshot().await;
        if now.checkpoint.first_seq + now.checkpoint.tree_size >= end {
            break now;
        }
        assert!(Instant::now() < deadline, "no checkpoint covers {end}: {:?}", now.checkpoint);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let mut db = planes.poste_db().await;
    let epoch = i64::try_from(covered.epoch).unwrap();
    let mut tree = ProofTree::new();
    for row in sqlx::query("SELECT seq, label, sha256(envelope) AS digest FROM feed_items WHERE epoch = $1 ORDER BY seq").bind(epoch).fetch_all(&mut db).await.unwrap() {
        let seq = u64::try_from(row.get::<i64, _>("seq")).unwrap();
        assert_eq!(seq, covered.first_seq + tree.len(), "the stored items are contiguous");
        let label: [u8; 32] = row.get::<Vec<u8>, _>("label").try_into().unwrap();
        let digest: [u8; 32] = row.get::<Vec<u8>, _>("digest").try_into().unwrap();
        tree.push(leaf_data_from_digest(seq, &label, &digest)).unwrap();
    }
    for row in sqlx::query("SELECT tree_size, root FROM checkpoints WHERE epoch = $1").bind(epoch).fetch_all(&mut db).await.unwrap() {
        let size = u64::try_from(row.get::<i64, _>("tree_size")).unwrap();
        assert_eq!(row.get::<Vec<u8>, _>("root"), tree.root_at(size).unwrap(), "checkpoint of size {size}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_committed_without_an_answer_does_not_stop_the_feed() {
    let (planes, db, _) = start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    let hub = planes.poste.hub.clone();

    db.next_commit(Fault::LoseReply);
    let lost = Deposit::new();
    assert_eq!(lost.send(&hub).await, Err(ErrorCode::Unavailable));
    assert_eq!(db.fired(), 1);
    let next = Deposit::new().send(&hub).await.expect("the next deposit is taken");
    // The sender's retry gets the position its item has, and a signed
    // checkpoint covers it.
    let retried = lost.send(&hub).await.unwrap();
    assert!(retried < next, "{retried} then {next}");
    checkpoints_match_the_items(&planes, next + 1).await;

    // Messages between clients go on, and one that met the fault arrives.
    db.next_commit(Fault::LoseReply);
    let _ = alice.client.send_text(&alice.contact, "lost answer").await;
    let _ = alice.client.maintenance().await;
    assert_eq!(db.fired(), 2);
    sync_until(&mut alice.client, &mut alice.feed, "alice goes on", |_| true).await;
    send(&mut alice.client, &alice.contact, "after").await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(received(&bob.client, &bob.contact, "lost answer") && received(&bob.client, &bob.contact, "after")) {
        assert!(Instant::now() < deadline, "messages stopped: {:?}", bob.client.diagnostics());
        let _ = alice.client.maintenance().await;
        let _ = alice.client.sync_feed(&mut alice.feed, 100).await;
        let _ = bob.client.maintenance().await;
        let _ = bob.client.sync_feed(&mut bob.feed, 100).await;
    }
    planes.cleanup().await;
}

/// The deposit never reached the server, or its request was dropped while
/// the commit was under way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_rolled_back_or_dropped_does_not_stop_the_feed() {
    let (planes, db, _) = start(Options::default()).await;
    let hub = planes.poste.hub.clone();
    let first = Deposit::new().send(&hub).await.unwrap();

    db.next_commit(Fault::LoseCommit);
    let lost = Deposit::new();
    assert_eq!(lost.send(&hub).await, Err(ErrorCode::Unavailable));
    let second = Deposit::new().send(&hub).await.unwrap();
    assert_eq!(second, first + 1, "a deposit rolled back leaves no hole");
    // Nothing was spent: the same deposit is taken now.
    assert_eq!(lost.send(&hub).await.unwrap(), second + 1);

    db.next_commit(Fault::DelayReply(Duration::from_millis(700)));
    let dropped = Deposit::new();
    assert!(tokio::time::timeout(Duration::from_millis(300), dropped.send(&hub)).await.is_err(), "dropped while it waits");
    assert_eq!(db.fired(), 2);
    let next = Deposit::new().send(&hub).await.expect("the next deposit is taken");
    assert_eq!(dropped.send(&hub).await.unwrap(), next - 1);
    checkpoints_match_the_items(&planes, next + 1).await;
    planes.cleanup().await;
}

/// With no deposit after it, the lost one is still covered by a
/// checkpoint: the checkpointer catches up by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_covers_a_lost_deposit_without_another_one() {
    let (planes, db, _) = start(Options::default()).await;
    let first = Deposit::new().send(&planes.poste.hub).await.unwrap();
    db.next_commit(Fault::LoseReply);
    assert_eq!(Deposit::new().send(&planes.poste.hub).await, Err(ErrorCode::Unavailable));
    checkpoints_match_the_items(&planes, first + 2).await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_committed_without_an_answer_does_not_stop_the_feed() {
    let (planes, db, _) = start(Options { epoch_max_items: 16, ..Options::default() }).await;
    let hub = planes.poste.hub.clone();
    db.commit_of("INSERT INTO feed_epochs (epoch, first_seq) VALUES ($1", Fault::LoseReply);
    let mut last = 0;
    for _ in 0..16 {
        last = Deposit::new().send(&hub).await.unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    while db.fired() == 0 {
        assert!(Instant::now() < deadline, "no rotation met the fault");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    while hub.snapshot().await.epoch == 0 {
        assert!(Instant::now() < deadline, "the epoch never rotates");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let after = hub.snapshot().await;
    assert_eq!((after.epoch, after.first_seq), (1, last + 1));
    // The new epoch starts with its empty checkpoint, takes deposits and
    // rotates in turn.
    assert!(hub.stored_checkpoint(1, false).await.unwrap().is_some());
    for _ in 0..16 {
        last = Deposit::new().send(&hub).await.unwrap();
    }
    while hub.snapshot().await.epoch == 1 {
        assert!(Instant::now() < deadline, "the next epoch never rotates");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let next = Deposit::new().send(&hub).await.unwrap();
    assert_eq!(next, last + 1);
    checkpoints_match_the_items(&planes, next + 1).await;
    planes.cleanup().await;
}

fn genesis(root: &IdentityKey) -> Vec<u8> {
    let body = Genesis {
        created_day: qxp_planes::today(),
        name: DisplayName::new("News".into()).unwrap(),
        description: ChannelText::new("News of the tests.".into()).unwrap(),
        listed: true,
    };
    SignedEntry::sign_root(EntryBody::Genesis(body), root).unwrap().encode()
}

fn cert(root: &IdentityKey, key: &MlDsa44Key) -> Vec<u8> {
    let body = ModeratorCert {
        public: key.public(),
        serial: 1,
        not_before_day: qxp_planes::today() - 1,
        not_after_day: qxp_planes::today() + 30,
        display_name: DisplayName::new("Owner".into()).unwrap(),
    };
    SignedEntry::sign_root(EntryBody::ModeratorCert(Box::new(body)), root).unwrap().encode()
}

fn post(id: &ChannelId, key: &MlDsa44Key, seq: u64) -> Vec<u8> {
    let post = Post { moderator: ModeratorId(key.key_id()), seq, day: qxp_planes::today(), reply_to: None, text: ChannelText::new(format!("post {seq}")).unwrap() };
    SignedEntry::sign_moderator(EntryBody::Post(post), id, key).unwrap().encode()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_post_committed_without_an_answer_does_not_stop_the_channel() {
    let root = IdentityKey::generate().unwrap();
    let id = ChannelId::of_root(&root.public());
    let (planes, db, _) = start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
    let hub = planes.poste.channel.clone().unwrap();
    let key = MlDsa44Key::generate().unwrap();
    for entry in [genesis(&root), cert(&root, &key), post(&id, &key, 1)] {
        hub.append(&entry).await.unwrap();
    }
    let before = hub.size().await;

    db.next_commit(Fault::LoseReply);
    assert_eq!(hub.append(&post(&id, &key, 2)).await.unwrap_err().0, ErrorCode::Unavailable);
    assert_eq!(db.fired(), 1);
    let ack = hub.append(&post(&id, &key, 3)).await.expect("the next post is taken");
    assert_eq!(ack.first_index, before + 1, "after the post whose answer was lost");
    // It is in the log: again, it is refused as a replay.
    assert_eq!(hub.append(&post(&id, &key, 2)).await.unwrap_err().0, ErrorCode::Conflict);

    // One rolled back leaves nothing; the heartbeat signs what is stored.
    db.next_commit(Fault::LoseCommit);
    assert_eq!(hub.append(&post(&id, &key, 4)).await.unwrap_err().0, ErrorCode::Unavailable);
    hub.heartbeat().await.unwrap();
    assert_eq!(hub.append(&post(&id, &key, 4)).await.unwrap().first_index, before + 2);
    db.next_commit(Fault::LoseReply);
    assert_eq!(hub.append(&post(&id, &key, 5)).await.unwrap_err().0, ErrorCode::Unavailable);
    hub.heartbeat().await.unwrap();
    assert_eq!(hub.size().await, before + 4);

    // The stored log and its last head are whole: a restart takes them.
    let keys = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap();
    let pool = qxp_planes::db::connect(&planes.config.poste_db, qxp_planes::db::Schema::Poste, 2).await.unwrap();
    let settings = qxp_planes::poste::channel::LogSettings { max_logs: 0, in_memory: 1, limits: Default::default() };
    let store = qxp_planes::poste::channel::LogStore::start(pool, 2, Some(root.public()), keys.channel, planes.key_dir.clone(), Vec::new(), settings).await.unwrap();
    assert_eq!(store.default_channel().unwrap().size().await, before + 4);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_created_without_an_answer_is_usable() {
    let (planes, db, _) = start(Options::default()).await;
    let root = IdentityKey::generate().unwrap();
    let id = ChannelId::of_root(&root.public());
    let key = MlDsa44Key::generate().unwrap();
    db.next_commit(Fault::LoseReply);
    let first = genesis(&root);
    assert_eq!(planes.poste.logs.append(&root.public(), &first).await.unwrap_err().0, ErrorCode::Unavailable);
    assert_eq!(db.fired(), 1);
    // The owner's retry finds the channel created.
    assert_eq!(planes.poste.logs.append(&root.public(), &genesis(&root)).await.unwrap_err().0, ErrorCode::Conflict);
    let stored = u64::try_from(split_into_leaves(&first).unwrap().len()).unwrap();
    let ack = planes.poste.logs.append(&root.public(), &cert(&root, &key)).await.unwrap();
    assert_eq!(ack.first_index, stored, "the genesis is stored once");
    planes.poste.logs.append(&root.public(), &post(&id, &key, 1)).await.unwrap();
    assert_eq!(planes.poste.logs.listed(), vec![id]);
    planes.cleanup().await;
}

async fn poste_health(planes: &Planes) -> u16 {
    let base = planes.ws_base.replacen("ws", "http", 1);
    reqwest::get(format!("{base}/v2/poste/healthz")).await.unwrap().status().as_u16()
}

async fn poste_health_becomes(planes: &Planes, status: u16) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while poste_health(planes).await != status {
        assert!(Instant::now() < deadline, "the health of the Poste does not become {status}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The request of a post is dropped and its commit reaches the database
/// only later: the next post waits for it and comes after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_post_committed_late_is_waited_for() {
    let root = IdentityKey::generate().unwrap();
    let id = ChannelId::of_root(&root.public());
    let (planes, db, _) = start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
    let hub = planes.poste.channel.clone().unwrap();
    let key = MlDsa44Key::generate().unwrap();
    for entry in [genesis(&root), cert(&root, &key), post(&id, &key, 1)] {
        hub.append(&entry).await.unwrap();
    }
    let before = hub.size().await;
    db.next_commit(Fault::HoldCommit(Duration::from_millis(1_500)));
    let held = post(&id, &key, 2);
    tokio::select! {
        _ = hub.append(&held) => panic!("answered before the commit"),
        () = async { while db.fired() == 0 { tokio::time::sleep(Duration::from_millis(5)).await; } } => {}
    }
    let ack = hub.append(&post(&id, &key, 3)).await.expect("the next post is taken");
    assert_eq!(ack.first_index, before + 1);
    assert_eq!(hub.append(&held).await.unwrap_err().0, ErrorCode::Conflict, "it was stored first");
    planes.cleanup().await;
}

/// Loses the answer to post 2 of `hub` and changes it in the database: the
/// channel cannot be settled. The future returned puts it right.
async fn lose_and_change_a_post(
    planes: &Planes,
    db: &DbProxy,
    hub: &std::sync::Arc<qxp_planes::poste::channel::ChannelHub>,
    key: &MlDsa44Key,
) -> impl std::future::Future<Output = ()> {
    let id = hub.channel();
    let idx = i64::try_from(hub.size().await).unwrap();
    db.next_commit(Fault::LoseReply);
    let lost = tokio::spawn({
        let (hub, entry) = (hub.clone(), post(&id, key, 2));
        async move { hub.append(&entry).await }
    });
    while db.fired() == 0 {
        tokio::task::yield_now().await;
    }
    db.down(true);
    assert!(lost.await.unwrap().is_err());
    let mut admin = planes.database.admin().await;
    let leaf: Vec<u8> = sqlx::query("SELECT leaf FROM poste.log_leaves WHERE log = $1 AND idx = $2").bind(&id.0[..]).bind(idx).fetch_one(&mut admin).await.unwrap().get("leaf");
    let mut changed = leaf.clone();
    *changed.last_mut().unwrap() ^= 1;
    let write = move |bytes: Vec<u8>| sqlx::query("UPDATE poste.log_leaves SET leaf = $3 WHERE log = $1 AND idx = $2").bind(id.0.to_vec()).bind(idx).bind(bytes);
    write(changed).execute(&mut admin).await.unwrap();
    db.down(false);
    async move {
        write(leaf).execute(&mut admin).await.unwrap();
    }
}

/// A default channel that cannot be settled: the heads of the others are
/// signed again all the same, and it is read again less and less often.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_default_channel_holds_up_no_other() {
    let root = IdentityKey::generate().unwrap();
    let id = ChannelId::of_root(&root.public());
    let (planes, db, _) = start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
    let hub = planes.poste.channel.clone().unwrap();
    let key = MlDsa44Key::generate().unwrap();
    for entry in [genesis(&root), cert(&root, &key), post(&id, &key, 1)] {
        hub.append(&entry).await.unwrap();
    }
    let other = IdentityKey::generate().unwrap();
    planes.poste.logs.append(&other.public(), &genesis(&other)).await.unwrap();
    let mut admin = planes.database.admin().await;
    let head = "SELECT checkpoint FROM poste.log_heads WHERE log = $1 ORDER BY tree_size DESC LIMIT 1";
    let other_id = ChannelId::of_root(&other.public());
    let before: Vec<u8> = sqlx::query_scalar(head).bind(&other_id.0[..]).fetch_one(&mut admin).await.unwrap();
    let _repair = lose_and_change_a_post(&planes, &db, &hub, &key).await;
    // The connections of the pool are new.
    let deadline = Instant::now() + Duration::from_secs(10);
    let first = loop {
        let (code, wait) = hub.append(&post(&id, &key, 3)).await.unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable);
        if wait > 0 || Instant::now() > deadline {
            break wait;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let heartbeat = planes.poste.logs.heartbeat().await;
    let after: Vec<u8> = sqlx::query_scalar(head).bind(&other_id.0[..]).fetch_one(&mut admin).await.unwrap();
    let mut wrong = Vec::new();
    if before == after {
        wrong.push(format!("the head of the other channel was not signed again: {heartbeat:?}"));
    }
    if !(1..=10_000).contains(&first) {
        wrong.push(format!("read again at once, not after 10 s: {first}"));
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (_, wait) = hub.append(&post(&id, &key, 3)).await.unwrap_err();
        if wait > 10_000 {
            break;
        }
        if Instant::now() > deadline {
            wrong.push(format!("the wait does not grow: {wait}"));
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    planes.cleanup().await;
}

/// A post dropped with its process is still being committed when the next
/// one reads the log: it waits for the outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_is_loaded_after_the_posts_under_way() {
    let root = IdentityKey::generate().unwrap();
    let id = ChannelId::of_root(&root.public());
    let (planes, db, _) = start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
    let hub = planes.poste.channel.clone().unwrap();
    let key = MlDsa44Key::generate().unwrap();
    for entry in [genesis(&root), cert(&root, &key), post(&id, &key, 1)] {
        hub.append(&entry).await.unwrap();
    }
    let before = hub.size().await;
    // Not through the proxy, as another process.
    let direct = planes.database.poste.rsplit_once('/').unwrap().0.rsplit_once('@').unwrap().0.to_owned();
    let host = common::admin_url().rsplit_once('@').unwrap().1.split('/').next().unwrap().to_owned();
    let pool = qxp_planes::db::connect(&format!("{direct}@{host}/{}", planes.database.name), qxp_planes::db::Schema::Poste, 2).await.unwrap();
    db.next_commit(Fault::HoldCommit(Duration::from_millis(1_500)));
    let held = post(&id, &key, 2);
    tokio::select! {
        _ = hub.append(&held) => panic!("answered before the commit"),
        () = async { while db.fired() == 0 { tokio::time::sleep(Duration::from_millis(5)).await; } } => {}
    }
    let keys = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap();
    let settings = qxp_planes::poste::channel::LogSettings { max_logs: 0, in_memory: 1, limits: Default::default() };
    let store = qxp_planes::poste::channel::LogStore::start(pool, 2, Some(root.public()), keys.channel, planes.key_dir.clone(), Vec::new(), settings).await.unwrap();
    assert_eq!(store.default_channel().unwrap().size().await, before + 1, "the post under way is in the log");
    planes.cleanup().await;
}

/// The feed cannot be brought back to the database: the Poste says so in
/// its health, and no more once it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsettled_feed_shows_in_the_health() {
    let (planes, db, _) = start(Options::default()).await;
    let hub = planes.poste.hub.clone();
    let first = Deposit::new().send(&hub).await.unwrap();
    poste_health_becomes(&planes, 200).await;
    db.next_commit(Fault::LoseReply);
    let lost = tokio::spawn({
        let hub = hub.clone();
        async move { Deposit::new().send(&hub).await }
    });
    while db.fired() == 0 {
        tokio::task::yield_now().await;
    }
    db.down(true);
    assert!(lost.await.unwrap().is_err());
    let mut admin = planes.database.admin().await;
    let flip = "UPDATE poste.feed_items SET envelope = set_byte(envelope, 0, get_byte(envelope, 0) # 1) WHERE seq = $1";
    let seq = i64::try_from(first).unwrap();
    sqlx::query(flip).bind(seq).execute(&mut admin).await.unwrap();
    db.down(false);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(poste_health(&planes).await, 503, "healthy with a feed that takes nothing");
    sqlx::query(flip).bind(seq).execute(&mut admin).await.unwrap();
    poste_health_becomes(&planes, 200).await;
    assert_eq!(Deposit::new().send(&hub).await.unwrap(), first + 2);
    planes.cleanup().await;
}

/// A channel whose memory cannot be brought back to the database shows in
/// the health of the Poste, and is settled by itself once it can be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsettled_channel_shows_in_the_health() {
    let root = IdentityKey::generate().unwrap();
    let id = ChannelId::of_root(&root.public());
    let (planes, db, _) = start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
    let hub = planes.poste.channel.clone().unwrap();
    let key = MlDsa44Key::generate().unwrap();
    for entry in [genesis(&root), cert(&root, &key), post(&id, &key, 1)] {
        hub.append(&entry).await.unwrap();
    }
    let before = hub.size().await;
    poste_health_becomes(&planes, 200).await;
    let repair = lose_and_change_a_post(&planes, &db, &hub, &key).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(poste_health(&planes).await, 503, "healthy with a channel that takes nothing");
    repair.await;
    // Nobody posts: it is settled all the same.
    poste_health_becomes(&planes, 200).await;
    assert_eq!(hub.size().await, before + 1);
    planes.cleanup().await;
}

/// Settling a channel reads all of it: the others do not wait for that.
/// Prints how long it took.
async fn another_channel_goes_on_during_the_replay_of(posts: u64) {
    let root = IdentityKey::generate().unwrap();
    let id = ChannelId::of_root(&root.public());
    let planes = Planes::start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
    let hub = planes.poste.channel.clone().unwrap();
    let key = MlDsa44Key::generate().unwrap();
    let first = [genesis(&root), cert(&root, &key)];
    for entry in &first {
        hub.append(entry).await.unwrap();
    }
    let size = hub.size().await;
    let other = IdentityKey::generate().unwrap();
    let other_genesis = genesis(&other);

    // Posts stored behind the back of the hub, under a head of the Poste.
    let mut leaves: Vec<Vec<u8>> = first.iter().flat_map(|e| split_into_leaves(e).unwrap()).collect();
    leaves.extend((1..=posts).flat_map(|seq| split_into_leaves(&post(&id, &key, seq)).unwrap()));
    let mut tree = qxp_core::merkle::CompactRange::new();
    for leaf in &leaves {
        tree.append(qxp_core::merkle::leaf_hash(leaf)).unwrap();
    }
    let signer = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap().channel;
    let head = signer.sign(&id, tree.size(), tree.root(), qxp_planes::now_ms()).unwrap().encode();
    let mut admin = planes.database.admin().await;
    for (n, chunk) in leaves[usize::try_from(size).unwrap()..].chunks(1_000).enumerate() {
        sqlx::query("INSERT INTO poste.log_leaves (log, idx, leaf) SELECT $1, $2 + i - 1, leaf FROM unnest($3::bytea[]) WITH ORDINALITY AS t (leaf, i)")
            .bind(&id.0[..])
            .bind(i64::try_from(size).unwrap() + i64::try_from(n).unwrap() * 1_000)
            .bind(chunk.to_vec())
            .execute(&mut admin)
            .await
            .unwrap();
    }
    let total = tree.size();
    drop(leaves);
    sqlx::query("INSERT INTO poste.log_heads (log, tree_size, checkpoint) VALUES ($1, $2, $3)")
        .bind(&id.0[..])
        .bind(i64::try_from(total).unwrap())
        .bind(head)
        .execute(&mut admin)
        .await
        .unwrap();

    // The next post finds its place taken: the log is read again.
    assert!(hub.append(&post(&id, &key, 1)).await.is_err());
    let begun = Instant::now();
    let settled = tokio::spawn({
        let hub = hub.clone();
        async move { (hub.heartbeat().await, begun.elapsed()) }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    planes.poste.logs.append(&other.public(), &other_genesis).await.expect("the other channel is created");
    // From the start: a replay on a worker of the runtime can hold up the
    // timer of the sleep itself.
    let waited = begun.elapsed();
    let (result, replay) = settled.await.unwrap();
    result.unwrap();
    println!("replay of {total} leaves: {replay:?}; another channel was created after {waited:?}");
    assert_eq!(hub.size().await, total);
    assert!(waited < replay / 2, "another channel was created {waited:?} into a replay of {replay:?}");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_read_again_does_not_hold_up_the_others() {
    another_channel_goes_on_during_the_replay_of(16_384).await;
}

/// A measure (a full log), not a check of every run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measure: 65,500 posts, about 200 MB"]
async fn measure_the_replay_of_a_full_channel() {
    another_channel_goes_on_during_the_replay_of(65_500).await;
}

fn audit_head(size: u64) -> Vec<u8> {
    LogEntry::AdminAuditHead { size, head: [9; 32] }.encode()
}

async fn vitrine_health(planes: &Planes) -> u16 {
    reqwest::get(format!("{}/v2/vitrine/healthz", planes.vitrine_base)).await.unwrap().status().as_u16()
}

/// Waits until the Vitrine says it is healthy again, by itself.
async fn vitrine_recovers(planes: &Planes) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while vitrine_health(planes).await != 200 {
        assert!(Instant::now() < deadline, "the Vitrine stays unhealthy");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The head served is the stored one of its size, and its root is that of
/// the stored entries.
async fn head_matches_the_entries(planes: &Planes) -> u64 {
    let head = planes.vitrine.head().await;
    head.verify(&planes.vitrine.log_key()).unwrap();
    let mut db = planes.database.admin().await;
    let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
    for row in sqlx::query("SELECT entry FROM vitrine.log_entries ORDER BY idx").fetch_all(&mut db).await.unwrap() {
        tree.push(row.get("entry")).unwrap();
    }
    assert_eq!((head.tree_size, head.root), (tree.len(), tree.root()));
    let row = sqlx::query("SELECT time_ms, signature FROM vitrine.log_heads WHERE tree_size = $1").bind(i64::try_from(head.tree_size).unwrap()).fetch_one(&mut db).await.unwrap();
    assert_eq!(row.get::<i64, _>("time_ms"), i64::try_from(head.time_ms).unwrap(), "one head for one size");
    assert_eq!(row.get::<Vec<u8>, _>("signature"), head.signature, "one head for one size");
    head.tree_size
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_publication_committed_without_an_answer_does_not_stop_the_log() {
    let (planes, _, db) = start(Options::default()).await;
    let before = head_matches_the_entries(&planes).await;
    assert_eq!(vitrine_health(&planes).await, 200);

    db.next_commit(Fault::LoseReply);
    assert!(planes.vitrine.publish(&audit_head(1)).await.is_err());
    assert_eq!(db.fired(), 1);
    // The stored head of that size is the only one ever signed for it.
    let mut admin = planes.database.admin().await;
    let stored: Vec<u8> = sqlx::query("SELECT signature FROM vitrine.log_heads WHERE tree_size = $1")
        .bind(i64::try_from(before + 1).unwrap()).fetch_one(&mut admin).await.unwrap().get("signature");
    vitrine_recovers(&planes).await;
    assert_eq!(head_matches_the_entries(&planes).await, before + 1);
    assert_eq!(planes.vitrine.head().await.signature, stored);
    assert_eq!(planes.vitrine.publish(&audit_head(1)).await, Ok(before), "the retry finds its entry");
    assert_eq!(planes.vitrine.publish(&audit_head(2)).await, Ok(before + 1));

    // A commit that never arrived, then a request dropped while it waits.
    db.next_commit(Fault::LoseCommit);
    assert!(planes.vitrine.publish(&audit_head(3)).await.is_err());
    assert_eq!(planes.vitrine.publish(&audit_head(4)).await, Ok(before + 2));
    db.next_commit(Fault::DelayReply(Duration::from_millis(1_500)));
    // In a debug build the signature of the head alone takes a while.
    let entry = audit_head(5);
    let publication = planes.vitrine.publish(&entry);
    tokio::select! {
        _ = publication => panic!("answered before the delay"),
        () = async { while db.fired() < 3 { tokio::time::sleep(Duration::from_millis(10)).await; } } => {}
    }
    assert_eq!(planes.vitrine.publish(&audit_head(6)).await, Ok(before + 4), "after the dropped one, which was logged");
    assert_eq!(head_matches_the_entries(&planes).await, before + 5);
    vitrine_recovers(&planes).await;
    planes.cleanup().await;
}

/// The head cannot be stored: the publication fails, the Vitrine says it
/// is not healthy as long as that lasts, and works again by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_publication_is_reported_and_recovers() {
    let (planes, _, _db) = start(Options::default()).await;
    let before = head_matches_the_entries(&planes).await;
    let mut admin = planes.database.admin().await;
    for ddl in [
        "CREATE FUNCTION vitrine.refuse_head() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'disk full'; END $$",
        "CREATE TRIGGER refuse_head BEFORE INSERT ON vitrine.log_heads FOR EACH ROW EXECUTE FUNCTION vitrine.refuse_head()",
    ] {
        sqlx::query(ddl).execute(&mut admin).await.unwrap();
    }
    assert!(planes.vitrine.publish(&audit_head(1)).await.is_err());
    // Nothing that failed is served as part of the log.
    assert!(planes.vitrine.entries(before, 8).await.is_empty(), "an entry never logged is served");
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        assert_eq!(vitrine_health(&planes).await, 503, "healthy while nothing can be published");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    sqlx::query("DROP TRIGGER refuse_head ON vitrine.log_heads").execute(&mut admin).await.unwrap();
    vitrine_recovers(&planes).await;
    assert_eq!(planes.vitrine.publish(&audit_head(2)).await, Ok(before));
    assert_eq!(head_matches_the_entries(&planes).await, before + 1);
    planes.cleanup().await;
}

/// The database that comes back is not the one the log was read from:
/// nothing more is signed, and the Vitrine stays unhealthy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_database_is_not_signed_after_a_lost_answer() {
    let (planes, _, db) = start(Options::default()).await;
    let before = planes.vitrine.head().await;
    db.next_commit(Fault::LoseReply);
    let lost = tokio::spawn({
        let vitrine = planes.vitrine.clone();
        async move { vitrine.publish(&audit_head(1)).await }
    });
    while db.fired() == 0 {
        tokio::task::yield_now().await;
    }
    db.down(true);
    assert!(lost.await.unwrap().is_err());
    let mut admin = planes.database.admin().await;
    let changed = sqlx::query("UPDATE vitrine.log_entries SET entry = $2 WHERE idx = $1")
        .bind(i64::try_from(before.tree_size).unwrap())
        .bind(audit_head(99))
        .execute(&mut admin)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    db.down(false);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(planes.vitrine.publish(&audit_head(2)).await.is_err(), "signed over entries no head covers");
    assert_eq!(vitrine_health(&planes).await, 503);
    assert_eq!(planes.vitrine.head().await.tree_size, before.tree_size, "the last sure head stays");
    let heads: i64 = sqlx::query("SELECT count(*) AS n FROM vitrine.log_heads WHERE tree_size > $1")
        .bind(i64::try_from(before.tree_size).unwrap()).fetch_one(&mut admin).await.unwrap().get("n");
    assert_eq!(heads, 1);
    planes.cleanup().await;
}

/// The same for the epochs of the key-transparency map.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_map_epoch_committed_without_an_answer_does_not_stop_the_map() {
    let (planes, _, db) = start(Options::default()).await;
    planes.vitrine.put_contact_key(&[1; 32], &[11; 32]).await.unwrap();
    db.next_commit(Fault::LoseReply);
    assert!(planes.vitrine.close_kt_epoch().await.is_err());
    assert_eq!(db.fired(), 1);
    vitrine_recovers(&planes).await;
    head_matches_the_entries(&planes).await;
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(None), "the epoch was closed");
    planes.vitrine.put_contact_key(&[2; 32], &[22; 32]).await.unwrap();
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(Some(2)));

    // Dropped while it waits: the map holds both labels once.
    planes.vitrine.put_contact_key(&[3; 32], &[33; 32]).await.unwrap();
    db.next_commit(Fault::DelayReply(Duration::from_millis(1_500)));
    tokio::select! {
        _ = planes.vitrine.close_kt_epoch() => panic!("answered before the delay"),
        () = async { while db.fired() < 2 { tokio::time::sleep(Duration::from_millis(10)).await; } } => {}
    }
    planes.vitrine.put_contact_key(&[4; 32], &[44; 32]).await.unwrap();
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(Some(4)));
    head_matches_the_entries(&planes).await;
    // A witness replays every epoch: the roots logged are those of the map.
    let dir = std::env::temp_dir().join(format!("qxp-lost-{}", hex::encode(kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let witness = qxp_planes::witness::Witness::new(
        qxp_planes::witness::local_key(&planes.key_dir).unwrap(),
        planes.vitrine.log_key().to_vec(),
        &planes.vitrine_base,
        dir.join("witness.json"),
    )
    .unwrap();
    witness.step().await.unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    planes.cleanup().await;
}

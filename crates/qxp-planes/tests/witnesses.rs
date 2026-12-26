//! Independent witnesses (`qxp-witness`) in front of the real planes: the
//! Poste pushes its anchor checkpoints to them, they pull log heads, and a
//! client requiring 3 of 4 trusts what they cosigned, with
//! one witness down, and nothing past an anchor once a second one is
//! gone; a forked checkpoint gets no honest cosignature, so one corrupt
//! witness and the operator cannot show it, and the operator's own
//! witness key forges nothing a client counts. A witness that missed the
//! end of an epoch is brought back, one that saw another history is not
//! (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{Deposit, Options, Planes, Proxy};
use sqlx::Row;
use qxp_core::merkle::ProofTree;
use qxp_core::translog::WitnessPolicy;
use qxp_planes::witness::node::Node;
use qxp_planes::witness::{self, FeedPusher, FeedWitness};

/// Period of the cosigned anchors in these tests.
const ANCHOR_MS: u64 = 2_000;

/// Reads `peer`'s feed for `ms`, reconnecting when needed.
async fn run_for(peer: &mut common::Peer, ms: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    while tokio::time::Instant::now() < deadline {
        let _ = peer.client.maintenance().await;
        if let Ok(qxp_core::client::feedconn::FeedStatus::Reconnect) = peer.client.sync_feed(&mut peer.feed, 200).await {
            peer.feed = peer.client.connect_feed().await.unwrap();
        }
    }
}

struct External {
    key: String,
    url: String,
    pulls: Option<tokio::task::AbortHandle>,
    proxy: Option<Proxy>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_require_three_of_four_independent_witnesses() {
    let dir = std::env::temp_dir().join(format!("qxp-witnesses-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    // Witnesses 0, 1 and 2 are up (1 behind a proxy, to take it down
    // later); witness 3 never answers.
    let mut listeners = Vec::new();
    let mut externals = Vec::new();
    for i in 0..4 {
        let key = B64.encode(witness::load_key(&dir.join(format!("w{i}.key")), true).unwrap().public());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (url, proxy) = match i {
            1 => {
                let proxy = Proxy::start(addr).await;
                (format!("http://{}", proxy.addr), Some(proxy))
            }
            _ => (format!("http://{addr}"), None),
        };
        listeners.push((i != 3).then_some(listener));
        externals.push(External { key, url, pulls: None, proxy });
    }
    // Cosigned anchors every 2 s: one passes uncosigned soon after the
    // second witness is gone.
    let planes = Planes::start(Options {
        witnesses: externals.iter().map(|w| w.key.clone()).collect(),
        feed_witnesses: externals.iter().map(|w| w.url.clone()).collect(),
        checkpoint_push_ms: 500,
        witness_anchor_ms: Some(ANCHOR_MS),
        ..Options::default()
    })
    .await;
    for (i, listener) in listeners.into_iter().enumerate() {
        if let Some(listener) = listener {
            externals[i].pulls = Some(common::start_witness(&planes, &dir, i, listener).await);
        }
    }
    // What `client-config` serves: the independent witnesses, 3 of them.
    let (keys, threshold) = planes.config.client_witnesses().unwrap();
    assert_eq!((keys.len(), threshold), (4, 3));
    assert!(!keys.contains(&B64.encode(witness::local_key(&planes.key_dir).unwrap().public())), "the local witness is not counted");
    let mut strict = planes.client_config();
    strict.witnesses = keys.clone();
    strict.witness_threshold = threshold;

    let (mut alice, mut bob) = common::pair_with_config(&planes, strict.clone()).await;
    // Past several anchors: the message is shown only past one that 3 of
    // 4 cosigned.
    run_for(&mut bob, 3 * ANCHOR_MS).await;
    common::send(&mut alice.client, &alice.contact, "three of four").await;
    common::sync_until(&mut bob.client, &mut bob.feed, "bob trusts a 3-of-4 checkpoint", |c| common::received(c, &bob.contact, "three of four")).await;
    let witnessed = bob.client.state().ext.witnessed_size;
    assert!(witnessed > 0, "the log view is 3-of-4 cosigned");
    assert!(planes.poste.hub.witness_misses.load(std::sync::atomic::Ordering::Relaxed) > 0, "the witness that is down is counted");

    // Witness 1 goes down too: two independent cosignatures are not
    // enough. Once an anchor passed without them, nothing after it is
    // trusted (what came before it was, on the Poste's signature and
    // the consistency with the anchor before).
    externals[1].pulls.take().unwrap().abort();
    let proxy = externals[1].proxy.as_ref().unwrap();
    proxy.refuse(true);
    proxy.kill("");
    run_for(&mut bob, 2 * ANCHOR_MS).await;
    common::send(&mut alice.client, &alice.contact, "two of four").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < deadline {
        let _ = bob.client.maintenance().await;
        if let Ok(qxp_core::client::feedconn::FeedStatus::Reconnect) = bob.client.sync_feed(&mut bob.feed, 500).await {
            bob.feed = bob.client.connect_feed().await.unwrap();
        }
        assert!(!common::received(&bob.client, &bob.contact, "two of four"), "shown under two independent cosignatures");
    }
    assert_eq!(bob.client.diagnostics().last_error.as_deref(), Some("checkpoint without enough witness cosignatures"));

    // It answers again: the next anchor is cosigned and the message
    // appears.
    proxy.refuse(false);
    common::sync_until(&mut bob.client, &mut bob.feed, "bob gets it once 3 witnesses answer", |c| common::received(c, &bob.contact, "two of four")).await;
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The operator signs a second checkpoint of the same size with the Poste
/// key and pushes it: the honest witnesses refuse it. With one lying
/// witness, and even an honest one shown only the fork from the start, the
/// fork carries two valid cosignatures of the three clients require (with
/// 2 of 3 that was a split view).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forked_feed_checkpoint_gets_no_honest_cosignature() {
    let dir = std::env::temp_dir().join(format!("qxp-witnesses-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let mut urls = Vec::new();
    let mut keys = Vec::new();
    let mut listeners = Vec::new();
    for i in 0..3 {
        keys.push(B64.encode(witness::load_key(&dir.join(format!("w{i}.key")), true).unwrap().public()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.push(format!("http://{}", listener.local_addr().unwrap()));
        listeners.push(listener);
    }
    let liar = witness::load_key(&dir.join("liar.key"), true).unwrap();
    keys.push(B64.encode(liar.public()));
    let planes = Planes::start(Options {
        witnesses: keys.clone(),
        feed_witnesses: urls.clone(),
        checkpoint_push_ms: 500,
        witness_anchor_ms: Some(ANCHOR_MS),
        ..Options::default()
    })
    .await;
    for (i, listener) in listeners.into_iter().enumerate() {
        common::start_witness(&planes, &dir, i, listener).await;
    }
    // A message, so that the honest witnesses cosign a non-empty head.
    let (mut alice, mut bob) = common::pair(&planes).await;
    common::send(&mut alice.client, &alice.contact, "before the fork").await;
    common::sync_until(&mut bob.client, &mut bob.feed, "bob gets it", |c| common::received(c, &bob.contact, "before the fork")).await;
    let policy = WitnessPolicy::new(&keys, 3).unwrap();
    let pushers: Vec<FeedPusher> = urls.iter().map(|u| FeedPusher::new(u).unwrap()).collect();
    // The latest head the honest witnesses cosigned, read back from them.
    let mut latest = None;
    for _ in 0..100 {
        let answer: serde_json::Value = reqwest::get(format!("{}/latest", urls[0])).await.unwrap().json().await.unwrap();
        if let Some(cp) = answer["feed"]["checkpoint"].as_str() {
            let cp = qxp_core::checkpoint::SignedCheckpoint::decode_unverified(&B64.decode(cp).unwrap()).unwrap();
            if cp.tree_size > 0 {
                latest = Some(cp);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let honest = latest.expect("the witnesses cosigned a non-empty checkpoint");
    let signer = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap().checkpoint;
    let mut other = ProofTree::new();
    for i in 0..honest.tree_size {
        other.push(qxp_core::merkle::leaf_data_from_digest(honest.first_seq + i, &[0xee; 32], &[0xee; 32])).unwrap();
    }
    let forked = signer.sign(honest.feed_id, honest.epoch, honest.first_seq, honest.tree_size, other.root(), qxp_planes::now_ms()).unwrap();
    for p in &pushers {
        // The first push learns the size the witness holds (409); the
        // second is checked against it and refused.
        assert!(p.push(&forked, 0, &[]).await.is_err(), "an honest witness cosigned a fork");
        assert!(p.held_size(forked.epoch) >= honest.tree_size);
        assert!(p.push(&forked, p.held_size(forked.epoch), &[]).await.is_err(), "an honest witness cosigned a fork");
    }
    let lie = qxp_core::translog::CosignatureJson {
        witness: B64.encode(liar.public()),
        time_ms: 1,
        signature: B64.encode(liar.sign(&qxp_core::checkpoint::feed_cosigned_message(&forked, 1), qxp_core::checkpoint::FEED_COSIGNATURE_SIG_CONTEXT).unwrap()),
    };
    assert!(policy.check_checkpoint(&forked, std::slice::from_ref(&lie)).is_err(), "split view caught");
    // Witness 2 as if the operator had shown it only the fork: same key,
    // empty state. The fork gets its cosignature and the liar's, one short.
    let fooled = {
        let feed = FeedWitness::new(witness::load_key(&dir.join("w2.key"), false).unwrap(), planes.poste.checkpoint_public().unwrap(), dir.join("w2-fooled.json")).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let router = Node::new(None, Some(feed), None).router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        FeedPusher::new(&url).unwrap().push(&forked, 0, &[]).await.unwrap()
    };
    assert!(policy.check_checkpoint(&forked, &[lie, fooled]).is_err(), "one corrupt witness and one fooled honest witness are not a quorum");
    for url in &urls {
        let answer: serde_json::Value = reqwest::get(format!("{url}/latest")).await.unwrap().json().await.unwrap();
        assert!(answer["refused"][1].as_u64().unwrap() >= 1, "the refusal is counted");
    }
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Two independent witnesses, both up: a client requires both
/// (2 of 2). The operator holds the local witness key, which clients count
/// only when no independent witness is configured.
async fn two_independent_witnesses(dir: &std::path::Path) -> Planes {
    let mut keys = Vec::new();
    let mut urls = Vec::new();
    let mut listeners = Vec::new();
    for i in 0..2 {
        keys.push(B64.encode(witness::load_key(&dir.join(format!("w{i}.key")), true).unwrap().public()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.push(format!("http://{}", listener.local_addr().unwrap()));
        listeners.push(listener);
    }
    let planes = Planes::start(Options {
        witnesses: keys,
        feed_witnesses: urls,
        checkpoint_push_ms: 500,
        witness_anchor_ms: Some(ANCHOR_MS),
        ..Options::default()
    })
    .await;
    for (i, listener) in listeners.into_iter().enumerate() {
        common::start_witness(&planes, dir, i, listener).await;
    }
    assert_eq!(planes.config.client_witnesses().unwrap().1, 2);
    planes
}

/// The forgery `hostile_server` shows in local-only mode, an anchor over
/// another root that the operator cosigns with the local witness key,
/// under independent witnesses: the client never trusts it, nothing is
/// shown under it, and the honest anchors after it go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchor_cosigned_with_the_operators_witness_key_is_not_trusted() {
    let dir = std::env::temp_dir().join(format!("qxp-witnesses-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let planes = two_independent_witnesses(&dir).await;
    let keys = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap();
    let local = witness::local_key(&planes.key_dir).unwrap();
    let relay = common::hostile::FeedRelay::start_with(format!("{}/v2/poste/feed", planes.ws_base), Some(keys.checkpoint), Some(local)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut alice, mut bob) = common::pair_with_config(&planes, bob_config).await;
    common::send(&mut alice.client, &alice.contact, "before the fork").await;
    common::sync_until(&mut bob.client, &mut bob.feed, "bob gets it", |c| common::received(c, &bob.contact, "before the fork")).await;

    relay.fork_next_anchor(ANCHOR_MS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while relay.cosignatures_forged() == 0 {
        assert!(tokio::time::Instant::now() < deadline, "no anchor forked and cosigned: {}", relay.forked());
        run_for(&mut bob, 200).await;
    }
    let forked = relay.log().connections().iter().flat_map(|c| c.checkpoints.clone()).rfind(|(_, size, time)| *size > 0 && time % ANCHOR_MS == 0).unwrap();
    // Anchors after it, cosigned by both witnesses, are trusted again.
    run_for(&mut bob, 3 * ANCHOR_MS).await;
    common::send(&mut alice.client, &alice.contact, "after the fork").await;
    common::sync_until(&mut bob.client, &mut bob.feed, "bob gets the next one", |c| common::received(c, &bob.contact, "after the fork")).await;
    let mut poste = planes.poste_db().await;
    let real: Vec<u8> = sqlx::query("SELECT root FROM checkpoints WHERE epoch = $1 AND tree_size = $2")
        .bind(i64::try_from(forked.0).unwrap())
        .bind(i64::try_from(forked.1).unwrap())
        .fetch_one(&mut poste)
        .await
        .unwrap()
        .get("root");
    drop(poste);
    if let Some(held) = bob.client.feed_state().head_at(forked.0, forked.1) {
        assert_eq!(&held.root[..], &real[..], "the forked head was trusted");
    }
    let d = bob.client.diagnostics();
    assert!(d.feed_counts.rejected >= 1, "the forked anchor is counted: {d:?}");
    let mut seen = Vec::new();
    for event in bob.client.drain_events() {
        if let qxp_core::client::ClientEvent::Alarm { kind } = event {
            seen.push(kind);
        }
    }
    assert!(seen.is_empty(), "nothing forked was trusted, so nothing to alarm: {seen:?}");
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The per-account issuer key of `hostile_server`, its log head cosigned
/// with the operator's witness key, under independent witnesses: the head
/// is not trusted, so no token is taken under the extra key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_head_cosigned_with_the_operators_witness_key_is_not_trusted() {
    let dir = std::env::temp_dir().join(format!("qxp-witnesses-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let planes = two_independent_witnesses(&dir).await;
    let today = qxp_planes::today();
    let mut entries = Vec::new();
    loop {
        let page = planes.vitrine.entries(entries.len() as u64, 1_024).await;
        if page.is_empty() {
            break;
        }
        entries.extend(page.iter().map(|e| B64.decode(e).unwrap()));
    }
    entries.push(
        qxp_core::translog::LogEntry::TokenKey { context: qxp_core::tokens::Context::Deposit.code(), day: today, generation: 0, spki: vec![0x30; 294] }
            .encode(),
    );
    let key = qxp_planes::keys::VitrineKeys::load(&planes.key_dir, false).unwrap().log;
    let local = witness::local_key(&planes.key_dir).unwrap();
    let hostile = common::hostile::HostileVitrine::start(entries, &key, &[&local]).await;
    let mut config = planes.client_config();
    config.vitrine_url = hostile.base.clone();
    let mut victim = qxp_core::client::Client::new(config, common::NativePlatform::boxed(), None).unwrap();
    victim.register("victim", "victim long password", "V").await.unwrap();
    assert_eq!(victim.refill_tokens(qxp_core::tokens::Context::Deposit, today, 4).await.unwrap_err(), qxp_core::CoreError::UntrustedKey);
    assert_eq!(victim.token_count(qxp_core::tokens::Context::Deposit), 0, "no token under an unchecked key");
    assert_eq!(victim.state().ext.witnessed_size, 0, "no head of that log trusted");
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The cosignatures of an anchor follow it on the feed, also when the
/// independent witnesses answer before it goes out: here the Vitrine
/// never answers, so the hub waits for the publication of the local
/// cosignature (its timeout) before sending the anchor, while both
/// witnesses answer at once. None may reach a connection ahead of its
/// anchor (a relay or a client reading them in order would miss them).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cosignatures_of_an_anchor_never_go_out_before_it() {
    use qxp_planes::poste::feed::{FeedHub, FeedMsg, FeedSettings};
    let dir = std::env::temp_dir().join(format!("qxp-witnesses-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let (database, _) = Planes::create_migrated_databases().await;
    let pool = qxp_planes::db::connect(database.url(qxp_planes::db::Schema::Poste), qxp_planes::db::Schema::Poste, 4).await.unwrap();
    let signer = qxp_core::checkpoint::CheckpointSigner::new(witness::load_key(&dir.join("checkpoint.key"), true).unwrap());
    let settings = FeedSettings {
        feed_id: 1,
        checkpoint_interval_ms: 200,
        heartbeat_ms: 60_000,
        epoch_max_items: 1 << 16,
        retention_days: 7,
        backup_keep_days: 180,
        report_keep_days: 30,
        live_queue: 4_096,
        deposits_per_second: 1_000,
        anchor_ms: 500,
        witness_anchor_ms: 1_000,
    };
    let hub = FeedHub::start(pool, signer, settings, std::sync::Arc::new(qxp_planes::db::PurgeClock::last_run(qxp_planes::today()))).await.unwrap();
    let checkpoint_key = || qxp_core::sig::MlDsa65Public::from_bytes(&hub.checkpoint_key()).unwrap();
    let mut keys = Vec::new();
    let mut remote = Vec::new();
    for i in 0..2 {
        let key = witness::load_key(&dir.join(format!("w{i}.key")), true).unwrap();
        keys.push(B64.encode(key.public()));
        let feed = FeedWitness::new(key, checkpoint_key(), dir.join(format!("w{i}-feed.json"))).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        remote.push(FeedPusher::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap());
        let router = Node::new(None, Some(feed), None).router();
        tokio::spawn(async move { axum::serve(listener, router).await });
    }
    // A Vitrine that accepts and never answers.
    let vitrine = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let publisher = qxp_planes::vitrine::Publisher::new(&format!("http://{}", vitrine.local_addr().unwrap()), zeroize::Zeroizing::new([7; 32])).unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = vitrine.accept().await {
            held.push(stream);
        }
    });
    let local = FeedWitness::new(witness::load_key(&dir.join("local.key"), true).unwrap(), checkpoint_key(), dir.join("local-feed.json")).unwrap();
    let mut feed = hub.subscribe();
    hub.attach_witness(std::sync::Arc::new(local), publisher, remote, (keys, 2)).await.unwrap();
    hub.spawn_tasks();
    // (epoch, size, time) of each checkpoint sent, and the cosignatures
    // of the anchors.
    let mut sent = std::collections::HashSet::new();
    let mut cosignatures = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while cosignatures < 4 {
        let msg = tokio::time::timeout_at(deadline, feed.recv()).await.expect("no cosigned anchors").unwrap();
        match msg {
            FeedMsg::Checkpoint(cp) => {
                let parsed = qxp_wire::decode_message(&cp.msg, qxp_wire::Direction::ServerToClient).unwrap();
                let body = parsed.records().find(|r| r.op == qxp_wire::op::CHECKPOINT).unwrap().body;
                let signed = qxp_wire::body::Checkpoint::decode(body).unwrap();
                sent.insert((signed.epoch, signed.tree_size, signed.time_ms));
                cosignatures += cp.cosignatures.len();
            }
            FeedMsg::Cosignatures(late) => {
                assert!(sent.contains(&(late.epoch, late.tree_size, late.time_ms)), "cosignatures of the anchor at {} ahead of it", late.time_ms);
                cosignatures += late.msgs.len();
            }
        }
    }
    database.drop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A witness accepts release entries only with the offline root's
/// signature and their exact label/value in the next map epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_entries_are_replayed_before_a_head_is_cosigned() {
    let dir = std::env::temp_dir().join(format!("qxp-release-witness-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let planes = Planes::start(Options::default()).await;
    let root = qxp_planes::keys::release_key(&planes.key_dir.join("release-root.key"), false).unwrap();
    let other = qxp_core::sig::IdentityKey::generate().unwrap();
    let delegation = qxp_core::release::Delegation::sign(&other, qxp_core::sig::IdentityKey::generate().unwrap().public(), u64::MAX).unwrap();
    let forged = qxp_core::translog::LogEntry::ReleaseDelegation { delegation }.encode();
    let log_key = qxp_planes::keys::VitrineKeys::load(&planes.key_dir, false).unwrap().log;
    let hostile = common::hostile::HostileVitrine::start(vec![forged], &log_key, &[]).await;
    let without_root = witness::Witness::new(
        qxp_core::sig::MlDsa65Key::generate().unwrap(),
        log_key.public().to_vec(),
        &hostile.base,
        dir.join("without-root.json"),
    )
    .unwrap();
    assert!(without_root.step().await.is_err(), "a release entry needs the configured root");
    let checking = witness::Witness::new(
        qxp_core::sig::MlDsa65Key::generate().unwrap(),
        log_key.public().to_vec(),
        &hostile.base,
        dir.join("forged.json"),
    )
    .unwrap()
    .release_root(root.public());
    assert!(checking.step().await.is_err(), "another root's delegation was accepted");
    assert!(!dir.join("forged.json").exists(), "a refused head was not remembered as cosigned");

    // A genuine delegation, logged but omitted from the map epoch that
    // follows it, gets no cosignature either.
    let genuine = qxp_core::release::Delegation::sign(&root, qxp_core::sig::IdentityKey::generate().unwrap().public(), u64::MAX).unwrap();
    let bytes = qxp_core::translog::LogEntry::ReleaseDelegation { delegation: genuine.clone() }.encode();
    planes.vitrine.log_release_delegation(&bytes).await.unwrap();
    let label = qxp_core::translog::release_delegation_label(&qxp_core::translog::release_delegation_id(&genuine));
    let mut db = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    let deleted = sqlx::query("DELETE FROM kt_entries WHERE label = $1").bind(label.as_slice()).execute(&mut db).await.unwrap();
    assert_eq!(deleted.rows_affected(), 1);
    planes.vitrine.put_contact_key(&[1; 32], &[1; 32]).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    let checking = witness::Witness::new(
        witness::local_key(&planes.key_dir).unwrap(),
        planes.vitrine.log_key().to_vec(),
        &planes.vitrine_base,
        dir.join("omitted.json"),
    )
    .unwrap()
    .release_root(root.public());
    assert!(checking.step().await.is_err(), "the logged delegation was omitted from its map epoch");
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A feed hub on a database of its own, ticked by the test, with its local
/// witness and two independent ones that can be cut off.
struct WitnessedHub {
    database: common::Database,
    hub: std::sync::Arc<qxp_planes::poste::feed::FeedHub>,
    dir: std::path::PathBuf,
    cut: Vec<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    now: u64,
}

impl WitnessedHub {
    /// The keys and the states of the witnesses are those of `dir`.
    async fn start(dir: &std::path::Path) -> Self {
        use qxp_planes::poste::feed::{FeedHub, FeedSettings};
        let (database, _) = Planes::create_migrated_databases().await;
        let pool = qxp_planes::db::connect(database.url(qxp_planes::db::Schema::Poste), qxp_planes::db::Schema::Poste, 4).await.unwrap();
        let key = |name: &str| witness::load_key(&dir.join(name), !dir.join(name).exists()).unwrap();
        let settings = FeedSettings {
            feed_id: 1,
            checkpoint_interval_ms: 200,
            heartbeat_ms: 600_000,
            epoch_max_items: 3,
            retention_days: 7,
            backup_keep_days: 180,
            report_keep_days: 30,
            live_queue: 64,
            deposits_per_second: 1_000,
            anchor_ms: 500,
            witness_anchor_ms: 1_000,
        };
        let hub = FeedHub::start(pool, qxp_core::checkpoint::CheckpointSigner::new(key("checkpoint.key")), settings, std::sync::Arc::new(qxp_planes::db::PurgeClock::last_run(qxp_planes::today()))).await.unwrap();
        let feed_witness = |name: &str| {
            let feed_key = qxp_core::sig::MlDsa65Public::from_bytes(&hub.checkpoint_key()).unwrap();
            FeedWitness::new(key(&format!("{name}.key")), feed_key, dir.join(format!("{name}.json"))).unwrap()
        };
        let (mut keys, mut remote, mut cut) = (Vec::new(), Vec::new(), Vec::new());
        for name in ["w0", "w1"] {
            let feed = feed_witness(name);
            keys.push(feed.public());
            let off = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            cut.push(off.clone());
            let router = Node::new(None, Some(feed), None).router().layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let off = off.load(std::sync::atomic::Ordering::SeqCst);
                    async move {
                        if off {
                            axum::response::IntoResponse::into_response(axum::http::StatusCode::BAD_GATEWAY)
                        } else {
                            next.run(request).await
                        }
                    }
                },
            ));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            remote.push(FeedPusher::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap());
            tokio::spawn(async move { axum::serve(listener, router).await });
        }
        // No Vitrine: the hub keeps the cosignatures itself.
        let publisher = qxp_planes::vitrine::Publisher::new("http://127.0.0.1:9", zeroize::Zeroizing::new([7; 32])).unwrap();
        hub.attach_witness(std::sync::Arc::new(feed_witness("local")), publisher, remote, (keys, 2)).await.unwrap();
        // A witnesses' anchor, past every time signed so far.
        let now = (qxp_planes::now_ms() / 1_000 + 2) * 1_000;
        Self { database, hub, dir: dir.to_owned(), cut, now }
    }

    /// `n` deposits, then a step of the checkpointer `ms` later.
    async fn step(&mut self, n: usize, ms: u64) {
        for _ in 0..n {
            Deposit::new().send(&self.hub).await.unwrap();
        }
        self.now += ms;
        self.hub.tick_at(self.now).await.unwrap();
    }

    /// Epoch and size the witness `name` cosigned last.
    fn held(&self, name: &str) -> (u64, u64) {
        let state: serde_json::Value = serde_json::from_slice(&std::fs::read(self.dir.join(format!("{name}.json"))).unwrap()).unwrap();
        (state["epoch"].as_u64().unwrap(), state["tree_size"].as_u64().unwrap())
    }

    async fn holds(&self, name: &str, what: (u64, u64)) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while self.held(name) != what {
            assert!(std::time::Instant::now() < deadline, "{name} stays at {:?} instead of {what:?}", self.held(name));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stop(self) {
        self.hub.pool().close().await;
        self.database.drop().await;
    }
}

fn witness_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("qxp-late-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One independent witness is away while two epochs end, and the local one
/// cannot write its state: back, both cosign the feed again, and the ends
/// they missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_that_missed_the_end_of_an_epoch_is_brought_back() {
    use std::sync::atomic::Ordering::SeqCst;
    let dir = witness_dir();
    let mut feed = WitnessedHub::start(&dir).await;
    feed.step(2, 1_000).await;
    for name in ["w0", "w1", "local"] {
        feed.holds(name, (0, 2)).await;
    }
    feed.cut[1].store(true, SeqCst);
    let state = dir.join("local.json");
    std::fs::rename(&state, dir.join("kept.json")).unwrap();
    std::fs::create_dir(&state).unwrap();
    feed.step(1, 1_300).await;
    feed.step(3, 1_000).await;
    assert_eq!(feed.hub.snapshot().await.epoch, 2, "two epochs ended");
    feed.holds("w0", (1, 3)).await;
    assert_eq!(feed.held("w1"), (0, 2));
    std::fs::remove_dir(&state).unwrap();
    std::fs::rename(dir.join("kept.json"), &state).unwrap();
    feed.cut[1].store(false, SeqCst);

    // The next anchor of the witnesses.
    feed.step(1, 1_700).await;
    for name in ["w0", "w1", "local"] {
        feed.holds(name, (2, 1)).await;
    }
    // Clients get the cosignatures of the ends of epochs 0 and 1 by both.
    assert_eq!(feed.hub.final_cosignatures(1, 2).await.unwrap().len(), 4);
    // And the epochs that follow are cosigned as they end.
    feed.step(2, 1_300).await;
    for name in ["w0", "w1", "local"] {
        feed.holds(name, (2, 3)).await;
    }
    feed.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The local witness far behind catches up in steps: the feed takes no
/// deposit meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_local_witness_catches_up_a_few_epochs_at_a_time() {
    let dir = witness_dir();
    let mut feed = WitnessedHub::start(&dir).await;
    feed.step(2, 1_000).await;
    feed.holds("local", (0, 2)).await;
    let state = dir.join("local.json");
    std::fs::rename(&state, dir.join("kept.json")).unwrap();
    std::fs::create_dir(&state).unwrap();
    feed.step(1, 1_000).await;
    for _ in 0..11 {
        feed.step(3, 1_000).await;
    }
    assert_eq!(feed.hub.snapshot().await.epoch, 12);
    std::fs::remove_dir(&state).unwrap();
    std::fs::rename(dir.join("kept.json"), &state).unwrap();
    feed.step(1, 1_000).await;
    assert_eq!(feed.held("local"), (7, 3), "8 epochs at once");
    feed.step(1, 1_000).await;
    assert_eq!(feed.held("local"), (12, 2));
    feed.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A checkpoint signed under a date far ahead makes the Vitrine drop no
/// cosignature of the true days.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_signed_ahead_drops_no_cosignature() {
    use qxp_planes::vitrine::FeedCosignBody;
    let dir = witness_dir();
    let planes = Planes::start(Options::default()).await;
    let signer = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap().checkpoint;
    let key = qxp_core::sig::MlDsa65Public::from_bytes(&signer.public()).unwrap();
    let cosign = |epoch: u64, time: u64| {
        let witness = FeedWitness::new(witness::local_key(&planes.key_dir).unwrap(), key.clone(), dir.join(format!("{epoch}.json"))).unwrap();
        let cp = signer.sign(planes.config.feed_id, epoch, 0, 0, qxp_core::merkle::empty_root(), time).unwrap();
        FeedCosignBody { checkpoint: B64.encode(cp.encode().unwrap()), cosignatures: vec![witness.cosign(&cp, &[]).unwrap()] }
    };
    let now = qxp_planes::now_ms();
    planes.vitrine.feed_cosign(&cosign(900, now)).await.unwrap();
    planes.vitrine.feed_cosign(&cosign(901, now + 60 * 86_400_000)).await.unwrap();
    for epoch in [900, 901] {
        assert_eq!(planes.vitrine.feed_cosignatures(planes.config.feed_id, epoch, 0).await.unwrap().len(), 1, "epoch {epoch}");
    }
    // Out of date, they go.
    planes.vitrine.feed_cosign(&cosign(899, now - 60 * 86_400_000)).await.unwrap();
    assert!(planes.vitrine.feed_cosignatures(planes.config.feed_id, 899, 0).await.unwrap().is_empty());
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An epoch whose last item is under an anchor the witnesses do not cosign
/// still ends with a checkpoint they do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_that_ends_on_an_anchor_ends_cosigned() {
    let dir = witness_dir();
    let mut feed = WitnessedHub::start(&dir).await;
    feed.step(2, 1_000).await;
    feed.step(1, 500).await;
    assert_eq!(feed.hub.snapshot().await.epoch, 1);
    for name in ["w0", "w1", "local"] {
        feed.holds(name, (0, 3)).await;
    }
    feed.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The same operator key signs another history, as after a database
/// restored to an older state or for a victim: whatever it offers, the
/// witnesses of the first one cosign none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_is_not_brought_to_another_history() {
    let dir = witness_dir();
    let mut feed = WitnessedHub::start(&dir).await;
    feed.step(3, 1_000).await;
    feed.step(2, 1_000).await;
    for name in ["w0", "w1", "local"] {
        feed.holds(name, (1, 2)).await;
    }
    feed.stop().await;

    let mut fork = WitnessedHub::start(&dir).await;
    // Behind the witnesses, at their epoch, then past it.
    for _ in 0..4 {
        fork.step(3, 1_000).await;
    }
    fork.step(1, 1_000).await;
    assert_eq!(fork.hub.snapshot().await.epoch, 4);
    // Longer than a round of offers takes.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for name in ["w0", "w1", "local"] {
        assert_eq!(fork.held(name), (1, 2), "{name} followed a fork");
    }
    assert!(fork.hub.final_cosignatures(3, 4).await.unwrap().is_empty());
    fork.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

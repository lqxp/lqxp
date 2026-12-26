//! Transparency log witnesses and proofs of work of the
//! Guichet's anonymous entry points, against the real
//! planes (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{NativePlatform, Options, Planes};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::Client;
use qxp_core::noise::StaticPublic;
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_planes::vitrine::CosignBody;
use qxp_planes::witness::{self, Step, Witness};
use qxp_wire::{op, Plane};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn witnesses_cosign_consistent_heads_and_clients_require_them() {
    let dir = std::env::temp_dir().join(format!("qxp-witness-{}", B64.encode(qxp_core::kdf::random::<6>().unwrap()).replace(['/', '+'], "_")));
    std::fs::create_dir_all(&dir).unwrap();
    let key = witness::load_key(&dir.join("witness.key"), true).unwrap();
    let public = B64.encode(key.public());
    let planes = Planes::start(Options {
        witnesses: vec![public.clone(), common::idle_witness()],
        // Hourly anchors, which a client requiring one witness accepts.
        witness_anchor_ms: Some(3_600_000),
        ..Options::default()
    })
    .await;
    let log_key = planes.vitrine.log_key().to_vec();
    let w = Witness::new(key, log_key.clone(), &planes.vitrine_base, dir.join("state.json")).unwrap();
    assert_eq!(w.public(), public);

    let mut config = planes.client_config();
    config.witnesses = vec![public.clone()];
    config.witness_threshold = 1;
    // A threshold above the number of witnesses is a configuration error.
    let mut bad = config.clone();
    bad.witness_threshold = 2;
    assert!(Client::new(bad, NativePlatform::boxed(), None).is_err());

    // No cosigned head yet: the account works, but no token key is
    // trusted, so the wallet stays empty.
    let mut alice = Client::new(config.clone(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    assert_eq!(alice.token_count(Context::Deposit), 0, "no key trusted without a cosignature");

    // The witness checks and cosigns the head; then the client trusts it.
    let size = match w.step().await.unwrap() {
        Step::Cosigned(size) => size,
        Step::Unchanged => panic!("first step cosigns"),
    };
    assert_eq!(size, planes.vitrine.head().await.tree_size);
    assert_eq!(w.step().await.unwrap(), Step::Unchanged);
    // The client retries its refill in the background (backoff).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while alice.token_count(Context::Deposit) == 0 {
        assert!(std::time::Instant::now() < deadline, "no refill after the cosignature");
        let _ = alice.maintenance().await;
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert_eq!(alice.state().ext.witnessed_size, size);

    // The log grows (an emergency rotation): the witness proves consistency
    // with what it cosigned before, and cosigns the new head.
    let today = qxp_planes::today();
    planes.guichet.rotate_issuer_keys(&[Context::Deposit], &[today]).await.unwrap();
    let grown = planes.vitrine.head().await.tree_size;
    assert!(grown > size);
    assert_eq!(w.step().await.unwrap(), Step::Cosigned(grown));

    // A witness whose state disagrees with the log (a fork shown to it)
    // refuses to cosign.
    let forked = Witness::new(
        witness::load_key(&dir.join("witness.key"), false).unwrap(),
        log_key.clone(),
        &planes.vitrine_base,
        dir.join("forked.json"),
    )
    .unwrap();
    std::fs::write(
        dir.join("forked.json"),
        serde_json::to_vec(&witness::WitnessState {
            tree_size: grown,
            root: B64.encode([7u8; 32]),
        })
        .unwrap(),
    )
    .unwrap();
    assert!(forked.step().await.is_err(), "fork not cosigned");
    // A state ahead of the log (rollback) is refused too.
    std::fs::write(
        dir.join("forked.json"),
        serde_json::to_vec(&witness::WitnessState {
            tree_size: grown + 5,
            root: B64.encode([7u8; 32]),
        })
        .unwrap(),
    )
    .unwrap();
    assert!(forked.step().await.is_err(), "rollback not cosigned");

    // The Vitrine stores cosignatures of configured witnesses only, with a
    // valid signature of an existing head.
    let http = reqwest::Client::new();
    let url = format!("{}/v2/vitrine/cosign", planes.vitrine_base);
    let stranger = qxp_core::sig::MlDsa65Key::from_seed(&[9; 32]);
    let head = planes.vitrine.head().await;
    let sign = |k: &qxp_core::sig::MlDsa65Key, size: u64, root: &[u8; 32]| {
        B64.encode(
            k.sign(
                &qxp_core::translog::cosigned_message(&log_key, size, root, 1),
                qxp_core::translog::COSIGNATURE_SIG_CONTEXT,
            )
            .unwrap(),
        )
    };
    let body = CosignBody {
        witness: B64.encode(stranger.public()),
        tree_size: head.tree_size,
        root: B64.encode(head.root),
        time_ms: 1,
        signature: sign(&stranger, head.tree_size, &head.root),
    };
    assert_eq!(http.post(&url).json(&body).send().await.unwrap().status(), 403, "unknown witness");
    let mine = witness::load_key(&dir.join("witness.key"), false).unwrap();
    let forged = CosignBody {
        witness: public.clone(),
        signature: sign(&stranger, head.tree_size, &head.root),
        ..body.clone()
    };
    assert_eq!(http.post(&url).json(&forged).send().await.unwrap().status(), 400, "bad signature");
    let other_root = CosignBody {
        witness: public.clone(),
        root: B64.encode([1u8; 32]),
        signature: sign(&mine, head.tree_size, &[1u8; 32]),
        ..body.clone()
    };
    assert_eq!(http.post(&url).json(&other_root).send().await.unwrap().status(), 400, "not the logged root");

    // Clients without witnesses still see the latest head.
    let plain: qxp_core::translog::HeadJson =
        http.get(format!("{}/v2/vitrine/head", planes.vitrine_base)).send().await.unwrap().json().await.unwrap();
    assert_eq!(plain.tree_size, grown);
    assert_eq!(plain.cosignatures.len(), 2, "the local witness and this one");

    assert!(!alice
        .drain_events()
        .iter()
        .any(|e| matches!(e, qxp_core::client::ClientEvent::Alarm { .. })));
    planes.cleanup().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The witnesses cosign the feed's anchors, and
/// a client trusts nothing signed after an anchor before that anchor (or
/// a later one) carries enough cosignatures. With the local witness
/// alone, every anchor is cosigned: the whole exchange works, own
/// deposits proven included through the request channel too. A client
/// requiring a witness that cosigns log heads but not the feed trusts
/// nothing past the first anchor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feed_checkpoints_are_trusted_only_once_cosigned() {
    const ANCHOR_MS: u64 = 1_000;
    let planes = Planes::start(Options { checkpoint_push_ms: 500, witness_anchor_ms: Some(ANCHOR_MS), ..Options::default() }).await;
    let config = planes.client_config();
    assert_eq!((config.witnesses.len(), config.witness_threshold, config.witness_anchor_ms), (1, 1, Some(ANCHOR_MS)));
    let mut alice = Client::new(config.clone(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(config, NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    common::sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    // Past several anchors, so the message is shown only through cosigned
    // ones.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3 * ANCHOR_MS + 500);
    while std::time::Instant::now() < deadline {
        let _ = bob.sync_feed(&mut bob_feed, 200).await.unwrap();
    }
    common::send(&mut alice, &alice_contact, "witnessed").await;
    common::sync_until(&mut bob, &mut bob_feed, "bob gets it", |c| common::received(c, &bob_contact, "witnessed")).await;
    common::sync_until(&mut alice, &mut alice_feed, "alice's deposit proven", |c| {
        common::status_of(c, &alice_contact, "witnessed") == Some(qxp_core::client::MessageStatus::Included)
    })
    .await;
    planes.cleanup().await;

    // An independent witness that cosigns the log heads, not the feed.
    let dir = std::env::temp_dir().join(format!("qxp-witness-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let other = witness::load_key(&dir.join("witness.key"), true).unwrap();
    let other_public = B64.encode(other.public());
    let planes = Planes::start(Options {
        witnesses: vec![other_public.clone(), common::idle_witness()],
        checkpoint_push_ms: 500,
        witness_anchor_ms: Some(ANCHOR_MS),
        ..Options::default()
    })
    .await;
    let local_public = B64.encode(witness::local_key(&planes.key_dir).unwrap().public());
    assert_eq!(planes.config.witness_keys().unwrap()[..2], [local_public, other_public.clone()]);
    let w = Witness::new(other, planes.vitrine.log_key().to_vec(), &planes.vitrine_base, dir.join("other-log.json")).unwrap();
    assert!(matches!(w.step().await.unwrap(), Step::Cosigned(_)));
    // The local witness does not count toward `cosigned` once an
    // independent one is configured; both cosignatures are served.
    let head = planes.vitrine.head_json(1).await.unwrap().expect("head cosigned by the independent witness");
    assert_eq!(head.tree_size, planes.vitrine.head().await.tree_size);
    assert_eq!(head.cosignatures.len(), 2);
    assert!(planes.vitrine.head_json(2).await.unwrap().is_none());
    let mut config = planes.client_config();
    (config.witnesses, config.witness_threshold) = (vec![other_public], 1);
    let mut carol = Client::new(config, NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    // Checkpoints every half second until more came than the held ones
    // kept, so some are dropped and counted (about 12 s; a fixed 12 s
    // saw only 13 checkpoints on a loaded machine).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    while carol.diagnostics().feed_counts.rejected == 0 && std::time::Instant::now() < deadline {
        let _ = carol.sync_feed(&mut carol_feed, 300).await.unwrap();
    }
    let d = carol.diagnostics();
    assert!(d.feed_counts.checkpoints > qxp_core::client::feedconn::UNWITNESSED_KEPT as u64, "{d:?}");
    assert!(d.feed_counts.rejected > 0, "held past the bound, dropped and counted: {d:?}");
    assert_eq!(d.last_error.as_deref(), Some("checkpoint without enough witness cosignatures"));
    let _ = std::fs::remove_dir_all(&dir);
    planes.cleanup().await;
}

fn alarms(client: &mut Client) -> Vec<String> {
    client
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            qxp_core::client::ClientEvent::Alarm { kind } => Some(kind),
            _ => None,
        })
        .collect()
}

/// Client configuration requiring the witnesses `client-config` lists:
/// the independent ones when there are any, else the local one.
fn requiring(planes: &Planes) -> qxp_core::client::ClientConfig {
    let mut config = planes.client_config();
    (config.witnesses, config.witness_threshold) = planes.config.client_witnesses().unwrap();
    config
}

/// Client configuration requiring the one independent witness `key`
/// (the server, also lists a second one that never cosigns).
fn requiring_one(planes: &Planes, key: &str) -> qxp_core::client::ClientConfig {
    let mut config = planes.client_config();
    (config.witnesses, config.witness_threshold) = (vec![key.to_owned()], 1);
    config
}

/// A configuration, a release and an issuer key are usable by a client
/// that requires the local witness the moment their publication returns:
/// the publication waits for the cosignature. Before, the witness
/// cosigned every 5 s and such a client raised `config-not-logged` and
/// failed its token requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_just_published_is_witnessed_when_clients_ask() {
    let planes = Planes::start(Options::default()).await;
    let today = qxp_planes::today();
    let config = requiring(&planes);
    assert_eq!(config.witness_threshold, 1);
    let signed = qxp_planes::signing::sign_config(&planes.config, &serde_json::to_vec(&config).unwrap(), 1, 30)
        .await
        .unwrap();
    let mut alice = Client::from_signed_config(&signed, NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    assert!(alarms(&mut alice).is_empty());
    let d = alice.diagnostics();
    assert_eq!((d.login_refill_failures, d.witness_waits), (0, 0), "{d:?}");
    assert!(alice.token_count(Context::Deposit) > 0);

    let manifest = [0x11; 32];
    qxp_planes::signing::log_release(&planes.config, "1.2.0", manifest, [0x22; 32]).await.unwrap();
    assert_eq!(alice.check_release("1.2.0", &manifest).await.unwrap(), qxp_core::client::config::ReleaseStatus::Logged);

    planes.guichet.rotate_issuer_keys(&[Context::Deposit], &[today]).await.unwrap();
    assert!(alice.refill_tokens(Context::Deposit, today, 4).await.unwrap() > 0);
    let generation = |c: &Client| c.state().ext.log.token_key(Context::Deposit.code(), today, c.state().ext.witnessed_size).map(|k| k.generation);
    assert_eq!(generation(&alice), Some(1), "tokens of the new generation");
    assert_eq!(alarms(&mut alice), ["token-key-rotated"]);
    assert_eq!(alice.diagnostics().witness_waits, 0);
    planes.cleanup().await;
}

/// An independent witness cosigns later than the local one: a client that
/// requires both waits for it instead of raising an alarm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_waits_for_a_late_independent_witness() {
    let dir = std::env::temp_dir().join(format!("qxp-witness-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let key = witness::load_key(&dir.join("witness.key"), true).unwrap();
    let public = B64.encode(key.public());
    let planes = Planes::start(Options {
        witnesses: vec![public.clone(), common::idle_witness()],
        // Hourly anchors, which a client requiring one witness accepts.
        witness_anchor_ms: Some(3_600_000),
        ..Options::default()
    })
    .await;
    let other = Witness::new(key, planes.vitrine.log_key().to_vec(), &planes.vitrine_base, dir.join("state.json")).unwrap();
    assert!(matches!(other.step().await.unwrap(), Step::Cosigned(_)));
    let today = qxp_planes::today();
    let json = serde_json::to_vec(&requiring_one(&planes, &public)).unwrap();
    let first = qxp_planes::signing::sign_config(&planes.config, &json, 1, 30).await.unwrap();
    assert!(matches!(other.step().await.unwrap(), Step::Cosigned(_)));
    let mut alice = Client::from_signed_config(&first, NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    assert_eq!(alice.diagnostics().witness_waits, 0);

    // A new configuration: the local witness cosigns it at once, the
    // other one 2 s later.
    let second = qxp_planes::signing::sign_config(&planes.config, &json, 2, 30).await.unwrap();
    let state = alice.export_state().unwrap();
    let mut alice = Client::from_signed_config(&second, NativePlatform::boxed(), Some(&state)).unwrap();
    let late = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        other.step().await.unwrap()
    });
    assert!(alice.refill_tokens(Context::Deposit, today, 4).await.unwrap() > 0);
    assert!(matches!(late.await.unwrap(), Step::Cosigned(_)));
    assert!(alarms(&mut alice).is_empty());
    let d = alice.diagnostics();
    assert_eq!(d.login_refill_failures, 0, "{d:?}");
    assert!(d.witness_waits > 0, "{d:?}");
    planes.cleanup().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A configuration that is logged but never cosigned by a required
/// witness still raises `config-not-logged`, once the bounded wait is
/// over; one that is not logged at all, with every head cosigned, raises
/// it without waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configuration_never_cosigned_is_not_logged_after_the_wait() {
    let dir = std::env::temp_dir().join(format!("qxp-witness-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let key = witness::load_key(&dir.join("witness.key"), true).unwrap();
    let public = B64.encode(key.public());
    let planes = Planes::start(Options {
        witnesses: vec![public.clone(), common::idle_witness()],
        // Hourly anchors, which a client requiring one witness accepts.
        witness_anchor_ms: Some(3_600_000),
        ..Options::default()
    })
    .await;
    let today = qxp_planes::today();
    let other = Witness::new(key, planes.vitrine.log_key().to_vec(), &planes.vitrine_base, dir.join("state.json")).unwrap();
    assert!(matches!(other.step().await.unwrap(), Step::Cosigned(_)));
    let json = serde_json::to_vec(&requiring_one(&planes, &public)).unwrap();
    let log_key = qxp_planes::keys::VitrineKeys::load(&planes.key_dir, false).unwrap().log;

    let unlogged = qxp_core::signedconfig::sign(&log_key, 1, today + 30, &json).unwrap();
    let not_logged = CoreError::Config(qxp_core::signedconfig::ConfigFault::NotLogged);
    let mut bob = Client::from_signed_config(&unlogged, NativePlatform::boxed(), None).unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    assert!(bob.diagnostics().login_refill_failures > 0);
    assert_eq!(bob.refill_tokens(Context::Deposit, today, 2).await.unwrap_err(), not_logged);
    let raised = alarms(&mut bob);
    assert!(!raised.is_empty() && raised.iter().all(|a| a == "config-not-logged"), "{raised:?}");
    assert_eq!(bob.diagnostics().witness_waits, 0, "nothing waits for a cosignature");

    let signed = qxp_planes::signing::sign_config(&planes.config, &json, 2, 30).await.unwrap();
    let mut carol = Client::from_signed_config(&signed, NativePlatform::fast_clock(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let before = carol.diagnostics().witness_waits;
    assert_eq!(carol.refill_tokens(Context::Deposit, today, 2).await.unwrap_err(), not_logged);
    let raised = alarms(&mut carol);
    assert!(!raised.is_empty() && raised.iter().all(|a| a == "config-not-logged"), "{raised:?}");
    // One sync per poll interval until the bound, then the alarm.
    let polls = qxp_core::client::account::WITNESS_WAIT_MS / qxp_core::client::account::WITNESS_POLL_MS;
    let waits = carol.diagnostics().witness_waits - before;
    assert!((polls - 1..=polls).contains(&waits), "waited {waits} times");
    planes.cleanup().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registration_needs_a_proof_of_work_of_its_channel() {
    let planes = Planes::start(Options {
        registration_pow_bits: 3,
        ..Options::default()
    })
    .await;
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap();
    let open = || async {
        Rpc::open(
            NativePlatform::boxed().as_ref(),
            &format!("{}/v2/guichet/rpc", planes.ws_base),
            Plane::Guichet,
            &key,
        )
        .await
        .unwrap()
    };
    let start = |pow: Vec<u8>| {
        let (request, _) = qxp_core::opaque::client_register_start(b"some password").unwrap();
        qxp_core::proto::encode(&qxp_core::proto::AccountRequest {
            req: Some(qxp_core::proto::account_request::Req::RegisterStart(qxp_core::proto::RegisterStart {
                login: "mallory".into(),
                registration_request: request,
                pow,
                invite: Vec::new(),
            })),
        })
    };
    // Without a proof: the difficulty comes back.
    let mut g = open().await;
    assert_eq!(g.call(op::ACCOUNT, &start(Vec::new())).await.unwrap_err(), CoreError::PowRequired(3));
    // A solution of another channel is refused, and only one is checked
    // per channel.
    let mut other = open().await;
    let ours = qxp_core::pow::challenge(qxp_core::pow::Purpose::Register, &g.handshake_hash(), "mallory");
    let theirs = qxp_core::pow::challenge(qxp_core::pow::Purpose::Register, &other.handshake_hash(), "mallory");
    // A solution of their channel that is not one of ours by chance.
    let foreign = (0u64..)
        .map(u64::to_be_bytes)
        .find(|n| qxp_core::pow::verify(&theirs, 3, n) && !qxp_core::pow::verify(&ours, 3, n))
        .unwrap();
    assert_eq!(g.call(op::ACCOUNT, &start(foreign.to_vec())).await.unwrap_err(), CoreError::PowRequired(3));
    let own = qxp_core::pow::solve(
        &qxp_core::pow::challenge(qxp_core::pow::Purpose::Register, &g.handshake_hash(), "mallory"),
        3,
    )
    .unwrap();
    assert_eq!(
        g.call(op::ACCOUNT, &start(own.to_vec())).await.unwrap_err(),
        CoreError::PowRequired(3),
        "second proof on one channel not checked"
    );
    g.close().await;
    // A solution of the right channel passes.
    let own = qxp_core::pow::solve(
        &qxp_core::pow::challenge(qxp_core::pow::Purpose::Register, &other.handshake_hash(), "mallory"),
        3,
    )
    .unwrap();
    let rep = other.call(op::ACCOUNT, &start(own.to_vec())).await.unwrap();
    assert_eq!(rep.op, op::ACCOUNT_REPLY);
    other.close().await;
    // The client solves it by itself.
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    // The difficulty grows with the registrations of the hour.
    assert_eq!(planes.guichet.registration_pow_bits(0), 3);
    assert_eq!(planes.guichet.registration_pow_bits(32), 4);
    assert_eq!(planes.guichet.registration_pow_bits(64), 5);
    assert_eq!(planes.guichet.registration_pow_bits(i64::MAX), qxp_core::pow::MAX_BITS);
    planes.cleanup().await;
}

async fn signed_heads(planes: &Planes) -> i64 {
    use sqlx::Connection as _;
    let mut conn = sqlx::PgConnection::connect(&planes.database.vitrine).await.unwrap();
    sqlx::query_scalar("SELECT count(*) FROM vitrine.log_heads").fetch_one(&mut conn).await.unwrap()
}

/// A fresh server publishes its bootstrap entries (an issuer key per
/// context for 3 days, 2 seniority badge keys, 3 plane keys) under one
/// signed head per publication, not one SLH-DSA signature per entry: 16
/// signatures kept a debug `qxp serve` from listening for over 90 s on a
/// loaded machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_start_signs_one_head_per_publication_not_per_entry() {
    let planes = Planes::start(Options::default()).await;
    assert_eq!(planes.vitrine.head().await.tree_size, 3 * Context::ALL.len() as u64 + 2 + 3);
    // Empty log, issuer keys, badge keys, Guichet key, Poste keys.
    assert_eq!(signed_heads(&planes).await, 5);
    // A restart with nothing new signs nothing.
    planes.guichet.ensure_issuer_keys().await.unwrap();
    assert_eq!(signed_heads(&planes).await, 5);
}

/// A batch is all or none: an entry refused late (here a second signed
/// configuration that does not move forward, seen inside the same batch)
/// leaves nothing of the earlier ones and no new head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_publication_batch_is_all_or_none() {
    use qxp_core::translog::LogEntry;
    let planes = Planes::start(Options::default()).await;
    let before = planes.vitrine.head().await;
    let heads = signed_heads(&planes).await;
    let config = |seq: u64, d: u8| LogEntry::SignedConfig { seq, digest: [d; 32] }.encode();
    let key = LogEntry::PlaneKey { plane: 2, kind: 2, key: vec![7; 32] }.encode();
    let refused = planes.vitrine.publish_batch(&[key.clone(), config(9, 1), config(9, 2)]).await;
    assert_eq!(refused, Err(qxp_planes::vitrine::PublishError::Conflict));
    assert_eq!(planes.vitrine.head().await, before);
    assert_eq!(signed_heads(&planes).await, heads);
    // Hostile sizes are refused before any work.
    assert_eq!(planes.vitrine.publish_batch(&[]).await, Err(qxp_planes::vitrine::PublishError::Invalid));
    let too_many = vec![key.clone(); qxp_planes::vitrine::MAX_BATCH + 1];
    assert_eq!(planes.vitrine.publish_batch(&too_many).await, Err(qxp_planes::vitrine::PublishError::Invalid));
    // The same entries accepted together: one head, consecutive indices; a
    // duplicate inside the batch keeps the first index.
    let size = before.tree_size;
    let indices = planes.vitrine.publish_batch(&[key.clone(), config(9, 1), key.clone()]).await.unwrap();
    assert_eq!(indices, vec![size, size + 1, size]);
    assert_eq!(planes.vitrine.head().await.tree_size, size + 2);
    assert_eq!(signed_heads(&planes).await, heads + 1);
    // Already logged: same indices, no new head.
    assert_eq!(planes.vitrine.publish_batch(&[config(9, 1)]).await.unwrap(), vec![size + 1]);
    assert_eq!(signed_heads(&planes).await, heads + 1);
}

/// An entry is looked up through the index of the log, not by reading the
/// whole log under its lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_is_found_through_the_index() {
    use sqlx::Row;
    let planes = Planes::start(Options::default()).await;
    let mut db = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    // The log of a test is too small for the planner to care.
    sqlx::query("SET enable_seqscan = off").execute(&mut db).await.unwrap();
    let explain = format!("EXPLAIN (GENERIC_PLAN, COSTS OFF) {}", qxp_planes::vitrine::FIND_ENTRY_SQL);
    let plan: Vec<String> = sqlx::raw_sql(sqlx::AssertSqlSafe(explain)).fetch_all(&mut db).await.unwrap().iter().map(|r| r.get(0)).collect();
    assert!(plan.iter().any(|l| l.contains("log_entries_entry_sha256_key")), "{plan:#?}");
    drop(db);
    planes.cleanup().await;
}

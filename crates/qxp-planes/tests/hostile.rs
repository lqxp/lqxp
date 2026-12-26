//! Hostile and protocol-level tests against the real planes (PostgreSQL
//! required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{raw_connect, NativePlatform, Options, Planes};
use futures::{SinkExt, StreamExt};
use qxp_core::client::rpc::{hello_message, Rpc};
use qxp_core::client::Client;
use qxp_core::envelope::seal_object;
use qxp_core::noise::StaticPublic;
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_wire::body::{
    Deposit, DepositAck, ErrorCode, Object, ObjectDelete, ObjectGet, ObjectPut, DEPOSIT_LEN, OBJECT_DELETE_LEN,
    OBJECT_GET_LEN,
};
use qxp_wire::{op, Plane};
use tokio_tungstenite::tungstenite::Message;

const PG: &str = "QXP_TEST_POSTGRES_URL";

fn remote(code: ErrorCode) -> CoreError {
    CoreError::Remote(code as u16)
}

async fn logged_in(planes: &Planes, login: &str) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    c
}

fn tokens_of(client: &Client, context: Context) -> Vec<Vec<u8>> {
    client
        .state()
        .tokens
        .iter()
        .filter(|t| t.context == context.code())
        .map(|t| t.token.clone())
        .collect()
}

async fn poste_rpc(planes: &Planes) -> Rpc {
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    Rpc::open(
        NativePlatform::boxed().as_ref(),
        &format!("{}/v2/poste/rpc", planes.ws_base),
        Plane::Poste,
        &key,
    )
    .await
    .unwrap()
}

/// A label of the current slot (the Poste takes deposits for it only).
fn now_label() -> [u8; 32] {
    let slot = qxp_planes::now_ms() / qxp_core::label::PROVISIONAL_SLOT_SETTINGS.slot_ms;
    let mut label = [2u8; 32];
    label[..2].copy_from_slice(&u16::try_from(slot & 0xffff).unwrap().to_be_bytes());
    label
}

fn deposit_body(id: [u8; 16], label: [u8; 32], fill: u8, token: &[u8], generation: [u8; 32]) -> Vec<u8> {
    let envelope = vec![fill; 4096];
    let mut out = [0u8; DEPOSIT_LEN];
    Deposit {
        id: &id,
        label: &label,
        envelope: &envelope,
        token,
        generation_id: &generation,
    }
    .encode(&mut out)
    .unwrap();
    out.to_vec()
}

/// The server closes without any answer.
async fn expect_silent_close(ws: &mut common::NativeWs) {
    match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
        Ok(None | Some(Ok(Message::Close(_)) | Err(_))) => {}
        Ok(Some(Ok(other))) => panic!("unexpected answer: {other:?}"),
        Err(_) => panic!("connection not closed"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_inputs_are_refused() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let feed_url = format!("{}/v2/poste/feed", planes.ws_base);

    // --- upgrade: Origin allowlist and sub-protocol -------------------------
    assert!(raw_connect(&feed_url, Some("https://evil.example"), true).await.is_err());
    assert!(raw_connect(&feed_url, None, false).await.is_err());
    assert!(raw_connect(&feed_url, Some("https://qxp.test"), true).await.is_ok());

    // --- first flight: anything but one HELLO is closed without answer ------
    let mut ws = raw_connect(&feed_url, None, true).await.unwrap();
    let mut ping = qxp_wire::MessageBuilder::new(qxp_wire::Direction::ClientToServer);
    ping.push(op::PING, qxp_wire::Flags::NONE, 1, &[0u8; 8]).unwrap();
    ws.send(Message::Binary(ping.finish().unwrap())).await.unwrap();
    expect_silent_close(&mut ws).await;
    let mut ws = raw_connect(&feed_url, None, true).await.unwrap();
    ws.send(Message::Text("hello".into())).await.unwrap();
    expect_silent_close(&mut ws).await;
    // HELLO naming the Guichet on the Poste feed.
    let mut ws = raw_connect(&feed_url, None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Guichet).unwrap())).await.unwrap();
    expect_silent_close(&mut ws).await;
    // Oversized first message on a request plane (4 096 bytes).
    let mut ws = raw_connect(&format!("{}/v2/poste/rpc", planes.ws_base), None, true).await.unwrap();
    ws.send(Message::Binary(vec![0u8; 4_097])).await.unwrap();
    expect_silent_close(&mut ws).await;
    // A Noise handshake against another static key: no answer.
    let wrong = qxp_core::noise::StaticKeys::generate().unwrap().public();
    let err = Rpc::open(
        NativePlatform::boxed().as_ref(),
        &format!("{}/v2/poste/rpc", planes.ws_base),
        Plane::Poste,
        &wrong,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, CoreError::Network(_) | CoreError::Timeout), "{err:?}");

    // --- tokens and deposits ------------------------------------
    let mut alice = logged_in(&planes, "alice").await;
    let today = qxp_planes::today();
    alice.refill_tokens(Context::Deposit, today, 4).await.unwrap();
    alice.refill_tokens(Context::Subscribe, today, 1).await.unwrap();
    alice.refill_tokens(Context::ObjectPut, today, 3).await.unwrap();
    alice.refill_tokens(Context::ObjectGet, today, 6).await.unwrap();
    let deposit_tokens = tokens_of(&alice, Context::Deposit);
    let subscribe_token = tokens_of(&alice, Context::Subscribe).remove(0);
    let put_tokens = tokens_of(&alice, Context::ObjectPut);
    let get_tokens = tokens_of(&alice, Context::ObjectGet);

    let mut rpc = poste_rpc(&planes).await;
    let id = [1u8; 16];
    let body = deposit_body(id, now_label(), 7, &deposit_tokens[0], [3; 32]);
    let first = rpc.call(op::DEPOSIT, &body).await.unwrap();
    assert_eq!(first.op, op::DEPOSIT_ACK);
    let seq = DepositAck::decode(&first.body).unwrap().seq;
    // Same deposit again: same sequence number, nothing re-spent.
    let again = rpc.call(op::DEPOSIT, &body).await.unwrap();
    assert_eq!(DepositAck::decode(&again.body).unwrap().seq, seq);
    // Same id, other content: conflict.
    let other = deposit_body(id, now_label(), 8, &deposit_tokens[0], [3; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &other).await.unwrap_err(), remote(ErrorCode::Conflict));
    // Spent token under a new id: double spend.
    let reuse = deposit_body([9; 16], now_label(), 7, &deposit_tokens[0], [4; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &reuse).await.unwrap_err(), remote(ErrorCode::DoubleSpend));
    // Reused generation id: conflict (token not spent: rolled back).
    let gen = deposit_body([10; 16], now_label(), 7, &deposit_tokens[1], [3; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &gen).await.unwrap_err(), remote(ErrorCode::Conflict));
    let ok = deposit_body([10; 16], now_label(), 7, &deposit_tokens[1], [5; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &ok).await.unwrap().op, op::DEPOSIT_ACK);
    // A token of another context is refused, and so is a forged one.
    let wrong_ctx = deposit_body([11; 16], now_label(), 7, &subscribe_token, [6; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &wrong_ctx).await.unwrap_err(), remote(ErrorCode::Unauthorized));
    let mut forged = deposit_tokens[2].clone();
    forged[200] ^= 1;
    let forged = deposit_body([12; 16], now_label(), 7, &forged, [7; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &forged).await.unwrap_err(), remote(ErrorCode::Unauthorized));

    // --- objects: write once, separate capabilities, bounded reads ----
    let sealed = seal_object(b"object content").unwrap();
    let put = |token: &[u8], max_reads: u16| {
        let mut out = vec![0u8; ObjectPut::encoded_len(sealed.reference.class).unwrap()];
        ObjectPut {
            id: &sealed.reference.id,
            class: sealed.reference.class,
            ttl_hours: 1,
            max_reads,
            read_cap_hash: &sealed.read_cap_hash(),
            delete_cap_hash: &sealed.delete_cap_hash(),
            token,
            content: &sealed.content,
        }
        .encode(&mut out)
        .unwrap();
        out
    };
    assert_eq!(rpc.call(op::OBJECT_PUT, &put(&put_tokens[0], 2)).await.unwrap().op, op::OBJECT_PUT_ACK);
    assert_eq!(
        rpc.call(op::OBJECT_PUT, &put(&put_tokens[1], 2)).await.unwrap_err(),
        remote(ErrorCode::Conflict),
        "objects are write-once"
    );
    let get = |cap: &[u8; 32], token: &[u8]| {
        let mut out = [0u8; OBJECT_GET_LEN];
        ObjectGet {
            id: &sealed.reference.id,
            read_cap: cap,
            token,
        }
        .encode(&mut out)
        .unwrap();
        out.to_vec()
    };
    // The delete capability does not read.
    assert_eq!(
        rpc.call(op::OBJECT_GET, &get(&sealed.delete_cap, &get_tokens[0])).await.unwrap_err(),
        remote(ErrorCode::NotFound)
    );
    let got = rpc.call(op::OBJECT_GET, &get(&sealed.reference.read_cap, &get_tokens[1])).await.unwrap();
    let object = Object::decode(&got.body).unwrap();
    assert_eq!(
        qxp_core::envelope::open_object(&sealed.reference, object.class, object.content).unwrap(),
        b"object content"
    );
    // A spent ObjectGet token is refused (the failed read above spent its
    // token too: probing is never free).
    assert_eq!(
        rpc.call(op::OBJECT_GET, &get(&sealed.reference.read_cap, &get_tokens[0])).await.unwrap_err(),
        remote(ErrorCode::DoubleSpend)
    );
    let delete = |cap: &[u8; 32]| {
        let mut out = [0u8; OBJECT_DELETE_LEN];
        ObjectDelete {
            id: &sealed.reference.id,
            delete_cap: cap,
        }
        .encode(&mut out)
        .unwrap();
        out.to_vec()
    };
    // The read capability does not delete.
    assert_eq!(
        rpc.call(op::OBJECT_DELETE, &delete(&sealed.reference.read_cap)).await.unwrap_err(),
        remote(ErrorCode::NotFound)
    );
    // Second (last) read, then the object is gone.
    assert!(rpc.call(op::OBJECT_GET, &get(&sealed.reference.read_cap, &get_tokens[2])).await.is_ok());
    assert_eq!(
        rpc.call(op::OBJECT_GET, &get(&sealed.reference.read_cap, &get_tokens[3])).await.unwrap_err(),
        remote(ErrorCode::NotFound)
    );

    // --- plane isolation: a Guichet operation on the Poste closes ------------
    let err = rpc.call(op::TOKENS_REQ, b"").await.unwrap_err();
    assert!(matches!(err, CoreError::Network(_)), "{err:?}");

    // --- Guichet: tokens need a session; failures are limited ----------------
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap();
    let mut g = Rpc::open(
        NativePlatform::boxed().as_ref(),
        &format!("{}/v2/guichet/rpc", planes.ws_base),
        Plane::Guichet,
        &key,
    )
    .await
    .unwrap();
    let req = qxp_core::proto::encode(&qxp_core::proto::TokensRequest {
        context: 1,
        day: today,
        requests: vec![vec![0u8; qxp_core::tokens::TOKEN_REQUEST_LEN]],
        pow: Vec::new(),
    });
    assert_eq!(g.call(op::TOKENS_REQ, &req).await.unwrap_err(), remote(ErrorCode::Unauthorized));
    g.close().await;
    let mut mallory = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    for _ in 0..10 {
        assert!(mallory.login("alice", "wrong password").await.is_err());
    }
    // No hard lock: after five failures in the hour, each
    // attempt needs a proof of work one bit harder (here 8 + 5 = 13 bits)...
    let mut g = Rpc::open(
        NativePlatform::boxed().as_ref(),
        &format!("{}/v2/guichet/rpc", planes.ws_base),
        Plane::Guichet,
        &key,
    )
    .await
    .unwrap();
    let (ke1, _) = qxp_core::opaque::client_login_start(b"guess").unwrap();
    let start = qxp_core::proto::encode(&qxp_core::proto::LoginStart {
        login: "alice".into(),
        ke1: ke1.clone(),
        pow: Vec::new(),
    });
    assert_eq!(g.call(op::OPAQUE_KE1, &start).await.unwrap_err(), CoreError::PowRequired(13));
    // A wrong solution is refused, and a second one on the same channel is
    // not even checked.
    let bad = qxp_core::proto::encode(&qxp_core::proto::LoginStart {
        login: "alice".into(),
        ke1,
        pow: vec![0; qxp_core::pow::NONCE_LEN],
    });
    assert_eq!(g.call(op::OPAQUE_KE1, &bad).await.unwrap_err(), CoreError::PowRequired(13));
    assert_eq!(g.call(op::OPAQUE_KE1, &bad).await.unwrap_err(), CoreError::PowRequired(13));
    g.close().await;
    // ...which the right password pays, and gets in.
    let mut elsewhere = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    elsewhere.login("alice", "a long enough password").await.unwrap();
    // The owner's device proves its session first: neither charged nor
    // counted, whatever others did.
    let before = planes.guichet.failures("alice");
    alice.login("alice", "a long enough password").await.unwrap();
    assert_eq!(planes.guichet.failures("alice"), before, "the session channel is neither counted nor charged");

    // --- feed subscription with a spent token ------------------------------------
    let mut ws = raw_connect(&feed_url, None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    let _welcome = ws.next().await.unwrap().unwrap();
    let mut body = [0u8; qxp_wire::body::SUBSCRIBE_LEN];
    qxp_wire::body::Subscribe {
        feed_id: 1,
        mode: qxp_wire::body::SUBSCRIBE_LIVE,
        slot: u16::try_from(planes.slot_now() & 0xffff).unwrap(),
        from_seq: 0,
        token: &deposit_tokens[0],
    }
    .encode(&mut body)
    .unwrap();
    let mut b = qxp_wire::MessageBuilder::new(qxp_wire::Direction::ClientToServer);
    b.push(op::SUBSCRIBE, qxp_wire::Flags::must_understand(), 1, &body).unwrap();
    ws.send(Message::Binary(b.finish().unwrap())).await.unwrap();
    let Message::Binary(answer) = ws.next().await.unwrap().unwrap() else {
        panic!("binary answer expected")
    };
    let parsed = qxp_wire::decode_message(&answer, qxp_wire::Direction::ServerToClient).unwrap();
    let record = parsed.first().unwrap();
    assert_eq!(record.op, op::ERROR);
    assert_eq!(
        qxp_wire::body::ErrorBody::decode(record.body).unwrap().code,
        ErrorCode::Unauthorized as u16,
        "a deposit token does not subscribe"
    );
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_tokens_do_not_drain_the_global_deposit_rate() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    // Global rate of 1 deposit per second, burst 4.
    let planes = Planes::start(Options {
        deposits_per_second: 1,
        ..Options::default()
    })
    .await;
    let mut alice = logged_in(&planes, "alice").await;
    let today = qxp_planes::today();
    alice.refill_tokens(Context::Deposit, today, 2).await.unwrap();
    let tokens = tokens_of(&alice, Context::Deposit);

    // A flood of deposits with forged tokens: every one is
    // refused for its token, none consumes the global budget.
    let mut rpc = poste_rpc(&planes).await;
    for i in 0..12u8 {
        let mut forged = tokens[0].clone();
        forged[100 + usize::from(i)] ^= 0x5a;
        let body = deposit_body([100 + i; 16], now_label(), i, &forged, [100 + i; 32]);
        assert_eq!(
            rpc.call(op::DEPOSIT, &body).await.unwrap_err(),
            remote(ErrorCode::Unauthorized),
            "forged deposit {i}"
        );
    }
    rpc.close().await;
    // A real deposit right after the flood is accepted, and its replays
    // (idempotent) are answered without consuming the budget either.
    let mut rpc = poste_rpc(&planes).await;
    let body = deposit_body([1; 16], now_label(), 1, &tokens[0], [1; 32]);
    let seq = DepositAck::decode(&rpc.call(op::DEPOSIT, &body).await.unwrap().body).unwrap().seq;
    for _ in 0..6 {
        let again = rpc.call(op::DEPOSIT, &body).await.unwrap();
        assert_eq!(DepositAck::decode(&again.body).unwrap().seq, seq);
    }
    let second = deposit_body([2; 16], now_label(), 2, &tokens[1], [2; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &second).await.unwrap().op, op::DEPOSIT_ACK);
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deposit_replays_have_their_own_bounded_rate() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    // Deposit rate 1/s burst 4; replays 2/s burst 8.
    let planes = Planes::start(Options {
        deposits_per_second: 1,
        ..Options::default()
    })
    .await;
    let mut alice = logged_in(&planes, "alice").await;
    alice.refill_tokens(Context::Deposit, qxp_planes::today(), 2).await.unwrap();
    let tokens = tokens_of(&alice, Context::Deposit);
    let mut rpc = poste_rpc(&planes).await;
    let body = deposit_body([1; 16], now_label(), 1, &tokens[0], [1; 32]);
    let seq = DepositAck::decode(&rpc.call(op::DEPOSIT, &body).await.unwrap().body).unwrap().seq;
    // A replay flood: the first ones get the same answer, then the
    // replay rate refuses with a wait.
    let mut refused = 0;
    for i in 0..16 {
        match rpc.call(op::DEPOSIT, &body).await {
            Ok(again) => assert_eq!(DepositAck::decode(&again.body).unwrap().seq, seq, "replay {i}"),
            Err(e) => {
                assert_eq!(e, remote(ErrorCode::Quota), "replay {i}");
                refused += 1;
            }
        }
    }
    assert!(refused >= 4, "replays refused: {refused}");
    rpc.close().await;
    // The flood took nothing from the deposit rate.
    let mut rpc = poste_rpc(&planes).await;
    let second = deposit_body([2; 16], now_label(), 2, &tokens[1], [2; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &second).await.unwrap().op, op::DEPOSIT_ACK);
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthenticated_routes_take_a_bounded_share_of_the_poste_pool() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let root = qxp_core::sig::IdentityKey::generate().unwrap();
    let planes = Planes::start(Options {
        channel_root: Some(root.public()),
        ..Options::default()
    })
    .await;
    let http = reqwest::Client::new();
    let base = planes.http_base.clone();
    let cosignatures = |size: u64| http.get(format!("{base}/v2/poste/channel-cosignatures?size={size}")).send();
    let healthz = || http.get(format!("{base}/v2/poste/healthz")).send();
    assert_eq!(cosignatures(999).await.unwrap().status(), reqwest::StatusCode::OK);

    // Every pool connection taken, as by deposits under load: a flood of
    // public lookups is answered at once instead of queueing for the pool
    // (30 s acquire timeout) ahead of the deposits.
    let pool = planes.poste.hub.pool();
    let mut held = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        held.push(pool.acquire().await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let started = std::time::Instant::now();
    let flood = futures::future::join_all((0..32u64).map(|size| cosignatures(1_000 + size))).await;
    let probes = futures::future::join_all((0..32).map(|_| healthz())).await;
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    for r in flood.iter().chain(&probes) {
        assert_eq!(r.as_ref().unwrap().status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    }
    assert!(planes.poste.public_lookups_refused.load(std::sync::atomic::Ordering::Relaxed) >= 30);
    drop(held);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(healthz().await.unwrap().status(), reqwest::StatusCode::OK);
    assert_eq!(cosignatures(1_000).await.unwrap().status(), reqwest::StatusCode::OK);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spent_tokens_and_used_generations_do_not_drain_the_global_deposit_rate() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    // Global rate of 1 deposit per second, burst 4.
    let planes = Planes::start(Options {
        deposits_per_second: 1,
        ..Options::default()
    })
    .await;
    let mut alice = logged_in(&planes, "alice").await;
    alice.refill_tokens(Context::Deposit, qxp_planes::today(), 3).await.unwrap();
    let tokens = tokens_of(&alice, Context::Deposit);

    let mut rpc = poste_rpc(&planes).await;
    let first = deposit_body([1; 16], now_label(), 1, &tokens[0], [1; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &first).await.unwrap().op, op::DEPOSIT_ACK);
    // The spent token resent under fresh ids, faster than the global rate
    // refills: every one is a double spend, none takes from the rate.
    for i in 0..12u8 {
        let replay = deposit_body([10 + i; 16], now_label(), i, &tokens[0], [10 + i; 32]);
        assert_eq!(
            rpc.call(op::DEPOSIT, &replay).await.unwrap_err(),
            remote(ErrorCode::DoubleSpend),
            "replay {i}"
        );
    }
    rpc.close().await;
    // A fresh token with a used generation id: refused, the token not
    // spent and nothing taken from the rate.
    let mut rpc = poste_rpc(&planes).await;
    for i in 0..6u8 {
        let used = deposit_body([30 + i; 16], now_label(), i, &tokens[1], [1; 32]);
        assert_eq!(rpc.call(op::DEPOSIT, &used).await.unwrap_err(), remote(ErrorCode::Conflict), "generation {i}");
    }
    // Honest deposits right after are accepted, the second token included.
    for (i, token) in tokens[1..3].iter().enumerate() {
        let n = 50 + u8::try_from(i).unwrap();
        let body = deposit_body([n; 16], now_label(), n, token, [n; 32]);
        assert_eq!(rpc.call(op::DEPOSIT, &body).await.unwrap().op, op::DEPOSIT_ACK, "honest deposit {i}");
    }
    rpc.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flooding_connection_leaves_the_floor_to_others() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    // 4 deposits/s: a floor of 1/s (burst 4) for connections with fewer
    // than 8 deposits, 3/s (burst 12) open to all.
    let planes = Planes::start(Options {
        deposits_per_second: 4,
        deposit_floor_percent: 25,
        deposit_small_lane: 8,
        ..Options::default()
    })
    .await;
    let today = qxp_planes::today();
    let mut mallory = logged_in(&planes, "mallory").await;
    mallory.refill_tokens(Context::Deposit, today, 16).await.unwrap();
    let flood = tokens_of(&mallory, Context::Deposit);
    let mut alice = logged_in(&planes, "alice").await;
    alice.refill_tokens(Context::Deposit, today, 2).await.unwrap();
    let honest = tokens_of(&alice, Context::Deposit);

    // One connection deposits as fast as it may until the global rate
    // refuses it: it gets the open part only.
    let mut flooder = poste_rpc(&planes).await;
    let mut accepted = 0u8;
    let refused = loop {
        let i = accepted;
        let body = deposit_body([100 + i; 16], now_label(), i, &flood[usize::from(i)], [100 + i; 32]);
        match flooder.call(op::DEPOSIT, &body).await {
            Ok(ack) => assert_eq!(ack.op, op::DEPOSIT_ACK),
            Err(e) => break e,
        }
        accepted += 1;
    };
    assert_eq!(refused, remote(ErrorCode::Quota));
    assert_eq!(accepted, 12, "the flooder took the open part, not the floor");

    // An honest sender on its own connection still gets through.
    let mut rpc = poste_rpc(&planes).await;
    let body = deposit_body([1; 16], now_label(), 1, &honest[0], [1; 32]);
    assert_eq!(rpc.call(op::DEPOSIT, &body).await.unwrap().op, op::DEPOSIT_ACK);
    rpc.close().await;

    // The flooder is slowed, not starved: the token refused above stayed
    // unspent and goes through once the open part refills.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let i = accepted;
    let body = deposit_body([100 + i; 16], now_label(), i, &flood[usize::from(i)], [100 + i; 32]);
    assert_eq!(flooder.call(op::DEPOSIT, &body).await.unwrap().op, op::DEPOSIT_ACK);
    flooder.close().await;

    // The share is decided in memory: the deposit tables hold what they
    // held before, nothing about connections or lanes.
    use sqlx::Row;
    let mut db = planes.poste_db().await;
    for (table, expected) in [
        ("deposits", &["created_hour", "digest", "id", "seq"][..]),
        ("feed_items", &["created_day", "envelope", "epoch", "label", "seq"][..]),
        ("spent_tokens", &["day", "nonce"][..]),
    ] {
        let columns: Vec<String> = sqlx::query(
            "SELECT column_name::text AS c FROM information_schema.columns WHERE table_schema = 'poste' AND table_name = $1 ORDER BY 1",
        )
        .bind(table)
        .fetch_all(&mut db)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("c"))
        .collect();
        assert_eq!(columns, expected, "{table}");
    }
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_public_vitrine_flood_does_not_starve_the_planes_sync() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let http = reqwest::Client::new();
    let base = planes.vitrine_base.clone();
    let secret = qxp_planes::keys::publish_secret(&planes.key_dir, false).unwrap();
    let bearer = |secret: &[u8]| format!("Bearer {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, secret));
    let head = |authorization: Option<String>| {
        let request = http.get(format!("{base}/v2/vitrine/head"));
        match authorization {
            Some(a) => request.header("authorization", a),
            None => request,
        }
        .send()
    };
    let cosignatures = |epoch: u64| http.get(format!("{base}/v2/vitrine/feed-cosignatures?feed=1&epoch={epoch}&size=1")).send();

    // A public flood holds every public lookup (a stalled table).
    let mut admin = planes.database.admin().await;
    sqlx::query("BEGIN").execute(&mut admin).await.unwrap();
    sqlx::query("LOCK TABLE vitrine.feed_cosignatures IN ACCESS EXCLUSIVE MODE").execute(&mut admin).await.unwrap();
    let (flood, (public, forged, internal, ())) = tokio::join!(futures::future::join_all((0..64u64).map(cosignatures)), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let public = head(None).await.unwrap().status();
        let forged = head(Some(bearer(&[7; 32]))).await.unwrap().status();
        let started = std::time::Instant::now();
        let internal = head(Some(bearer(&secret[..]))).await.unwrap().status();
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        (public, forged, internal, ())
    });
    sqlx::query("COMMIT").execute(&mut admin).await.unwrap();
    assert!(flood.iter().all(|r| r.as_ref().unwrap().status() == reqwest::StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(public, reqwest::StatusCode::SERVICE_UNAVAILABLE, "the public share is spent");
    assert_eq!(forged, reqwest::StatusCode::SERVICE_UNAVAILABLE, "a wrong secret is a public read");
    assert_eq!(internal, reqwest::StatusCode::OK, "the planes have their own share");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_vitrine_reads_take_a_bounded_share_of_its_pool() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let http = reqwest::Client::new();
    let base = planes.vitrine_base.clone();
    let head = || http.get(format!("{base}/v2/vitrine/head?cosigned=1")).send();
    let cosignatures = |epoch: u64| http.get(format!("{base}/v2/vitrine/feed-cosignatures?feed=1&epoch={epoch}&size=1")).send();
    assert_eq!(cosignatures(0).await.unwrap().status(), reqwest::StatusCode::OK);

    // A stalled table: each lookup that reaches it waits for the statement
    // timeout. A flood takes only the public share of the pool; the rest
    // is refused after the lookup wait, and counted.
    let mut admin = planes.database.admin().await;
    sqlx::query("BEGIN").execute(&mut admin).await.unwrap();
    sqlx::query("LOCK TABLE vitrine.feed_cosignatures IN ACCESS EXCLUSIVE MODE").execute(&mut admin).await.unwrap();
    let started = std::time::Instant::now();
    let (flood, during) = tokio::join!(futures::future::join_all((0..64u64).map(cosignatures)), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        head().await
    });
    let elapsed = started.elapsed();
    let unavailable = flood.iter().filter(|r| r.as_ref().unwrap().status() == reqwest::StatusCode::SERVICE_UNAVAILABLE).count();
    assert_eq!(unavailable, 64, "every lookup of the stalled table fails");
    // The four that held a lookup ended with the 30 s statement timeout.
    assert!(elapsed < Duration::from_secs(40), "{elapsed:?}");
    assert_eq!(during.unwrap().status(), reqwest::StatusCode::SERVICE_UNAVAILABLE, "no lookup left for the head");
    let refused = planes.vitrine.public_lookups_refused.load(std::sync::atomic::Ordering::Relaxed);
    assert!(refused >= 61, "{refused} refusals counted");
    sqlx::query("COMMIT").execute(&mut admin).await.unwrap();
    assert_eq!(cosignatures(0).await.unwrap().status(), reqwest::StatusCode::OK);
    assert_ne!(head().await.unwrap().status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    planes.cleanup().await;
}

/// Every public route of the Vitrine that reads the database takes its
/// share of the pool, so publication always finds a connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_public_vitrine_route_takes_the_whole_pool() {
    let planes = Planes::start(Options::default()).await;
    let http = reqwest::Client::new();
    let mut admin = planes.database.admin().await;
    let routes = [
        format!("backup-versions?log={}&size=1", "A".repeat(43)),
        "app/entry?platform=1&version=1.0.0&size=1".to_owned(),
        "kt-epoch?epoch=1".to_owned(),
    ];
    let mut greedy = Vec::new();
    for route in routes {
        let url = format!("{}/v2/vitrine/{route}", planes.vitrine_base);
        let status = http.get(&url).send().await.unwrap().status();
        assert!(status == reqwest::StatusCode::OK || status == reqwest::StatusCode::NOT_FOUND, "{route}: {status}");
        sqlx::query("BEGIN").execute(&mut admin).await.unwrap();
        sqlx::query("LOCK TABLE vitrine.log_entries, vitrine.log_heads, vitrine.kt_entries IN ACCESS EXCLUSIVE MODE")
            .execute(&mut admin)
            .await
            .unwrap();
        let flood: Vec<_> = (0..16).map(|_| tokio::spawn(http.get(&url).send())).collect();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let free = tokio::time::timeout(Duration::from_secs(2), planes.vitrine.pool().acquire()).await;
        if !free.is_ok_and(|c| c.is_ok()) {
            greedy.push(route);
        }
        sqlx::query("COMMIT").execute(&mut admin).await.unwrap();
        for request in flood {
            request.await.unwrap().unwrap();
        }
    }
    assert!(greedy.is_empty(), "routes that take every connection: {greedy:?}");
    planes.cleanup().await;
}

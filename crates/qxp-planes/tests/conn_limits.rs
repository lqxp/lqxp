//! Time, operation and count limits of plane connections against the real
//! planes over real WebSockets (PostgreSQL required, see `common`): what a
//! client sends must never let it hold a connection past its budget.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{raw_connect, NativeWs, Options, Planes};
use futures::{SinkExt, StreamExt};
use qxp_core::client::rpc::{hello_message, plane_name};
use qxp_core::noise::{Channel, Initiator, StaticPublic};
use qxp_wire::{MessageBuilder, Plane, TIERS};
use tokio_tungstenite::tungstenite::Message;

const PG: &str = "QXP_TEST_POSTGRES_URL";

/// Sends a WebSocket ping every 500 ms until the server closes the
/// connection; returns when it did, or `None` if it held for `limit`.
async fn closed_despite_pings(ws: &mut NativeWs, limit: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut ping = tokio::time::interval(Duration::from_millis(500));
    while started.elapsed() < limit {
        tokio::select! {
            msg = ws.next() => match msg {
                None | Some(Err(_) | Ok(Message::Close(_))) => return Some(started.elapsed()),
                Some(Ok(Message::Binary(_) | Message::Text(_))) => panic!("the server answered pings with data"),
                Some(Ok(_)) => {}
            },
            _ = ping.tick() => {
                if ws.send(Message::Ping(Vec::new())).await.is_err() {
                    return Some(started.elapsed());
                }
            }
        }
    }
    None
}

/// Opens a request plane connection and runs the Noise handshake.
async fn noise_open(planes: &Planes, path: &str, plane: Plane, key: &str) -> (NativeWs, Channel) {
    let key = StaticPublic::from_bytes(&B64.decode(key).unwrap()).unwrap();
    let mut ws = raw_connect(&format!("{}{path}", planes.ws_base), None, true).await.unwrap();
    let mut initiator = Initiator::new(plane_name(plane), &key).unwrap();
    let first = initiator.write_first(&hello_message(plane).unwrap()).unwrap();
    ws.send(Message::Binary(first)).await.unwrap();
    let second = loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await.expect("handshake answer") {
            Some(Ok(Message::Binary(b))) => break b,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("handshake failed: {other:?}"),
        }
    };
    let (_, channel) = initiator.read_second(&second).unwrap();
    (ws, channel)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pings_do_not_extend_the_first_message_budget() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    for path in ["/v2/guichet/rpc", "/v2/poste/rpc", "/v2/poste/feed"] {
        let mut ws = raw_connect(&format!("{}{path}", planes.ws_base), None, true).await.unwrap();
        let held = closed_despite_pings(&mut ws, Duration::from_secs(15)).await;
        let held = held.unwrap_or_else(|| panic!("{path}: pings held a connection without HELLO for 15 s"));
        // 5 s budget from the upgrade.
        assert!(held >= Duration::from_secs(4) && held < Duration::from_secs(8), "{path}: closed after {held:?}");
    }
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pings_do_not_extend_the_idle_deadline() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let (mut ws, _channel) = noise_open(&planes, "/v2/guichet/rpc", Plane::Guichet, &planes.pinned.guichet_static).await;
    let idle = Duration::from_millis(qxp_planes::guichet::rpc::LIMITS.idle_ms);
    let held = closed_despite_pings(&mut ws, idle + Duration::from_secs(15)).await;
    let held = held.expect("pings held an idle Guichet channel past its idle timeout");
    assert!(held < idle + Duration::from_secs(3), "closed after {held:?}");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cover_only_messages_spend_the_operation_budget() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    for (path, plane, key, max_ops) in [
        ("/v2/poste/rpc", Plane::Poste, &planes.pinned.poste_static, qxp_planes::poste::rpc::LIMITS.max_ops),
        ("/v2/guichet/rpc", Plane::Guichet, &planes.pinned.guichet_static, qxp_planes::guichet::rpc::LIMITS.max_ops),
    ] {
        let (mut ws, mut channel) = noise_open(&planes, path, plane, key).await;
        let mut sent = 0u32;
        let closed = loop {
            // A message of padding only: no record for the server to count.
            let cover = MessageBuilder::cover(TIERS[0]).unwrap();
            if ws.send(Message::Binary(channel.seal(&cover).unwrap())).await.is_err() {
                break true;
            }
            sent += 1;
            if sent == max_ops + 8 {
                break matches!(
                    tokio::time::timeout(Duration::from_secs(5), ws.next()).await,
                    Ok(None | Some(Err(_) | Ok(Message::Close(_))))
                );
            }
        };
        assert!(closed, "{path}: {sent} cover-only messages and the connection is still open");
        assert!(sent <= max_ops + 8);
    }
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_beyond_the_cap_are_refused() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options {
        guichet_max_connections: 2,
        poste_rpc_max_connections: 2,
        feed_max_connections: 2,
        ..Options::default()
    })
    .await;
    let counters = [
        ("/v2/guichet/rpc", &planes.guichet.connections),
        ("/v2/poste/rpc", &planes.poste.rpc_connections),
        ("/v2/poste/feed", &planes.poste.feed_connections),
    ];
    for (path, slots) in counters {
        let url = format!("{}{path}", planes.ws_base);
        let first = raw_connect(&url, None, true).await.unwrap();
        let _second = raw_connect(&url, None, true).await.unwrap();
        let refused = raw_connect(&url, None, true).await.expect_err("third connection accepted");
        assert!(refused.contains("503"), "{path}: {refused}");
        assert_eq!(slots.refused(), 1, "{path}");
        assert_eq!(slots.open(), 2, "{path}");
        // A slot is given back when its connection ends.
        drop(first);
        let deadline = Instant::now() + Duration::from_secs(10);
        while slots.open() > 1 {
            assert!(Instant::now() < deadline, "{path}: slot not given back");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _third = raw_connect(&url, None, true).await.unwrap();
    }
    planes.cleanup().await;
}

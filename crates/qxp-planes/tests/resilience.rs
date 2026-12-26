//! Client resilience against the real planes (PostgreSQL required, see
//! `common`): connection profiles, lost Poste connections,
//! background token refills, emergency rotation of the
//! issuer keys and a restart of the whole server under
//! subscribed clients (watches live in memory only).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::process::ServerProcess;
use common::{copies, pair, pair_with_config, received, sync_until, NativePlatform, Options, Peer, Planes, Proxy};
use qxp_core::client::feedconn::FeedStatus;
use qxp_core::client::{Client, ClientEvent, MessageStatus, PrivacyProfile};
use qxp_core::tokens::Context;

const POSTE: &str = "/v2/poste/rpc";
const GUICHET: &str = "/v2/guichet/rpc";

/// Alarms other than the notice of an emergency rotation.
fn alarms_besides_rotation(events: &[ClientEvent]) -> Vec<&ClientEvent> {
    events
        .iter()
        .filter(|e| matches!(e, ClientEvent::Alarm { kind } if kind != "token-key-rotated"))
        .collect()
}

fn rotation_alarms(events: &[ClientEvent]) -> usize {
    events.iter().filter(|e| matches!(e, ClientEvent::Alarm { kind } if kind == "token-key-rotated")).count()
}

fn no_alarm(events: &[ClientEvent]) {
    assert!(
        !events.iter().any(|e| matches!(e, ClientEvent::Alarm { .. })),
        "unexpected alarm: {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poste_connections_follow_the_profile_and_survive_a_restart() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;

    // Standard profile: several operations share one Poste connection.
    alice.client.close_connections().await;
    let before = planes.proxy.opened(POSTE);
    for i in 0..3 {
        alice.client.send_text(&alice.contact, &format!("std{i}")).await.unwrap();
    }
    assert_eq!(planes.proxy.opened(POSTE) - before, 1, "one connection for three deposits");

    // The Poste "restarts": the reused connection is cut under the client,
    // which sends the deposit again once on a fresh connection.
    planes.proxy.kill(POSTE);
    alice.client.send_text(&alice.contact, "after cut").await.unwrap();
    assert_eq!(
        common::status_of(&alice.client, &alice.contact, "after cut"),
        Some(MessageStatus::Acked),
        "acknowledged on the fresh connection"
    );
    assert_eq!(planes.proxy.opened(POSTE) - before, 2);
    sync_until(&mut bob.client, &mut bob.feed, "bob gets the deposit sent again", |c| {
        received(c, &bob.contact, "after cut")
    })
    .await;
    // Sent once more on the same id: received once.
    assert_eq!(
        bob.client.messages(&bob.contact).iter().filter(|m| m.text() == Some("after cut")).count(),
        1
    );

    // While new connections are refused, the deposit is queued (not lost)
    // and the maintenance sends it later.
    planes.proxy.kill(POSTE);
    planes.proxy.refuse(true);
    alice.client.send_text(&alice.contact, "while down").await.unwrap();
    assert_eq!(
        common::status_of(&alice.client, &alice.contact, "while down"),
        Some(MessageStatus::Pending)
    );
    // The retry is due after its backoff; it meets the refusal.
    tokio::time::sleep(Duration::from_millis(qxp_core::client::maintenance::RETRY_BASE_MS)).await;
    assert!(alice.client.maintenance().await.is_err(), "still down");
    planes.proxy.refuse(false);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    // Acknowledged, or already proven included by the same maintenance.
    while common::status_of(&alice.client, &alice.contact, "while down") == Some(MessageStatus::Pending) {
        assert!(std::time::Instant::now() < deadline, "queued deposit never sent");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let _ = alice.client.maintenance().await;
    }
    sync_until(&mut bob.client, &mut bob.feed, "bob gets the queued deposit", |c| {
        received(c, &bob.contact, "while down")
    })
    .await;

    // Maximum profile: one operation per connection, closed at once.
    let mut config = planes.client_config();
    config.privacy_profile = PrivacyProfile::Maximum;
    assert_eq!(config.poste_reuse().0, 1);
    let saved = bob.client.export_state().unwrap();
    bob.feed.close().await;
    bob.client.close_connections().await;
    let mut careful = Client::new(config, NativePlatform::boxed(), Some(&saved)).unwrap();
    let before = planes.proxy.opened(POSTE);
    for i in 0..3 {
        careful.send_text(&bob.contact, &format!("max{i}")).await.unwrap();
    }
    assert_eq!(planes.proxy.opened(POSTE) - before, 3, "one connection per deposit");
    sync_until(&mut alice.client, &mut alice.feed, "alice gets max2", |c| received(c, &alice.contact, "max2")).await;
    // The same from the user's settings under a Standard configuration.
    let saved = careful.export_state().unwrap();
    careful.close_connections().await;
    let mut chosen = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    chosen.apply_privacy_profile(PrivacyProfile::Maximum);
    let before = planes.proxy.opened(POSTE);
    for i in 0..3 {
        chosen.send_text(&bob.contact, &format!("chosen{i}")).await.unwrap();
    }
    assert_eq!(planes.proxy.opened(POSTE) - before, 3, "one connection per deposit");
    sync_until(&mut alice.client, &mut alice.feed, "alice gets chosen2", |c| received(c, &alice.contact, "chosen2"))
        .await;
    // Overrides cannot raise the reuse beyond the protocol limits.
    let mut config = planes.client_config();
    config.poste_max_uses = Some(10_000);
    config.poste_max_age_ms = Some(u64::MAX);
    let (uses, age) = config.poste_reuse();
    assert!(uses <= qxp_core::client::messaging::POSTE_MAX_USES);
    assert!(age <= qxp_core::client::messaging::POSTE_MAX_AGE_MS);

    no_alarm(&alice.client.drain_events());
    no_alarm(&careful.drain_events());
    no_alarm(&chosen.drain_events());
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_are_refilled_in_the_background_never_before_a_deposit() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    // The login channel fetched every context's tokens.
    for context in Context::ALL {
        assert!(alice.client.token_count(context) > 0, "{} refilled at login", context.name());
    }
    // Alice's deposits of the pairing stay pending until the maintenance
    // proves their inclusion (she does not receive her own items).
    sync_until(&mut alice.client, &mut alice.feed, "alice's deposits proven", |c| c.pending_deposits() == 0).await;
    // Empty the deposit wallet.
    while alice.client.token_count(Context::Deposit) > 0 {
        alice.client.take_token(Context::Deposit).await.unwrap();
    }
    let guichet_before = planes.proxy.opened(GUICHET);
    // No token: the message is queued, the Guichet is not contacted.
    alice.client.send_text(&alice.contact, "queued for a token").await.unwrap();
    assert_eq!(alice.client.pending_deposits(), 1);
    assert_eq!(
        common::status_of(&alice.client, &alice.contact, "queued for a token"),
        Some(MessageStatus::Pending)
    );
    assert_eq!(planes.proxy.opened(GUICHET), guichet_before, "no inline refill");
    // Taking a token from the empty wallet fails without a Guichet call too.
    assert_eq!(
        alice.client.take_token(Context::Deposit).await.unwrap_err(),
        qxp_core::CoreError::NoToken
    );
    assert_eq!(planes.proxy.opened(GUICHET), guichet_before);
    // The maintenance refills (one Guichet connection), then sends after
    // the retry delay (never right after the refill).
    alice.client.maintenance().await.unwrap();
    assert_eq!(planes.proxy.opened(GUICHET), guichet_before + 1, "one refill connection");
    assert!(alice.client.token_count(Context::Deposit) > 0);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while alice.client.pending_deposits() > 0
        && common::status_of(&alice.client, &alice.contact, "queued for a token") == Some(MessageStatus::Pending)
    {
        assert!(std::time::Instant::now() < deadline, "queued deposit never sent");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        alice.client.maintenance().await.unwrap();
    }
    assert_eq!(planes.proxy.opened(GUICHET), guichet_before + 1, "no further refill");
    sync_until(&mut bob.client, &mut bob.feed, "bob gets the queued message", |c| {
        received(c, &bob.contact, "queued for a token")
    })
    .await;
    sync_until(&mut alice.client, &mut alice.feed, "the queued message proven", |c| c.pending_deposits() == 0).await;
    // Nothing due: the maintenance is a no-op on the network.
    let guichet = planes.proxy.opened(GUICHET);
    let poste = planes.proxy.opened(POSTE);
    alice.client.maintenance().await.unwrap();
    assert_eq!((planes.proxy.opened(GUICHET), planes.proxy.opened(POSTE)), (guichet, poste));

    // Tokens survive an export (the background schedule too).
    let saved = alice.client.export_state().unwrap();
    let restored = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    assert_eq!(
        restored.token_count(Context::Deposit),
        alice.client.token_count(Context::Deposit)
    );
    assert_eq!(restored.state().ext.log.size(), alice.client.state().ext.log.size());
    no_alarm(&alice.client.drain_events());
    no_alarm(&bob.client.drain_events());
    planes.cleanup().await;
}

/// With the shipped wallet (32-token batches, a deposit reserve for a
/// 200-message burst) the login channel carries 14 token requests besides
/// OPAQUE; every context must be filled there, or an invitation accepted
/// right after registering fails with `NoToken` until a background refill.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_login_channel_fills_every_reserve_of_the_shipped_wallet() {
    let planes = Planes::start(Options::default()).await;
    let shipped = qxp_core::client::ClientConfig {
        token_batch: 32,
        deposit_burst: qxp_core::client::DEFAULT_DEPOSIT_BURST,
        ..planes.client_config()
    };
    let mut alice = Client::new(shipped.clone(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(shipped.clone(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    for context in Context::ALL {
        let low = shipped.low_water(context);
        assert!(bob.token_count(context) >= low, "{}: {} < {low}", context.name(), bob.token_count(context));
    }
    assert_eq!(bob.diagnostics().login_refill_failures, 0);
    let link = alice.create_invite().await.unwrap();
    bob.accept_invite(&link).await.unwrap();

    // The burst guard allows 300 tokens a minute per account and context:
    // one shipped deposit fill (256). Bob's second fill within the same
    // minute would be cut at 288, so the account that logs in here
    // registered with the small test wallet.
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut again = Client::new(shipped.clone(), NativePlatform::boxed(), None).unwrap();
    again.login("carol", "carol long password").await.unwrap();
    for context in Context::ALL {
        // Rare actions: the same number on each device, whatever the
        // first one took.
        if let Some(n) = context.per_device_day() {
            assert_eq!(again.token_count(context), n as usize, "{}", context.name());
            continue;
        }
        assert!(again.token_count(context) >= shipped.low_water(context), "{} after a login", context.name());
    }
    assert_eq!(again.diagnostics().login_refill_failures, 0);
    planes.cleanup().await;
}

/// A token request refused in the login channel (here by the burst guard)
/// is counted, and the context is left to a background refill.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_login_refill_is_counted_and_scheduled() {
    let planes = Planes::start(Options {
        tokens_per_minute: 40,
        ..Options::default()
    })
    .await;
    let config = qxp_core::client::ClientConfig {
        token_batch: 32,
        ..planes.client_config()
    };
    let mut a = Client::new(config.clone(), NativePlatform::boxed(), None).unwrap();
    a.register("burst", "a long password", "B").await.unwrap();
    // Every context asked for by need sends two requests of 32; the
    // second is over 40 a minute unless a minute boundary falls between
    // the two, which can happen to one context at most.
    let short: Vec<Context> = Context::ALL.into_iter().filter(|c| a.token_count(*c) < config.refill_count(*c, 0)).collect();
    assert!(short.len() >= Context::ALL.iter().filter(|c| c.per_device_day().is_none()).count() - 1, "{short:?}");
    let diagnostics = a.diagnostics();
    assert_eq!(diagnostics.login_refill_failures, short.len() as u64);
    assert_eq!(diagnostics.last_error.as_deref(), Some("login token request refused: server error code 4"));
    for context in short {
        assert!(a.state().ext.refill_at.iter().any(|(c, _)| *c == context.code()), "{} not scheduled", context.name());
    }
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emergency_rotation_refuses_old_tokens_and_clients_recover() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    alice.client.send_text(&alice.contact, "before rotation").await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "bob before", |c| received(c, &bob.contact, "before rotation")).await;
    let old: Vec<Vec<u8>> = alice
        .client
        .state()
        .tokens
        .iter()
        .filter(|t| t.context == Context::Deposit.code())
        .map(|t| t.token.clone())
        .collect();
    assert!(!old.is_empty());

    let today = qxp_planes::today();
    let rotated = planes
        .guichet
        .rotate_issuer_keys(&Context::ALL, &[today, today + 1])
        .await
        .unwrap();
    assert_eq!(rotated.len(), 2 * Context::ALL.len());
    assert!(rotated.iter().all(|(_, _, g)| *g == 1));
    // The Poste sees the new generation within its refresh delay.
    tokio::time::sleep(std::time::Duration::from_millis(qxp_planes::tokenkeys::REFRESH_MS + 1_000)).await;

    // Alice still holds tokens of generation 0: her log view is older than
    // a minute, so she syncs it before spending, drops them, and the
    // message goes out after a background refill under generation 1.
    alice.client.send_text(&alice.contact, "after rotation").await.unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    // Acknowledged, or already proven included by the same maintenance.
    while common::status_of(&alice.client, &alice.contact, "after rotation") == Some(MessageStatus::Pending) {
        assert!(std::time::Instant::now() < deadline, "never sent after the rotation: {:?}", alice.client.diagnostics());
        let _ = alice.client.maintenance().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let held: Vec<&Vec<u8>> = alice
        .client
        .state()
        .tokens
        .iter()
        .filter(|t| t.context == Context::Deposit.code() && t.day == today)
        .map(|t| &t.token)
        .collect();
    assert!(held.iter().all(|t| !old.contains(t)), "old generation dropped");
    // Bob's feed reconnects with a new subscription token if needed.
    sync_until(&mut bob.client, &mut bob.feed, "bob after", |c| received(c, &bob.contact, "after rotation")).await;
    // A rotation cannot be replayed onto the same generation.
    let again = planes.guichet.rotate_issuer_keys(&[Context::Deposit], &[today]).await.unwrap();
    assert_eq!(again, vec![(Context::Deposit, today, 2)]);

    let events = alice.client.drain_events();
    assert!(alarms_besides_rotation(&events).is_empty(), "{events:?}");
    assert!(rotation_alarms(&events) > 0, "the rotation is shown: {events:?}");
    let events = bob.client.drain_events();
    assert!(alarms_besides_rotation(&events).is_empty(), "{events:?}");
    planes.cleanup().await;
}

async fn until_sent(client: &mut Client, contact: &str, text: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while common::status_of(client, contact, text) == Some(MessageStatus::Pending) {
        assert!(Instant::now() < deadline, "{text:?} never sent: {:?}", client.diagnostics());
        let _ = client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A client never spends a token of a generation rotated away, even while
/// the Poste would still take it. Before, it kept spending the old
/// generation until the Poste refused it, so a Poste that kept accepting
/// it could tell the deposits of the few accounts still holding it from
/// everyone else's by the key id in the token (formal model
/// `tokens_generations.pv`). Here the Poste reads the log just before the
/// rotation (Bob's deposit) and would accept generation 0 for a while.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_of_a_rotated_generation_are_never_spent() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    alice.client.send_text(&alice.contact, "before rotation").await.unwrap();
    until_sent(&mut alice.client, &alice.contact, "before rotation").await;
    let old: Vec<Vec<u8>> = alice
        .client
        .state()
        .tokens
        .iter()
        .filter(|t| t.context == Context::Deposit.code())
        .map(|t| t.token.clone())
        .collect();
    assert!(!old.is_empty());
    tokio::time::sleep(Duration::from_millis(qxp_core::client::account::TOKEN_KEY_FRESH_MS + 1_000)).await;
    bob.client.send_text(&bob.contact, "just before").await.unwrap();
    until_sent(&mut bob.client, &bob.contact, "just before").await;

    let today = qxp_planes::today();
    planes.guichet.rotate_issuer_keys(&[Context::Deposit], &[today]).await.unwrap();
    let refused = planes.poste.token_refusals();
    alice.client.send_text(&alice.contact, "after rotation").await.unwrap();
    until_sent(&mut alice.client, &alice.contact, "after rotation").await;

    assert_eq!(planes.poste.token_refusals(), refused, "no token of generation 0 was presented");
    let held = &alice.client.state().tokens;
    assert!(held.iter().all(|t| !old.contains(&t.token)), "generation 0 dropped before use");
    let d = alice.client.diagnostics();
    assert!(d.stale_tokens_dropped >= old.len() as u64, "{d:?}");
    let events = alice.client.drain_events();
    assert!(alarms_besides_rotation(&events).is_empty(), "{events:?}");
    assert_eq!(rotation_alarms(&events), 1, "{events:?}");
    sync_until(&mut bob.client, &mut bob.feed, "bob", |c| received(c, &bob.contact, "after rotation")).await;
    planes.cleanup().await;
}

/// A deposit that waited for a token leaves only the flush delay after
/// the refill, even when a later message is sent meanwhile: the Guichet
/// would otherwise see the refill right before the deposit it was for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_that_waited_for_a_token_keeps_its_delay_after_the_refill() {
    const FLUSH_MS: u64 = 3_000;
    let planes = Planes::start(Options::default()).await;
    let (alice, mut bob) = pair(&planes).await;
    let Peer { client: mut old, feed: old_feed, contact } = alice;
    old_feed.close().await;
    let mut config = planes.client_config();
    config.flush_delay_ms = (FLUSH_MS, FLUSH_MS);
    let mut client = Client::new(config, NativePlatform::boxed(), Some(&old.export_state().unwrap())).unwrap();
    let feed = client.connect_feed().await.unwrap();
    let mut alice = Peer { client, feed, contact };
    sync_until(&mut alice.client, &mut alice.feed, "alice's deposits proven", |c| c.pending_deposits() == 0).await;
    while alice.client.token_count(Context::Deposit) > 0 {
        alice.client.take_token(Context::Deposit).await.unwrap();
    }
    alice.client.send_text(&alice.contact, "waited").await.unwrap();
    // The refill happens inside this call, so no earlier than now.
    let refilled = Instant::now();
    alice.client.maintenance().await.unwrap();
    assert!(alice.client.token_count(Context::Deposit) > 0);
    alice.client.send_text(&alice.contact, "after the refill").await.unwrap();
    for text in ["waited", "after the refill"] {
        assert_eq!(common::status_of(&alice.client, &alice.contact, text), Some(MessageStatus::Pending), "{text}");
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while common::status_of(&alice.client, &alice.contact, "waited") == Some(MessageStatus::Pending) {
        assert!(Instant::now() < deadline, "never sent");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = alice.client.maintenance().await;
    }
    assert!(refilled.elapsed() >= Duration::from_millis(FLUSH_MS), "{:?}", refilled.elapsed());
    let contact = bob.contact.clone();
    sync_until(&mut bob.client, &mut bob.feed, "both arrive", |c| {
        received(c, &contact, "waited") && received(c, &contact, "after the refill")
    })
    .await;
    no_alarm(&alice.client.drain_events());
    planes.cleanup().await;
}

/// One step of a live client while the server may be down: background
/// work, then the feed; a lost feed is reopened (retried while refused).
async fn live_step(peer: &mut Peer) {
    let _ = peer.client.maintenance().await;
    match peer.client.sync_feed(&mut peer.feed, 200).await {
        Ok(FeedStatus::Continue) => {}
        Ok(FeedStatus::Reconnect) | Err(_) => match peer.client.connect_feed().await {
            Ok(feed) => peer.feed = feed,
            // Down: the next step tries again.
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        },
    }
}

/// The Poste keeps the watches of its connections in memory
/// only, so a restart forgets them. The whole
/// server process stops under two subscribed clients and starts again on
/// the same database: the clients subscribe again, watch again, and every
/// message sent before, during and after the restart arrives exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_reconnect_after_a_restart_of_the_whole_server() {
    let server = ServerProcess::start(Options::default()).await;
    let (mut alice, mut bob) = pair(server.planes()).await;
    const N: usize = 10;
    for i in 1..=N {
        common::send(&mut alice.client, &alice.contact, &format!("before-{i:03}")).await;
    }
    // Bob is subscribed and holds part of it (whatever arrived by now).
    let _ = bob.client.sync_feed(&mut bob.feed, 300).await.unwrap();

    // The process stops: every connection drops, the watches are gone.
    let (database, key_dir, ports) = server.stop().await;
    for i in 1..=N {
        alice.client.send_text(&alice.contact, &format!("down-{i:03}")).await.unwrap();
        assert_eq!(
            common::status_of(&alice.client, &alice.contact, &format!("down-{i:03}")),
            Some(MessageStatus::Pending),
            "queued while the server is down"
        );
    }
    // Both notice the server is gone (no feed, no deposit).
    assert!(bob.client.connect_feed().await.is_err(), "the server still answers");
    assert!(alice.client.maintenance().await.is_err(), "the server still answers");

    let server = ServerProcess::start(Options {
        existing: Some((database, key_dir)),
        ports: Some(ports),
        ..Options::default()
    })
    .await;
    for i in 1..=N {
        alice.client.send_text(&alice.contact, &format!("after-{i:03}")).await.unwrap();
    }
    let all: Vec<String> = ["before", "down", "after"]
        .iter()
        .flat_map(|p| (1..=N).map(move |i| format!("{p}-{i:03}")))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(120);
    while !all.iter().all(|m| received(&bob.client, &bob.contact, m)) {
        assert!(
            Instant::now() < deadline,
            "missing after the restart: {:?}; Bob {:?}; Alice {:?}",
            all.iter().filter(|m| !received(&bob.client, &bob.contact, m)).collect::<Vec<_>>(),
            bob.client.diagnostics(),
            alice.client.diagnostics()
        );
        live_step(&mut alice).await;
        live_step(&mut bob).await;
    }
    // Each shown once, in the order sent.
    for m in &all {
        assert_eq!(copies(&bob.client, &bob.contact, m), 1, "{m}");
    }
    let shown: Vec<String> = bob.client.messages(&bob.contact).iter().filter(|m| !m.from_me()).map(|m| m.text().unwrap_or_default().to_owned()).collect();
    assert_eq!(shown, all, "order");
    // And the other way, on the restarted server.
    common::send(&mut bob.client, &bob.contact, "reply").await;
    sync_until(&mut alice.client, &mut alice.feed, "reply after the restart", |c| received(c, &alice.contact, "reply")).await;
    // Alice's deposits were all proven included.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !all.iter().all(|m| common::status_of(&alice.client, &alice.contact, m) == Some(MessageStatus::Included)) {
        assert!(Instant::now() < deadline, "deposits never proven: {:?}", alice.client.diagnostics());
        live_step(&mut alice).await;
    }
    for c in [&alice.client, &bob.client] {
        let d = c.diagnostics();
        assert_eq!((d.drops.mls_refused, d.drops.wrong_slot, d.drops.wrong_key, d.drops.proof_missing), (0, 0, 0, 0), "{d:?}");
    }
    no_alarm(&alice.client.drain_events());
    no_alarm(&bob.client.drain_events());
    alice.feed.close().await;
    bob.feed.close().await;
    server.cleanup().await;
}

/// A device whose clock is 90 s off takes the server's time from the first
/// `WELCOME` and computes the server's slot, not its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_with_a_wrong_clock_computes_the_server_slot() {
    let planes = Planes::start(Options {
        slot_ms: 60_000,
        rotation_window_ms: 15_000,
        ..Options::default()
    })
    .await;
    let slot_ms = std::num::NonZeroU64::new(60_000).unwrap();
    let server_slot = || qxp_core::label::slot_index(qxp_planes::now_ms(), slot_ms);
    for (i, skew) in [-90_000i64, 90_000].into_iter().enumerate() {
        let mut client = Client::new(planes.client_config(), NativePlatform::skewed(skew), None).unwrap();
        // 90 s away from a 60 s slot is never the same slot.
        let before = server_slot();
        assert_ne!(client.slot_now(), before);
        client.register(&format!("clock{i}"), "a long password", "Clock").await.unwrap();
        let (low, at, high) = (qxp_planes::now_ms(), client.server_now_ms(), qxp_planes::now_ms());
        assert!(at + 5_000 >= low && at <= high + 5_000, "skew {skew}: {at} not in {low}..{high}");
        let (s0, slot, s1) = (server_slot(), client.slot_now(), server_slot());
        assert!(slot == s0 || slot == s1, "skew {skew}: slot {slot}, server {s0}..{s1}");
    }
    planes.cleanup().await;
}

/// A peer's commit travels as an object fetched from the Poste request
/// plane. If that fetch fails while the feed connection still delivers
/// (the Poste restarting, or its request plane unreachable), the pointer
/// was already decrypted and its label consumed: the commit must be
/// fetched again later, or the receiver stays in the old epoch and never
/// watches anything the peer writes in the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_whose_object_fetch_failed_is_applied_once_the_poste_answers() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    let e0 = common::epoch(&bob.client);
    bob.client.self_update(&bob.contact).await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "Bob merges his commit", |c| common::epoch(c) == e0 + 1).await;
    const N: usize = 5;
    for i in 1..=N {
        common::send(&mut bob.client, &bob.contact, &format!("new-{i}")).await;
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while bob.client.state().pending.iter().any(|p| p.acked_seq.is_none()) {
        assert!(Instant::now() < deadline, "Bob's deposits never acknowledged: {:?}", bob.client.diagnostics());
        let _ = bob.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The request plane goes away; Alice's open feed connection stays.
    planes.proxy.refuse(true);
    planes.proxy.kill(POSTE);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !alice.client.diagnostics().last_error.is_some_and(|e| e.starts_with("item deferred")) {
        assert!(Instant::now() < deadline, "the commit was never read: {:?}", alice.client.diagnostics());
        live_step(&mut alice).await;
    }
    assert_eq!(common::epoch(&alice.client), e0, "the commit object was fetched");
    let ordered = alice.client.state().ext.deferred_commits.first().unwrap().checkpoint_ms.expect("the time of its pointer");

    planes.proxy.refuse(false);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(1..=N).all(|i| received(&alice.client, &alice.contact, &format!("new-{i}"))) {
        assert!(
            Instant::now() < deadline,
            "stalled in epoch {} (Bob {}): {:?}",
            common::epoch(&alice.client),
            common::epoch(&bob.client),
            alice.client.diagnostics()
        );
        live_step(&mut alice).await;
    }
    assert_eq!(common::epoch(&alice.client), e0 + 1);
    let replaced = &alice.client.state().ext.epochs_replaced;
    assert!(replaced.iter().any(|r| (r.epoch, r.at_ms) == (e0, ordered)), "counted from the pointer: {replaced:?}");
    for i in 1..=N {
        assert_eq!(copies(&alice.client, &alice.contact, &format!("new-{i}")), 1);
    }
    let d = alice.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    no_alarm(&alice.client.drain_events());
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// A peer's commit whose object does not match its pointer (a hostile
/// request plane serves other bytes) is dropped and counted, not only
/// noted as the last error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_object_that_does_not_match_its_pointer_is_counted() {
    let planes = Planes::start(Options::default()).await;
    let keys = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap();
    let relay = common::objects::ObjectRelay::start(format!("{}{POSTE}", planes.ws_base), keys.noise).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_rpc_url = relay.url.clone();
    let (mut alice, mut bob) = pair_with_config(&planes, bob_config).await;
    let e0 = common::epoch(&alice.client);
    assert_eq!(bob.client.diagnostics().drops.items_dropped, 0);
    // A one-to-one commit fits one large object.
    relay.substitute(1, vec![0x5a; qxp_wire::body::OBJECT_LARGE_LEN]);
    alice.client.self_update(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "Alice merges her commit", |c| common::epoch(c) == e0 + 1).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while bob.client.diagnostics().drops.items_dropped == 0 {
        assert!(Instant::now() < deadline, "the commit was never dropped: {:?}", bob.client.diagnostics());
        live_step(&mut bob).await;
    }
    let d = bob.client.diagnostics();
    assert_eq!(d.drops.items_dropped, 1, "{d:?}");
    assert!(d.last_error.is_some_and(|e| e.starts_with("item dropped")));
    assert_eq!(common::epoch(&bob.client), e0);
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// The same commit, applied only after the feed connection was replaced
/// past what the peer wrote in the new epoch: those items were never sent
/// (their entries were unknown), so the client fetches the new epoch's
/// items again from the pointer's slot on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_applied_late_fetches_the_new_epoch_from_its_pointer() {
    let planes = Planes::start(Options::default()).await;
    // Bob's request plane only, so it can fail while his feed works.
    let bob_rpc = Proxy::start(planes.ports.planes).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_rpc_url = format!("ws://{}{POSTE}", bob_rpc.addr);
    // Feed heads gossiped by Alice are proven on the request plane: not
    // while it is down (each failed attempt counts toward an alarm).
    bob_config.proof_delay_ms = (600_000, 600_000);
    let (mut alice, mut bob) = pair_with_config(&planes, bob_config).await;
    let e0 = common::epoch(&alice.client);
    alice.client.self_update(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "Alice merges her commit", |c| common::epoch(c) == e0 + 1).await;

    bob_rpc.refuse(true);
    bob_rpc.kill(POSTE);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !bob.client.diagnostics().last_error.is_some_and(|e| e.starts_with("item deferred")) {
        assert!(Instant::now() < deadline, "the commit was never read: {:?}", bob.client.diagnostics());
        live_step(&mut bob).await;
    }

    const N: usize = 5;
    for i in 1..=N {
        common::send(&mut alice.client, &alice.contact, &format!("new-{i}")).await;
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while alice.client.state().pending.iter().any(|p| p.acked_seq.is_none()) {
        assert!(Instant::now() < deadline, "Alice's deposits never acknowledged: {:?}", alice.client.diagnostics());
        let _ = alice.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Bob's feed reconnects and verifies a checkpoint past Alice's burst
    // (signed within `checkpoint_interval_ms`, 200 ms here).
    let end = u64::try_from(common::next_seq(&planes).await).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    planes.proxy.kill("/v2/poste/feed");
    let deadline = Instant::now() + Duration::from_secs(60);
    while bob.client.diagnostics().feed_size < end {
        assert!(Instant::now() < deadline, "no checkpoint past {end}: {:?}", bob.client.diagnostics());
        live_step(&mut bob).await;
    }
    // A connection opened after the burst: it watches only the entries
    // known then, none of the new epoch.
    planes.proxy.kill("/v2/poste/feed");
    live_step(&mut bob).await;
    assert_eq!(common::epoch(&bob.client), e0);

    bob_rpc.refuse(false);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(1..=N).all(|i| received(&bob.client, &bob.contact, &format!("new-{i}"))) {
        assert!(
            Instant::now() < deadline,
            "lost in epoch {}: {:?}",
            common::epoch(&bob.client),
            bob.client.diagnostics()
        );
        live_step(&mut bob).await;
    }
    for i in 1..=N {
        assert_eq!(copies(&bob.client, &bob.contact, &format!("new-{i}")), 1);
    }
    let d = bob.client.diagnostics();
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    no_alarm(&bob.client.drain_events());
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// A feed connection that stays open but no longer serves (a hung session
/// behind a live socket: the Poste's pings still arrive, so no idle
/// timeout fires) is not followed silently: once the head known from
/// Bob's own deposit stays ahead of it for `feed_stall_ms`, a checkpoint
/// request goes unanswered, the stall is counted and the connection is
/// replaced; what Alice wrote meanwhile arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_connection_that_stops_serving_is_detected_and_replaced() {
    let planes = Planes::start(Options::one_slot()).await;
    let relay = common::hostile::FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    bob_config.feed_stall_ms = 2_000;
    let (mut alice, mut bob) = pair_with_config(&planes, bob_config).await;
    relay.freeze_open_connections();
    common::send(&mut bob.client, &bob.contact, "from Bob").await;
    common::send(&mut alice.client, &alice.contact, "while frozen").await;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(90);
    while !received(&bob.client, &bob.contact, "while frozen") {
        assert!(Instant::now() < deadline, "the stalled feed went unnoticed: {:?}", bob.client.diagnostics());
        live_step(&mut bob).await;
        let _ = alice.client.maintenance().await;
    }
    let d = bob.client.diagnostics();
    assert_eq!(d.feed_counts.stalls, 1, "{d:?}");
    assert_eq!(relay.connections(), 2, "replaced once");
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    no_alarm(&bob.client.drain_events());
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

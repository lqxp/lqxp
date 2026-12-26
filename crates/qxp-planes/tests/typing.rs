//! Typing indicator over `SIGNAL` (slice S10) against the real planes:
//! delivery to the open conversation within 4 s, the end of the
//! indicator, and the hostile cases: replayed, forged and other-epoch
//! signals refused by the receiver; forged, foreign-context, replayed and
//! unpaid tokens and floods refused by the Poste.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{pair_with, sync_until, FeedMeter, NativePlatform, Options, Peer, Planes};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::Client;
use qxp_core::model::{ClientEvent, ConversationId, ConversationSettings, Settings};
use qxp_core::noise::StaticPublic;
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_wire::body::{ErrorCode, Signal, SignalRelay, LABEL_LEN, SIGNAL_LEN, SIGNAL_SEALED_LEN, TOKEN_LEN};
use qxp_wire::{op, Plane};
use sqlx::Row;

fn conversation(peer: &Peer) -> ConversationId {
    ConversationId::from_text(&peer.contact).unwrap()
}

/// Reads the feed until a `TypingChanged` event comes (or `within` runs
/// out); returns its `typing` value and when it came.
async fn next_typing(peer: &mut Peer, within: Duration) -> Option<(bool, Instant)> {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        peer.client.sync_feed(&mut peer.feed, 100).await.unwrap();
        let _ = peer.client.maintenance().await;
        let typing = peer.client.take_events().into_iter().find_map(|e| match e {
            ClientEvent::TypingChanged { conversation, typing } => {
                assert_eq!(conversation.to_text(), peer.contact);
                Some(typing)
            }
            _ => None,
        });
        if let Some(typing) = typing {
            return Some((typing, Instant::now()));
        }
    }
    None
}

/// Reads the feed for `ms` (labels sent, signals received).
async fn settle(peer: &mut Peer, ms: u64) {
    let until = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < until {
        peer.client.sync_feed(&mut peer.feed, 100).await.unwrap();
    }
}

fn signals_seen(meter: &FeedMeter) -> Vec<Vec<u8>> {
    meter.lock().unwrap().signals.clone()
}

fn refused(client: &Client) -> u64 {
    client.diagnostics().drops.signals_refused
}

/// A third party with its own account: it holds real signal tokens and
/// talks to the Poste request plane directly.
struct Mallory {
    client: Client,
    poste: StaticPublic,
    url: String,
}

impl Mallory {
    async fn new(planes: &Planes) -> Self {
        let config = planes.client_config();
        let mut client = Client::new(config.clone(), NativePlatform::boxed(), None).unwrap();
        client.register("mallory", "mallory long password", "Mallory").await.unwrap();
        Self {
            client,
            poste: StaticPublic::from_bytes(&B64.decode(&config.poste_static).unwrap()).unwrap(),
            url: config.poste_rpc_url,
        }
    }

    async fn token(&mut self, context: Context) -> Vec<u8> {
        self.client.take_token(context).await.unwrap()
    }

    async fn connect(&self) -> Rpc {
        Rpc::open(&*NativePlatform::boxed(), &self.url, Plane::Poste, &self.poste).await.unwrap()
    }
}

async fn signal(rpc: &mut Rpc, token: &[u8], label: &[u8], sealed: &[u8]) -> Result<(), CoreError> {
    let mut body = [0u8; SIGNAL_LEN];
    Signal { token, label, sealed }.encode(&mut body).unwrap();
    let answer = rpc.call(op::SIGNAL, &body).await?;
    assert_eq!(answer.op, op::SIGNAL);
    let relayed = SignalRelay::decode(&answer.body).unwrap();
    assert_eq!((relayed.label, relayed.sealed), (label, sealed));
    Ok(())
}

fn remote(code: ErrorCode) -> Result<(), CoreError> {
    Err(CoreError::Remote(code as u16))
}

async fn typing_pair(planes: &Planes) -> (Peer, Peer, FeedMeter) {
    let meter = FeedMeter::default();
    let (mut alice, mut bob) = pair_with(planes, NativePlatform::boxed(), NativePlatform::metered(meter.clone(), None)).await;
    // Alice types only to someone who said they want it.
    common::send(&mut bob.client, &bob.contact, "hello").await;
    sync_until(&mut alice.client, &mut alice.feed, "alice hears bob", |c| common::received(c, &alice.contact, "hello")).await;
    bob.client.set_open_conversation(Some(conversation(&bob)));
    // Bob's feed connection watches Alice's signal labels from here.
    settle(&mut bob, 300).await;
    (alice, bob, meter)
}

/// Bob turns typing off: Alice's device sends him no signal any more, once
/// his next word reached it, nor before he said anything; on again, it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_typing_signal_leaves_for_someone_who_has_it_off() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = common::pair(&planes).await;
    let sent = || planes.poste.signals.relayed.load(std::sync::atomic::Ordering::Relaxed);
    assert!(!alice.client.typing(conversation(&alice)).await.unwrap(), "he has said nothing yet");
    let id = conversation(&bob);
    let typing_off = ConversationSettings { typing: false, ..ConversationSettings::default() };
    for (n, (account, here)) in [(true, true), (false, true), (true, false), (true, true)].into_iter().enumerate() {
        bob.client.set_settings(Settings { typing: account, ..bob.client.settings() });
        bob.client.set_conversation_settings(id, if here { ConversationSettings::default() } else { typing_off }).unwrap();
        // Nobody writes: his profile, sent again, says it.
        let wanted = account && here;
        let deadline = Instant::now() + Duration::from_secs(20);
        let told = |c: &Client| c.state().ext.receipts.iter().flat_map(|r| &r.accepts).any(|a| (a.accepts & qxp_core::proto::ACCEPTS_TYPING != 0) == wanted);
        if n == 0 {
            common::send(&mut bob.client, &bob.contact, "hello").await;
        }
        while !told(&alice.client) {
            assert!(Instant::now() < deadline, "alice was not told, step {n}");
            let _ = bob.client.maintenance().await;
            bob.client.sync_feed(&mut bob.feed, 50).await.unwrap();
            alice.client.sync_feed(&mut alice.feed, 50).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(3_100)).await;
        let before = sent();
        assert_eq!(alice.client.typing(conversation(&alice)).await.unwrap(), wanted, "step {n}");
        assert_eq!(sent() - before, u64::from(wanted), "step {n}");
    }
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// Bob blocks Alice: her signals still reach his device, and show nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_contacts_typing_is_not_shown() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, meter) = typing_pair(&planes).await;
    bob.client.block(&bob.contact).unwrap();
    assert!(alice.client.typing(conversation(&alice)).await.unwrap());
    assert_eq!(next_typing(&mut bob, Duration::from_secs(3)).await.map(|t| t.0), None);
    assert_eq!(signals_seen(&meter).len(), 1, "the signal came");
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// Bob blocks Alice: he no longer tells her that he types, and her signals
/// show nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_contact_neither_sees_typing_nor_shows_it() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, _meter) = typing_pair(&planes).await;
    bob.client.block(&bob.contact).unwrap();
    assert!(!bob.client.typing(conversation(&bob)).await.unwrap(), "a signal left for the blocked contact");
    assert!(alice.client.typing(conversation(&alice)).await.unwrap());
    assert_eq!(next_typing(&mut bob, Duration::from_secs(3)).await.map(|t| t.0), None);
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// Someone who types longer than the indicator lasts stays shown: each of
/// their signals is an event, and restarts the time the screen hides it
/// after. Closed and opened again meanwhile, the conversation shows it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_signal_of_a_long_typing_is_an_event() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, _meter) = typing_pair(&planes).await;
    for signal in 0..3 {
        assert!(alice.client.typing(conversation(&alice)).await.unwrap());
        let shown = next_typing(&mut bob, Duration::from_secs(2)).await;
        assert_eq!(shown.map(|t| t.0), Some(true), "signal {signal}");
        tokio::time::sleep(Duration::from_millis(3_000)).await;
    }
    assert_eq!(refused(&bob.client), 0);
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typing_shows_on_the_open_conversation_within_four_seconds_and_ends() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, meter) = typing_pair(&planes).await;

    let typed = Instant::now();
    assert!(alice.client.typing(conversation(&alice)).await.unwrap());
    // At most one signal per 3 s.
    assert!(!alice.client.typing(conversation(&alice)).await.unwrap());
    let (typing, shown) = next_typing(&mut bob, Duration::from_secs(4)).await.expect("typing within 4 s");
    assert!(typing);
    eprintln!("typing shown after {} ms", (shown - typed).as_millis());
    assert!(shown - typed < Duration::from_secs(4));
    assert_eq!(signals_seen(&meter).len(), 1);
    assert_eq!(signals_seen(&meter)[0].len(), LABEL_LEN + SIGNAL_SEALED_LEN);

    // No signal for 6 s: the indicator ends.
    let (typing, ended) = next_typing(&mut bob, Duration::from_secs(10)).await.expect("end of typing");
    assert!(!typing);
    assert!(ended - shown >= Duration::from_millis(5_500), "{} ms", (ended - shown).as_millis());

    // Typing again, then the message: the indicator ends with it.
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    assert!(alice.client.typing(conversation(&alice)).await.unwrap());
    assert_eq!(next_typing(&mut bob, Duration::from_secs(4)).await.map(|t| t.0), Some(true));
    common::send(&mut alice.client, &alice.contact, "done typing").await;
    sync_until(&mut bob.client, &mut bob.feed, "the message", |c| common::received(c, &bob.contact, "done typing")).await;
    let events = bob.client.take_events();
    assert!(events.contains(&ClientEvent::TypingChanged { conversation: conversation(&bob), typing: false }), "{events:?}");

    // A closed conversation shows nothing: its bucket stays watched for
    // the items, so the signal reaches Bob's connection and is dropped.
    bob.client.set_open_conversation(None);
    settle(&mut bob, 300).await;
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    assert!(alice.client.typing(conversation(&alice)).await.unwrap());
    settle(&mut bob, 1_000).await;
    assert_eq!(signals_seen(&meter).len(), 3);
    let events = bob.client.take_events();
    assert!(!events.iter().any(|e| matches!(e, ClientEvent::TypingChanged { typing: true, .. })), "{events:?}");
    // One 512-byte message per signal on the receiver's feed.
    assert_eq!(meter.lock().unwrap().op(op::SIGNAL), (3, 1_536));
    assert_eq!(refused(&bob.client), 1);
    assert_eq!(alice.client.diagnostics().drops.signals_unsent, 0);
    let relayed = planes.poste.signals.relayed.load(std::sync::atomic::Ordering::Relaxed);
    let delivered = planes.poste.signals.delivered.load(std::sync::atomic::Ordering::Relaxed);
    // Alice's connection watches the same bucket: each signal reaches both.
    assert_eq!((relayed, delivered), (3, 6));

    // The conversation switch and the account switch each stop the
    // signals; both on again, typing is sent.
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    let id = conversation(&alice);
    alice.client.set_conversation_settings(id, ConversationSettings { typing: false, ..ConversationSettings::default() }).unwrap();
    assert!(!alice.client.typing(id).await.unwrap());
    alice.client.set_conversation_settings(id, ConversationSettings::default()).unwrap();
    let on = alice.client.settings();
    alice.client.set_settings(Settings { typing: false, ..on });
    assert!(!alice.client.typing(id).await.unwrap());
    assert_eq!(planes.poste.signals.relayed.load(std::sync::atomic::Ordering::Relaxed), 3);
    alice.client.set_settings(on);
    assert!(alice.client.typing(id).await.unwrap());
    assert_eq!(planes.poste.signals.relayed.load(std::sync::atomic::Ordering::Relaxed), 4);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replayed_forged_and_other_epoch_signals_are_refused() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, meter) = typing_pair(&planes).await;
    let mut mallory = Mallory::new(&planes).await;

    assert!(alice.client.typing(conversation(&alice)).await.unwrap());
    assert_eq!(next_typing(&mut bob, Duration::from_secs(4)).await.map(|t| t.0), Some(true));
    let genuine = signals_seen(&meter).pop().unwrap();
    let (label, sealed) = genuine.split_at(LABEL_LEN);

    // The same signal again, paid by someone else (or replayed by the
    // Poste itself): relayed, refused by its send time.
    let mut rpc = mallory.connect().await;
    signal(&mut rpc, &mallory.token(Context::Signal).await, label, sealed).await.unwrap();
    settle(&mut bob, 500).await;
    assert_eq!(signals_seen(&meter).len(), 2);
    assert_eq!(refused(&bob.client), 1);

    // Bytes that are not a signal of the conversation's key.
    let mut altered = sealed.to_vec();
    altered[SIGNAL_SEALED_LEN - 1] ^= 1;
    signal(&mut rpc, &[0; TOKEN_LEN], label, &altered).await.unwrap();
    signal(&mut rpc, &[0; TOKEN_LEN], label, &[0x5a; SIGNAL_SEALED_LEN]).await.unwrap();
    settle(&mut bob, 500).await;
    assert_eq!(refused(&bob.client), 3);

    // A new epoch: the signal of the old one under the new label does not
    // open, and the old label is no longer watched once Alice wrote in the
    // new epoch.
    let before = common::epoch(&alice.client);
    alice.client.self_update(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "alice merges", |c| common::epoch(c) != before).await;
    sync_until(&mut bob.client, &mut bob.feed, "bob merges", |c| common::epoch(c) != before).await;
    common::send(&mut alice.client, &alice.contact, "in the new epoch").await;
    sync_until(&mut bob.client, &mut bob.feed, "the new epoch's message", |c| common::received(c, &bob.contact, "in the new epoch")).await;
    settle(&mut bob, 300).await;
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    assert!(alice.client.typing(conversation(&alice)).await.unwrap());
    settle(&mut bob, 1_000).await;
    let fresh = signals_seen(&meter).pop().unwrap();
    let new_label = &fresh[..LABEL_LEN];
    assert_ne!(new_label, label);
    assert_eq!(refused(&bob.client), 3, "the new epoch's signal is accepted");
    let seen = signals_seen(&meter).len();
    signal(&mut rpc, &[0; TOKEN_LEN], new_label, sealed).await.unwrap();
    settle(&mut bob, 500).await;
    assert_eq!(refused(&bob.client), 4);
    signal(&mut rpc, &[0; TOKEN_LEN], label, sealed).await.unwrap();
    settle(&mut bob, 500).await;
    assert_eq!(signals_seen(&meter).len(), seen + 1, "a signal under an unwatched label was delivered");
    assert_eq!(refused(&bob.client), 4);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_poste_refuses_unpaid_replayed_and_flooding_signals() {
    let planes = Planes::start(Options::default()).await;
    let mut mallory = Mallory::new(&planes).await;
    let label = [1u8; LABEL_LEN];
    let sealed = [2u8; SIGNAL_SEALED_LEN];
    let refusals = || planes.poste.signals.refused.load(std::sync::atomic::Ordering::Relaxed);

    // Nothing prepaid on a new connection; a forged token; a token of
    // another context.
    let mut rpc = mallory.connect().await;
    assert_eq!(signal(&mut rpc, &[0; TOKEN_LEN], &label, &sealed).await, remote(ErrorCode::Unauthorized));
    let mut forged = mallory.token(Context::Signal).await;
    forged[TOKEN_LEN - 1] ^= 1;
    assert_eq!(signal(&mut rpc, &forged, &label, &sealed).await, remote(ErrorCode::Unauthorized));
    let deposit = mallory.token(Context::Deposit).await;
    assert_eq!(signal(&mut rpc, &deposit, &label, &sealed).await, remote(ErrorCode::Unauthorized));
    // A wrong length never reaches the relay.
    let answer = rpc.call(op::SIGNAL, &[0u8; SIGNAL_LEN - 1]).await;
    assert_eq!(answer.map(|_| ()), remote(ErrorCode::Invalid));
    assert_eq!(refusals(), 4);

    // A paid signal, then the same token on another connection.
    let token = mallory.token(Context::Signal).await;
    let mut rpc = mallory.connect().await;
    signal(&mut rpc, &token, &label, &sealed).await.unwrap();
    let mut other = mallory.connect().await;
    assert_eq!(signal(&mut other, &token, &label, &sealed).await, remote(ErrorCode::DoubleSpend));

    // A flood on one connection: the burst of 4 passes, the next is
    // refused with the wait, and passes after it.
    for _ in 0..3 {
        signal(&mut rpc, &[0; TOKEN_LEN], &label, &sealed).await.unwrap();
    }
    assert_eq!(signal(&mut rpc, &[0; TOKEN_LEN], &label, &sealed).await, remote(ErrorCode::Quota));
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    signal(&mut rpc, &[0; TOKEN_LEN], &label, &sealed).await.unwrap();
    assert_eq!(refusals(), 6);
    assert_eq!(planes.poste.signals.relayed.load(std::sync::atomic::Ordering::Relaxed), 5);
    planes.cleanup().await;
}

/// Spent signal tokens were held in memory only, so a
/// restart let each one pay again, and a full registry refused every
/// paid signal. They go to the spent-token registry like every other
/// token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signal_token_spent_before_a_restart_is_refused_after_it() {
    let server = common::process::ServerProcess::start(Options::default()).await;
    let mut mallory = Mallory::new(server.planes()).await;
    let label = [1u8; LABEL_LEN];
    let sealed = [2u8; SIGNAL_SEALED_LEN];
    let token = mallory.token(Context::Signal).await;
    let mut rpc = mallory.connect().await;
    signal(&mut rpc, &token, &label, &sealed).await.unwrap();
    rpc.close().await;
    let mut poste = server.planes().poste_db().await;
    let rows: i64 = sqlx::query("SELECT count(*) AS n FROM spent_tokens").fetch_one(&mut poste).await.unwrap().get("n");
    drop(poste);

    let server = server.restart(Options::default()).await;
    let mut rpc = mallory.connect().await;
    assert_eq!(signal(&mut rpc, &token, &label, &sealed).await, remote(ErrorCode::DoubleSpend));
    // Another token still pays.
    let other = mallory.token(Context::Signal).await;
    let mut rpc = mallory.connect().await;
    signal(&mut rpc, &other, &label, &sealed).await.unwrap();
    let mut poste = server.planes().poste_db().await;
    let after: i64 = sqlx::query("SELECT count(*) AS n FROM spent_tokens").fetch_one(&mut poste).await.unwrap().get("n");
    assert_eq!(after, rows + 1);
    drop(poste);
    server.cleanup().await;
}

/// A typing signal is paid like a deposit: after an issuer key rotation,
/// the client syncs its log view before spending and never presents a
/// signal token of the rotated generation (the Poste would refuse it, and
/// a hostile Poste could accept it and tell the few holders apart).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signal_tokens_of_a_rotated_generation_are_never_spent() {
    let planes = Planes::start(Options::default()).await;
    // A fresh request connection for each signal: no prepaid signals.
    let mut config = planes.client_config();
    config.poste_max_age_ms = Some(1);
    let (alice, mut bob) = common::pair_with_config(&planes, config).await;
    assert!(bob.client.typing(conversation(&bob)).await.unwrap());
    let old: Vec<Vec<u8>> =
        bob.client.state().tokens.iter().filter(|t| t.context == Context::Signal.code()).map(|t| t.token.clone()).collect();
    assert!(!old.is_empty());
    tokio::time::sleep(Duration::from_millis(qxp_core::client::account::TOKEN_KEY_FRESH_MS + 1_000)).await;

    planes.guichet.rotate_issuer_keys(&[Context::Signal], &[qxp_planes::today()]).await.unwrap();
    let refused = (planes.poste.token_refusals(), planes.poste.signals.refused.load(std::sync::atomic::Ordering::Relaxed));
    // Every signal token held is of generation 0: this signal finds the
    // wallet empty once they are dropped, and waits for the refill.
    let first = bob.client.typing(conversation(&bob)).await;
    assert!(bob.client.state().tokens.iter().all(|t| !old.contains(&t.token)), "generation 0 dropped before use");
    assert!(bob.client.diagnostics().stale_tokens_dropped >= old.len() as u64);
    let deadline = Instant::now() + Duration::from_secs(60);
    while bob.client.token_count(Context::Signal) == 0 {
        assert!(Instant::now() < deadline, "no refill under the new generation");
        let _ = bob.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if first.is_err() {
        tokio::time::sleep(Duration::from_millis(qxp_core::client::typing::TYPING_INTERVAL_MS + 100)).await;
        assert!(bob.client.typing(conversation(&bob)).await.unwrap());
    }
    assert_eq!(
        (planes.poste.token_refusals(), planes.poste.signals.refused.load(std::sync::atomic::Ordering::Relaxed)),
        refused,
        "no signal token of generation 0 was presented"
    );
    drop(alice);
    planes.cleanup().await;
}

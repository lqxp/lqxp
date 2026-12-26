//! Hostile-server harness v1 (exit scenario 3): the real planes,
//! and variants an operator holding every server key could run
//! (`common::hostile`). Each attack must be refused by the client and
//! shown to the user as an alarm.
//!
//! 1. a per-account token issuer key (a second key for today in the log
//!    one victim reads) → `token-key-duplicate`, no token accepted;
//! 2. a replayed older signed configuration → refused (`config-rollback`),
//!    and an unlogged one → refused (`config-not-logged`);
//! 3. an unlogged web release → `release-not-logged`, an old one →
//!    `release-below-minimum`;
//! 4. an `ITEM` shown to one subscriber only → no reaction,
//!    `feed-equivocation`;
//! 5. an item withheld from one subscriber → `message-withheld`;
//! 6. a deposit acknowledged and never included → `deposit-omitted`, the
//!    message is never shown as included until it really is;
//! 7. consistency proofs refused on the feed → `feed-proof-refused`, no
//!    item shown past the last verified checkpoint;
//! 8. a checkpoint over another root shown to one client (signed with the
//!    real key) → `feed-split-view` once its Poste channel shows the real
//!    one; nothing shown while the view is forked;
//! 9. a forged end of slot (`GOAWAY` `Expired` early) → counted, the slot
//!    fetched again, nothing lost or shown twice;
//! 10. an epoch closed early and the next one started past positions no
//!     final checkpoint covers, shown to a client away across the
//!     rotation → `feed-epoch-gap`;
//! 11. a final checkpoint forked after an absent client's head, without
//!     the witness cosignatures it requires → refused, `feed-epoch-gap`.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::hostile::{FeedRelay, HostileVitrine, RelayedMessage, RpcRelay};
use common::{received, send, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::config::ReleaseStatus;
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::state::ContactState;
use qxp_core::client::{Client, ClientConfig, ClientEvent};
use qxp_core::signedconfig::ConfigFault;
use qxp_core::tokens::Context;
use qxp_core::translog::LogEntry;
use qxp_core::CoreError;
use qxp_planes::keys::{PosteKeys, VitrineKeys};
use qxp_wire::body::{CheckpointGet, LATEST_EPOCH};
use qxp_wire::op;
use std::collections::BTreeMap;
use sqlx::Row;

fn alarms(client: &mut Client) -> Vec<String> {
    client
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::Alarm { kind } => Some(kind),
            _ => None,
        })
        .collect()
}

/// Every entry of the real log.
async fn real_entries(planes: &Planes) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let page = planes.vitrine.entries(out.len() as u64, 1_024).await;
        if page.is_empty() {
            return out;
        }
        out.extend(page.iter().map(|e| B64.decode(e).unwrap()));
    }
}

fn client_json(config: &ClientConfig) -> Vec<u8> {
    serde_json::to_vec(config).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_account_issuer_key_raises_an_alarm_and_no_token_is_used() {
    let planes = Planes::start(Options::default()).await;
    let today = qxp_planes::today();
    // The operator shows one victim a log with a second Deposit key for
    // today (the key it would issue that account's tokens under).
    let mut entries = real_entries(&planes).await;
    let honest = entries.len();
    entries.push(
        LogEntry::TokenKey {
            context: Context::Deposit.code(),
            day: today,
            generation: 0,
            spki: vec![0x30; 294],
        }
        .encode(),
    );
    let key = VitrineKeys::load(&planes.key_dir, false).unwrap().log;
    // Cosigned by the local witness, whose key the operator holds: all a
    // client requires when no independent witness is configured.
    let local = qxp_planes::witness::local_key(&planes.key_dir).unwrap();
    let hostile = HostileVitrine::start(entries, &key, &[&local]).await;
    let mut config = planes.client_config();
    config.vitrine_url = hostile.base.clone();
    let mut victim = Client::new(config, NativePlatform::boxed(), None).unwrap();
    victim.register("victim", "victim long password", "V").await.unwrap();
    assert_eq!(
        victim.refill_tokens(Context::Deposit, today, 4).await.unwrap_err(),
        CoreError::UntrustedKey
    );
    assert!(alarms(&mut victim).iter().any(|a| a == "token-key-duplicate"));
    assert_eq!(victim.token_count(Context::Deposit), 0, "no token under an unchecked key");
    // The verified view stops before the forged entry.
    assert!(victim.state().ext.log.size() <= honest as u64);
    // The same account on the honest log works.
    let mut honest_device = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    honest_device.login("victim", "victim long password").await.unwrap();
    assert!(honest_device.refill_tokens(Context::Deposit, today, 4).await.unwrap() > 0);
    assert!(alarms(&mut honest_device).is_empty());
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replayed_or_unlogged_signed_configurations_are_refused() {
    let planes = Planes::start(Options::default()).await;
    let today = qxp_planes::today();
    let json = client_json(&planes.client_config());
    let first = qxp_planes::signing::sign_config(&planes.config, &json, 1, 30).await.unwrap();
    let second = qxp_planes::signing::sign_config(&planes.config, &json, 2, 30).await.unwrap();
    // The Vitrine never logs another configuration under a logged number,
    // nor one below the latest (re-signing the same bytes is idempotent).
    assert!(qxp_planes::signing::sign_config(&planes.config, &json, 2, 29).await.is_err());
    assert!(qxp_planes::signing::sign_config(&planes.config, &json, 1, 28).await.is_err());

    let mut carol = Client::from_signed_config(&second, NativePlatform::boxed(), None).unwrap();
    assert_eq!(carol.config_seq(), Some(2));
    carol.register("carol", "carol long password", "C").await.unwrap();
    assert!(carol.refill_tokens(Context::Deposit, today, 2).await.unwrap() > 0);
    assert!(alarms(&mut carol).is_empty());
    let state = carol.export_state().unwrap();

    // Replay of the older configuration to a client that saw the newer.
    let replay = Client::from_signed_config(&first, NativePlatform::boxed(), Some(&state));
    assert_eq!(replay.err(), Some(CoreError::Config(ConfigFault::Rollback)));
    // ... and to a fresh client: the log shows a newer one.
    let mut fresh = Client::from_signed_config(&first, NativePlatform::boxed(), None).unwrap();
    fresh.login("carol", "carol long password").await.unwrap();
    assert_eq!(
        fresh.refill_tokens(Context::Deposit, today, 2).await.unwrap_err(),
        CoreError::Config(ConfigFault::Rollback)
    );
    assert!(alarms(&mut fresh).iter().any(|a| a == "config-rollback"));

    // Signed with the log key but never logged.
    let key = VitrineKeys::load(&planes.key_dir, false).unwrap().log;
    let unlogged = qxp_core::signedconfig::sign(&key, 3, today + 30, &json).unwrap();
    let mut shown = Client::from_signed_config(&unlogged, NativePlatform::boxed(), None).unwrap();
    shown.login("carol", "carol long password").await.unwrap();
    assert_eq!(
        shown.refill_tokens(Context::Deposit, today, 2).await.unwrap_err(),
        CoreError::Config(ConfigFault::NotLogged)
    );
    assert!(alarms(&mut shown).iter().any(|a| a == "config-not-logged"));
    // Another configuration under the number carol accepted: split view.
    let split = qxp_core::signedconfig::sign(&key, 2, today + 29, &json).unwrap();
    let refused = Client::from_signed_config(&split, NativePlatform::boxed(), Some(&state));
    assert_eq!(refused.err(), Some(CoreError::Config(ConfigFault::SplitView)));
    // Expired, and signed by another key than the pinned one.
    let expired = qxp_core::signedconfig::sign(&key, 9, today - 1, &json).unwrap();
    let refused = Client::from_signed_config(&expired, NativePlatform::boxed(), None);
    assert_eq!(refused.err(), Some(CoreError::Config(ConfigFault::Expired)));
    let mallory = qxp_core::sig::IdentityKey::generate().unwrap();
    let mut forged_config = planes.client_config();
    forged_config.log_key = B64.encode(mallory.public());
    let forged = qxp_core::signedconfig::sign(&mallory, 10, today + 30, &client_json(&forged_config)).unwrap();
    let refused = Client::from_signed_config(&forged, NativePlatform::boxed(), Some(&state));
    assert_eq!(refused.err(), Some(CoreError::Config(ConfigFault::KeyChanged)));
    // Tampered bytes never verify.
    let mut tampered = second.clone();
    tampered[30] ^= 1;
    let refused = Client::from_signed_config(&tampered, NativePlatform::boxed(), None);
    assert_eq!(refused.err(), Some(CoreError::Config(ConfigFault::Invalid)));
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlogged_or_outdated_web_releases_are_flagged() {
    let planes = Planes::start(Options::default()).await;
    let mut config = planes.client_config();
    config.min_web_version = Some("1.1.0".into());
    let signed = qxp_planes::signing::sign_config(&planes.config, &client_json(&config), 1, 30).await.unwrap();
    let manifest = [0x11; 32];
    let key_id = [0x22; 32];
    qxp_planes::signing::log_release(&planes.config, "1.2.0", manifest, key_id).await.unwrap();
    qxp_planes::signing::log_release(&planes.config, "1.0.0", [0x33; 32], key_id).await.unwrap();
    // One manifest per version in the log.
    assert!(qxp_planes::signing::log_release(&planes.config, "1.2.0", [0x44; 32], key_id).await.is_err());
    assert!(qxp_planes::signing::log_release(&planes.config, "not a version", manifest, key_id).await.is_err());

    let mut c = Client::from_signed_config(&signed, NativePlatform::boxed(), None).unwrap();
    assert_eq!(c.check_release("1.2.0", &manifest).await.unwrap(), ReleaseStatus::Logged);
    assert!(alarms(&mut c).is_empty());
    // The served bundle differs from the logged one (same version).
    assert_eq!(c.check_release("1.2.0", &[0x55; 32]).await.unwrap(), ReleaseStatus::NotLogged);
    assert_eq!(alarms(&mut c), ["release-not-logged"]);
    assert_eq!(c.check_release("1.3.0", &manifest).await.unwrap(), ReleaseStatus::NotLogged);
    assert_eq!(alarms(&mut c), ["release-not-logged"]);
    // Logged, but below the minimum of the signed configuration.
    assert_eq!(c.check_release("1.0.0", &[0x33; 32]).await.unwrap(), ReleaseStatus::BelowMinimum);
    assert_eq!(alarms(&mut c), ["release-below-minimum"]);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn item_shown_to_one_subscriber_is_not_processed_and_raises_an_alarm() {
    let planes = Planes::start(Options::default()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let mut bob = Client::new(bob_config, NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    sync_until(&mut bob, &mut bob_feed, "bob active", |c| c.contacts()[0].state == ContactState::Active).await;
    assert!(alarms(&mut bob).is_empty());

    // The operator alters the next item Bob's feed carries.
    relay.tamper_next_item();
    send(&mut alice, &alice_contact, "the genuine text").await;
    sync_until(&mut bob, &mut bob_feed, "tampered item seen", |_| relay.tampered() > 0).await;
    sync_until(&mut bob, &mut bob_feed, "genuine message", |c| received(c, &bob_contact, "the genuine text")).await;
    let seen = alarms(&mut bob);
    assert!(seen.iter().any(|a| a == "feed-equivocation"), "{seen:?}");
    // Nothing was processed from the altered batch: exactly one message,
    // the genuine one (redelivered after the reconnection).
    let texts: Vec<String> = bob.messages(&bob_contact).iter().filter(|m| !m.from_me()).map(|m| m.text().unwrap_or_default().to_owned()).collect();
    assert_eq!(texts, ["the genuine text"]);
    // Alice, on the honest feed, saw nothing wrong.
    sync_until(&mut alice, &mut alice_feed, "alice included", |c| {
        common::status_of(c, &alice_contact, "the genuine text") == Some(qxp_core::client::MessageStatus::Included)
    })
    .await;
    assert!(alarms(&mut alice).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The Poste chooses what each connection receives, so it
/// can withhold an item from one client. The sender proves its deposit is
/// in the signed tree (no alarm there); the recipient sees the next
/// counter of the conversation arrive and the skipped one never come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_withheld_from_one_client_raises_an_alarm() {
    let planes = Planes::start(Options::default()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    bob_config.gap_alarm_ms = 1_500;
    let mut bob = Client::new(bob_config, NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    sync_until(&mut bob, &mut bob_feed, "bob active", |c| c.contacts()[0].state == ContactState::Active).await;
    assert!(alarms(&mut bob).is_empty());

    // The operator withholds the next item of Bob's connection.
    relay.withhold_next_item();
    send(&mut alice, &alice_contact, "withheld").await;
    sync_until(&mut bob, &mut bob_feed, "item withheld", |_| relay.tampered() > 0).await;
    send(&mut alice, &alice_contact, "after").await;
    sync_until(&mut bob, &mut bob_feed, "next message", |c| received(c, &bob_contact, "after")).await;
    assert!(!received(&bob, &bob_contact, "withheld"));
    // The skipped counter does not come: alarm once the delay passed.
    tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !seen.iter().any(|a| a == "message-withheld") {
        assert!(std::time::Instant::now() < deadline, "no alarm: {seen:?}");
        let _ = bob.maintenance().await;
        seen.extend(alarms(&mut bob));
    }
    // Alice's deposit is in the signed tree: no alarm on her side.
    sync_until(&mut alice, &mut alice_feed, "alice included", |c| {
        common::status_of(c, &alice_contact, "withheld") == Some(qxp_core::client::MessageStatus::Included)
    })
    .await;
    assert!(alarms(&mut alice).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// Registers Alice and Bob on `alice_config` and `bob_config` and makes
/// them contacts; returns them with their feeds and contact ids.
async fn contacts(
    alice_config: ClientConfig,
    bob_config: ClientConfig,
) -> (Client, qxp_core::client::feedconn::FeedConn, String, Client, qxp_core::client::feedconn::FeedConn, String) {
    let mut alice = Client::new(alice_config, NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(bob_config, NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    sync_until(&mut bob, &mut bob_feed, "bob active", |c| c.contacts()[0].state == ContactState::Active).await;
    (alice, alice_feed, alice_contact, bob, bob_feed, bob_contact)
}

/// The acknowledgement of a deposit is a promise. An operator
/// acknowledges one deposit with the sequence number of another item and
/// drops it. Not seen on the feed in time, the sender proves it against
/// signed checkpoints on the request channel:
/// alarm, the message never counts as included, and it is sent again (same
/// id) until it really is; the recipient gets it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_acknowledged_but_never_included_raises_an_alarm() {
    // The request channel proves an own deposit the feed did not bring
    // back after two checkpoint intervals and the rotation window: short
    // slots keep that at 1.4 s.
    let planes = Planes::start(Options {
        slot_ms: 4_000,
        rotation_window_ms: 1_000,
        ..Options::default()
    })
    .await;
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    let relay = RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await;
    let mut alice_config = planes.client_config();
    alice_config.poste_rpc_url = relay.url.clone();
    let (mut alice, mut alice_feed, alice_contact, mut bob, mut bob_feed, bob_contact) =
        contacts(alice_config, planes.client_config()).await;
    assert!(alarms(&mut alice).is_empty());

    relay.omit_next_deposits(1);
    alice.send_text(&alice_contact, "omitted").await.unwrap();
    assert_eq!(relay.omitted(), 1, "the relay acknowledged and dropped the deposit");
    assert_eq!(
        common::status_of(&alice, &alice_contact, "omitted"),
        Some(qxp_core::client::MessageStatus::Acked)
    );
    // The maintenance proves the deposit against a checkpoint covering the
    // acknowledged number: absent, alarm.
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !seen.iter().any(|a| a == "deposit-omitted") {
        assert!(std::time::Instant::now() < deadline, "no alarm: {seen:?}; {:?}", alice.diagnostics());
        assert_ne!(
            common::status_of(&alice, &alice_contact, "omitted"),
            Some(qxp_core::client::MessageStatus::Included),
            "shown as included while omitted"
        );
        let _ = alice.maintenance().await;
        let _ = alice.sync_feed(&mut alice_feed, 100).await.unwrap();
        seen.extend(alarms(&mut alice));
    }
    // Sent again through the (now honest) relay: included, received once.
    sync_until(&mut alice, &mut alice_feed, "included after the resend", |c| {
        common::status_of(c, &alice_contact, "omitted") == Some(qxp_core::client::MessageStatus::Included)
    })
    .await;
    sync_until(&mut bob, &mut bob_feed, "bob gets it", |c| received(c, &bob_contact, "omitted")).await;
    assert_eq!(common::copies(&bob, &bob_contact, "omitted"), 1);
    assert_eq!(relay.omitted(), 1);
    assert!(alarms(&mut bob).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// An item is shown only once covered by a verified checkpoint, and a
/// checkpoint is verified only through a consistency proof from the last
/// one. A Poste that refuses those proofs is reported, and what it sends
/// meanwhile is not shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_consistency_proofs_raise_an_alarm_and_nothing_unverified_is_shown() {
    // Anchors every second: each new connection proves its checkpoints
    // from one on the feed, which the relay refuses. Without an anchor
    // the request channel would prove them from our head.
    let planes = Planes::start(Options {
        checkpoint_push_ms: 1_000,
        ..Options::default()
    })
    .await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut alice, alice_feed, alice_contact, mut bob, mut bob_feed, bob_contact) =
        contacts(planes.client_config(), bob_config).await;
    assert!(alarms(&mut bob).is_empty());
    let verified = bob.diagnostics().feed_size;

    relay.refuse_consistency_proofs(true);
    send(&mut alice, &alice_contact, "unproven").await;
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !seen.iter().any(|a| a == "feed-proof-refused") {
        assert!(std::time::Instant::now() < deadline, "no alarm: {seen:?}; {:?}", bob.diagnostics());
        let _ = bob.maintenance().await;
        if bob.sync_feed(&mut bob_feed, 200).await.unwrap() == qxp_core::client::feedconn::FeedStatus::Reconnect {
            bob_feed = bob.connect_feed().await.unwrap();
        }
        seen.extend(alarms(&mut bob));
        assert!(!received(&bob, &bob_contact, "unproven"), "shown without a verified checkpoint");
    }
    assert!(relay.refused() > 0);
    assert_eq!(bob.diagnostics().feed_size, verified, "a checkpoint verified without its proof");
    assert!(!received(&bob, &bob_contact, "unproven"));

    // The proofs are served again: the message is proven and shown once.
    relay.refuse_consistency_proofs(false);
    sync_until(&mut bob, &mut bob_feed, "proven at last", |c| received(c, &bob_contact, "unproven")).await;
    assert_eq!(common::copies(&bob, &bob_contact, "unproven"), 1);
    assert!(alarms(&mut alice).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// Split view: the operator shows a new client a checkpoint over another
/// root (signed with the real checkpoint key) on its feed, while its Poste
/// request channel shows the real tree. The client proves that head on
/// the request channel once its connection is gone: `feed-split-view`.
/// Nothing is shown while its view is forked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forked_checkpoint_shown_to_one_client_raises_a_split_view_alarm() {
    let planes = Planes::start(Options::default()).await;
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    // The operator holds the local witness key too: an anchor it forks
    // carries that witness's cosignature, all clients require of it when
    // no independent witness is configured.
    let local = qxp_planes::witness::local_key(&planes.key_dir).unwrap();
    let relay = FeedRelay::start_with(format!("{}/v2/poste/feed", planes.ws_base), Some(keys.checkpoint), Some(local)).await;
    // Two other clients put items in the tree: the forged head has some
    // (an empty tree has one root, which a forger cannot change).
    let (others_a, others_b) = common::pair(&planes).await;
    others_a.feed.close().await;
    others_b.feed.close().await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alicefork", "alice long password", "Alice").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let mut bob = Client::new(bob_config, NativePlatform::boxed(), None).unwrap();
    bob.register("bobfork", "bob long password", "Bob").await.unwrap();
    // Bob's first checkpoint (its anchor) is the forged one. The real tree
    // shown next on that connection does not extend it; the next
    // connection may not name it (it would link the two), so the request
    // channel proves it against the latest checkpoint: split view.
    relay.fork_next_checkpoint();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while relay.forked() == 0 {
        assert!(std::time::Instant::now() < deadline, "no checkpoint relayed");
        let _ = bob.sync_feed(&mut bob_feed, 100).await;
    }
    // Bob deposits (accepting an invitation) and proves it against the
    // checkpoint of the request channel.
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !seen.iter().any(|a| a == "feed-split-view") {
        assert!(std::time::Instant::now() < deadline, "no alarm: {seen:?}; {:?}", bob.diagnostics());
        let _ = bob.maintenance().await;
        match bob.sync_feed(&mut bob_feed, 200).await {
            Ok(qxp_core::client::feedconn::FeedStatus::Continue) => {}
            _ => {
                if let Ok(feed) = bob.connect_feed().await {
                    bob_feed = feed;
                }
            }
        }
        seen.extend(alarms(&mut bob));
        // Alice, on the honest feed, follows along.
        let _ = alice.maintenance().await;
        let _ = alice.sync_feed(&mut alice_feed, 50).await;
    }
    // Nothing was shown to Bob while its view was forked.
    assert!(bob.messages(&bob_contact).iter().all(|m| m.from_me()), "shown from a forked view");
    assert!(alarms(&mut alice).iter().all(|a| a != "feed-split-view"), "the honest client saw a split view");

    // Chosen: the alarm is sticky and the feed stays stopped (nothing shown, whichever tree is forked) until the user acknowledges it; then the next signed checkpoint is the new anchor.
    assert!(bob.feed_split_view());
    for _ in 0..3 {
        let _ = bob.maintenance().await;
    }
    assert!(alarms(&mut bob).iter().all(|a| a != "feed-split-view"), "raised more than once");
    assert_eq!(bob.sync_feed(&mut bob_feed, 50).await.unwrap(), qxp_core::client::feedconn::FeedStatus::Reconnect);
    assert_eq!(bob.connect_feed().await.err(), Some(CoreError::State("feed split view not acknowledged")));
    sync_until(&mut alice, &mut alice_feed, "alice gets bob's reply", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    send(&mut alice, &alice_contact, "while forked").await;
    for _ in 0..3 {
        let _ = bob.maintenance().await;
        let _ = bob.sync_feed(&mut bob_feed, 100).await;
    }
    assert!(!received(&bob, &bob_contact, "while forked"), "shown before the acknowledgement");
    // Still sticky across a restart of the client.
    let saved = bob.export_state().unwrap();
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let mut bob = Client::new(bob_config, NativePlatform::boxed(), Some(&saved)).unwrap();
    assert!(bob.feed_split_view());

    bob.acknowledge_feed_split_view();
    assert!(!bob.feed_split_view());
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !received(&bob, &bob_contact, "while forked") {
        assert!(std::time::Instant::now() < deadline, "not shown after the acknowledgement: {:?}", bob.diagnostics());
        let _ = bob.maintenance().await;
        if bob.sync_feed(&mut bob_feed, 300).await.unwrap() == qxp_core::client::feedconn::FeedStatus::Reconnect {
            bob_feed = bob.connect_feed().await.unwrap();
        }
    }
    assert!(alarms(&mut bob).iter().all(|a| a != "feed-split-view"), "the honest tree raised the alarm");
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The Poste pushes Bob an item and the checkpoint covering it, but not
/// its inclusion path. Bob never shows it; when the next checkpoint comes
/// without it, the path is counted missing with `feed-proof-refused`, and
/// the next connection of the slot brings the item again with its path:
/// shown once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pushed_item_without_its_path_is_never_shown_and_counted() {
    let planes = Planes::start(Options::default()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut alice, alice_feed, alice_contact, mut bob, mut bob_feed, bob_contact) =
        contacts(planes.client_config(), bob_config).await;
    assert!(alarms(&mut bob).is_empty());

    relay.strip_paths(1);
    send(&mut alice, &alice_contact, "its path withheld").await;
    sync_until(&mut bob, &mut bob_feed, "the path dropped", |_| relay.paths_stripped() == 1).await;
    // The next item comes with the next checkpoint and its path.
    send(&mut alice, &alice_contact, "the next one").await;
    sync_until(&mut bob, &mut bob_feed, "the next one", |c| received(c, &bob_contact, "the next one")).await;
    let d = bob.diagnostics();
    assert_eq!(d.drops.proof_missing, 1, "{d:?}");
    assert!(!received(&bob, &bob_contact, "its path withheld"), "shown without its path");
    let seen = alarms(&mut bob);
    assert!(seen.iter().any(|a| a == "feed-proof-refused"), "{seen:?}");

    // The next connection of the slot brings it with its path.
    bob_feed.close().await;
    let mut bob_feed = bob.connect_feed().await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "the withheld one", |c| received(c, &bob_contact, "its path withheld")).await;
    assert_eq!(common::copies(&bob, &bob_contact, "its path withheld"), 1);
    assert_eq!(common::copies(&bob, &bob_contact, "the next one"), 1);
    assert_eq!(bob.diagnostics().drops.proof_missing, 1);
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// A full Poste refuses a `WATCH_ADD` with `QUOTA` and keeps the
/// connection: the client does not reconnect, counts the refusal and sends
/// the refused entries again after the backoff; messages keep arriving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_refused_by_a_full_poste_keeps_the_connection() {
    let planes = Planes::start(Options::default()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut alice, mut alice_feed, alice_contact, mut bob, mut bob_feed, bob_contact) =
        contacts(planes.client_config(), bob_config).await;
    let connections = relay.connections();
    let before = bob.diagnostics();

    // Alice's self update gives Bob a new epoch to watch: a WATCH_ADD.
    let epoch = common::epoch(&bob);
    relay.refuse_next_watch();
    alice.self_update(&alice_contact).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "the refusal", |_| relay.watch_refused() == 1).await;
    assert_eq!(common::epoch(&bob), epoch + 1);
    let refused = bob.diagnostics();
    assert_eq!(refused.feed_counts.watch_refused, before.feed_counts.watch_refused + 1);
    assert_eq!(refused.watch_entries, before.watch_entries, "{refused:?}");
    sync_until(&mut alice, &mut alice_feed, "alice merges", |c| common::epoch(c) == epoch + 1).await;
    for i in 1..=4 {
        send(&mut alice, &alice_contact, &format!("new-epoch-{i}")).await;
    }
    sync_until(&mut bob, &mut bob_feed, "every entry watched again", |c| received(c, &bob_contact, "new-epoch-4")).await;
    assert!((1..=3).all(|i| received(&bob, &bob_contact, &format!("new-epoch-{i}"))));
    assert_eq!(relay.connections(), connections, "the client reconnected after the refusal");
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The Poste pushes one of Alice's items to Bob with its label moved to a
/// slot Bob's connection does not serve (as it would push an old item into
/// the slot served now). Bob drops it on arrival, counted as `wrong_slot`:
/// never pending, never proven, never shown; the next message arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_of_a_slot_not_served_is_dropped_as_wrong_slot() {
    let planes = Planes::start(Options::default()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut alice, alice_feed, alice_contact, mut bob, mut bob_feed, bob_contact) =
        contacts(planes.client_config(), bob_config).await;
    relay.reslot_next_item();
    send(&mut alice, &alice_contact, "moved").await;
    sync_until(&mut bob, &mut bob_feed, "the moved item", |c| c.diagnostics().drops.wrong_slot == 1).await;
    assert_eq!(relay.tampered(), 1);
    send(&mut alice, &alice_contact, "next").await;
    sync_until(&mut bob, &mut bob_feed, "next", |c| received(c, &bob_contact, "next")).await;
    assert!(!received(&bob, &bob_contact, "moved"));
    let d = bob.diagnostics();
    assert_eq!((d.drops.wrong_slot, d.drops.mls_refused, d.drops.wrong_key, d.feed_counts.rejected), (1, 0, 0, 0), "{d:?}");
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The Poste pushes one of Alice's items to Bob with a label whose slot and
/// tag match Bob's entry but whose MAC is not his, as another
/// conversation's item in the same bucket. Bob drops it on arrival,
/// counted as `foreign`: never pending, never proven, never opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_foreign_item_in_our_bucket_is_counted_and_never_shown() {
    let planes = Planes::start(Options::default()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut alice, alice_feed, alice_contact, mut bob, mut bob_feed, bob_contact) =
        contacts(planes.client_config(), bob_config).await;
    let before = bob.diagnostics();
    relay.remac_next_item();
    send(&mut alice, &alice_contact, "not ours").await;
    sync_until(&mut bob, &mut bob_feed, "the foreign item", |c| c.diagnostics().feed_counts.foreign == before.feed_counts.foreign + 1).await;
    assert_eq!(relay.tampered(), 1);
    send(&mut alice, &alice_contact, "next").await;
    sync_until(&mut bob, &mut bob_feed, "next", |c| received(c, &bob_contact, "next")).await;
    assert!(!received(&bob, &bob_contact, "not ours"));
    let d = bob.diagnostics();
    assert_eq!(d.feed_counts.foreign, before.feed_counts.foreign + 1, "{d:?}");
    assert_eq!((d.drops.wrong_slot, d.drops.mls_refused, d.drops.wrong_key, d.feed_counts.rejected), (0, 0, 0, 0), "{d:?}");
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The Poste appends a copy of one of Alice's items under a new sequence
/// number (same label, same envelope): it is in the signed tree and in
/// Bob's bucket, so Bob proves it and opens it; MLS refuses the consumed
/// generation. Counted, shown once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_appended_again_is_refused_by_mls_and_shown_once() {
    use sqlx::Row;
    let planes = Planes::start(Options::default()).await;
    let (mut alice, alice_feed, alice_contact, mut bob, mut bob_feed, bob_contact) =
        contacts(planes.client_config(), planes.client_config()).await;
    send(&mut alice, &alice_contact, "once").await;
    sync_until(&mut bob, &mut bob_feed, "once", |c| received(c, &bob_contact, "once")).await;
    let mut db = planes.poste_db().await;
    let row = sqlx::query("SELECT label, envelope FROM feed_items ORDER BY seq DESC LIMIT 1").fetch_one(&mut db).await.unwrap();
    let (label, envelope): (Vec<u8>, Vec<u8>) = (row.get("label"), row.get("envelope"));
    let id = qxp_core::kdf::random::<16>().unwrap();
    let replay = qxp_planes::poste::feed::DepositReq {
        id: &id,
        label: &label,
        envelope: &envelope,
        generation_id: &qxp_core::kdf::random::<32>().unwrap(),
        digest: qxp_core::kdf::random::<32>().unwrap(),
        nonce: qxp_core::kdf::random::<32>().unwrap(),
        token_day: qxp_planes::today(),
    };
    planes.poste.hub.deposit(&replay, || Ok(())).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "the copy", |c| c.diagnostics().drops.mls_refused == 1).await;
    assert_eq!(common::copies(&bob, &bob_contact, "once"), 1);
    let d = bob.diagnostics();
    assert_eq!((d.drops.duplicates, d.drops.wrong_slot, d.counter_gaps), (0, 0, 0), "{d:?}");
    assert!(alarms(&mut bob).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The Poste ends Bob's live connection with a forged end of slot
/// (`GOAWAY` `Expired` long before the slot ends). Bob reconnects to the
/// same slot and gets it again, does not take the slot for complete (its
/// watch floor stays), counts the forgery, and shows every message once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_end_of_slot_is_not_taken_for_one() {
    let planes = Planes::start(Options::default()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_feed_url = relay.url.clone();
    let (mut alice, alice_feed, alice_contact, mut bob, mut bob_feed, bob_contact) =
        contacts(planes.client_config(), bob_config).await;
    send(&mut alice, &alice_contact, "before").await;
    sync_until(&mut bob, &mut bob_feed, "before", |c| received(c, &bob_contact, "before")).await;
    let rejected = bob.diagnostics().feed_counts.rejected;
    relay.spoof_goaway();
    send(&mut alice, &alice_contact, "during").await;
    sync_until(&mut bob, &mut bob_feed, "during", |c| received(c, &bob_contact, "during")).await;
    assert_eq!(relay.goaways_spoofed(), 1);
    let slot = bob.slot_now();
    assert!(bob.state().ext.watch_from_slot.is_some_and(|f| f <= slot), "watch floor {:?} past slot {slot}", bob.state().ext.watch_from_slot);
    for text in ["before", "during"] {
        assert_eq!(common::copies(&bob, &bob_contact, text), 1, "{text}");
    }
    let d = bob.diagnostics();
    assert_eq!(d.feed_counts.rejected, rejected + 1, "{d:?}");
    assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    assert!(alarms(&mut bob).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// Carol, a contact of Alice only: their messages land in no bucket Bob
/// watches. Returns her client, her feed and Alice's contact id for her.
async fn alice_friend(planes: &Planes, alice: &mut Client, alice_feed: &mut FeedConn) -> (Client, FeedConn, String) {
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    let link = carol.create_invite().await.unwrap();
    let to_carol = alice.accept_invite(&link).await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "carol joins", |c| !c.contacts().is_empty()).await;
    let id = to_carol.clone();
    sync_until(alice, alice_feed, "carol active", move |c| {
        c.contacts().iter().any(|x| x.id == id && x.state == ContactState::Active)
    })
    .await;
    (carol, carol_feed, to_carol)
}

/// Alice writes to Carol until the feed has rotated past `epoch`; Alice
/// stays online. Returns the epoch the feed is in.
async fn write_until_rotated(planes: &Planes, alice: &mut Client, alice_feed: &mut FeedConn, to_carol: &str, epoch: u64) -> u64 {
    write_until_rotated_at(planes, alice, alice_feed, to_carol, epoch, 0).await
}

const DAY_MS: u64 = 24 * 3_600_000;

/// How far ahead of the real clock the Poste's checkpointer runs for its
/// checkpoints to be dated a minute into the next UTC day: less than a
/// day, so clients date their epoch checks by the signed time.
fn to_next_utc_day() -> u64 {
    let now = qxp_planes::now_ms();
    (now / DAY_MS + 1) * DAY_MS + 60_000 - now
}

/// [`write_until_rotated`] with the Poste's checkpointer run `ahead_ms`
/// ahead of the real clock after each message (0: left to its own
/// steps). The checkpoints it signs carry that time; a later day rotates
/// the epoch at its first checkpointed item.
async fn write_until_rotated_at(planes: &Planes, alice: &mut Client, alice_feed: &mut FeedConn, to_carol: &str, epoch: u64, ahead_ms: u64) -> u64 {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut n = 0;
    loop {
        let now = planes.poste.hub.snapshot().await.epoch;
        if now > epoch {
            return now;
        }
        assert!(std::time::Instant::now() < deadline, "the feed did not rotate past epoch {epoch}");
        send(alice, to_carol, &format!("tail {epoch} {n}")).await;
        n += 1;
        if ahead_ms > 0 {
            planes.poste.hub.tick_at(qxp_planes::now_ms() + ahead_ms).await.unwrap();
        }
        let _ = alice.sync_feed(alice_feed, 50).await.unwrap();
    }
}

/// The feed epoch rotates (the Poste closes an epoch and opens the next
/// one). The operator drops the tail of the old epoch: it shows Bob, who
/// was offline across the rotation and has nothing of his own in that
/// tail, a final checkpoint of the old epoch that ends before the new one
/// starts. The positions between are covered by no checkpoint he holds,
/// and a deposit acknowledged there could be gone unseen: `feed-epoch-gap`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_rotated_past_positions_no_final_covers_raises_an_alarm() {
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        ..Options::default()
    })
    .await;
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    let relay = RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_rpc_url = relay.url.clone();
    let (mut alice, mut alice_feed, _, mut bob, mut bob_feed, _) = contacts(planes.client_config(), bob_config).await;
    let (_carol, _carol_feed, to_carol) = alice_friend(&planes, &mut alice, &mut alice_feed).await;
    assert!(alarms(&mut bob).is_empty());

    let (epoch, head) = (bob.feed_state().epoch, bob.feed_state().tree_size());
    bob_feed.close().await;
    let now = write_until_rotated(&planes, &mut alice, &mut alice_feed, &to_carol, epoch).await;
    let mut poste = planes.poste_db().await;
    let ours: Vec<u8> = sqlx::query("SELECT body FROM checkpoints WHERE epoch = $1 AND tree_size = $2 LIMIT 1")
        .bind(i64::try_from(epoch).unwrap())
        .bind(i64::try_from(head).unwrap())
        .fetch_one(&mut poste)
        .await
        .unwrap()
        .get("body");
    drop(poste);
    // Bob's own head is the final checkpoint the operator shows him.
    relay.replace_checkpoints_of(epoch, ours);

    bob_feed = bob.connect_feed().await.unwrap();
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !seen.iter().any(|a| a == "feed-epoch-gap") {
        assert!(
            std::time::Instant::now() < deadline,
            "no alarm: {seen:?}; Bob holds epoch {} (feed at {now}, gap after {head} in epoch {epoch}); {:?}",
            bob.feed_state().epoch,
            bob.diagnostics()
        );
        let _ = bob.maintenance().await;
        if bob.sync_feed(&mut bob_feed, 200).await.unwrap() == qxp_core::client::feedconn::FeedStatus::Reconnect {
            bob_feed = bob.connect_feed().await.unwrap();
        }
        seen.extend(alarms(&mut bob));
    }
    assert!(bob.feed_state().epoch > epoch);
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The operator signs a second final of the epoch Bob was away across,
/// with the start and size of the real one, so every boundary of the
/// window holds, but another root: a fork after Bob's head, which the
/// size and first_seq comparison alone accepted (counted unchecked).
/// Bob runs with the server's own witness only (no independent witness
/// configured), which never cosigned that root: the final is refused as
/// withheld, `feed-epoch-gap`, and counted. His honest check the day
/// before, with the same requirement, raised nothing. Away for slots, he
/// gets the finals' cosignatures on his catch-up connection, in one
/// request there and nowhere else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forked_final_without_witness_cosignatures_is_refused() {
    // Short slots: Bob misses whole ones, so he catches up.
    const SLOT_MS: u64 = 6_000;
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        slot_ms: SLOT_MS,
        rotation_window_ms: 1_500,
        ..Options::default()
    })
    .await;
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    let relay = RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await;
    let log = common::hostile::FeedLog::new();
    let feed_relay = FeedRelay::start_logged(format!("{}/v2/poste/feed", planes.ws_base), None, log.clone(), 1).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_rpc_url = relay.url.clone();
    bob_config.poste_feed_url = feed_relay.url.clone();
    bob_config.witnesses = vec![B64.encode(qxp_planes::witness::local_key(&planes.key_dir).unwrap().public())];
    bob_config.witness_threshold = 1;
    let feed_id = bob_config.feed_id;
    let (mut alice, mut alice_feed, _, mut bob, mut bob_feed, _) = contacts(planes.client_config(), bob_config).await;
    let (_carol, _carol_feed, to_carol) = alice_friend(&planes, &mut alice, &mut alice_feed).await;

    // An honest rotation with Bob online: checked, cosigned, no alarm.
    let first = bob.feed_state().epoch;
    write_until_rotated(&planes, &mut alice, &mut alice_feed, &to_carol, first).await;
    sync_until(&mut bob, &mut bob_feed, "bob checks", |_| final_request(&relay, first).is_some()).await;
    run_for(&mut bob, &mut bob_feed, 1_000).await;
    let d = bob.diagnostics();
    assert_eq!((d.feed_counts.epoch_gaps, d.feed_counts.rejected), (0, 0), "{d:?}");
    assert!(alarms(&mut bob).is_empty());

    // Away across the next rotation, a day later by the signed time.
    let epoch = bob.feed_state().epoch;
    bob_feed.close().await;
    write_until_rotated_at(&planes, &mut alice, &mut alice_feed, &to_carol, epoch, to_next_utc_day()).await;
    let mut poste = planes.poste_db().await;
    let body: Vec<u8> = sqlx::query("SELECT body FROM checkpoints WHERE epoch = $1 ORDER BY tree_size DESC LIMIT 1")
        .bind(i64::try_from(epoch).unwrap())
        .fetch_one(&mut poste)
        .await
        .unwrap()
        .get("body");
    drop(poste);
    let real = qxp_core::checkpoint::SignedCheckpoint::decode_unverified(&body).unwrap();
    let forked = keys.checkpoint.sign(feed_id, epoch, real.first_seq, real.tree_size, [0x5a; 32], real.time_ms).unwrap();
    relay.replace_checkpoints_of(epoch, forked.encode().unwrap().to_vec());
    tokio::time::sleep(std::time::Duration::from_millis(2 * SLOT_MS + 1_000)).await;

    bob_feed = bob.connect_feed().await.unwrap();
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !seen.iter().any(|a| a == "feed-epoch-gap") {
        assert!(std::time::Instant::now() < deadline, "no alarm: {seen:?}; {:?}", bob.diagnostics());
        let _ = bob.maintenance().await;
        if bob.sync_feed(&mut bob_feed, 200).await.unwrap() == qxp_core::client::feedconn::FeedStatus::Reconnect {
            bob_feed = bob.connect_feed().await.unwrap();
        }
        seen.extend(alarms(&mut bob));
    }
    let d = bob.diagnostics();
    assert_eq!(d.feed_counts.epoch_gaps, 1, "{d:?}");
    assert!(d.feed_counts.rejected >= 1, "the unwitnessed final is counted: {d:?}");
    // The finals' cosignatures: asked once per catch-up connection, never
    // on a live one or on the request channel.
    let asks = |records: &[common::hostile::ClientRecord]| records.iter().filter(|r| r.op == op::FEED_COSIGNATURES_GET).count();
    let catching_up = |records: &[common::hostile::ClientRecord]| {
        records.iter().any(|r| r.op == op::SUBSCRIBE && qxp_wire::body::Subscribe::decode(&r.body).is_ok_and(|s| s.mode == qxp_wire::body::SUBSCRIBE_CATCH_UP))
    };
    let connections = log.connections();
    assert!(connections.iter().all(|c| asks(&c.records) <= usize::from(catching_up(&c.records))), "asked on a live connection, or twice");
    assert!(connections.iter().any(|c| asks(&c.records) == 1), "asked on the catch-up connection");
    assert!(!relay.messages().iter().any(|m| m.from_client && m.op == op::FEED_COSIGNATURES_GET), "asked on the request channel");
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// A client online at a rotation that restarts before its
/// check keeps the final's cosignatures, received on the feed, in its
/// state: the check needs no request for them, anywhere, and counts
/// nothing unchecked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_restarted_before_its_check_keeps_the_finals_cosignatures() {
    let planes = Planes::start(Options { epoch_max_items: 16, checkpoint_push_ms: 1_000, witness_anchor_ms: Some(1_000), ..Options::default() }).await;
    let relay = RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), PosteKeys::load(&planes.key_dir, false).unwrap().noise).await;
    let mut bob_config = planes.client_config();
    bob_config.poste_rpc_url = relay.url.clone();
    // The check waits 3 s after the rotation shows: Bob restarts in that
    // time.
    bob_config.proof_delay_ms = (3_000, 3_000);
    let (mut alice, mut alice_feed, _, mut bob, mut bob_feed, _) = contacts(planes.client_config(), bob_config.clone()).await;
    let (_carol, _carol_feed, to_carol) = alice_friend(&planes, &mut alice, &mut alice_feed).await;
    let first = planes.poste.hub.snapshot().await.epoch;
    write_until_rotated(&planes, &mut alice, &mut alice_feed, &to_carol, first).await;
    sync_until(&mut bob, &mut bob_feed, "bob checks", |_| final_request(&relay, first).is_some()).await;

    // The next UTC day by the signed time: Bob reads the rotation, with
    // the final and its cosignature, then restarts before he checks.
    let epoch = planes.poste.hub.snapshot().await.epoch;
    let now = write_until_rotated_at(&planes, &mut alice, &mut alice_feed, &to_carol, epoch, to_next_utc_day()).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while bob.feed_state().epoch < now {
        assert!(std::time::Instant::now() < deadline, "bob never saw the rotation");
        let _ = bob.sync_feed(&mut bob_feed, 100).await.unwrap();
    }
    assert!(final_request(&relay, epoch).is_none(), "checked before the restart");
    let state = bob.export_state().unwrap();
    bob_feed.close().await;
    drop(bob);
    let mut bob = Client::new(bob_config, NativePlatform::boxed(), Some(&state)).unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob checks after the restart", |_| final_request(&relay, epoch).is_some()).await;
    run_for(&mut bob, &mut bob_feed, 1_000).await;
    assert!(!relay.messages().iter().any(|m| m.from_client && m.op == op::FEED_COSIGNATURES_GET), "asked on the request channel");
    let d = bob.diagnostics().feed_counts;
    assert_eq!((d.epoch_gaps, d.epochs_unchecked, d.catch_ups), (0, 0, 0), "{d:?}");
    assert!(alarms(&mut bob).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The `CHECKPOINT_GET`s of final checkpoints `relay` carried, each with
/// the bytes of the messages that answered it.
fn final_requests(relay: &RpcRelay) -> Vec<(RelayedMessage, usize)> {
    let messages = relay.messages();
    messages
        .iter()
        .filter(|m| {
            m.from_client && m.op == op::CHECKPOINT_GET && CheckpointGet::decode(&m.body).is_ok_and(|g| g.epoch != LATEST_EPOCH)
        })
        .map(|ask| {
            let answer = messages.iter().filter(|m| !m.from_client && m.conn == ask.conn && m.rid == ask.rid).map(|m| m.len).sum();
            (ask.clone(), answer)
        })
        .collect()
}

/// The request for the window of final checkpoints ending at `epoch`.
fn final_request(relay: &RpcRelay, epoch: u64) -> Option<(RelayedMessage, usize)> {
    final_requests(relay).into_iter().find(|(m, _)| CheckpointGet::decode(&m.body).is_ok_and(|g| g.epoch == epoch))
}

/// Bytes of the consistency proofs asked on `relay` after `after` (request
/// and answer).
fn proof_bytes(relay: &RpcRelay, after: &RelayedMessage) -> usize {
    let messages = relay.messages();
    let asks: Vec<&RelayedMessage> = messages
        .iter()
        .filter(|m| m.from_client && m.conn == after.conn && m.rid > after.rid && m.op == op::PROOF_REQ)
        .collect();
    asks.iter()
        .map(|ask| ask.len + messages.iter().filter(|m| !m.from_client && m.conn == ask.conn && m.rid == ask.rid).map(|m| m.len).sum::<usize>())
        .sum()
}

/// After a rotation every client asks for the final checkpoints of the
/// last four epochs, whether it was online or away: Alice followed the
/// feed across the rotation, Bob was away. Both requests are the same
/// bytes in the 512 tier and get the same answer, and neither asks
/// anything after it: Bob's head, behind the old epoch's final, is
/// counted unchecked rather than proven (the proof would name its size).
/// Nothing is raised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_and_away_clients_ask_the_same_finals_after_a_rotation() {
    // Anchors every second: Bob's head grows inside an epoch with no
    // item of his own. The witnesses cosign each of them: the Poste's
    // clock jumps a day below, past the hourly anchor a client waits for.
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        checkpoint_push_ms: 1_000,
        witness_anchor_ms: Some(1_000),
        ..Options::default()
    })
    .await;
    let rpc = format!("{}/v2/poste/rpc", planes.ws_base);
    let alice_relay = RpcRelay::start(rpc.clone(), PosteKeys::load(&planes.key_dir, false).unwrap().noise).await;
    let bob_relay = RpcRelay::start(rpc, PosteKeys::load(&planes.key_dir, false).unwrap().noise).await;
    let (mut alice_config, mut bob_config) = (planes.client_config(), planes.client_config());
    alice_config.poste_rpc_url = alice_relay.url.clone();
    bob_config.poste_rpc_url = bob_relay.url.clone();
    let feed_id = bob_config.feed_id;
    let (mut alice, mut alice_feed, _, mut bob, mut bob_feed, _) = contacts(alice_config, bob_config).await;
    let (_carol, _carol_feed, to_carol) = alice_friend(&planes, &mut alice, &mut alice_feed).await;
    // Four rotations with both online: the next window is full.
    loop {
        let epoch = planes.poste.hub.snapshot().await.epoch;
        if epoch >= 4 {
            break;
        }
        write_until_rotated(&planes, &mut alice, &mut alice_feed, &to_carol, epoch).await;
        sync_until(&mut bob, &mut bob_feed, "bob follows", |c| c.feed_state().epoch > epoch).await;
    }
    let epoch = planes.poste.hub.snapshot().await.epoch;
    let target = planes.poste.hub.snapshot().await.next_seq + 3;
    while planes.poste.hub.snapshot().await.next_seq < target {
        send(&mut alice, &to_carol, "before bob leaves").await;
    }
    sync_until(&mut bob, &mut bob_feed, "bob's head grows", |c| c.feed_state().tree_size() > 0).await;
    let head = bob.feed_state().tree_size();
    bob_feed.close().await;
    // The next UTC day: the checks of the rotations above all fell in
    // one day, and at most one is made in each.
    let now = write_until_rotated_at(&planes, &mut alice, &mut alice_feed, &to_carol, epoch, to_next_utc_day()).await;
    assert_eq!(now, epoch + 1);

    sync_until(&mut alice, &mut alice_feed, "alice asks", |_| final_request(&alice_relay, epoch).is_some()).await;
    bob_feed = bob.connect_feed().await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob asks", |_| final_request(&bob_relay, epoch).is_some()).await;
    let (online, online_answer) = final_request(&alice_relay, epoch).unwrap();
    let (away, away_answer) = final_request(&bob_relay, epoch).unwrap();
    assert_eq!(
        CheckpointGet::decode(&away.body).unwrap(),
        CheckpointGet {
            feed_id,
            epoch,
            window: 4
        }
    );
    assert_eq!((online.len, &online.body), (away.len, &away.body), "the same request");
    assert_eq!(away.len, 512);
    assert_eq!(online_answer, away_answer);
    assert_eq!(away_answer, 4 * 4_608, "four finals, one 4 608-byte message each");
    eprintln!("after a rotation: request {} B, answer {away_answer} B; Bob's head {head} of epoch {epoch}", away.len);
    assert_eq!((proof_bytes(&alice_relay, &online), proof_bytes(&bob_relay, &away)), (0, 0), "no proof asked after the finals");
    // At least Bob's head of the epoch he left. More when his feed
    // connection did not deliver the final of an earlier epoch while he
    // followed the rotations (his head of it stayed behind that final);
    // seen once as 2.
    let d = bob.diagnostics();
    assert!(d.feed_counts.epochs_unchecked >= 1, "{d:?}");
    for client in [&mut alice, &mut bob] {
        let d = client.diagnostics();
        assert_eq!(d.feed_counts.epoch_gaps, 0, "{d:?}");
        assert!(alarms(client).is_empty());
    }
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// Away for more epochs than the window: the same single request as
/// every other client, and the boundary older than the window is counted
/// unchecked rather than asked for (that request would tell the Poste how
/// long the client was away). Nothing is raised on an honest feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn away_longer_than_the_window_counts_the_boundaries_left_unchecked() {
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        ..Options::default()
    })
    .await;
    let rpc = format!("{}/v2/poste/rpc", planes.ws_base);
    let relay = RpcRelay::start(rpc, PosteKeys::load(&planes.key_dir, false).unwrap().noise).await;
    let mut bob_config = planes.client_config();
    bob_config.feed_epoch_window = 2;
    bob_config.poste_rpc_url = relay.url.clone();
    let (mut alice, mut alice_feed, _, mut bob, mut bob_feed, _) = contacts(planes.client_config(), bob_config).await;
    let (_carol, _carol_feed, to_carol) = alice_friend(&planes, &mut alice, &mut alice_feed).await;
    let epoch = bob.feed_state().epoch;
    bob_feed.close().await;
    let mut now = epoch;
    while now < epoch + 3 {
        now = write_until_rotated(&planes, &mut alice, &mut alice_feed, &to_carol, now).await;
    }
    bob_feed = bob.connect_feed().await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob checks", |_| final_request(&relay, now - 1).is_some()).await;
    let asked: Vec<u64> = final_requests(&relay).iter().map(|(m, _)| CheckpointGet::decode(&m.body).unwrap().epoch).filter(|e| *e > epoch).collect();
    assert_eq!(asked, [now - 1], "one request after the absence");
    // Epochs epoch+1 and epoch+2 are in the window; the boundary from
    // `epoch` to epoch+1 is not. Away inside one slot, Bob has no catch-up
    // connection: the two finals of the window, whose cosignatures went
    // out on the feed while he was away, are counted unchecked too, until
    // his next catch-up.
    let d = bob.diagnostics();
    assert_eq!((d.feed_counts.epoch_gaps, d.feed_counts.epochs_unchecked, d.feed_counts.catch_ups), (0, 1 + 2, 0), "{d:?}");
    assert!(alarms(&mut bob).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// The records of a message, rid left out: op, flags, body.
type Records = Vec<(u8, u8, Vec<u8>)>;

/// Records of every request for final checkpoints a client sent through
/// `relay`, rid left out, with the message length, by the epoch asked.
fn check_requests(relay: &RpcRelay) -> BTreeMap<u64, Vec<(usize, Records)>> {
    let mut by_epoch: BTreeMap<u64, Vec<_>> = BTreeMap::new();
    for (m, _) in final_requests(relay) {
        by_epoch.entry(CheckpointGet::decode(&m.body).unwrap().epoch).or_default().push((m.len, m.records));
    }
    by_epoch
}

/// Runs the platform's background work and the feed for `ms`.
async fn run_for(client: &mut Client, feed: &mut FeedConn, ms: u64) {
    let until = std::time::Instant::now() + std::time::Duration::from_millis(ms);
    while std::time::Instant::now() < until {
        let _ = client.maintenance().await;
        assert_eq!(client.sync_feed(feed, 100).await.unwrap(), qxp_core::client::feedconn::FeedStatus::Continue);
    }
}

/// Two UTC days, the second one by the Poste's checkpoint time (a minute
/// into the next day, within a day of the clients' clocks): Dave follows
/// the feed all along, Bob is away across the first day's rotations. The
/// epoch check is the only thing either asks the request channel, at most
/// once a UTC day (none at start): seven rotations of the first day get
/// one check, at the first; the second day one more, the same bytes for
/// both, so nothing in them tells the Poste that Bob was away. The
/// boundaries between the two windows are counted unchecked, as under a
/// saturated feed, and reconnecting inside an epoch asks nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_epoch_check_is_the_same_bytes_for_away_and_online_clients() {
    // The first day is the real one and must not turn during the test.
    // Failing loudly here, not waiting, keeps a gate run short; the gate
    // schedules this test outside the window.
    let left = DAY_MS - qxp_planes::now_ms() % DAY_MS;
    assert!(
        left >= 15 * 60_000,
        "started {} s before 00:00 UTC: run it outside 23:45-00:00 UTC (the real day must not turn mid-test)",
        left / 1_000
    );
    // Anchors every second, each cosigned: Bob's head grows before he
    // leaves, and the Poste's clock jumps a day below, past the hourly
    // anchor a client waits for.
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        checkpoint_push_ms: 1_000,
        witness_anchor_ms: Some(1_000),
        ..Options::default()
    })
    .await;
    let rpc = format!("{}/v2/poste/rpc", planes.ws_base);
    let noise = || PosteKeys::load(&planes.key_dir, false).unwrap().noise;
    let (bob_relay, dave_relay) = (RpcRelay::start(rpc.clone(), noise()).await, RpcRelay::start(rpc, noise()).await);
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let (_carol, _carol_feed, to_carol) = alice_friend(&planes, &mut alice, &mut alice_feed).await;
    // Bob and Dave arrive after a rotation.
    write_until_rotated(&planes, &mut alice, &mut alice_feed, &to_carol, planes.poste.hub.snapshot().await.epoch).await;
    let mut idle = Vec::new();
    for (name, relay) in [("bob", &bob_relay), ("dave", &dave_relay)] {
        let mut config = planes.client_config();
        config.poste_rpc_url = relay.url.clone();
        let mut client = Client::new(config, NativePlatform::boxed(), None).unwrap();
        client.register(name, &format!("{name} long password"), name).await.unwrap();
        let feed = client.connect_feed().await.unwrap();
        idle.push((client, feed));
    }
    let (mut dave, mut dave_feed) = idle.pop().unwrap();
    let (mut bob, mut bob_feed) = idle.pop().unwrap();
    let first = planes.poste.hub.snapshot().await.epoch;
    // New clients crossed no boundary: nothing to ask at start.
    run_for(&mut bob, &mut bob_feed, 1_500).await;
    run_for(&mut dave, &mut dave_feed, 1_500).await;
    assert!(check_requests(&bob_relay).is_empty() && check_requests(&dave_relay).is_empty(), "{first}");

    // First day: one rotation with both online, both check.
    let now = write_until_rotated(&planes, &mut alice, &mut alice_feed, &to_carol, first).await;
    assert_eq!(now, first + 1);
    for (client, feed, relay) in [(&mut bob, &mut bob_feed, &bob_relay), (&mut dave, &mut dave_feed, &dave_relay)] {
        sync_until(client, feed, "checks", |_| check_requests(relay).contains_key(&first)).await;
    }
    // Bob leaves with a head inside the epoch.
    let target = planes.poste.hub.snapshot().await.next_seq + 3;
    while planes.poste.hub.snapshot().await.next_seq < target {
        send(&mut alice, &to_carol, "before bob leaves").await;
    }
    sync_until(&mut bob, &mut bob_feed, "bob's head grows", |c| c.feed_state().tree_size() > 0).await;
    bob_feed.close().await;
    // Six more rotations the same day: Dave follows, and asks nothing.
    let mut epoch = now;
    for _ in 0..6 {
        let now = write_until_rotated(&planes, &mut alice, &mut alice_feed, &to_carol, epoch).await;
        assert_eq!(now, epoch + 1);
        epoch = now;
        sync_until(&mut dave, &mut dave_feed, "follows", |c| c.feed_state().epoch == now).await;
        run_for(&mut dave, &mut dave_feed, 500).await;
    }
    // Second day: its first item rotates the epoch; Bob is back.
    let ahead = to_next_utc_day();
    let last = write_until_rotated_at(&planes, &mut alice, &mut alice_feed, &to_carol, epoch, ahead).await;
    assert_eq!(last, epoch + 1);
    bob_feed = bob.connect_feed().await.unwrap();
    for (client, feed, relay) in [(&mut bob, &mut bob_feed, &bob_relay), (&mut dave, &mut dave_feed, &dave_relay)] {
        sync_until(client, feed, "checks the next day", |_| check_requests(relay).contains_key(&(last - 1))).await;
    }
    // More rotations that day, and reconnections inside the last epoch.
    for _ in 0..2 {
        let now = write_until_rotated_at(&planes, &mut alice, &mut alice_feed, &to_carol, planes.poste.hub.snapshot().await.epoch, ahead).await;
        for (client, feed) in [(&mut bob, &mut bob_feed), (&mut dave, &mut dave_feed)] {
            sync_until(client, feed, "follows", |c| c.feed_state().epoch == now).await;
            run_for(client, feed, 500).await;
        }
    }
    for (client, feed) in [(&mut bob, &mut bob_feed), (&mut dave, &mut dave_feed)] {
        for _ in 0..2 {
            std::mem::replace(feed, client.connect_feed().await.unwrap()).close().await;
            run_for(client, feed, 1_500).await;
        }
    }

    let (bob_asked, dave_asked) = (check_requests(&bob_relay), check_requests(&dave_relay));
    let days = vec![first, last - 1];
    assert_eq!(dave_asked.keys().copied().collect::<Vec<_>>(), days, "one check a UTC day");
    assert_eq!(bob_asked.keys().copied().collect::<Vec<_>>(), days, "the same days for Bob");
    for (epoch, asked) in &bob_asked {
        assert_eq!(asked.len(), 1, "one request per day");
        assert_eq!(dave_asked[epoch], *asked, "the same request at epoch {epoch}");
        assert_eq!(asked[0].0, 512);
    }
    for relay in [&bob_relay, &dave_relay] {
        let other: Vec<u8> = relay.messages().iter().filter(|m| m.from_client && m.op != op::CHECKPOINT_GET).map(|m| m.op).collect();
        assert!(other.iter().all(|o| *o != op::PROOF_REQ), "the epoch check asks no proof: {other:?}");
    }
    // Neither asks the request channel for cosignatures: Dave,
    // online, got those of every final on the feed; Bob, away inside one
    // slot (no catch-up), counts the finals he lacks them for unchecked.
    for relay in [&bob_relay, &dave_relay] {
        assert!(!relay.messages().iter().any(|m| m.from_client && m.op == op::FEED_COSIGNATURES_GET), "asked on the request channel");
    }
    // The first check ran at first + 1, the second window holds the four
    // finals up to last - 1: the three boundaries between are counted for
    // both (Bob's head of first + 1 lies among them).
    let between = (last - 4) - (first + 1);
    let (b, d) = (bob.diagnostics().feed_counts, dave.diagnostics().feed_counts);
    assert_eq!(between, 3);
    // Both also count the finals of the first window that rotated before
    // they joined, and Bob the four of the second window, whose
    // cosignatures went out on the feed while he was away: they are asked
    // at a catch-up only, and neither had one. Dave, online,
    // holds those of the second window.
    let before_joining = first.min(3);
    assert_eq!(
        (b.epoch_gaps, b.epochs_unchecked, d.epoch_gaps, d.epochs_unchecked, b.catch_ups, d.catch_ups),
        (0, between + before_joining + 4, 0, between + before_joining, 0, 0),
        "{b:?} {d:?}"
    );
    assert_eq!((b.check_clock_skews, d.check_clock_skews), (0, 0), "the signed time was within a day");
    assert!(alarms(&mut bob).is_empty() && alarms(&mut dave).is_empty());
    alice_feed.close().await;
    bob_feed.close().await;
    dave_feed.close().await;
    planes.cleanup().await;
}

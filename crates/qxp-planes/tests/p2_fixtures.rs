//! Writes the state fixtures of `crates/qxp-core/tests/data/p2`: state
//! blobs of real clients on the real planes. Run once, by hand:
//!
//! ```sh
//! QXP_WRITE_P2_FIXTURES=1 cargo test -p qxp-planes --test p2_fixtures
//! ```
//!
//! An existing file is never overwritten: delete it on purpose first, then
//! update the digests pinned in `crates/qxp-core/tests/formats.rs`. Without
//! the variable the test only checks that every file it writes is there.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::path::{Path, PathBuf};

use common::hostile::FeedRelay;
use common::{received, send, status_of, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::state::ContactState;
use qxp_core::client::{Client, ClientEvent, MessageStatus};
use qxp_planes::keys::PosteKeys;

fn out_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../qxp-core/tests/data/p2")
}

fn write_new(name: &str, bytes: &[u8]) {
    let path = out_dir().join(name);
    assert!(!path.exists(), "{} exists: delete it on purpose to regenerate it", path.display());
    std::fs::write(&path, bytes).unwrap();
}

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

const STATE_FIXTURES: [&str; 3] = ["client-config.json", "alice.state", "carol-split-view.state"];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_p2_fixtures() {
    if std::env::var("QXP_WRITE_P2_FIXTURES").as_deref() != Ok("1") {
        for name in STATE_FIXTURES {
            assert!(out_dir().join(name).is_file(), "fixture {name} is not committed");
        }
        return;
    }
    std::fs::create_dir_all(out_dir()).unwrap();

    let planes = Planes::start(Options::default()).await;
    let feed_url = format!("{}/v2/poste/feed", planes.ws_base);
    let alice_relay = FeedRelay::start(feed_url.clone()).await;
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    let carol_relay = FeedRelay::start_with(feed_url, Some(keys.checkpoint), None).await;

    let mut alice_config = planes.client_config();
    alice_config.poste_feed_url = alice_relay.url.clone();
    alice_config.gap_alarm_ms = 1_500;
    write_new("client-config.json", &serde_json::to_vec_pretty(&alice_config).unwrap());
    let mut alice = Client::new(alice_config.clone(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let link = bob.create_invite().await.unwrap();
    let alice_contact = alice.accept_invite(&link).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob sees alice", |c| !c.contacts().is_empty()).await;
    let bob_contact = bob.contacts()[0].id.clone();
    sync_until(&mut alice, &mut alice_feed, "alice active", |c| c.contacts()[0].state == ContactState::Active).await;

    // Twenty texts, ten each way, alternating.
    for i in 1..=10 {
        let a = format!("alice {i:02}");
        send(&mut alice, &alice_contact, &a).await;
        sync_until(&mut bob, &mut bob_feed, "bob receives", |c| received(c, &bob_contact, &a)).await;
        let b = format!("bob {i:02}");
        send(&mut bob, &bob_contact, &b).await;
        sync_until(&mut alice, &mut alice_feed, "alice receives", |c| received(c, &alice_contact, &b)).await;
    }
    sync_until(&mut alice, &mut alice_feed, "alice's last text included", |c| {
        status_of(c, &alice_contact, "alice 10") == Some(MessageStatus::Included)
    })
    .await;

    // One self update, merged on both sides.
    let epoch = alice.state().groups[0].epoch;
    alice.self_update(&alice_contact).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice merges her commit", |c| c.state().groups[0].epoch > epoch).await;
    sync_until(&mut bob, &mut bob_feed, "bob merges alice's commit", |c| c.state().groups[0].epoch > epoch).await;

    // The relay withholds one item from Alice: a gap watch, then its alarm.
    alice_relay.withhold_next_item();
    send(&mut bob, &bob_contact, "withheld").await;
    sync_until(&mut alice, &mut alice_feed, "item withheld", |_| alice_relay.tampered() > 0).await;
    send(&mut bob, &bob_contact, "after the gap").await;
    sync_until(&mut alice, &mut alice_feed, "after the gap", |c| received(c, &alice_contact, "after the gap")).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !alarms(&mut alice).iter().any(|a| a == "message-withheld") {
        assert!(std::time::Instant::now() < deadline, "no withheld alarm");
        let _ = alice.maintenance().await;
    }

    // An open invitation, and a text held by send shaping (pending).
    alice.create_invite().await.unwrap();
    alice_feed.close().await;
    let saved = alice.export_state().unwrap();
    let mut held_config = alice_config;
    held_config.send_delay_ms = Some((3_600_000, 3_600_000));
    let mut alice = Client::new(held_config, NativePlatform::boxed(), Some(&saved)).unwrap();
    alice.send_text(&alice_contact, "held by send shaping").await.unwrap();
    let blob = alice.export_state().unwrap();
    write_new("alice.state", &blob);
    println!(
        "alice: {} bytes, epoch {}, {} messages, {} pending, {} counter gaps, {} invites",
        blob.len(),
        alice.state().groups[0].epoch,
        alice.messages(&alice_contact).len(),
        alice.state().pending.len(),
        alice.state().ext.counter_gaps.len(),
        alice.state().invites.len(),
    );

    // Carol anchors on a forged checkpoint: the sticky split view flag.
    let mut carol_config = planes.client_config();
    carol_config.poste_feed_url = carol_relay.url.clone();
    let mut carol = Client::new(carol_config, NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    carol_relay.fork_next_checkpoint();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while carol_relay.forked() == 0 {
        assert!(std::time::Instant::now() < deadline, "no checkpoint relayed");
        let _ = carol.sync_feed(&mut carol_feed, 100).await;
    }
    let link = bob.create_invite().await.unwrap();
    carol.accept_invite(&link).await.unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !carol.feed_split_view() {
        assert!(std::time::Instant::now() < deadline, "no split view: {:?}", carol.diagnostics());
        let _ = carol.maintenance().await;
        match carol.sync_feed(&mut carol_feed, 200).await {
            Ok(qxp_core::client::feedconn::FeedStatus::Continue) => {}
            _ => {
                if let Ok(feed) = carol.connect_feed().await {
                    carol_feed = feed;
                }
            }
        }
        let _ = bob.maintenance().await;
        let _ = bob.sync_feed(&mut bob_feed, 50).await;
    }
    write_new("carol-split-view.state", &carol.export_state().unwrap());

    carol_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

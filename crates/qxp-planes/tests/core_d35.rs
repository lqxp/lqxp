//! Slot-entry subscriptions of the client core against the real planes:
//! one entry per conversation epoch and slot stays within the Poste's
//! watch limit, and own deposits of a rotated epoch are proven.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{pair, received, send, status_of, NativePlatform, Options, Planes};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::state::ContactState;
use qxp_core::client::{Client, ClientConfig, MessageStatus};
use qxp_core::model::ClientEvent;
use qxp_core::CoreError;
use qxp_wire::body::ErrorCode;

/// Feed connections of one client, counted as a platform would see them.
#[derive(Default, Debug)]
struct Connects {
    opened: u32,
    /// `connect_feed` refused at once during the backoff (no network use).
    backed_off: u32,
}

/// Follows the feed until `done`, reconnecting as a platform does: a
/// refusal of `connect_feed` is waited out.
async fn follow(client: &mut Client, conn: &mut FeedConn, counts: &mut Connects, what: &str, done: impl Fn(&Client) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done(client) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {counts:?}; {:?}", client.diagnostics());
        let _ = client.maintenance().await;
        // A transport error ends the connection, as `Reconnect` does (the
        // web worker treats both alike).
        if matches!(client.sync_feed(conn, 300).await, Ok(FeedStatus::Continue)) {
            continue;
        }
        loop {
            assert!(Instant::now() < deadline, "no feed connection for: {what}; {counts:?}");
            match client.connect_feed().await {
                Ok(c) => {
                    *conn = c;
                    counts.opened += 1;
                    break;
                }
                Err(CoreError::Remote(code)) if code == ErrorCode::Quota as u16 => {
                    counts.backed_off += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => panic!("connect_feed: {e}"),
            }
        }
    }
}

struct Member {
    client: Client,
    feed: FeedConn,
    counts: Connects,
}

async fn member(config: ClientConfig, name: &str) -> Member {
    let mut client = Client::new(config, NativePlatform::boxed(), None).unwrap();
    client.register(name, &format!("{name} long password"), name).await.unwrap();
    let feed = client.connect_feed().await.unwrap();
    Member {
        client,
        feed,
        counts: Connects::default(),
    }
}

/// `host` invites `guest`; returns (host's contact id, guest's contact id).
async fn join(host: &mut Member, guest: &mut Member) -> (String, String) {
    let before = host.client.contacts().len();
    let link = host.client.create_invite().await.unwrap();
    let guest_contact = guest.client.accept_invite(&link).await.unwrap();
    follow(&mut host.client, &mut host.feed, &mut host.counts, "host joins", |c| c.contacts().len() > before).await;
    let host_contact = host.client.contacts().last().unwrap().id.clone();
    let gc = guest_contact.clone();
    follow(&mut guest.client, &mut guest.feed, &mut guest.counts, "guest active", move |c| {
        c.contacts().iter().any(|x| x.id == gc && x.state == ContactState::Active)
    })
    .await;
    (host_contact, guest_contact)
}

/// One entry per conversation epoch and slot: twenty conversations fit a
/// Poste that allows 64 entries per connection (one or two slots each),
/// with no refusal and no reconnection, and every message is delivered
/// both ways. Per-message labels needed a window of 32 per conversation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entries_are_one_per_conversation_and_live_epoch() {
    const PEERS: usize = 20;
    let planes = Planes::start(Options {
        max_watch_labels: 64,
        ..Options::default()
    })
    .await;
    let mut alice = member(planes.client_config(), "alice").await;
    let mut peers = Vec::new();
    for i in 0..PEERS {
        let mut peer = member(planes.client_config(), &format!("peer{i:02}")).await;
        let (alice_side, peer_side) = join(&mut alice, &mut peer).await;
        peers.push((peer, alice_side, peer_side));
    }
    for (peer, _, peer_side) in &mut peers {
        send(&mut peer.client, peer_side, "to alice").await;
    }
    let wanted: Vec<String> = peers.iter().map(|(_, a, _)| a.clone()).collect();
    follow(&mut alice.client, &mut alice.feed, &mut alice.counts, "all delivered", move |c| {
        wanted.iter().all(|a| received(c, a, "to alice"))
    })
    .await;
    for (_, alice_side, _) in &peers {
        send(&mut alice.client, alice_side, "reply").await;
    }
    for (peer, _, peer_side) in &mut peers {
        let side = peer_side.clone();
        follow(&mut peer.client, &mut peer.feed, &mut peer.counts, "reply", move |c| received(c, &side, "reply")).await;
    }
    let d = alice.client.diagnostics();
    eprintln!("alice: {:?}; {d:?}", alice.counts);
    assert_eq!(d.feed_counts.watch_refused, 0, "{d:?}");
    assert_eq!(alice.counts.opened, 0, "never reconnected: {:?}", alice.counts);
    assert_eq!(d.live_epochs, PEERS, "{d:?}");
    // Two per conversation for the slot served (its epoch, and the drop
    // where a contact restored from its recovery words asks to come back,
    // today's and yesterday's sharing one entry), plus the slot before
    // until it is known complete (the first connection of a client), or
    // two connections in a rotation window; two entries can share a
    // bucket (14-bit tags), so a few fewer.
    assert!((2 * PEERS - 2..=4 * PEERS).contains(&d.watch_entries), "{d:?}");
    assert_eq!(d.watch_left_out, 0, "{d:?}");
    planes.cleanup().await;
}

/// Epochs of 16 items: Alice's messages are acknowledged, and the feed
/// rotates past them (Bob's bursts) before her maintenance proves any.
/// Before: the deposit was removed unproven and stayed `acked` forever.
/// Now it is proven against the final checkpoint of its epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_deposit_of_a_rotated_epoch_is_proven() {
    use sqlx::Row;
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        tokens_per_minute: 10_000,
        ..Options::default()
    })
    .await;
    let (alice, mut bob) = pair(&planes).await;
    let contact = alice.contact.clone();
    let mut alice = Member {
        client: alice.client,
        feed: alice.feed,
        counts: Connects::default(),
    };
    for round in 0..3 {
        // No maintenance on Alice's side: nothing of hers is proven before
        // the rotation.
        alice.client.send_text(&contact, &format!("mine {round}")).await.unwrap();
        for i in 0..20 {
            send(&mut bob.client, &bob.contact, &format!("burst {round}-{i}")).await;
        }
    }
    let seqs: Vec<u64> = (0..3)
        .map(|r| {
            let text = format!("mine {r}");
            let m = alice.client.messages(&contact).into_iter().find(|m| m.from_me() && m.text() == Some(text.as_str())).unwrap();
            assert_eq!(m.status, MessageStatus::Acked, "{text}");
            m.seq.unwrap().0
        })
        .collect();
    // An epoch rotates at the first checkpoint past 16 items, so the
    // number of epochs depends on the deposit rate; the 20 items after the
    // last deposit of Alice fill its epoch.
    let mut poste = planes.poste_db().await;
    let epoch_of = |rows: &[(i64, i64)], seq: u64| rows.iter().filter(|(_, first)| u64::try_from(*first).unwrap() <= seq).map(|(e, _)| *e).max().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let epochs = loop {
        let rows: Vec<(i64, i64)> = sqlx::query("SELECT epoch, first_seq FROM feed_epochs")
            .fetch_all(&mut poste)
            .await
            .unwrap()
            .iter()
            .map(|r| (r.get("epoch"), r.get("first_seq")))
            .collect();
        let current = rows.iter().map(|(e, _)| *e).max().unwrap();
        if epoch_of(&rows, seqs[2]) < current {
            break rows;
        }
        assert!(Instant::now() < deadline, "no rotation past seq {}: {rows:?}", seqs[2]);
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    drop(poste);
    let c2 = contact.clone();
    follow(&mut alice.client, &mut alice.feed, &mut alice.counts, "alice's messages included", move |c| {
        (0..3).all(|r| status_of(c, &c2, &format!("mine {r}")) == Some(MessageStatus::Included))
    })
    .await;
    let reached = alice.client.feed_state().epoch;
    for seq in &seqs {
        let epoch = u64::try_from(epoch_of(&epochs, *seq)).unwrap();
        assert!(epoch < reached, "seq {seq} of epoch {epoch} proven in epoch {reached}; {epochs:?}");
    }
    let d = alice.client.diagnostics();
    assert_eq!(d.drops.own_unprovable, 0, "{d:?}");
    let alarms: Vec<ClientEvent> = alice
        .client
        .take_events()
        .into_iter()
        .filter(|e| matches!(e, ClientEvent::Alarm { .. }))
        .collect();
    assert!(alarms.is_empty(), "{alarms:?}; {:?}", alice.client.diagnostics());
    planes.cleanup().await;
}

/// At the production checkpoint cadence (2 s) an own commit takes effect
/// within seconds: the commit comes back on the sender's own feed (it is
/// in its bucket) with the checkpoint covering it and its path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_commit_takes_effect_within_seconds() {
    let planes = Planes::start(Options {
        checkpoint_interval_ms: 2_000,
        ..Options::default()
    })
    .await;
    let (mut a, mut b) = pair(&planes).await;
    let epoch = |c: &Client| c.state().groups[0].epoch;
    let before = epoch(&a.client);
    let started = Instant::now();
    a.client.self_update(&a.contact).await.unwrap();
    while epoch(&a.client) == before {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "own commit not applied after {:?}; {:?}",
            started.elapsed(),
            a.client.diagnostics()
        );
        let _ = a.client.maintenance().await;
        if a.client.sync_feed(&mut a.feed, 200).await.unwrap() == FeedStatus::Reconnect {
            a.feed = a.client.connect_feed().await.unwrap();
        }
    }
    eprintln!("own commit applied after {:?}", started.elapsed());
    // The peer applies it too: a message written in the new epoch arrives.
    send(&mut a.client, &a.contact, "after the commit").await;
    common::sync_until(&mut b.client, &mut b.feed, "the message after the commit", |c| {
        received(c, &b.contact, "after the commit")
    })
    .await;
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// The reply to an invitation is sealed under the inviter's keys, in a
/// bucket the acceptor does not watch: it never comes back on the
/// acceptor's feed, so waiting for it there only delays its proof
/// (the e2e test timed out on it once the wait included the rotation
/// window). It is proven on the request channel once a checkpoint can
/// cover it: with 20 s checkpoints, after 21 s, where an item of our own
/// buckets is given 61 s on the feed (the margin absorbs a loaded
/// machine).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_reply_is_proven_without_waiting_for_the_feed() {
    let planes = Planes::start(Options {
        checkpoint_interval_ms: 20_000,
        ..Options::default()
    })
    .await;
    let mut alice = member(planes.client_config(), "alice").await;
    let mut bob = member(planes.client_config(), "bob").await;
    let link = alice.client.create_invite().await.unwrap();
    let started = Instant::now();
    bob.client.accept_invite(&link).await.unwrap();
    while bob.client.pending_deposits() > 0 {
        assert!(
            started.elapsed() < Duration::from_secs(45),
            "reply still pending after {:?}; {:?}",
            started.elapsed(),
            bob.client.diagnostics()
        );
        let _ = bob.client.maintenance().await;
        if bob.client.sync_feed(&mut bob.feed, 200).await.unwrap() == FeedStatus::Reconnect {
            bob.feed = bob.client.connect_feed().await.unwrap();
        }
    }
    eprintln!("invitation reply proven after {:?}", started.elapsed());
    follow(&mut alice.client, &mut alice.feed, &mut alice.counts, "alice joins", |c| !c.contacts().is_empty()).await;
    let events = bob.client.take_events();
    assert!(!events.iter().any(|e| matches!(e, ClientEvent::Alarm { .. })), "{events:?}");
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// A client watches its own buckets, so its own
/// message comes back on its feed with its pushed path, and that proves it
/// included. The request channel carries the deposit and nothing else: no
/// checkpoint asked, no proof asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_items_are_confirmed_by_the_feed_without_a_request() {
    use common::hostile::RpcRelay;
    use qxp_wire::op;
    let planes = Planes::start(Options::default()).await;
    let keys = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap();
    let relay = RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await;
    let mut config = planes.client_config();
    config.poste_rpc_url = relay.url.clone();
    let (mut a, mut b) = common::pair_of_configs(config, planes.client_config()).await;
    let before: Vec<usize> = relay.log().connections().iter().map(|c| c.records.len()).collect();
    send(&mut a.client, &a.contact, "confirmed by the feed").await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while status_of(&a.client, &a.contact, "confirmed by the feed") != Some(MessageStatus::Included) {
        assert!(Instant::now() < deadline, "not included: {:?}", a.client.diagnostics());
        a.client.maintenance().await.unwrap();
        assert_eq!(a.client.sync_feed(&mut a.feed, 200).await.unwrap(), FeedStatus::Continue);
    }
    let asked: Vec<u8> = relay
        .log()
        .connections()
        .iter()
        .flat_map(|c| c.records[before.get(c.id).copied().unwrap_or(0)..].iter().map(|r| r.op))
        .collect();
    assert!(asked.contains(&op::DEPOSIT), "{asked:?}");
    assert!(!asked.contains(&op::PROOF_REQ) && !asked.contains(&op::CHECKPOINT_GET), "{asked:?}");
    common::sync_until(&mut b.client, &mut b.feed, "the message", |c| received(c, &b.contact, "confirmed by the feed")).await;
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

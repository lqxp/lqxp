//! What a hold must not do: come loose when the contact is removed, let a
//! call reach the new key, or alarm the contact.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::{next_seq, pair, pair_of_configs, received, send, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::client::calls::CallConn;
use qxp_core::client::contacts::QrCheck;
use qxp_core::client::Client;
use qxp_core::household::enrol::{GroupId, KeyEntry, Payload};
use qxp_core::household::group::LeafKey;
use qxp_core::mls::Provider;
use qxp_core::model::{Alarm, CallId, CallMedia, CallState, ClientEvent};
use qxp_core::CoreError;

const AUDIO: CallMedia = CallMedia { audio: true, video: false, screen: false };

fn verify(bob: &mut Peer, alice: &Peer) {
    let shown = alice.client.safety_qr(&alice.contact).unwrap();
    assert_eq!(bob.client.verify_qr(&bob.contact, &shown).unwrap(), QrCheck::Match);
}

/// Alice changes her key; nobody else reads it yet.
async fn rotate(alice: &mut Peer, n: u64) {
    alice.client.rotate_contact_key(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "rotation merged", |c| c.diagnostics().kt.rotations == n).await;
}

/// Bob reads the feed, and nothing but it, until he holds the new key.
async fn read_rotation(bob: &mut Peer) {
    let old = bob.client.contacts()[0].peer_ik;
    while bob.client.contacts()[0].peer_ik == old {
        bob.client.sync_feed(&mut bob.feed, 500).await.unwrap();
    }
}

/// Runs the background sends of `client` as if their time had come;
/// returns how many items reached the feed.
async fn all_overdue(planes: &Planes, client: &mut Client) -> i64 {
    let before = next_seq(planes).await;
    for _ in 0..3 {
        client.overdue_now("send_at");
        client.overdue_now("flush");
        let _ = client.maintenance().await;
    }
    next_seq(planes).await - before
}

fn confirm(bob: &mut Client, contact: &str) {
    let key = bob.unconfirmed_key(contact).unwrap();
    bob.confirm_key(contact, &key).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_or_blocking_the_contact_never_releases_what_was_held() {
    let planes = Planes::start(Options::default()).await;
    let mut config = planes.client_config();
    config.send_delay_ms = Some((600_000, 600_000));
    let (mut alice, mut bob) = pair_of_configs(planes.client_config(), config).await;
    verify(&mut bob, &alice);
    let to = bob.contact.clone();
    bob.client.send_text(&to, "for the old key").await.unwrap();
    rotate(&mut alice, 1).await;
    read_rotation(&mut bob).await;
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "held");
    bob.client.block(&to).unwrap();
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "blocked");
    bob.client.unblock(&to).unwrap();
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "unblocked");
    bob.client.remove_contact(&to).unwrap();
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "removed");
    assert_eq!(bob.client.diagnostics().pending_deposits, 0, "nothing kept that could leave later");
    planes.cleanup().await;
}

/// Alice's rotation is ordered before Bob's invitation: once Bob reads it
/// he would invite again, in the epoch of the new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_is_not_sent_again_to_a_key_the_user_has_not_confirmed() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    verify(&mut bob, &alice);
    let to = bob.contact.clone();
    rotate(&mut alice, 1).await;
    bob.client.start_call(&to, AUDIO).await.unwrap();
    let before = next_seq(&planes).await;
    read_rotation(&mut bob).await;
    for _ in 0..3 {
        bob.client.sync_feed(&mut bob.feed, 300).await.unwrap();
        let _ = bob.client.maintenance().await;
    }
    assert_eq!(next_seq(&planes).await - before, 0, "no second invitation");
    confirm(&mut bob.client, &to);
    let _ = bob.client.maintenance().await;
    assert_eq!(bob.client.diagnostics().calls.reinvites, 1, "sent once confirmed");
    assert_eq!(next_seq(&planes).await - before, 1);
    planes.cleanup().await;
}

fn verified_peers(client: &Client, call: &CallId) -> usize {
    client.call_view(call).map_or(0, |v| v.peers.iter().filter(|p| p.verified).count())
}

/// Drives both links until `done`, at most `secs`; says whether it came.
async fn drive(a: (&mut Client, &mut CallConn), b: (&mut Client, &mut CallConn), secs: u64, done: impl Fn(&Client, &Client) -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if done(a.0, b.0) {
            return true;
        }
        a.0.sync_call(a.1, 100).await.unwrap();
        b.0.sync_call(b.1, 100).await.unwrap();
    }
    done(a.0, b.0)
}

/// The call goes on with the member that was in it; one that joins later
/// gets no key of ours until the user confirms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connected_call_goes_on_and_gives_nothing_new_to_a_changed_key() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    verify(&mut bob, &alice);
    let to = bob.contact.clone();
    let call = alice.client.start_call(&alice.contact, AUDIO).await.unwrap();
    let mut a_conn = alice.client.connect_call(&call).await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "bob rings", |c| c.call_view(&call).is_some()).await;
    bob.client.accept_call(&call).await.unwrap();
    let mut b_conn = bob.client.connect_call(&call).await.unwrap();
    let both = |a: &Client, b: &Client| verified_peers(a, &call) == 1 && verified_peers(b, &call) == 1;
    assert!(drive((&mut alice.client, &mut a_conn), (&mut bob.client, &mut b_conn), 60, both).await, "connected");
    sync_until(&mut alice.client, &mut alice.feed, "alice reads the answer", |c| c.call_view(&call).is_some_and(|v| v.state == CallState::Active)).await;

    rotate(&mut alice, 1).await;
    read_rotation(&mut bob).await;
    assert!(bob.client.unconfirmed_key(&to).is_some());
    let _ = drive((&mut alice.client, &mut a_conn), (&mut bob.client, &mut b_conn), 2, |_, _| false).await;
    assert_eq!(bob.client.call_view(&call).unwrap().state, CallState::Active, "the call goes on");
    assert!(both(&alice.client, &bob.client), "with the keys it had");

    // Nothing new to it: no session data, and neither announcement passes
    // when a member joins again (without ours it cannot open our frames).
    let refused = bob.client.send_call_signal(&mut b_conn, None, b"offer").await;
    assert!(matches!(refused, Err(CoreError::KeyUnconfirmed { .. })), "{refused:?}");
    alice.client.close_call(a_conn).await;
    let mut a_conn = alice.client.connect_call(&call).await.unwrap();
    let _ = drive((&mut alice.client, &mut a_conn), (&mut bob.client, &mut b_conn), 5, |_, _| false).await;
    // Bob's announcement is of the epoch he joined in: Alice, past it,
    // would count it as refused. None came.
    assert_eq!(alice.client.diagnostics().calls.announcements_refused, 0, "bob announced himself to the new key");
    assert_eq!(bob.client.call_view(&call).unwrap().peers.len(), 1, "bob saw it join");
    assert_eq!(verified_peers(&bob.client, &call), 0, "bob let the new membership in");

    confirm(&mut bob.client, &to);
    let heard = |_: &Client, b: &Client| verified_peers(b, &call) == 1;
    assert!(drive((&mut alice.client, &mut a_conn), (&mut bob.client, &mut b_conn), 30, heard).await, "in once confirmed");
    planes.cleanup().await;
}

/// `state` as a version before the hold wrote it: it has no approvals
/// under the name this version reads.
fn before_the_hold(mut state: Vec<u8>) -> Vec<u8> {
    let name = b"\"key_approvals\":";
    let at = state.windows(name.len()).position(|w| w == name).expect("approvals");
    state[at..at + name.len()].copy_from_slice(b"\"was_not_there\":");
    state
}

/// A state of an earlier version, marked changed, with texts queued in
/// the epoch of the new key: our own commit must not make a hole in the
/// counters, which alarms the contact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn our_commit_during_a_hold_never_reads_as_a_withheld_message() {
    let planes = Planes::start(Options::default()).await;
    let mut slow = planes.client_config();
    slow.send_delay_ms = Some((600_000, 600_000));
    let mut watchful = planes.client_config();
    watchful.gap_alarm_ms = 1;
    let (mut alice, mut bob) = pair_of_configs(watchful, slow.clone()).await;
    let (to, from) = (bob.contact.clone(), alice.contact.clone());
    rotate(&mut alice, 1).await;
    read_rotation(&mut bob).await;
    bob.client.send_text(&to, "one").await.unwrap();
    bob.client.send_text(&to, "two").await.unwrap();
    let state = before_the_hold(bob.client.export_state().unwrap());
    let store = bob.client.export_message_store().unwrap();
    bob.feed.close().await;
    bob.client = Client::new(slow, NativePlatform::boxed(), Some(&state)).unwrap();
    bob.client.import_message_store(&store).unwrap();
    bob.feed = bob.client.connect_feed().await.unwrap();
    assert!(bob.client.unconfirmed_key(&to).is_some(), "asks");

    let epoch = alice.client.conversation_epoch(&from).unwrap();
    bob.client.rotate_contact_key(&to).await.unwrap();
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "the texts stay");
    sync_until(&mut alice.client, &mut alice.feed, "bob's commit", |c| c.conversation_epoch(&from).unwrap() > epoch).await;
    sync_until(&mut bob.client, &mut bob.feed, "bob's commit merged", |c| c.diagnostics().kt.rotations == 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = alice.client.maintenance().await;
    let withheld = |e: &ClientEvent| matches!(e, ClientEvent::Alarm { alarm: Alarm::MessageWithheld, .. });
    assert!(!alice.client.take_events().iter().any(withheld), "a false alarm");

    confirm(&mut bob.client, &to);
    all_overdue(&planes, &mut bob.client).await;
    all_overdue(&planes, &mut bob.client).await;
    sync_until(&mut alice.client, &mut alice.feed, "both texts", |c| received(c, &from, "one") && received(c, &from, "two")).await;
    let _ = alice.client.maintenance().await;
    assert!(!alice.client.take_events().iter().any(withheld), "nor after the answer");
    send(&mut alice.client, &from, "thanks").await;
    sync_until(&mut bob.client, &mut bob.feed, "thanks", |c| received(c, &to, "thanks")).await;
    planes.cleanup().await;
}

/// A device added to Bob's side while Alice's new key waits for his answer:
/// the commit passes, nothing he wrote goes with it, and the counters have
/// no hole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_added_during_a_hold_takes_nothing_with_it() {
    let planes = Planes::start(Options::default()).await;
    let mut slow = planes.client_config();
    slow.send_delay_ms = Some((600_000, 600_000));
    let mut watchful = planes.client_config();
    watchful.gap_alarm_ms = 1;
    let (mut alice, mut bob) = pair_of_configs(watchful, slow).await;
    verify(&mut bob, &alice);
    let (to, from) = (bob.contact.clone(), alice.contact.clone());
    bob.client.send_text(&to, "for the old key").await.unwrap();
    rotate(&mut alice, 1).await;
    read_rotation(&mut bob).await;

    let group_id = GroupId::from_bytes(bob.client.contacts()[0].group_id.as_slice().try_into().unwrap());
    let key = LeafKey::generate().unwrap();
    let request = Payload::KeyRequest(vec![KeyEntry { group_id, device_key: key.public().to_vec() }]).encode().unwrap();
    let granted = bob.client.household_certify(b"laptop household key", &request).await.unwrap();
    let Payload::Certificates(certs) = Payload::decode(&granted).unwrap() else { panic!("certificates expected") };
    let package = key.certify(certs[0].credential.clone()).key_package(&Provider::default()).unwrap();
    let epoch = alice.client.conversation_epoch(&from).unwrap();
    let before = next_seq(&planes).await;
    bob.client.household_add_device(&to, &package).await.unwrap();
    all_overdue(&planes, &mut bob.client).await;
    assert_eq!(next_seq(&planes).await - before, 1, "the commit alone");
    sync_until(&mut alice.client, &mut alice.feed, "the laptop's commit", |c| c.conversation_epoch(&from).unwrap() > epoch).await;
    sync_until(&mut bob.client, &mut bob.feed, "merged", |c| c.conversation_epoch(&to).unwrap() > epoch).await;
    assert!(bob.client.unconfirmed_key(&to).is_some(), "still asks");
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "the text stays");
    assert!(!received(&alice.client, &from, "for the old key"));

    confirm(&mut bob.client, &to);
    all_overdue(&planes, &mut bob.client).await;
    all_overdue(&planes, &mut bob.client).await;
    sync_until(&mut alice.client, &mut alice.feed, "the text", |c| received(c, &from, "for the old key")).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = alice.client.maintenance().await;
    assert!(!alice.client.take_events().iter().any(|e| matches!(e, ClientEvent::Alarm { alarm: Alarm::MessageWithheld, .. })), "a false alarm");
    planes.cleanup().await;
}

/// A commit of ours during the hold makes the contact retire the
/// epoch the queue was sealed in, long before its day is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_our_commit_overtook_arrives_or_is_marked_not_sent() {
    for commit in [false, true] {
        let planes = Planes::start(Options::default()).await;
        let mut slow = planes.client_config();
        slow.send_delay_ms = Some((600_000, 600_000));
        let (mut alice, mut bob) = pair_of_configs(planes.client_config(), slow).await;
        verify(&mut bob, &alice);
        let (to, from) = (bob.contact.clone(), alice.contact.clone());
        send(&mut alice.client, &from, "from alice").await;
        sync_until(&mut bob.client, &mut bob.feed, "alice's text", |c| received(c, &to, "from alice")).await;
        let theirs = bob.client.messages(&to).iter().find(|m| m.text() == Some("from alice")).unwrap().id;
        let conversation = qxp_core::model::ConversationId::from_text(&to).unwrap();
        bob.client.send_text(&to, "one").await.unwrap();
        let like = qxp_core::model::Reaction { target: theirs, emoji: qxp_core::model::Emoji::parse("👍").unwrap(), add: true };
        bob.client.react(conversation, like).await.unwrap();
        rotate(&mut alice, 1).await;
        read_rotation(&mut bob).await;
        if commit {
            let epoch = alice.client.conversation_epoch(&from).unwrap();
            bob.client.rotate_contact_key(&to).await.unwrap();
            assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "the queue stays");
            sync_until(&mut alice.client, &mut alice.feed, "bob's commit", |c| c.conversation_epoch(&from).unwrap() > epoch).await;
            sync_until(&mut bob.client, &mut bob.feed, "merged", |c| c.diagnostics().kt.rotations == 1).await;
        }
        confirm(&mut bob.client, &to);
        for _ in 0..3 {
            all_overdue(&planes, &mut bob.client).await;
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline && !received(&alice.client, &from, "one") {
            alice.client.sync_feed(&mut alice.feed, 300).await.unwrap();
            bob.client.sync_feed(&mut bob.feed, 300).await.unwrap();
        }
        let one: Vec<_> = bob.client.messages(&to).into_iter().filter(|m| m.text() == Some("one")).collect();
        let view = bob.client.message_views(&one).remove(0);
        assert!(
            received(&alice.client, &from, "one") || view.not_sent.is_some(),
            "commit {commit}: alice has nothing, bob sees {:?}, not_sent {:?}, queued {}",
            view.status, view.not_sent, bob.client.diagnostics().pending_deposits
        );
        planes.cleanup().await;
    }
}

/// Acknowledged is not yet in the feed: what a change says is kept until
/// it is, for the server may lose it in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_change_says_is_kept_until_it_is_seen_in_the_feed() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    let (to, from) = (bob.contact.clone(), alice.contact.clone());
    send(&mut alice.client, &from, "from alice").await;
    sync_until(&mut bob.client, &mut bob.feed, "alice's text", |c| received(c, &to, "from alice")).await;
    let target = bob.client.messages(&to).iter().find(|m| m.text() == Some("from alice")).unwrap().id;
    let like = qxp_core::model::Reaction { target, emoji: qxp_core::model::Emoji::parse("👍").unwrap(), add: true };
    bob.client.react(qxp_core::model::ConversationId::from_text(&to).unwrap(), like).await.unwrap();
    all_overdue(&planes, &mut bob.client).await;
    let reactions = |c: &Client| c.state().ext.queued.iter().filter(|q| q.content_type == qxp_core::model::ContentType::Reaction).count();
    assert!(bob.client.state().pending.iter().all(|p| p.acked_seq.is_some()), "all acknowledged");
    assert_eq!(reactions(&bob.client), 1);
    sync_until(&mut bob.client, &mut bob.feed, "ordered", |c| c.diagnostics().pending_deposits == 0).await;
    assert_eq!(reactions(&bob.client), 0);
    planes.cleanup().await;
}

/// A message held for one contact's new key does not hold the receipts of
/// the other chats.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_message_does_not_stop_the_receipts_of_others() {
    let planes = Planes::start(Options::default()).await;
    let mut config = planes.client_config();
    config.send_delay_ms = Some((600_000, 600_000));
    let (mut alice, mut bob) = pair_of_configs(planes.client_config(), config).await;
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    let link = carol.create_invite().await.unwrap();
    let to_carol = bob.client.accept_invite(&link).await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "carol joins", |c| !c.contacts().is_empty()).await;
    let to_bob = carol.contacts()[0].id.clone();
    verify(&mut bob, &alice);
    let to_alice = bob.contact.clone();
    bob.client.send_text(&to_alice, "for the old key").await.unwrap();
    rotate(&mut alice, 1).await;
    read_rotation(&mut bob).await;
    assert_eq!(all_overdue(&planes, &mut bob.client).await, 0, "held");

    send(&mut carol, &to_bob, "lunch?").await;
    sync_until(&mut bob.client, &mut bob.feed, "bob has it", |c| received(c, &to_carol, "lunch?")).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while bob.client.diagnostics().receipts_sent == 0 {
        assert!(Instant::now() < deadline, "no receipt left: {:?}", bob.client.diagnostics());
        let _ = bob.client.maintenance().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(bob.client.pending_deposits(), 2, "the held message, and the receipt until it is ordered");
    planes.cleanup().await;
}

//! Key transparency of 1:1 conversations: each side logs a
//! commitment to its contact key under a label keyed by the invitation
//! secret; each checks the peer's against the key it talks to. Someone who
//! knew the link and logged another key is caught by both sides. Entries
//! go into a map whose root is logged once per epoch; witnesses replay the
//! epochs and refuse a map that changed a label.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::Ordering;

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;
use common::household::conv_leaf;
use common::{kt_put_body as put_body, object_put_tokens, pair, pair_keeping_link, received, send, sync_until, KtWriter, NativePlatform, Options, Peer, Planes};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::state::{ContactState, KtState};
use qxp_core::client::{decode_invite, Client, ClientEvent};
use qxp_core::envelope::invite_keys;
use qxp_core::household::enrol::{GroupId, KeyEntry, Payload};
use qxp_core::household::cert::DeviceRole;
use qxp_core::household::group::LeafKey;
use qxp_core::mls::{DeviceRecord, Provider};
use qxp_core::model::{ConversationId, PeerDevices};
use qxp_core::sig::IdentityKey;
use qxp_core::noise::StaticPublic;
use qxp_core::ktmap::{MapProof, Terminal};
use qxp_core::translog::{contact_key_revocation, kt_commitment, kt_device_label, kt_label, kt_put_label, release_delegation_label, release_revoked_label, KtChain, KtRole, LogEntry};
use qxp_core::{kdf, CoreError};
use qxp_planes::witness::{self, Step, Witness};
use qxp_wire::body::{ErrorCode, KtLookup, KtProof, KtPutAck, TOKEN_LEN};
use qxp_wire::{op, Plane};
use sqlx::Row;

fn alarms(c: &mut Client, kind: &str) -> usize {
    c.drain_events().iter().filter(|e| matches!(e, ClientEvent::Alarm { kind: k } if k == kind)).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_sides_prove_each_others_contact_key() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    // Entries are taken at the first check and wait for the next epoch:
    // neither side finds the other's before it closes.
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(Some(1)));
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Proven);
    for peer in [&alice, &bob] {
        let kt = peer.client.diagnostics().kt;
        assert_eq!((kt.logged, kt.proven, kt.peer_absent, kt.mismatches, kt.conflicts, kt.stale_epochs), (1, 1, 1, 0, 0, 0));
    }
    assert_eq!(planes.poste.kt_log.forwarded.load(Ordering::Relaxed), 2);
    assert_eq!(planes.vitrine.kt_log.appended.load(Ordering::Relaxed), 2);
    assert_eq!(planes.vitrine.kt_log.epochs.load(Ordering::Relaxed), 1);

    // The log holds one map root for the epoch, not the entries; the map
    // holds two opaque entries: neither contact key nor its hash.
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    let roots = sqlx::query("SELECT entry FROM log_entries WHERE get_byte(entry, 0) = 7").fetch_all(&mut vitrine).await.unwrap();
    assert_eq!(roots.len(), 1);
    // No time, account or connection next to an entry.
    let columns: Vec<String> = sqlx::query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'kt_entries' ORDER BY column_name",
    )
    .fetch_all(&mut vitrine)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("column_name"))
    .collect();
    assert_eq!(columns, ["commitment", "epoch", "label"]);
    let rows = sqlx::query("SELECT label, commitment, epoch FROM kt_entries").fetch_all(&mut vitrine).await.unwrap();
    assert_eq!(rows.len(), 2);
    let keys = [alice.client.contacts()[0].peer_ik, bob.client.contacts()[0].peer_ik];
    for row in &rows {
        assert_eq!(row.get::<Option<i64>, _>("epoch"), Some(1));
        let entry = [row.get::<Vec<u8>, _>("label"), row.get::<Vec<u8>, _>("commitment")].concat();
        for key in &keys {
            assert!(!entry.windows(32).any(|w| w == key || w == kdf::sha256(&[key])));
        }
    }
    // A proven conversation is not checked again by maintenance.
    alice.client.maintenance().await.unwrap();
    assert_eq!(alice.client.diagnostics().kt.proven, 1);
    assert_eq!(alarms(&mut alice.client, "contact-key-mismatch") + alarms(&mut bob.client, "contact-key-conflict"), 0);
    planes.cleanup().await;
}

/// Someone who read the invitation link logs another key under the
/// invitee's label before the invitee does. The invitee's own append
/// conflicts, the inviter finds a key that is not the invitee's: both
/// raise their alarm and stop trusting the conversation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_logged_by_whoever_read_the_link_is_caught_by_both_sides() {
    let planes = Planes::start(Options::default()).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();

    let key = invite_keys(&decode_invite(&link).unwrap()).unwrap().kt_key;
    let bob_label = kt_label(&key, KtRole::Accepter, 0).unwrap();
    let forged = kt_commitment(&key, &bob_label, &[0x66; 32]).unwrap();
    planes.vitrine.put_contact_key(&kt_put_label(&bob_label), &forged).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();

    let bob_contact = bob.accept_invite(&link).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    sync_until(&mut bob, &mut bob_feed, "bob active", |c| c.contacts()[0].state == ContactState::Active).await;
    common::verify(&mut alice, &alice_contact);

    assert_eq!(bob.kt_check_now(&bob_contact).await.unwrap(), KtState::Mismatch);
    assert_eq!(alarms(&mut bob, "contact-key-conflict"), 1);
    assert!(!bob.contacts()[0].verified);
    assert_eq!(bob.diagnostics().kt.conflicts, 1);

    assert_eq!(alice.kt_check_now(&alice_contact).await.unwrap(), KtState::Mismatch);
    assert_eq!(alarms(&mut alice, "contact-key-mismatch"), 1);
    assert!(!alice.contacts()[0].verified);
    assert_eq!(alice.diagnostics().kt.mismatches, 1);
    assert_eq!(planes.vitrine.kt_log.conflicts.load(Ordering::Relaxed), 1);
    // Once failed, the state stays: no second alarm on later runs.
    alice.maintenance().await.unwrap();
    assert_eq!(alarms(&mut alice, "contact-key-mismatch"), 0);
    planes.cleanup().await;
}

/// The invitee's entry is not logged yet: the inviter keeps the
/// conversation pending and counts the miss, then proves it once logged.
/// The Poste closed the idle request connection (restart, idle timeout):
/// the next lookup notices it before sending and opens a new one instead
/// of failing with the closed connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_after_the_poste_closed_the_idle_connection_succeeds() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    planes.vitrine.close_kt_epoch().await.unwrap();
    let before = planes.proxy.opened("/v2/poste/rpc");
    planes.proxy.kill("/v2/poste/rpc");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Proven);
    assert_eq!(planes.proxy.opened("/v2/poste/rpc") - before, 1);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_peer_entry_stays_pending() {
    let planes = Planes::start(Options::default()).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    // Bob has run no maintenance: his entry is not in the log.
    assert_eq!(bob.diagnostics().kt.logged, 0);
    assert_eq!(alice.kt_check_now(&alice_contact).await.unwrap(), KtState::Pending);
    assert_eq!(alice.diagnostics().kt.peer_absent, 1);
    // Alice's entry is in epoch 1, Bob's only in epoch 2.
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(bob.kt_check_now(&bob_contact).await.unwrap(), KtState::Proven);
    assert_eq!(alice.kt_check_now(&alice_contact).await.unwrap(), KtState::Pending);
    assert_eq!(alice.diagnostics().kt.peer_absent, 2);
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(Some(2)));
    assert_eq!(alice.kt_check_now(&alice_contact).await.unwrap(), KtState::Proven);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kt_put_needs_a_token_and_keeps_the_first_commitment() {
    let planes = Planes::start(Options::default()).await;
    let mut tokens = object_put_tokens(&planes, 6).await.into_iter();
    let server = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    let url = format!("{}/v2/poste/rpc", planes.ws_base);
    let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Poste, &server).await.unwrap();
    let remote = |code: ErrorCode| CoreError::Remote(code as u16);
    let (label, commitment) = ([1u8; 32], [2u8; 32]);

    let missing = rpc.call(op::KT_PUT, &put_body(&[0; TOKEN_LEN], label, commitment)).await;
    assert_eq!(missing.unwrap_err(), remote(ErrorCode::Unauthorized));
    assert_eq!(planes.poste.kt_log.tokens_refused.load(Ordering::Relaxed), 1);

    let token = tokens.next().unwrap();
    let ack = rpc.call(op::KT_PUT, &put_body(&token, label, commitment)).await.unwrap();
    assert_eq!(ack.op, op::KT_PUT_ACK);
    assert_eq!(KtPutAck::decode(&ack.body).unwrap().epoch, 0);
    // The same entry again is accepted; another commitment under the
    // label is refused and counted.
    let again = rpc.call(op::KT_PUT, &put_body(&tokens.next().unwrap(), label, commitment)).await.unwrap();
    assert_eq!(again.op, op::KT_PUT_ACK);
    let other = rpc.call(op::KT_PUT, &put_body(&tokens.next().unwrap(), label, [3; 32])).await;
    assert_eq!(other.unwrap_err(), remote(ErrorCode::Conflict));
    assert_eq!(planes.poste.kt_log.refused.load(Ordering::Relaxed), 1);
    assert_eq!(planes.vitrine.kt_log.conflicts.load(Ordering::Relaxed), 1);
    // A spent token.
    let replayed = rpc.call(op::KT_PUT, &put_body(&token, [4; 32], commitment)).await;
    assert_eq!(replayed.unwrap_err(), remote(ErrorCode::DoubleSpend));
    assert_eq!(planes.poste.kt_log.tokens_refused.load(Ordering::Relaxed), 2);

    // Before the epoch closes the map is empty: absent under epoch 0.
    let label = *kt_put_label(&label);
    let lookup = async |rpc: &mut Rpc, l: [u8; 32]| {
        let answer = rpc.call(op::KT_LOOKUP, &KtLookup { label: l }.encode()).await.unwrap();
        assert_eq!(answer.op, op::KT_PROOF);
        let proof = KtProof::decode(&answer.body).unwrap();
        (proof.epoch, MapProof::decode(proof.proof).unwrap())
    };
    let (epoch, proof) = lookup(&mut rpc, label).await;
    assert_eq!((epoch, proof.verify(&label, &qxp_core::ktmap::EMPTY).unwrap()), (0, None));
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(Some(1)));
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(None));
    // The root of epoch 1 is in the signed log; the label proves its first
    // commitment there, an unknown label proves absent.
    let head = planes.vitrine.head().await;
    let last = planes.vitrine.entries(head.tree_size - 1, 1).await;
    let Ok(LogEntry::KtMap { epoch: 1, count: 1, root }) = LogEntry::decode(&B64.decode(&last[0]).unwrap()) else {
        panic!("no map root at the end of the log");
    };
    let (epoch, proof) = lookup(&mut rpc, label).await;
    assert_eq!((epoch, proof.verify(&label, &root).unwrap()), (1, Some(commitment)));
    let (_, absent) = lookup(&mut rpc, [9; 32]).await;
    assert_eq!(absent.verify(&[9; 32], &root).unwrap(), None);
    assert!(matches!(absent.terminal, Terminal::Leaf { .. }));
    // A lookup of another length never leaves: the framing checks it,
    // on both sides, against the op table.
    assert_eq!(rpc.call(op::KT_LOOKUP, &[0; 31]).await.unwrap_err(), CoreError::Wire(qxp_wire::WireError::BadBodyLength));

    // The Vitrine's own paths need the bearer secret, lookups by URL are
    // gone, and the generic publication refuses map roots.
    let http = reqwest::Client::new();
    for path in ["contact-key", "kt-proof"] {
        let direct = http
            .post(format!("{}/v2/vitrine/{path}", planes.vitrine_base))
            .json(&serde_json::json!({ "label": B64.encode([5u8; 32]), "commitment": B64.encode([6u8; 32]) }))
            .send()
            .await
            .unwrap();
        assert_eq!(direct.status(), reqwest::StatusCode::UNAUTHORIZED, "{path}");
    }
    let by_url = reqwest::get(format!("{}/v2/vitrine/contact-key?label=AA&size=1", planes.vitrine_base)).await.unwrap();
    assert!(by_url.status().is_client_error());
    let entry = LogEntry::KtMap { epoch: 2, count: 9, root: [6; 32] }.encode();
    assert_eq!(planes.vitrine.publish(&entry).await, Err(qxp_planes::vitrine::PublishError::Invalid));
    planes.cleanup().await;
}

/// The operator rewrites a commitment of a closed epoch (to show one side
/// another key). Its own restart refuses the map, and a witness replaying
/// the epochs refuses to cosign: clients requiring that witness never
/// accept a head committing to the changed map.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn witnesses_refuse_a_map_whose_label_changed() {
    let dir = std::env::temp_dir().join(format!("qxp-kt-witness-{}", B64.encode(kdf::random::<6>().unwrap()).replace(['/', '+'], "_")));
    std::fs::create_dir_all(&dir).unwrap();
    let keys: Vec<_> = (0..3).map(|i| witness::load_key(&dir.join(format!("{i}.key")), true).unwrap()).collect();
    let planes = Planes::start(Options {
        witnesses: keys.iter().map(|k| B64.encode(k.public())).collect(),
        ..Options::default()
    })
    .await;
    for i in 0..3u8 {
        planes.vitrine.put_contact_key(&[i; 32], &[i + 10; 32]).await.unwrap();
    }
    planes.vitrine.close_kt_epoch().await.unwrap();
    planes.vitrine.put_contact_key(&[7; 32], &[17; 32]).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    let mut keys = keys.into_iter();
    let mut witness = |name: &str| Witness::new(keys.next().unwrap(), planes.vitrine.log_key().to_vec(), &planes.vitrine_base, dir.join(name)).unwrap();
    // An honest map: a new witness replays both epochs and cosigns.
    assert!(matches!(witness("first.json").step().await.unwrap(), Step::Cosigned(_)));

    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    sqlx::query("UPDATE kt_entries SET commitment = $1 WHERE label = $2")
        .bind(&[66u8; 32][..])
        .bind(&[1u8; 32][..])
        .execute(&mut vitrine)
        .await
        .unwrap();
    let refused = witness("second.json").step().await;
    assert!(matches!(refused, Err(qxp_planes::witness::WitnessError::Remote("kt map mismatch"))), "{refused:?}");
    // Restored, the map replays again.
    sqlx::query("UPDATE kt_entries SET commitment = $1 WHERE label = $2")
        .bind(&[11u8; 32][..])
        .bind(&[1u8; 32][..])
        .execute(&mut vitrine)
        .await
        .unwrap();
    assert!(matches!(witness("third.json").step().await.unwrap(), Step::Cosigned(_)));
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The operator acknowledges an entry and keeps it out of the map. After
/// a few epochs without it, the device that logged it raises the alarm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_kept_out_of_the_map_raises_an_alarm() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, _bob) = pair(&planes).await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    let dropped = sqlx::query("DELETE FROM kt_entries WHERE epoch IS NULL").execute(&mut vitrine).await.unwrap();
    assert_eq!(dropped.rows_affected(), 1);
    for i in 0..3u8 {
        planes.vitrine.put_contact_key(&[i; 32], &[i; 32]).await.unwrap();
        planes.vitrine.close_kt_epoch().await.unwrap();
        // Up to three epochs later the absence is only a delay.
        assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    }
    planes.vitrine.put_contact_key(&[9; 32], &[9; 32]).await.unwrap();
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(Some(4)));
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Mismatch);
    assert_eq!(alarms(&mut alice.client, "contact-key-withheld"), 1);
    assert_eq!(alice.client.diagnostics().kt.withheld, 1);
    assert!(!alice.client.contacts()[0].verified);
    planes.cleanup().await;
}

/// A pair and the KT key of its conversation, which anyone holding the
/// invitation link (the attacker of these tests) knows.
async fn pair_and_key(planes: &Planes) -> (Peer, Peer, [u8; 32]) {
    let (alice, bob, link) = pair_keeping_link(planes).await;
    (alice, bob, invite_keys(&decode_invite(&link).unwrap()).unwrap().kt_key)
}

/// MLS signers in the persisted state.
fn signer_count(c: &mut Client) -> usize {
    c.export_state().unwrap().windows(16).filter(|w| w == b"SignatureKeyPair").count()
}

/// Rotates Alice's contact key (her `n`-th rotation) and runs both sides
/// until each holds the new key.
async fn rotate(alice: &mut Peer, bob: &mut Peer, n: u64) -> [u8; 32] {
    let before = bob.client.contacts()[0].peer_ik;
    alice.client.rotate_contact_key(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "rotation merged", |c| c.diagnostics().kt.rotations == n).await;
    sync_until(&mut bob.client, &mut bob.feed, "rotation read", |c| c.contacts()[0].peer_ik != before).await;
    bob.client.contacts()[0].peer_ik
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_contact_key_is_proven_as_the_next_generation() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, key) = pair_and_key(&planes).await;
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    bob.client.kt_check_now(&bob.contact).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Proven);
    common::verify(&mut alice.client, &alice.contact);
    common::verify(&mut bob.client, &bob.contact);
    let number = alice.client.safety_number(&alice.contact).unwrap();
    bob.client.drain_events();

    let signers = signer_count(&mut alice.client);
    let new_key = rotate(&mut alice, &mut bob, 1).await;
    assert_eq!(alarms(&mut bob.client, "contact-key-changed"), 1);
    // The old contact key's signer is gone from the MLS storage.
    assert_eq!(signer_count(&mut alice.client), signers);
    // A new safety number, the same on both sides, to compare again.
    let after = alice.client.safety_number(&alice.contact).unwrap();
    assert_ne!(after, number);
    assert_eq!(bob.client.safety_number(&bob.contact).unwrap(), after);
    assert!(!alice.client.contacts()[0].verified && !bob.client.contacts()[0].verified);
    // The conversation goes on under the new key, both ways; Bob, who had
    // verified Alice, answers once he confirmed it.
    assert!(matches!(bob.client.send_text(&bob.contact, "too soon").await, Err(CoreError::KeyUnconfirmed { .. })));
    let key_now = bob.client.unconfirmed_key(&bob.contact).unwrap();
    bob.client.confirm_key(&bob.contact, &key_now).unwrap();
    send(&mut alice.client, &alice.contact, "after the rotation").await;
    sync_until(&mut bob.client, &mut bob.feed, "message after rotation", |c| received(c, &c.contacts()[0].id, "after the rotation")).await;
    send(&mut bob.client, &bob.contact, "reply").await;
    sync_until(&mut alice.client, &mut alice.feed, "reply after rotation", |c| received(c, &c.contacts()[0].id, "reply")).await;

    // Generation 1 is logged at Alice's next check and read once its
    // epoch closes; until then Bob waits.
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Proven);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.diagnostics().kt.peer_absent, 2);
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Proven);
    let gen1 = kt_label(&key, KtRole::Inviter, 1).unwrap();
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    let logged: Vec<u8> = sqlx::query("SELECT commitment FROM kt_entries WHERE label = $1")
        .bind(&kt_put_label(&gen1)[..])
        .fetch_one(&mut vitrine)
        .await
        .unwrap()
        .get("commitment");
    assert_eq!(logged, kt_commitment(&key, &gen1, &new_key).unwrap());
    let (a, b) = (alice.client.diagnostics().kt, bob.client.diagnostics().kt);
    assert_eq!((a.logged, a.rotations, a.conflicts, a.mismatches), (2, 1, 0, 0));
    assert_eq!((b.peer_rotations, b.proven, b.conflicts, b.mismatches), (1, 2, 0, 0));
    // A blocked peer stays blocked under its next key.
    bob.client.block(&bob.contact).unwrap();
    rotate(&mut alice, &mut bob, 2).await;
    assert!(bob.client.is_blocked(&bob.contact));
    planes.cleanup().await;
}

/// Whoever read the link logs a key as Alice's next generation before
/// she rotates, and one further generation after a gap. Her rotation
/// finds the slot taken; Bob, who accepted her real key through MLS,
/// finds another one logged for it. Nobody accepts the forged key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_generation_logged_ahead_by_whoever_read_the_link_is_caught() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, key) = pair_and_key(&planes).await;
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    bob.client.kt_check_now(&bob.contact).await.unwrap();
    // Generation 3 after a gap: no walk reads past the first absent one.
    let far = kt_label(&key, KtRole::Inviter, 3).unwrap();
    planes.vitrine.put_contact_key(&kt_put_label(&far), &kt_commitment(&key, &far, &[0x66; 32]).unwrap()).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Proven);

    // Generation 1, taken first by the attacker: Alice sees it at once.
    let next = kt_label(&key, KtRole::Inviter, 1).unwrap();
    planes.vitrine.put_contact_key(&kt_put_label(&next), &kt_commitment(&key, &next, &[0x66; 32]).unwrap()).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    rotate(&mut alice, &mut bob, 1).await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Mismatch);
    assert_eq!(alarms(&mut alice.client, "contact-key-conflict"), 1);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Mismatch);
    assert_eq!(alarms(&mut bob.client, "contact-key-mismatch"), 1);
    assert!(!bob.client.contacts()[0].verified);
    planes.cleanup().await;
}

/// A generation the peer logged before this device read its rotation
/// commit is a delay, not an alarm; the commit then makes it proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_generation_ahead_of_its_commit_waits() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    // Bob logs his key; Alice's is not in the map yet.
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    alice.client.rotate_contact_key(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "rotation merged", |c| c.diagnostics().kt.rotations == 1).await;
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    // Bob has not read the commit: generation 1 is ahead of what he holds.
    let peer_before = bob.client.contacts()[0].peer_ik;
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.diagnostics().kt.peer_ahead, 1);
    assert_eq!(alarms(&mut bob.client, "contact-key-mismatch"), 0);
    sync_until(&mut bob.client, &mut bob.feed, "rotation read", |c| c.contacts()[0].peer_ik != peer_before).await;
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);
    planes.cleanup().await;
}

/// A household logs the device certificates it issues in a conversation;
/// one more, logged by someone else, raises the alarm at its next check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_certificate_the_household_did_not_issue_is_caught() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, _bob, key) = pair_and_key(&planes).await;
    for credential in [b"laptop credential".as_slice(), b"phone credential"] {
        alice.client.kt_log_device_cert(&alice.contact, credential).await.unwrap();
    }
    assert_eq!(alice.client.kt_check_device_certs(&alice.contact).await.unwrap(), KtChain::Behind);
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(alice.client.kt_check_device_certs(&alice.contact).await.unwrap(), KtChain::Proven);
    assert_eq!(alice.client.diagnostics().kt.devices_logged, 2);

    let rogue = kt_device_label(&key, KtRole::Inviter, 2).unwrap();
    planes.vitrine.put_contact_key(&kt_put_label(&rogue), &kt_commitment(&key, &rogue, &kdf::sha256(&[b"rogue"])).unwrap()).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(alice.client.kt_check_device_certs(&alice.contact).await.unwrap(), KtChain::Ahead);
    assert_eq!(alarms(&mut alice.client, "device-cert-unknown"), 1);
    // The slot is taken: the household's own next certificate conflicts.
    assert!(alice.client.kt_log_device_cert(&alice.contact, b"tablet credential").await.is_err());
    assert_eq!(alarms(&mut alice.client, "device-cert-unknown"), 1);
    assert_eq!(alice.client.diagnostics().kt.devices_unknown, 2);
    planes.cleanup().await;
}

async fn peer_devices(bob: &mut Peer) -> PeerDevices {
    bob.client.kt_check_peer_devices(&bob.contact).await.unwrap()
}

/// Alice's contact key in her conversation with Bob, as a thief holding a
/// copy of her state reads it.
fn stolen_contact_key(alice: &mut Peer) -> IdentityKey {
    let (state, _) = qxp_core::client::open_state_blob(&alice.client.export_state().unwrap()).unwrap();
    let persona = state.ext.personas.iter().find(|p| p.contact.as_deref() == Some(alice.contact.as_str())).unwrap();
    let encoded = serde_json::to_value(&persona.record).unwrap();
    let record: DeviceRecord = postcard::from_bytes(&B64URL.decode(encoded.as_str().unwrap()).unwrap()).unwrap();
    IdentityKey::from_bytes(&record.identity_secret).unwrap()
}

/// Alice's household certifies a laptop for her conversation with Bob
/// (logged) and adds it; a thief holding her contact key certifies a
/// second device outside the household (never logged) and adds it too.
/// Bob proves the laptop and, once the grace period is over, raises the
/// alarm for the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_device_its_household_did_not_log_is_caught() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, _) = pair_and_key(&planes).await;
    let group_id = GroupId::from_bytes(alice.client.contacts()[0].group_id.as_slice().try_into().unwrap());
    let offers = alice.client.household_offer().unwrap();
    assert_eq!(offers.len(), 1);
    let Payload::Conversations(offered) = Payload::decode(&offers[0]).unwrap() else { panic!("conversations expected") };
    assert_eq!(offered.iter().map(|c| c.group_id).collect::<Vec<_>>(), vec![group_id]);

    let key = LeafKey::generate().unwrap();
    let request = Payload::KeyRequest(vec![KeyEntry { group_id, device_key: key.public().to_vec() }]).encode().unwrap();
    let granted = alice.client.household_certify(b"laptop household key", &request).await.unwrap();
    let Payload::Certificates(certs) = Payload::decode(&granted).unwrap() else { panic!("certificates expected") };
    // A replayed request gets nothing more.
    assert!(alice.client.household_certify(b"laptop household key", &request).await.is_err());
    let kt = alice.client.diagnostics().kt;
    assert_eq!((kt.devices_certified, kt.devices_logged), (1, 1));
    let laptop = key.certify(certs[0].credential.clone());
    alice.client.household_add_device(&alice.contact, &laptop.key_package(&Provider::default()).unwrap()).await.unwrap();
    send(&mut alice.client, &alice.contact, "the laptop is in").await;
    sync_until(&mut bob.client, &mut bob.feed, "laptop commit", |c| received(c, &c.contacts()[0].id, "the laptop is in")).await;
    // Alice's commit is ordered once she reads Bob's answer after it.
    send(&mut bob.client, &bob.contact, "hello laptop").await;
    sync_until(&mut alice.client, &mut alice.feed, "laptop commit merged", |c| received(c, &c.contacts()[0].id, "hello laptop")).await;
    // Logged, but its epoch is not closed yet.
    assert_eq!(peer_devices(&mut bob).await, PeerDevices::Waiting);
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(peer_devices(&mut bob).await, PeerDevices::Logged);
    assert_eq!(alice.client.kt_check_device_certs(&alice.contact).await.unwrap(), KtChain::Proven);

    common::verify(&mut bob.client, &bob.contact);
    bob.client.drain_events();
    let rogue = conv_leaf(&stolen_contact_key(&mut alice), &group_id, DeviceRole::Ordinary);
    alice.client.household_add_device(&alice.contact, &rogue.key_package(&Provider::default()).unwrap()).await.unwrap();
    send(&mut alice.client, &alice.contact, "another device").await;
    sync_until(&mut bob.client, &mut bob.feed, "rogue commit", |c| received(c, &c.contacts()[0].id, "another device")).await;
    assert_eq!(peer_devices(&mut bob).await, PeerDevices::Waiting);
    // Epochs close while the device stays unlogged: a delay at first,
    // then the alarm, once.
    for _ in 0..24 {
        planes.vitrine.put_contact_key(&kt_put_label(&kdf::random().unwrap()), &[0; 32]).await.unwrap();
        planes.vitrine.close_kt_epoch().await.unwrap();
    }
    assert_eq!(peer_devices(&mut bob).await, PeerDevices::Waiting);
    planes.vitrine.put_contact_key(&kt_put_label(&kdf::random().unwrap()), &[0; 32]).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(peer_devices(&mut bob).await, PeerDevices::Unlogged);
    assert_eq!(peer_devices(&mut bob).await, PeerDevices::Unlogged);
    assert_eq!(alarms(&mut bob.client, "peer-device-unlogged"), 1);
    assert!(!bob.client.contacts()[0].verified);
    let kt = bob.client.diagnostics().kt;
    assert_eq!((kt.peer_devices_logged, kt.peer_devices_unlogged), (1, 1));
    planes.cleanup().await;
}

/// A registered client with its feed, not paired with anyone yet.
async fn household_laptop(planes: &Planes) -> (Client, qxp_core::client::feedconn::FeedConn) {
    let mut laptop = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    laptop.register("alice-laptop", "laptop long password", "Alice").await.unwrap();
    let feed = laptop.connect_feed().await.unwrap();
    (laptop, feed)
}

/// Alice's laptop joins her conversation with Bob through her phone's
/// household (key request, certificate, KeyPackage, Welcome) and talks
/// with Bob. The phone rotates the contact key: the laptop takes it as the
/// next generation of its side, which the log must hold, asks for its leaf
/// to be certified again under the new key, and Bob and the phone accept
/// the recertified leaf. A second rotation whose generation someone else
/// logged first is caught by the laptop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_household_device_joins_follows_a_rotation_and_is_certified_again() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, key) = pair_and_key(&planes).await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    planes.vitrine.close_kt_epoch().await.unwrap();

    let (mut laptop, mut laptop_feed) = household_laptop(&planes).await;
    let requests = laptop.household_enrol(&alice.client.household_offer().unwrap()).unwrap();
    assert_eq!(requests.len(), 1);
    let laptop_household_key = b"laptop household key";
    let granted = alice.client.household_certify(laptop_household_key, &requests[0]).await.unwrap();
    let kps = laptop.household_enrolled(&granted).unwrap();
    let Payload::KeyPackages(kps) = Payload::decode(&kps[0]).unwrap() else { panic!("key packages expected") };
    let welcome = alice.client.household_add_device(&alice.contact, &kps[0].key_package).await.unwrap();
    send(&mut alice.client, &alice.contact, "the laptop is in").await;
    sync_until(&mut bob.client, &mut bob.feed, "laptop commit", |c| received(c, &c.contacts()[0].id, "the laptop is in")).await;
    send(&mut bob.client, &bob.contact, "hello laptop").await;
    sync_until(&mut alice.client, &mut alice.feed, "laptop commit merged", |c| received(c, &c.contacts()[0].id, "hello laptop")).await;

    let transparency = alice.client.household_transparency(&alice.contact).unwrap();
    // A Welcome with the state of another conversation is refused, and
    // the Welcome stays joinable with the right one.
    let mut other = Payload::decode(&transparency).unwrap();
    let Payload::Transparency(entries) = &mut other else { panic!("transparency expected") };
    entries[0].peer = vec![[7; 32]];
    assert_eq!(laptop.household_join(&welcome, &other.encode().unwrap()).err(), Some(CoreError::UntrustedKey));
    let laptop_contact = laptop.household_join(&welcome, &transparency).unwrap();
    assert_eq!(laptop.contacts()[0].peer_ik, alice.client.contacts()[0].peer_ik);
    send(&mut laptop, &laptop_contact, "hello from the laptop").await;
    sync_until(&mut bob.client, &mut bob.feed, "laptop message", |c| received(c, &c.contacts()[0].id, "hello from the laptop")).await;
    send(&mut bob.client, &bob.contact, "hi laptop").await;
    sync_until(&mut laptop, &mut laptop_feed, "bob to laptop", |c| received(c, &c.contacts()[0].id, "hi laptop")).await;
    assert_eq!(laptop.kt_check_now(&laptop_contact).await.unwrap(), KtState::Proven);
    assert_eq!(laptop.diagnostics().kt.logged, 0, "the authority device logs our side");

    // The phone rotates; the laptop follows and finds the new generation
    // once the phone logged it.
    rotate(&mut alice, &mut bob, 1).await;
    send(&mut alice.client, &alice.contact, "after the rotation").await;
    sync_until(&mut laptop, &mut laptop_feed, "rotation on the laptop", |c| c.diagnostics().kt.sibling_rotations == 1).await;
    assert!(!laptop.contacts()[0].verified);
    assert_eq!(laptop.kt_check_now(&laptop_contact).await.unwrap(), KtState::Pending);
    // The phone logs its new generation at its next check.
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    assert_eq!(alice.client.diagnostics().kt.logged, 2);
    assert_eq!(laptop.kt_check_now(&laptop_contact).await.unwrap(), KtState::Pending, "not in the map before the epoch closes");
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(laptop.kt_check_now(&laptop_contact).await.unwrap(), KtState::Proven);

    // Certified again under the new key, once.
    let request = laptop.household_recertify_request(&laptop_contact).unwrap();
    let granted = alice.client.household_recertify(laptop_household_key, &request).await.unwrap();
    assert!(alice.client.household_recertify(laptop_household_key, &request).await.is_err());
    assert!(alice.client.household_certify(laptop_household_key, &request).await.is_err());
    assert_eq!(alice.client.diagnostics().kt.devices_certified, 2);
    laptop.household_recertified(&laptop_contact, &granted).await.unwrap();
    send(&mut laptop, &laptop_contact, "recertified").await;
    sync_until(&mut bob.client, &mut bob.feed, "recertified on bob", |c| received(c, &c.contacts()[0].id, "recertified")).await;
    // On the phone the laptop's messages are ours, from another device.
    sync_until(&mut alice.client, &mut alice.feed, "recertified on the phone", |c| {
        c.messages(&c.contacts()[0].id).iter().any(|m| m.from_me() && m.text() == Some("recertified"))
    })
    .await;
    send(&mut bob.client, &bob.contact, "still here").await;
    sync_until(&mut laptop, &mut laptop_feed, "bob after recertification", |c| received(c, &c.contacts()[0].id, "still here")).await;
    for c in [&alice.client, &bob.client, &laptop] {
        assert_eq!(c.diagnostics().drops.mls_refused, 0);
    }
    assert_eq!(alarms(&mut bob.client, "conversation-foreign-member"), 0);

    // A second rotation whose generation someone holding the invitation
    // link logged first: the laptop sees another key under its side.
    rotate(&mut alice, &mut bob, 2).await;
    send(&mut alice.client, &alice.contact, "second rotation").await;
    sync_until(&mut laptop, &mut laptop_feed, "second rotation on the laptop", |c| c.diagnostics().kt.sibling_rotations == 2).await;
    let rogue = kt_label(&key, KtRole::Inviter, 2).unwrap();
    planes.vitrine.put_contact_key(&kt_put_label(&rogue), &kt_commitment(&key, &rogue, &[9; 32]).unwrap()).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    laptop.drain_events();
    assert_eq!(laptop.kt_check_now(&laptop_contact).await.unwrap(), KtState::Mismatch);
    assert_eq!(alarms(&mut laptop, "contact-key-conflict"), 1);
    planes.cleanup().await;
}

/// Sets the recovery words of `c`; returns them.
async fn set_words(c: &mut Client, password: &str) -> String {
    let setup = c.recovery_generate().unwrap();
    let answers: Vec<String> = setup.confirm.iter().map(|p| setup.words[usize::from(*p)].clone()).collect();
    c.recovery_confirm(password, &answers).await.unwrap();
    setup.words.join(" ")
}

/// Alice loses her only device and restores the backup on a new one. Her
/// contact key in the conversation was random, so the new device draws
/// another, logs it as her next generation and asks Bob to take it back.
/// Bob waits while the map does not hold the key, then replaces her lost
/// leaf and answers with the Welcome; they talk again, Bob sees the key
/// change, and his check proves her two generations. A restore by someone
/// who only knows the invitation link, logged first, is refused to the
/// real one (its key is not the next generation) and stops it with an
/// alarm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_from_the_words_comes_back_as_the_next_logged_generation() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, key) = pair_and_key(&planes).await;
    let words = set_words(&mut alice.client, "alice long password").await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);
    alice.client.backup_now().await.unwrap();
    let old_key = bob.client.contacts()[0].peer_ik;
    common::verify(&mut bob.client, &bob.contact);
    bob.client.drain_events();
    alice.feed.close().await;
    alice.client.close_connections().await;
    drop(alice.client);

    let mut fresh = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    fresh.recover("alice", &words, "alice new password").await.unwrap();
    assert!(fresh.restore_backup(&words).await.unwrap().identity_restored);
    assert_eq!(fresh.rejoinable().len(), 1);
    let mut fresh_feed = fresh.connect_feed().await.unwrap();
    assert_eq!(fresh.rejoin_all().await.unwrap(), 1);
    let _ = fresh.maintenance().await;

    // The request arrives before the epoch holding the new key closes.
    sync_until(&mut bob.client, &mut bob.feed, "request read", |c| c.diagnostics().kt.restores_delayed > 0).await;
    assert_eq!(bob.client.contacts()[0].peer_ik, old_key);
    planes.vitrine.close_kt_epoch().await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "restore accepted", |c| c.diagnostics().kt.restores_accepted == 1).await;
    sync_until(&mut fresh, &mut fresh_feed, "joined back", |c| c.diagnostics().kt.restores_joined == 1).await;
    let contact = fresh.contacts()[0].id.clone();
    send(&mut fresh, &contact, "back from the words").await;
    sync_until(&mut bob.client, &mut bob.feed, "bob reads the restored device", |c| received(c, &c.contacts()[0].id, "back from the words")).await;
    let new_key = bob.client.contacts()[0].peer_ik;
    assert_ne!(new_key, old_key);
    assert!(!bob.client.contacts()[0].verified);
    assert_eq!(alarms(&mut bob.client, "contact-key-changed"), 1);
    let key_now = bob.client.unconfirmed_key(&bob.contact).unwrap();
    bob.client.confirm_key(&bob.contact, &key_now).unwrap();
    send(&mut bob.client, &bob.contact, "welcome back").await;
    sync_until(&mut fresh, &mut fresh_feed, "restored device reads bob", |c| received(c, &contact, "welcome back")).await;
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);
    assert_eq!(fresh.kt_check_now(&contact).await.unwrap(), KtState::Proven);
    assert_eq!(bob.client.diagnostics().kt.restores_refused, 0);
    assert_eq!(bob.client.diagnostics().drops.mls_refused, 0);

    // Someone who only read the link logs a key under Alice's next
    // generation: the real restore conflicts and raises the alarm.
    fresh.backup_now().await.unwrap();
    let rogue = kt_label(&key, KtRole::Inviter, 2).unwrap();
    planes.vitrine.put_contact_key(&kt_put_label(&rogue), &kt_commitment(&key, &rogue, &[9; 32]).unwrap()).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    let mut third = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    third.recover("alice", &words, "alice third password").await.unwrap();
    third.restore_backup(&words).await.unwrap();
    assert!(third.rejoin_all().await.is_err());
    assert_eq!(alarms(&mut third, "contact-key-conflict"), 1);
    planes.cleanup().await;
}

/// Alice comes back from her words with her
/// picture and banner, and at no moment does Bob lose them, though what
/// she sends him first is her whole profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_erases_no_picture_at_the_contacts() {
    use qxp_core::model::{ConversationId, Profile};
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, _) = pair_and_key(&planes).await;
    let words = set_words(&mut alice.client, "alice long password").await;
    let picture = include_bytes!("../../qxp-core/tests/data/media/meta.webp").to_vec();
    let banner = include_bytes!("../../qxp-core/tests/data/media/banner-1024x512.webp").to_vec();
    alice.client.set_avatar(Some(picture)).unwrap();
    alice.client.set_banner(Some(banner)).unwrap();
    let (picture, banner) = (alice.client.avatar(), alice.client.banner());
    let shown = |c: &Client| {
        let p = c.contact_profile(ConversationId::from_text(&c.contacts()[0].id).unwrap()).unwrap();
        (p.bio, p.avatar, p.banner)
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while shown(&bob.client).1.is_none() || shown(&bob.client).2.is_none() {
        for p in [&mut alice, &mut bob] {
            let _ = p.client.maintenance().await;
            let _ = p.client.sync_feed(&mut p.feed, 100).await;
        }
        assert!(std::time::Instant::now() < deadline, "bob never saw the pictures");
    }
    let before = shown(&bob.client);
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    planes.vitrine.close_kt_epoch().await.unwrap();
    alice.client.backup_now().await.unwrap();
    alice.feed.close().await;
    alice.client.close_connections().await;
    drop(alice.client);

    let mut fresh = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    fresh.recover("alice", &words, "alice new password").await.unwrap();
    assert!(fresh.restore_backup(&words).await.unwrap().identity_restored);
    assert_eq!((fresh.avatar(), fresh.banner()), (picture, banner), "found again at once");
    let mut fresh_feed = fresh.connect_feed().await.unwrap();
    assert_eq!(fresh.rejoin_all().await.unwrap(), 1);
    let _ = fresh.maintenance().await;
    planes.vitrine.close_kt_epoch().await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "restore accepted", |c| c.diagnostics().kt.restores_accepted == 1).await;
    sync_until(&mut fresh, &mut fresh_feed, "joined back", |c| c.diagnostics().kt.restores_joined == 1).await;
    fresh.set_profile(Profile { bio: Some("I am back.".into()), ..fresh.profile() }).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while shown(&bob.client).0.is_none() || !fresh.own_images_put() {
        let _ = fresh.maintenance().await;
        let _ = fresh.sync_feed(&mut fresh_feed, 100).await;
        let _ = bob.client.maintenance().await;
        let _ = bob.client.sync_feed(&mut bob.feed, 100).await;
        let (_, avatar, cover) = shown(&bob.client);
        assert_eq!((&avatar, &cover), (&before.1, &before.2), "bob lost a picture");
        assert!(std::time::Instant::now() < deadline, "bob never got the profile");
    }
    planes.cleanup().await;
}

/// The new device restarts between its key request and the Welcome (the
/// tab is reloaded, the app killed): its drawn keys come back with its
/// state, so the certificates the authority device issued for them still
/// fit and the device joins, instead of asking again and hitting the
/// daily budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrolment_survives_a_restart_of_the_new_device() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, _) = pair_and_key(&planes).await;
    let (mut laptop, laptop_feed) = household_laptop(&planes).await;
    let requests = laptop.household_enrol(&alice.client.household_offer().unwrap()).unwrap();
    let saved = laptop.export_state().unwrap();
    laptop_feed.close().await;
    laptop.close_connections().await;
    drop(laptop);
    let mut laptop = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    let laptop_feed = laptop.connect_feed().await.unwrap();

    let granted = alice.client.household_certify(b"laptop household key", &requests[0]).await.unwrap();
    let kps = laptop.household_enrolled(&granted).unwrap();
    let saved = laptop.export_state().unwrap();
    laptop_feed.close().await;
    laptop.close_connections().await;
    drop(laptop);
    let mut laptop = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    let mut laptop_feed = laptop.connect_feed().await.unwrap();

    let Payload::KeyPackages(kps) = Payload::decode(&kps[0]).unwrap() else { panic!("key packages expected") };
    let welcome = alice.client.household_add_device(&alice.contact, &kps[0].key_package).await.unwrap();
    send(&mut alice.client, &alice.contact, "the laptop is in").await;
    sync_until(&mut bob.client, &mut bob.feed, "laptop commit", |c| received(c, &c.contacts()[0].id, "the laptop is in")).await;
    send(&mut bob.client, &bob.contact, "hello laptop").await;
    sync_until(&mut alice.client, &mut alice.feed, "laptop commit merged", |c| received(c, &c.contacts()[0].id, "hello laptop")).await;
    let contact = laptop.household_join(&welcome, &alice.client.household_transparency(&alice.contact).unwrap()).unwrap();
    send(&mut laptop, &contact, "after two restarts").await;
    sync_until(&mut bob.client, &mut bob.feed, "laptop message", |c| received(c, &c.contacts()[0].id, "after two restarts")).await;
    let _ = &mut laptop_feed;
    planes.cleanup().await;
}

/// Bob has a second device in his conversation with Alice. Alice restores
/// from her words: Bob's phone replaces her lost leaf, and Bob's laptop
/// follows that commit only after its own walk of Alice's series reads her
/// new key as the next generation. Then both of Bob's devices talk with
/// Alice's restored device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_reaches_every_device_of_the_contact() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, _) = pair_and_key(&planes).await;
    let words = set_words(&mut alice.client, "alice long password").await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    planes.vitrine.close_kt_epoch().await.unwrap();

    let mut laptop = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    laptop.register("bob-laptop", "laptop long password", "Bob").await.unwrap();
    let mut laptop_feed = laptop.connect_feed().await.unwrap();
    let requests = laptop.household_enrol(&bob.client.household_offer().unwrap()).unwrap();
    let granted = bob.client.household_certify(b"bob laptop household key", &requests[0]).await.unwrap();
    let kps = laptop.household_enrolled(&granted).unwrap();
    let Payload::KeyPackages(kps) = Payload::decode(&kps[0]).unwrap() else { panic!("key packages expected") };
    let welcome = bob.client.household_add_device(&bob.contact, &kps[0].key_package).await.unwrap();
    send(&mut bob.client, &bob.contact, "my laptop is in").await;
    sync_until(&mut alice.client, &mut alice.feed, "laptop commit", |c| received(c, &c.contacts()[0].id, "my laptop is in")).await;
    send(&mut alice.client, &alice.contact, "hello both").await;
    sync_until(&mut bob.client, &mut bob.feed, "laptop commit merged", |c| received(c, &c.contacts()[0].id, "hello both")).await;
    let laptop_contact = laptop.household_join(&welcome, &bob.client.household_transparency(&bob.contact).unwrap()).unwrap();
    alice.client.backup_now().await.unwrap();
    alice.feed.close().await;
    alice.client.close_connections().await;
    drop(alice.client);

    let mut fresh = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    fresh.recover("alice", &words, "alice new password").await.unwrap();
    fresh.restore_backup(&words).await.unwrap();
    let mut fresh_feed = fresh.connect_feed().await.unwrap();
    assert_eq!(fresh.rejoin_all().await.unwrap(), 1);
    let _ = fresh.maintenance().await;
    planes.vitrine.close_kt_epoch().await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "restore accepted", |c| c.diagnostics().kt.restores_accepted == 1).await;
    sync_until(&mut fresh, &mut fresh_feed, "joined back", |c| c.diagnostics().kt.restores_joined == 1).await;
    let contact = fresh.contacts()[0].id.clone();
    send(&mut fresh, &contact, "back from the words").await;
    sync_until(&mut bob.client, &mut bob.feed, "phone reads", |c| received(c, &c.contacts()[0].id, "back from the words")).await;
    sync_until(&mut laptop, &mut laptop_feed, "laptop reads", |c| received(c, &c.contacts()[0].id, "back from the words")).await;
    assert_eq!(laptop.diagnostics().kt.restores_followed, 1);
    assert_eq!(laptop.contacts()[0].peer_ik, bob.client.contacts()[0].peer_ik);
    // Bob never verified Alice: his phone writes on. His laptop was not told
    // whether he had, so it asks once.
    assert_eq!(bob.client.unconfirmed_key(&bob.contact), None);
    assert!(matches!(laptop.send_text(&laptop_contact, "too soon").await, Err(CoreError::KeyUnconfirmed { .. })));
    let key_now = laptop.unconfirmed_key(&laptop_contact).unwrap();
    laptop.confirm_key(&laptop_contact, &key_now).unwrap();
    send(&mut laptop, &laptop_contact, "from bob's laptop").await;
    send(&mut bob.client, &bob.contact, "from bob's phone").await;
    sync_until(&mut fresh, &mut fresh_feed, "restored device reads both", |c| {
        received(c, &contact, "from bob's laptop") && received(c, &contact, "from bob's phone")
    })
    .await;
    // The restored device has a new contact key and the same side: every
    // device names a message as it did before the loss.
    let named = |c: &Client, text: &str| c.messages(&c.contacts()[0].id).into_iter().find(|m| m.text() == Some(text)).map(|m| m.id);
    sync_until(&mut bob.client, &mut bob.feed, "the laptop's on the phone", |c| named(c, "from bob's laptop").is_some()).await;
    for text in ["back from the words", "from bob's laptop", "from bob's phone"] {
        assert!(named(&fresh, text).is_some() && named(&fresh, text) == named(&bob.client, text), "{text}");
    }
    assert_eq!(named(&laptop, "back from the words"), named(&fresh, "back from the words"));
    fresh.edit_message(ConversationId::from_text(&contact).unwrap(), named(&fresh, "back from the words").unwrap(), "back, edited").await.unwrap();
    let _ = fresh.maintenance().await;
    sync_until(&mut laptop, &mut laptop_feed, "the restored device's edit", |c| named(c, "back, edited").is_some()).await;
    for c in [&bob.client, &laptop, &fresh] {
        assert_eq!(c.diagnostics().drops.mls_refused, 0);
    }
    planes.cleanup().await;
}

/// The client of `state`, started again.
async fn restarted(planes: &Planes, mut client: Client, feed: qxp_core::client::feedconn::FeedConn) -> (Client, qxp_core::client::feedconn::FeedConn) {
    let (state, pages) = (client.export_state().unwrap(), client.export_message_store().unwrap());
    feed.close().await;
    client.close_connections().await;
    drop(client);
    let mut client = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&state)).unwrap();
    client.import_message_store(&pages).unwrap();
    let feed = client.connect_feed().await.unwrap();
    (client, feed)
}

/// Alice's phone is stolen and she restores from her words. The thief,
/// who never reads the restore, writes in the old epoch, which Bob still
/// reads for late messages: on neither of Bob's devices, the phone that
/// committed the restore and the laptop that followed it, does it show as
/// Alice, also after both restarted in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lost_phone_writes_for_nobody_after_a_restore() {
    let planes = Planes::start(Options::default()).await;
    let (mut thief, mut bob, _) = pair_and_key(&planes).await;
    let words = set_words(&mut thief.client, "alice long password").await;
    assert_eq!(thief.client.kt_check_now(&thief.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    planes.vitrine.close_kt_epoch().await.unwrap();

    let (mut laptop, mut laptop_feed) = household_laptop(&planes).await;
    let requests = laptop.household_enrol(&bob.client.household_offer().unwrap()).unwrap();
    let granted = bob.client.household_certify(b"bob laptop household key", &requests[0]).await.unwrap();
    let kps = laptop.household_enrolled(&granted).unwrap();
    let Payload::KeyPackages(kps) = Payload::decode(&kps[0]).unwrap() else { panic!("key packages expected") };
    let welcome = bob.client.household_add_device(&bob.contact, &kps[0].key_package).await.unwrap();
    send(&mut bob.client, &bob.contact, "my laptop is in").await;
    sync_until(&mut thief.client, &mut thief.feed, "laptop commit", |c| received(c, &c.contacts()[0].id, "my laptop is in")).await;
    send(&mut thief.client, &thief.contact, "hello both").await;
    sync_until(&mut bob.client, &mut bob.feed, "laptop commit merged", |c| received(c, &c.contacts()[0].id, "hello both")).await;
    laptop.household_join(&welcome, &bob.client.household_transparency(&bob.contact).unwrap()).unwrap();
    thief.client.backup_now().await.unwrap();
    let old_key = bob.client.contacts()[0].peer_ik;

    let (mut fresh, mut fresh_feed) = ask_back(&planes, "alice", &words, &mut bob).await;
    sync_until(&mut bob.client, &mut bob.feed, "restore merged", |c| c.contacts()[0].peer_ik != old_key).await;
    sync_until(&mut laptop, &mut laptop_feed, "restore followed", |c| c.diagnostics().kt.restores_followed == 1).await;
    let (mut phone, mut phone_feed) = restarted(&planes, bob.client, bob.feed).await;
    let (mut laptop, mut laptop_feed) = restarted(&planes, laptop, laptop_feed).await;

    send(&mut thief.client, &thief.contact, "from the lost phone").await;
    for (c, feed) in [(&mut phone, &mut phone_feed), (&mut laptop, &mut laptop_feed)] {
        sync_until(c, feed, "the thief's message", |c| {
            c.diagnostics().drops.mls_refused > 0 || received(c, &c.contacts()[0].id, "from the lost phone")
        })
        .await;
        assert!(!received(c, &c.contacts()[0].id, "from the lost phone"), "shown as Alice");
        assert_eq!(c.diagnostics().drops.mls_refused, 1);
    }
    sync_until(&mut fresh, &mut fresh_feed, "joined back", |c| c.diagnostics().kt.restores_joined == 1).await;
    let contact = fresh.contacts()[0].id.clone();
    send(&mut fresh, &contact, "back from the words").await;
    for (c, feed) in [(&mut phone, &mut phone_feed), (&mut laptop, &mut laptop_feed)] {
        sync_until(c, feed, "the restored device", |c| received(c, &c.contacts()[0].id, "back from the words")).await;
    }
    planes.cleanup().await;
}

/// `peer` loses its only device.
async fn lose(mut peer: Peer) {
    peer.feed.close().await;
    peer.client.close_connections().await;
}

/// A new device of account `name` restores the backup and asks its one
/// contact to take it back; `other`, that contact, accepts.
async fn ask_back(planes: &Planes, name: &str, words: &str, other: &mut Peer) -> (Client, qxp_core::client::feedconn::FeedConn) {
    let mut fresh = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    fresh.recover(name, words, "a new long password").await.unwrap();
    assert!(fresh.restore_backup(words).await.unwrap().identity_restored);
    let feed = fresh.connect_feed().await.unwrap();
    assert_eq!(fresh.rejoin_all().await.unwrap(), 1);
    let _ = fresh.maintenance().await;
    planes.vitrine.close_kt_epoch().await.unwrap();
    sync_until(&mut other.client, &mut other.feed, "restore accepted", |c| c.diagnostics().kt.restores_accepted == 1).await;
    assert_eq!(other.client.diagnostics().kt.restores_refused, 0);
    (fresh, feed)
}

/// Bob rotates his contact key after Alice's last backup. Her restore
/// knows his old key only, and still writes where he reads: the drop
/// derives from his side of the conversation, not from his key. (Only the
/// request and his answer: her device does not follow his new key yet.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_reaches_a_contact_who_rotated_since_the_backup() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, _) = pair_and_key(&planes).await;
    let words = set_words(&mut alice.client, "alice long password").await;
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    bob.client.kt_check_now(&bob.contact).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    alice.client.backup_now().await.unwrap();
    let backed_up = alice.client.contacts()[0].peer_ik;
    lose(alice).await;

    bob.client.rotate_contact_key(&bob.contact).await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "rotation merged", |c| c.diagnostics().kt.rotations == 1).await;
    bob.client.kt_check_now(&bob.contact).await.unwrap();
    let (fresh, _feed) = ask_back(&planes, "alice", &words, &mut bob).await;
    assert_eq!(fresh.rejoinable()[0].kt.as_ref().unwrap().peer, [backed_up], "the backup is older than the rotation");
    planes.cleanup().await;
}

/// The key of this contact changed, and this device, restored, does not
/// know whether it had been verified: it asks once before it writes.
async fn asked_once(client: &mut Client, contact: &str) {
    assert!(matches!(client.send_text(contact, "too soon").await, Err(CoreError::KeyUnconfirmed { .. })));
    let key = client.unconfirmed_key(contact).unwrap();
    client.confirm_key(contact, &key).unwrap();
}

/// Bob loses his device and comes back, then Alice loses hers: she comes
/// back through Bob's restored device, and they talk again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_reaches_a_contact_who_was_restored_too() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, _) = pair_and_key(&planes).await;
    let alice_words = set_words(&mut alice.client, "alice long password").await;
    let bob_words = set_words(&mut bob.client, "bob long password").await;
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    bob.client.kt_check_now(&bob.contact).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    bob.client.backup_now().await.unwrap();
    lose(bob).await;

    let (mut client, mut feed) = ask_back(&planes, "bob", &bob_words, &mut alice).await;
    sync_until(&mut client, &mut feed, "bob is back", |c| c.diagnostics().kt.restores_joined == 1).await;
    let contact = client.contacts()[0].id.clone();
    let mut bob = Peer { client, feed, contact };
    send(&mut bob.client, &bob.contact, "bob is back").await;
    sync_until(&mut alice.client, &mut alice.feed, "alice reads bob", |c| received(c, &c.contacts()[0].id, "bob is back")).await;
    alice.client.backup_now().await.unwrap();
    lose(alice).await;

    let (mut client, mut feed) = ask_back(&planes, "alice", &alice_words, &mut bob).await;
    sync_until(&mut client, &mut feed, "alice is back", |c| c.diagnostics().kt.restores_joined == 1).await;
    let contact = client.contacts()[0].id.clone();
    asked_once(&mut client, &contact).await;
    send(&mut client, &contact, "alice is back").await;
    sync_until(&mut bob.client, &mut bob.feed, "bob reads alice", |c| received(c, &c.contacts()[0].id, "alice is back")).await;
    asked_once(&mut bob.client, &bob.contact).await;
    send(&mut bob.client, &bob.contact, "both restored").await;
    sync_until(&mut client, &mut feed, "alice reads bob again", |c| received(c, &contact, "both restored")).await;
    planes.cleanup().await;
}

/// The root of the latest epoch, as the log holds it.
async fn map_root(planes: &Planes) -> [u8; 32] {
    let head = planes.vitrine.head().await;
    let last = planes.vitrine.entries(head.tree_size - 1, 1).await;
    let Ok(LogEntry::KtMap { root, .. }) = LogEntry::decode(&B64.decode(&last[0]).unwrap()) else {
        panic!("no map root at the end of the log");
    };
    root
}

/// `KT_PUT` reaches only the labels of its own domain: a client that
/// writes under a label of another kind, or under the stored label of
/// another entry, sets neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_entry_reaches_no_label_of_another_kind() {
    let planes = Planes::start(Options::default()).await;
    let mut writer = KtWriter::open(&planes, "mallory", 6).await;
    let honest = [1u8; 32];
    writer.put(honest, [100; 32]).await.unwrap();
    let others = [
        *contact_key_revocation(&[2; 32]),
        *release_revoked_label(&[3; 32]),
        *release_delegation_label(&[4; 32]),
        *kt_put_label(&honest),
    ];
    // Every check is made before the verdict: a broken server shows all
    // that it lets through.
    let mut wrong = Vec::new();
    for (i, label) in (0u8..).zip(others) {
        if writer.put(label, [i; 32]).await.is_err() {
            wrong.push(format!("label {i} refused"));
        }
    }
    planes.vitrine.close_kt_epoch().await.unwrap();
    let root = map_root(&planes).await;
    let mut expected = vec![("honest, bare".to_owned(), honest, None), ("honest, stored".to_owned(), *kt_put_label(&honest), Some([100; 32]))];
    for (i, label) in (0u8..).zip(others) {
        expected.push((format!("label {i}, stored"), *kt_put_label(&label), Some([i; 32])));
        if i < 3 {
            expected.push((format!("label {i}, bare"), label, None));
        }
    }
    for (what, label, value) in expected {
        let found = writer.lookup(label, &root).await;
        if found != value {
            wrong.push(format!("{what}: {:?}", found.map(|v| v[0])));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    planes.cleanup().await;
}

/// Two clients writing under one label at the same moment: one entry is
/// taken, the other writer is told, and the map holds what was taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_writers_of_one_label_at_once_leave_one_entry() {
    let planes = Planes::start(Options::default()).await;
    let mut a = KtWriter::open(&planes, "writera", 8).await;
    let mut b = KtWriter::open(&planes, "writerb", 8).await;
    let mut taken = Vec::new();
    for i in 0..8u8 {
        let label = [i; 32];
        let (x, y) = tokio::join!(a.put(label, [0xaa; 32]), b.put(label, [0xbb; 32]));
        let conflict = Err(CoreError::Remote(ErrorCode::Conflict as u16));
        taken.push(match (x, y) {
            (Ok(_), y) if y == conflict => [0xaa; 32],
            (x, Ok(_)) if x == conflict => [0xbb; 32],
            other => panic!("{other:?}"),
        });
    }
    planes.vitrine.close_kt_epoch().await.unwrap();
    let root = map_root(&planes).await;
    for (i, commitment) in (0u8..).zip(taken) {
        assert_eq!(a.lookup(*kt_put_label(&[i; 32]), &root).await, Some(commitment));
    }
    planes.cleanup().await;
}

/// A server that does not apply the domain (an old one) stores client
/// entries where this client does not look: they prove nothing. The
/// conversation waits three epochs, then both sides accuse the server of
/// withholding their entry, wrongly: client and server change together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entries_stored_without_the_domain_prove_nothing() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob, key) = pair_and_key(&planes).await;
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    bob.client.kt_check_now(&bob.contact).await.unwrap();
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    for role in [KtRole::Inviter, KtRole::Accepter] {
        let label = kt_label(&key, role, 0).unwrap();
        let old = sqlx::query("UPDATE kt_entries SET label = $1 WHERE label = $2")
            .bind(&label[..])
            .bind(&kt_put_label(&label)[..])
            .execute(&mut vitrine)
            .await
            .unwrap();
        assert_eq!(old.rows_affected(), 1);
    }
    planes.vitrine.close_kt_epoch().await.unwrap();
    for epoch in 1..=4u8 {
        if epoch > 1 {
            planes.vitrine.put_contact_key(&kt_put_label(&[epoch; 32]), &[epoch; 32]).await.unwrap();
            planes.vitrine.close_kt_epoch().await.unwrap();
        }
        let (state, alarm) = if epoch <= 3 { (KtState::Pending, 0) } else { (KtState::Mismatch, 1) };
        for side in [&mut alice, &mut bob] {
            assert_eq!(side.client.kt_check_now(&side.contact).await.unwrap(), state, "epoch {epoch}");
            assert_eq!(alarms(&mut side.client, "contact-key-withheld"), alarm, "epoch {epoch}");
        }
    }
    planes.cleanup().await;
}

/// A map of the version before the label kinds: its revocations sit where
/// nobody looks, so the server does not start on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_map_written_before_the_label_kinds_is_refused_at_start() {
    use qxp_planes::db::{connect, Schema};
    let (database, _) = Planes::create_migrated_databases().await;
    let mut db = database.connect(Schema::Vitrine).await;
    // As that version left it: no third migration, one entry.
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version >= 3").execute(&mut db).await.unwrap();
    sqlx::query("INSERT INTO kt_entries (label, commitment) VALUES ($1, $1)").bind(vec![0x80u8; 32]).execute(&mut db).await.unwrap();
    let refused = connect(database.url(Schema::Vitrine), Schema::Vitrine, 1).await.unwrap_err().to_string();
    assert!(refused.contains("start a new Vitrine log"), "{refused}");
    // An empty one is brought up to date.
    sqlx::query("DELETE FROM kt_entries").execute(&mut db).await.unwrap();
    connect(database.url(Schema::Vitrine), Schema::Vitrine, 1).await.unwrap().close().await;
    drop(db);
    database.drop().await;
}

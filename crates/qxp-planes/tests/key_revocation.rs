//! Revoked contact keys: a household that loses a
//! device revokes each contact key the device held, signed by that key, in
//! the key-transparency map: the label `SHA-256(context ‖ key)` set to the
//! revoked value. Contacts look the peer key up with a map proof under the
//! witnessed root: they refuse an invitation from a revoked key and stop a
//! conversation whose peer key gets revoked. The map has no cap, and an
//! operator cannot show one client a map without the revocation unless it
//! logs a second map root, which that client refuses.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::Ordering;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::hostile::HostileVitrine;
use common::{pair, sync_until, KtWriter, NativePlatform, Options, Planes};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::state::KtState;
use qxp_core::client::{Client, ClientEvent};
use qxp_core::noise::StaticPublic;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use qxp_core::ktmap::KtMap;
use qxp_core::translog::{contact_key_revocation, kt_put_label, kt_revocations, release_revoked_label, sign_contact_key_revocation, LogEntry, KT_REVOKED};
use qxp_core::CoreError;
use qxp_planes::keys::VitrineKeys;
use qxp_wire::body::{ErrorCode, KeyRevoke, KeyRevokeAck, KEY_REVOKE_LEN, TOKEN_LEN};
use qxp_wire::{op, Plane};
use sqlx::Row;

fn alarms(c: &mut Client, kind: &str) -> usize {
    c.drain_events().iter().filter(|e| matches!(e, ClientEvent::Alarm { kind: k } if k == kind)).count()
}

/// Labels the Vitrine holds under the revoked value.
async fn revocation_rows(planes: &Planes) -> Vec<[u8; 32]> {
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    sqlx::query("SELECT label FROM kt_entries WHERE commitment = $1 ORDER BY label")
        .bind(&KT_REVOKED[..])
        .fetch_all(&mut vitrine)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<Vec<u8>, _>("label").try_into().unwrap())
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

/// Bob revokes his key of the conversation (as his household does for a
/// lost device's keys): Alice stops the conversation on her next check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_peer_key_stops_the_conversation() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    let bob_key = alice.client.contacts()[0].peer_ik;
    bob.client.revoke_contact_key(&bob.contact).unwrap();
    assert_eq!(bob.client.send_revocations_now().await.unwrap(), 1);
    assert_eq!(bob.client.diagnostics().kt.revocations_logged, 1);
    assert_eq!(planes.poste.revocation_log.forwarded.load(Ordering::Relaxed), 1);
    assert_eq!(planes.vitrine.revocations.appended.load(Ordering::Relaxed), 1);

    // The map takes the hash of the key under the revoked value, nothing
    // else: neither the key nor the signature.
    let label = contact_key_revocation(&bob_key);
    assert_eq!(revocation_rows(&planes).await, vec![*label]);

    // Not in a closed epoch yet: nothing changes for Alice.
    alice.client.check_revocations_now().await.unwrap();
    assert!(!alice.client.is_blocked(&alice.contact));
    planes.vitrine.close_kt_epoch().await.unwrap();
    // Bob sees his revocation in the map and forgets it.
    bob.client.find_revocations_now().await.unwrap();
    assert!(bob.client.state().ext.revocations_out.is_empty());
    assert_eq!(alarms(&mut bob.client, "contact-key-withheld"), 0);

    assert!(!alice.client.is_blocked(&alice.contact));
    alice.client.check_revocations_now().await.unwrap();
    assert_eq!(alarms(&mut alice.client, "contact-key-revoked"), 1);
    assert_eq!(alice.client.kt_state(&alice.contact), Some(KtState::Revoked));
    assert!(alice.client.is_blocked(&alice.contact));
    assert!(!alice.client.contacts()[0].verified);
    assert_eq!(alice.client.send_text(&alice.contact, "still there?").await.unwrap_err(), CoreError::Blocked);
    assert_eq!(alice.client.diagnostics().kt.revoked, 1);
    // Raised once.
    alice.client.check_revocations_now().await.unwrap();
    alice.client.maintenance().await.unwrap();
    assert_eq!(alarms(&mut alice.client, "contact-key-revoked"), 0);
    // Whatever Bob's devices still send is dropped.
    let _ = bob.client.send_text(&bob.contact, "after the revocation").await;
    let _ = bob.client.maintenance().await;
    let _ = alice.client.sync_feed(&mut alice.feed, 300).await;
    assert!(!common::received(&alice.client, &alice.contact, "after the revocation"));
    planes.cleanup().await;
}

/// Bob accepts Alice's invitation, then his key is revoked before Alice
/// reads his answer (the thief of a delegate device accepting after the
/// household revoked its keys): Alice refuses the conversation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_from_a_revoked_key_is_refused() {
    let planes = Planes::start(Options::default()).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    bob.revoke_contact_key(&bob_contact).unwrap();
    bob.send_revocations_now().await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();

    alice.check_revocations_now().await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "answer refused", |c| c.diagnostics().kt.revoked == 1).await;
    assert!(alice.contacts().is_empty());
    assert_eq!(alarms(&mut alice, "contact-key-revoked"), 1);
    planes.cleanup().await;
}

/// Only a holder of the key can revoke it: a forged signature is refused
/// by the Vitrine and counted, the token is still spent; the same
/// revocation twice is one map label; the log takes no revocation entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_needs_the_key_s_own_signature() {
    let planes = Planes::start(Options::default()).await;
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("tokens", "a long enough password", "T").await.unwrap();
    c.refill_tokens(Context::ObjectPut, qxp_planes::today(), 4).await.unwrap();
    let mut tokens = c.state().tokens.iter().filter(|t| t.context == Context::ObjectPut.code()).map(|t| t.token.clone()).collect::<Vec<_>>().into_iter();
    let server = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    let url = format!("{}/v2/poste/rpc", planes.ws_base);
    let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Poste, &server).await.unwrap();
    let remote = |code: ErrorCode| CoreError::Remote(code as u16);
    let body = |token: &[u8], key: [u8; 32], signature: &[u8]| {
        let mut out = [0u8; KEY_REVOKE_LEN];
        KeyRevoke { token, contact_key: key, signature }.encode(&mut out).unwrap();
        out
    };
    let victim = IdentityKey::generate().unwrap();
    let thief = sign_contact_key_revocation(&IdentityKey::generate().unwrap()).unwrap();

    let missing = rpc.call(op::KEY_REVOKE, &body(&[0; TOKEN_LEN], victim.public(), &thief.signature)).await;
    assert_eq!(missing.unwrap_err(), remote(ErrorCode::Unauthorized));
    assert_eq!(planes.poste.revocation_log.tokens_refused.load(Ordering::Relaxed), 1);
    let forged = rpc.call(op::KEY_REVOKE, &body(&tokens.next().unwrap(), victim.public(), &thief.signature)).await;
    assert_eq!(forged.unwrap_err(), remote(ErrorCode::Invalid));
    assert_eq!(planes.poste.revocation_log.refused.load(Ordering::Relaxed), 1);
    assert_eq!(planes.vitrine.revocations.bad_signature.load(Ordering::Relaxed), 1);

    let own = sign_contact_key_revocation(&victim).unwrap();
    let first = rpc.call(op::KEY_REVOKE, &body(&tokens.next().unwrap(), own.contact_key, &own.signature)).await.unwrap();
    assert_eq!(first.op, op::KEY_REVOKE_ACK);
    let again = rpc.call(op::KEY_REVOKE, &body(&tokens.next().unwrap(), own.contact_key, &own.signature)).await.unwrap();
    assert_eq!(KeyRevokeAck::decode(&again.body).unwrap(), KeyRevokeAck::decode(&first.body).unwrap());
    assert_eq!(revocation_rows(&planes).await, vec![*contact_key_revocation(&victim.public())]);
    // The log itself takes no revocation: it holds map roots only.
    let entry = [&[11u8][..], &contact_key_revocation(&victim.public())[..]].concat();
    assert_eq!(planes.vitrine.publish(&entry).await, Err(qxp_planes::vitrine::PublishError::Invalid));

    let direct = reqwest::Client::new()
        .post(format!("{}/v2/vitrine/key-revocation", planes.vitrine_base))
        .json(&serde_json::json!({ "contact_key": B64.encode(own.contact_key), "signature": B64.encode(&own.signature) }))
        .send()
        .await
        .unwrap();
    assert_eq!(direct.status(), reqwest::StatusCode::UNAUTHORIZED);
    planes.cleanup().await;
}

/// The first design kept the latest 262 144 revocations and dropped older
/// ones: a key revoked before that many others was accepted again. The map
/// keeps every one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_key_stays_refused_past_the_old_list_cap() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    bob.client.revoke_contact_key(&bob.contact).unwrap();
    bob.client.send_revocations_now().await.unwrap();
    assert_eq!(planes.vitrine.close_kt_epoch().await.unwrap(), Some(1));

    let newer = 262_145;
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    sqlx::query("INSERT INTO kt_entries (label, commitment) SELECT sha256(int8send(i)), $1 FROM generate_series(1, $2::bigint) AS i")
        .bind(&KT_REVOKED[..])
        .bind(newer)
        .execute(&mut vitrine)
        .await
        .unwrap();
    let mut epochs = 0;
    while planes.vitrine.close_kt_epoch().await.unwrap().is_some() {
        epochs += 1;
    }
    assert!(epochs >= 6, "{epochs} epochs");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM kt_entries WHERE commitment = $1 AND epoch > 1")
        .bind(&KT_REVOKED[..])
        .fetch_one(&mut vitrine)
        .await
        .unwrap();
    assert_eq!(count, newer);

    // The Poste closed the idle connection while the epochs were built.
    alice.client.close_connections().await;
    alice.client.check_revocations_now().await.unwrap();
    assert_eq!(alarms(&mut alice.client, "contact-key-revoked"), 1);
    assert_eq!(alice.client.kt_state(&alice.contact), Some(KtState::Revoked));
    assert_eq!(alice.client.send_text(&alice.contact, "still there?").await.unwrap_err(), CoreError::Blocked);
    planes.cleanup().await;
}

/// The operator hides Bob's revocation from Alice alone: the only map
/// root without it that it can show her is a new one logged after the
/// root that holds it, with one label less. Alice refuses that log
/// (`kt-map-split-view`) and does not take Bob's key as valid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_hidden_from_one_client_raises_the_split_view_alarm() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    let bob_key = alice.client.contacts()[0].peer_ik;
    bob.client.revoke_contact_key(&bob.contact).unwrap();
    bob.client.send_revocations_now().await.unwrap();
    let epoch = planes.vitrine.close_kt_epoch().await.unwrap().unwrap();

    let hidden = *contact_key_revocation(&bob_key);
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    let mut map = KtMap::default();
    for row in sqlx::query("SELECT label, commitment FROM kt_entries WHERE epoch IS NOT NULL").fetch_all(&mut vitrine).await.unwrap() {
        let label: [u8; 32] = row.get::<Vec<u8>, _>("label").try_into().unwrap();
        if label != hidden {
            map.insert(&label, &row.get::<Vec<u8>, _>("commitment").try_into().unwrap()).unwrap();
        }
    }
    let mut entries = real_entries(&planes).await;
    entries.push(LogEntry::KtMap { epoch: epoch + 1, count: map.len(), root: map.root() }.encode());
    let key = VitrineKeys::load(&planes.key_dir, false).unwrap().log;
    let local = qxp_planes::witness::local_key(&planes.key_dir).unwrap();
    let hostile = HostileVitrine::start(entries, &key, &[&local]).await;
    let mut config = planes.client_config();
    config.vitrine_url = hostile.base.clone();
    let state = alice.client.export_state().unwrap();
    let mut victim = Client::new(config, NativePlatform::boxed(), Some(&state)).unwrap();

    assert!(victim.check_revocations_now().await.is_err());
    assert_eq!(alarms(&mut victim, "kt-map-split-view"), 1);
    assert_ne!(victim.kt_state(&alice.contact), Some(KtState::Proven));
    // The honest log shows her the revocation.
    alice.client.check_revocations_now().await.unwrap();
    assert_eq!(alice.client.kt_state(&alice.contact), Some(KtState::Revoked));
    planes.cleanup().await;
}

/// The operator acknowledges a revocation and keeps it out of the map:
/// after a few epochs without it, the device that sent it raises the alarm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_kept_out_of_the_map_raises_an_alarm() {
    let planes = Planes::start(Options::default()).await;
    let (_alice, mut bob) = pair(&planes).await;
    bob.client.revoke_contact_key(&bob.contact).unwrap();
    bob.client.send_revocations_now().await.unwrap();
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    let dropped = sqlx::query("DELETE FROM kt_entries WHERE commitment = $1").bind(&KT_REVOKED[..]).execute(&mut vitrine).await.unwrap();
    assert_eq!(dropped.rows_affected(), 1);
    for i in 0..4u8 {
        planes.vitrine.put_contact_key(&[i; 32], &[i; 32]).await.unwrap();
        planes.vitrine.close_kt_epoch().await.unwrap();
        bob.client.find_revocations_now().await.unwrap();
        // Up to three epochs later the absence is only a delay.
        let expected = usize::from(i == 3);
        assert_eq!(alarms(&mut bob.client, "contact-key-withheld"), expected, "epoch {}", i + 1);
        assert_eq!(bob.client.state().ext.revocations_out.len(), 1 - expected);
    }
    assert_eq!(bob.client.diagnostics().kt.withheld, 1);
    planes.cleanup().await;
}

/// Whoever knows a contact key (the peer, a thief of its state) can
/// compute its revocation label. Writing there with `KT_PUT`, even the
/// revoked value itself, revokes nothing; the key's own signature does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_label_written_without_the_signature_revokes_nothing() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    let bob_key = alice.client.contacts()[0].peer_ik;
    KtWriter::open(&planes, "mallory", 2).await.put(*contact_key_revocation(&bob_key), KT_REVOKED).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();
    alice.client.check_revocations_now().await.unwrap();
    assert_eq!(alarms(&mut alice.client, "contact-key-revoked"), 0);
    assert!(!alice.client.is_blocked(&alice.contact));

    bob.client.revoke_contact_key(&bob.contact).unwrap();
    assert_eq!(bob.client.send_revocations_now().await.unwrap(), 1);
    planes.vitrine.close_kt_epoch().await.unwrap();
    alice.client.check_revocations_now().await.unwrap();
    assert_eq!(alarms(&mut alice.client, "contact-key-revoked"), 1);
    assert!(alice.client.is_blocked(&alice.contact));
    planes.cleanup().await;
}

/// The client path of the Vitrine takes no label of another kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_label_with_the_first_bits_of_another_kind_is_refused() {
    let planes = Planes::start(Options::default()).await;
    for label in [*contact_key_revocation(&[1; 32]), *release_revoked_label(&[1; 32]), [0x80; 32], [0xc0; 32]] {
        assert_eq!(planes.vitrine.put_contact_key(&label, &KT_REVOKED).await, Err(qxp_planes::vitrine::PublishError::Invalid));
    }
    assert!(planes.vitrine.put_contact_key(&kt_put_label(&[0x80; 32]), &KT_REVOKED).await.is_ok());
    assert_eq!(planes.vitrine.close_kt_epoch().await, Ok(Some(1)));
    assert_eq!(planes.vitrine.kt_epoch(1, 0).await.unwrap().entries.len(), 1);
    planes.cleanup().await;
}

/// Whoever replays an epoch reads its revocations from the labels alone,
/// among client entries holding the same value: a list with one missing or
/// one too many differs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_revocations_of_an_epoch_show_in_its_labels() {
    let planes = Planes::start(Options::default()).await;
    let (alice, mut bob) = pair(&planes).await;
    let list = vec![*contact_key_revocation(&alice.client.contacts()[0].peer_ik)];
    bob.client.revoke_contact_key(&bob.contact).unwrap();
    bob.client.send_revocations_now().await.unwrap();
    let mut writer = KtWriter::open(&planes, "mallory", 4).await;
    for i in 0..4u8 {
        writer.put(*contact_key_revocation(&[i; 32]), KT_REVOKED).await.unwrap();
    }
    planes.vitrine.close_kt_epoch().await.unwrap();
    let page = planes.vitrine.kt_epoch(1, 0).await.unwrap();
    let added: Vec<[u8; 32]> = page.entries.iter().map(|e| B64.decode(e).unwrap()[..32].try_into().unwrap()).collect();
    assert_eq!(added.len(), 5);
    let shown = kt_revocations(&added);
    assert_eq!(shown, list);
    assert!(!shown.is_empty(), "a list without it differs");
    let mut longer = [list, vec![*contact_key_revocation(&[9; 32])]].concat();
    longer.sort_unstable();
    assert_ne!(shown, longer, "a list with one the map does not hold differs");
    planes.cleanup().await;
}

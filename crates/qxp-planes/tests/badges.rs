//! Anonymous badges: blind issuance under the one
//! key of `(badge, month)` logged for everyone, a proof bound to the
//! conversation and the presenter's contact key, seniority from the
//! account's creation day, a daily bound on proofs, withdrawal.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{pair, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::account::session_proof_message;
use qxp_core::client::rpc::Rpc;
use qxp_core::client::Client;
use qxp_core::noise::StaticPublic;
use qxp_core::sig::MlDsa44Key;
use qxp_core::{badge, proto, tokens, CoreError};
use qxp_planes::guichet::BADGE_PROOFS_PER_DAY;
use qxp_wire::body::ErrorCode;
use qxp_wire::{op, Plane};

fn remote(code: ErrorCode) -> CoreError {
    CoreError::Remote(code as u16)
}

async fn grant(planes: &Planes, login: &str, name: &str) {
    let mut g = planes.guichet_db().await;
    let key = planes.guichet.login_key(login);
    sqlx::query("INSERT INTO badge_catalog (badge, kind) VALUES ($1, 2) ON CONFLICT DO NOTHING").bind(name).execute(&mut g).await.unwrap();
    sqlx::query("INSERT INTO account_badges (account_id, badge) SELECT id, $2 FROM accounts WHERE login_key = $1")
        .bind(&key[..])
        .bind(name)
        .execute(&mut g)
        .await
        .unwrap();
    planes.guichet.ensure_issuer_keys().await.unwrap();
}

fn conversation(client: &Client) -> (Vec<u8>, [u8; 32]) {
    let contact = &client.contacts()[0];
    (contact.group_id.clone(), contact.peer_ik)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_badge_shown_in_a_conversation_is_verified_there_and_refused_when_copied() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    grant(&planes, "alice", "early").await;
    alice.client.login("alice", "alice long password").await.unwrap();
    assert_eq!(alice.client.badges(), ["early"]);

    alice.client.show_badge(&alice.contact, "early").await.unwrap();
    assert_eq!(alice.client.shown_badges(&alice.contact), ["early"]);
    sync_until(&mut bob.client, &mut bob.feed, "bob receives the profile", |c| !c.state().ext.peer_badges.is_empty()).await;
    // Bob's log view predates the key: the proof waits for the next sync.
    assert!(bob.client.contact_badges(&bob.contact).is_empty());
    bob.client.maintenance().await.unwrap();
    assert_eq!(bob.client.contact_badges(&bob.contact), ["early"]);
    assert_eq!(bob.client.diagnostics().drops.badge_proofs_refused, 0);
    // Everyone sees one key for the badge this month.
    let month = badge::month_of_day(qxp_planes::today());
    let keys = bob.client.state().ext.log.badge_keys.iter().filter(|k| k.badge == "early" && k.month == month).count();
    assert_eq!(keys, 1);

    // Bob copies Alice's proof into his own profile to her: it is bound
    // to Alice's contact key, so Alice refuses and counts it.
    let copied = alice.client.state().ext.shown_badges[0].proof.clone();
    let profile = proto::encode(&proto::ProfileBody { display_name: "Bob".into(), badges: vec![copied.clone()], ..Default::default() });
    bob.client.send_content(&bob.contact, 10, 1, profile).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "alice refuses the copy", |c| {
        c.diagnostics().drops.badge_proofs_refused == 1
    })
    .await;
    assert!(alice.client.contact_badges(&alice.contact).is_empty());
    // A proof Bob makes up himself (no Guichet signature) is refused too:
    // nobody shows a badge the operator did not grant.
    let mut forged = copied.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    for proof in [forged, qxp_core::kdf::random::<{ badge::PROOF_LEN }>().unwrap().to_vec()] {
        let profile = proto::encode(&proto::ProfileBody { display_name: "Bob".into(), badges: vec![proof], ..Default::default() });
        bob.client.send_content(&bob.contact, 10, 1, profile).await.unwrap();
    }
    sync_until(&mut alice.client, &mut alice.feed, "alice refuses the forged proofs", |c| {
        c.diagnostics().drops.badge_proofs_refused == 3
    })
    .await;
    assert!(alice.client.contact_badges(&alice.contact).is_empty());
    // Nor does it verify in another conversation.
    let (group, _) = conversation(&bob.client);
    let mut other_group = group.clone();
    other_group[0] ^= 1;
    let (_, alice_key) = conversation(&bob.client);
    let view = &bob.client.state().ext.log;
    let max = bob.client.state().ext.witnessed_size;
    let today = qxp_planes::today();
    assert!(badge::verify(view, max, &copied, &group, &alice_key, today).is_ok());
    assert_eq!(badge::verify(view, max, &copied, &other_group, &alice_key, today).unwrap_err(), CoreError::BadToken);

    // Hidden: the next profile carries no proof.
    alice.client.hide_badge(&alice.contact, "early").await.unwrap();
    let contact = bob.contact.clone();
    sync_until(&mut bob.client, &mut bob.feed, "bob no longer sees it", |c| c.contact_badges(&contact).is_empty()).await;
    planes.cleanup().await;
}

/// A badge is issued only to an account that holds it today: granted
/// badges from their rows, seniority from the creation day. A withdrawn
/// badge is no longer issued, and an account gets at most
/// `BADGE_PROOFS_PER_DAY` proofs a day.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issuance_follows_grants_seniority_and_the_daily_bound() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, bob) = pair(&planes).await;
    let (group, _) = conversation(&alice.client);
    let key = [0x5a; 32];
    // The key of "early" exists once some account holds it (Bob); Alice
    // does not, and the Guichet refuses her.
    grant(&planes, "bob", "early").await;
    assert_eq!(alice.client.badge_proof("early", &group, &key).await.unwrap_err(), remote(ErrorCode::Unauthorized));
    // Created today: no seniority yet.
    assert_eq!(alice.client.badge_proof(badge::SENIORITY, &group, &key).await.unwrap_err(), remote(ErrorCode::Unauthorized));
    let mut g = planes.guichet_db().await;
    sqlx::query("UPDATE accounts SET created_day = created_day - $2 WHERE login_key = $1")
        .bind(&planes.guichet.login_key("alice")[..])
        .bind(i32::try_from(badge::SENIORITY_DAYS).unwrap())
        .execute(&mut g)
        .await
        .unwrap();
    let proof = alice.client.badge_proof(badge::SENIORITY, &group, &key).await.unwrap();
    assert_eq!(proof.len(), badge::PROOF_LEN);
    // Bob's account is still too young.
    let mut bob = bob.client;
    assert_eq!(bob.badge_proof(badge::SENIORITY, &group, &key).await.unwrap_err(), remote(ErrorCode::Unauthorized));

    grant(&planes, "alice", "early").await;
    alice.client.badge_proof("early", &group, &key).await.unwrap();
    // Withdrawn: refused from now on.
    sqlx::query("DELETE FROM account_badges WHERE badge = 'early'").execute(&mut g).await.unwrap();
    assert_eq!(alice.client.badge_proof("early", &group, &key).await.unwrap_err(), remote(ErrorCode::Unauthorized));

    // Two proofs so far today; the bound counts every badge together.
    for _ in 2..BADGE_PROOFS_PER_DAY {
        alice.client.badge_proof(badge::SENIORITY, &group, &key).await.unwrap();
    }
    assert_eq!(alice.client.badge_proof(badge::SENIORITY, &group, &key).await.unwrap_err(), remote(ErrorCode::Quota));
    planes.cleanup().await;
}

/// Hostile requests on the Guichet channel: without a session, for
/// another month, too many or malformed requests, an invalid name, a
/// request framed for another key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_badge_requests_are_refused() {
    let planes = Planes::start(Options::default()).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    grant(&planes, "alice", "early").await;
    let month = badge::month_of_day(qxp_planes::today());
    alice.badge_proof("early", b"g", &[1; 32]).await.unwrap();
    let spki = alice.state().ext.log.badge_key("early", month, u64::MAX).unwrap().spki.clone();
    let public = tokens::public_key_from_spki(&spki).unwrap();
    let (good, _) = badge::request(&public, "early", month, b"g", &[1; 32]).unwrap();
    let request = |badge: &str, month: u32, requests: Vec<Vec<u8>>| {
        proto::encode(&proto::BadgeIssueRequest { badge: badge.into(), month, requests })
    };

    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap();
    let mut g = Rpc::open(NativePlatform::boxed().as_ref(), &format!("{}/v2/guichet/rpc", planes.ws_base), Plane::Guichet, &key)
        .await
        .unwrap();
    let ok = request("early", month, vec![good.to_vec()]);
    assert_eq!(g.call(op::BADGE_ISSUE, &ok).await.unwrap_err(), remote(ErrorCode::Unauthorized));
    let session = alice.state().session.clone().unwrap();
    let signature = MlDsa44Key::from_seed(&session.seed).sign(&session_proof_message(&g.handshake_hash()), b"").unwrap();
    let proof = proto::encode(&proto::SessionProof { session_id: session.id.to_vec(), signature: signature.to_vec() });
    assert_eq!(g.call(op::SESSION_PROOF, &proof).await.unwrap().op, op::SESSION_REPLY);

    let mut bad_key = good;
    bad_key[2] ^= 1;
    for (body, code) in [
        (request("early", month + 1, vec![good.to_vec()]), ErrorCode::Invalid),
        (request("early", month - 1, vec![good.to_vec()]), ErrorCode::Invalid),
        (request("early", month, vec![good.to_vec(); 5]), ErrorCode::Invalid),
        (request("early", month, vec![]), ErrorCode::Invalid),
        (request("early", month, vec![good[..good.len() - 1].to_vec()]), ErrorCode::Invalid),
        (request("Early", month, vec![good.to_vec()]), ErrorCode::Invalid),
        (request("staff", month, vec![good.to_vec()]), ErrorCode::Unauthorized),
        (request("early", month, vec![bad_key.to_vec()]), ErrorCode::Invalid),
        (vec![0xff; 40], ErrorCode::Invalid),
    ] {
        assert_eq!(g.call(op::BADGE_ISSUE, &body).await.unwrap_err(), remote(code));
    }
    let answer = g.call(op::BADGE_ISSUE, &ok).await.unwrap();
    assert_eq!(answer.op, op::TOKENS);
    let reply: proto::TokensResponse = proto::decode(&answer.body).unwrap();
    assert_eq!(reply.responses.len(), 1);
    g.close().await;
    planes.cleanup().await;
}

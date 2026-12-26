//! Account backup versions in the transparency log: a device that only has
//! the recovery words refuses a backup older than the highest logged
//! version, or another blob than the one logged for its version. The log
//! append is anonymous: an object-put token, a signature by the key of the
//! words, a version above every logged one.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::Ordering;

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;
use common::{NativePlatform, Options, Planes};
use qxp_core::backup::BackupLogKey;
use qxp_core::client::backup::Freshness;
use qxp_core::client::rpc::Rpc;
use qxp_core::client::{Client, ClientEvent};
use qxp_core::noise::StaticPublic;
use qxp_core::recovery::RecoveryPhrase;
use qxp_core::tokens::Context;
use qxp_core::translog::{verify_backup_versions, BackupVersionsJson};
use qxp_core::CoreError;
use qxp_wire::body::{BackupLog, BackupLogAck, ErrorCode, BACKUP_LOG_LEN, TOKEN_LEN};
use qxp_wire::{op, Plane};
use sqlx::Row;

fn client(planes: &Planes) -> Client {
    Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap()
}

async fn set_words(c: &mut Client, password: &str) -> String {
    let setup = c.recovery_generate().unwrap();
    let answers: Vec<String> = setup.confirm.iter().map(|p| setup.words[usize::from(*p)].clone()).collect();
    c.recovery_confirm(password, &answers).await.unwrap();
    setup.words.join(" ")
}

fn alarms(c: &mut Client, kind: &str) -> usize {
    c.drain_events().iter().filter(|e| matches!(e, ClientEvent::Alarm { kind: k } if k == kind)).count()
}

/// A `backup_parts` row: id, version, parts, idx, content.
type PartRow = (Vec<u8>, i64, i16, i16, Vec<u8>);

/// The committed chunks of the only backup slot.
async fn saved_parts(planes: &Planes) -> Vec<PartRow> {
    let mut poste = planes.poste_db().await;
    sqlx::query("SELECT id, version, parts, idx, content FROM backup_parts ORDER BY idx")
        .fetch_all(&mut poste)
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get("id"), r.get("version"), r.get("parts"), r.get("idx"), r.get("content")))
        .collect()
}

/// What a hostile Poste does: serve `parts` as the committed version.
async fn serve(planes: &Planes, parts: &[PartRow]) {
    let mut poste = planes.poste_db().await;
    sqlx::query("DELETE FROM backup_parts").execute(&mut poste).await.unwrap();
    for (id, version, count, idx, content) in parts {
        sqlx::query("UPDATE backups SET version = $1, parts = $2").bind(version).bind(count).execute(&mut poste).await.unwrap();
        sqlx::query("INSERT INTO backup_parts (id, version, parts, idx, content) VALUES ($1, $2, $3, $4, $5)")
            .bind(id)
            .bind(version)
            .bind(count)
            .bind(idx)
            .bind(content)
            .execute(&mut poste)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_device_refuses_an_older_backup_through_the_log() {
    let planes = Planes::start(Options::default()).await;
    let mut alice = client(&planes);
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    let words = set_words(&mut alice, "alice long password").await;
    assert_eq!(alice.backup_now().await.unwrap(), 1);
    let v1 = saved_parts(&planes).await;
    assert_eq!(alice.backup_now().await.unwrap(), 2);
    let v2 = saved_parts(&planes).await;
    assert_eq!(alice.diagnostics().backup_log.logged, 2);
    assert_eq!(planes.vitrine.backup_log.appended.load(Ordering::Relaxed), 2);
    assert_eq!(planes.poste.backup_log.forwarded.load(Ordering::Relaxed), 2);

    // The log holds two versions under an id that is neither the slot id
    // nor anything of the account; nothing else is stored with them.
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    let rows = sqlx::query("SELECT backup_log_id, backup_version FROM log_entries WHERE backup_log_id IS NOT NULL ORDER BY idx")
        .fetch_all(&mut vitrine)
        .await
        .unwrap();
    assert_eq!(rows.iter().map(|r| r.get::<i64, _>("backup_version")).collect::<Vec<_>>(), [1, 2]);
    let log_id: Vec<u8> = rows[0].get("backup_log_id");
    assert_ne!(log_id, v1[0].0, "log id is not the slot id");
    let columns: Vec<String> = sqlx::query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'log_entries'",
    )
    .fetch_all(&mut vitrine)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("column_name"))
    .collect();
    let allowed = ["idx", "entry", "token_context", "token_day", "token_generation", "backup_log_id", "backup_version", "backup_signature"];
    assert!(columns.iter().all(|c| allowed.contains(&c.as_str())), "{columns:?}");
    drop(vitrine);

    // Honest Poste: a fresh device gets the highest logged version.
    let mut fresh = client(&planes);
    fresh.recover("alice", &words, "alice second password").await.unwrap();
    let restored = fresh.restore_backup(&words).await.unwrap();
    assert_eq!((restored.version, restored.freshness), (2, Freshness::Logged));
    assert_eq!(fresh.diagnostics().backup_log.unlogged, 0);

    // Hostile Poste serving version 1 again: refused by a device that
    // never saw version 2.
    serve(&planes, &v1).await;
    let mut third = client(&planes);
    third.recover("alice", &words, "alice third password").await.unwrap();
    assert_eq!(third.restore_backup(&words).await.unwrap_err(), CoreError::Rollback);
    assert_eq!(alarms(&mut third, "backup-rollback"), 1);
    assert_eq!(third.diagnostics().backup_log.rollbacks_refused, 1);

    // Version 2 with other bytes: not the logged blob, refused before it
    // is opened.
    let mut altered = v2.clone();
    altered[0].4[1_000] ^= 1;
    serve(&planes, &altered).await;
    assert_eq!(third.restore_backup(&words).await.unwrap_err(), CoreError::Rollback);
    assert_eq!(alarms(&mut third, "backup-log-mismatch"), 1);
    assert_eq!(third.diagnostics().backup_log.digest_mismatches, 1);

    // The real version 2 back: accepted.
    serve(&planes, &v2).await;
    assert_eq!(third.restore_backup(&words).await.unwrap().freshness, Freshness::Logged);
    // The devices keep writing above each other, each version logged.
    assert_eq!(third.backup_now().await.unwrap(), 3);
    assert_eq!(alice.backup_now().await.unwrap(), 4);
    let mut fourth = client(&planes);
    fourth.recover("alice", &words, "alice fourth password").await.unwrap();
    assert_eq!(fourth.restore_backup(&words).await.unwrap().version, 4);
    planes.cleanup().await;
}

async fn object_put_tokens(planes: &Planes, n: u32) -> Vec<Vec<u8>> {
    let mut c = client(planes);
    c.register("tokens", "a long enough password", "T").await.unwrap();
    c.refill_tokens(Context::ObjectPut, qxp_planes::today(), n).await.unwrap();
    let tokens: Vec<Vec<u8>> =
        c.state().tokens.iter().filter(|t| t.context == Context::ObjectPut.code()).map(|t| t.token.clone()).collect();
    assert!(tokens.len() >= n as usize, "{} tokens", tokens.len());
    tokens
}

fn log_body(token: &[u8], key: &BackupLogKey, version: u64, blob: [u8; 32], signature: &[u8]) -> Box<[u8; BACKUP_LOG_LEN]> {
    let mut body = Box::new([0u8; BACKUP_LOG_LEN]);
    BackupLog { token, public_key: &key.public(), version, blob_sha256: blob, signature }.encode(&mut body).unwrap();
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_log_appends_need_a_token_a_valid_signature_and_a_higher_version() {
    let planes = Planes::start(Options::default()).await;
    let mut tokens = object_put_tokens(&planes, 8).await.into_iter();
    let server = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    let url = format!("{}/v2/poste/rpc", planes.ws_base);
    let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Poste, &server).await.unwrap();
    let words = RecoveryPhrase::generate().unwrap();
    let key = BackupLogKey::derive(&words.vault_key().unwrap()).unwrap();
    let other = BackupLogKey::derive(&[9; 32]).unwrap();
    let remote = |code: ErrorCode| CoreError::Remote(code as u16);
    let refused = |planes: &Planes| {
        (
            planes.poste.backup_log.tokens_refused.load(Ordering::Relaxed),
            planes.vitrine.backup_log.bad_signature.load(Ordering::Relaxed),
            planes.vitrine.backup_log.not_above.load(Ordering::Relaxed),
        )
    };

    // No valid token: refused before anything reaches the Vitrine.
    let blob = [7u8; 32];
    let sig = key.sign(2, &blob).unwrap();
    let missing = rpc.call(op::BACKUP_LOG, &log_body(&[0; TOKEN_LEN], &key, 2, blob, &sig)[..]).await;
    assert_eq!(missing.unwrap_err(), remote(ErrorCode::Unauthorized));
    assert_eq!(refused(&planes), (1, 0, 0));

    // A forged signature, a signature by another key, or one of another
    // version: refused by the Vitrine, counted.
    let mut forged = sig;
    forged[10] ^= 1;
    for signature in [forged, other.sign(2, &blob).unwrap(), key.sign(3, &blob).unwrap()] {
        let answer = rpc.call(op::BACKUP_LOG, &log_body(&tokens.next().unwrap(), &key, 2, blob, &signature)[..]).await;
        assert_eq!(answer.unwrap_err(), remote(ErrorCode::Invalid));
    }
    assert_eq!(refused(&planes), (1, 3, 0));
    assert_eq!(planes.poste.backup_log.refused.load(Ordering::Relaxed), 3);

    // Version 2, then the same entry again (same index), then version 1 or
    // another blob for version 2: only forward.
    let token = tokens.next().unwrap();
    let ack = rpc.call(op::BACKUP_LOG, &log_body(&token, &key, 2, blob, &sig)[..]).await.unwrap();
    assert_eq!(ack.op, op::BACKUP_LOG_ACK);
    let index = BackupLogAck::decode(&ack.body).unwrap().index;
    let again = rpc.call(op::BACKUP_LOG, &log_body(&tokens.next().unwrap(), &key, 2, blob, &sig)[..]).await.unwrap();
    assert_eq!(BackupLogAck::decode(&again.body).unwrap().index, index);
    for (version, blob) in [(1u64, blob), (2, [8; 32])] {
        let signature = key.sign(version, &blob).unwrap();
        let answer = rpc.call(op::BACKUP_LOG, &log_body(&tokens.next().unwrap(), &key, version, blob, &signature)[..]).await;
        assert_eq!(answer.unwrap_err(), remote(ErrorCode::Conflict));
    }
    assert_eq!(refused(&planes), (1, 3, 2));
    // A spent token.
    let replayed = rpc.call(op::BACKUP_LOG, &log_body(&token, &key, 5, blob, &key.sign(5, &blob).unwrap())[..]).await;
    assert_eq!(replayed.unwrap_err(), remote(ErrorCode::DoubleSpend));
    assert_eq!(refused(&planes), (2, 3, 2));
    assert_eq!(planes.vitrine.backup_log.appended.load(Ordering::Relaxed), 2, "version 2 and its replay");

    // The lookup proves version 2 in the signed tree; another id has none.
    let head = planes.vitrine.head().await;
    let lookup = |id: [u8; 32]| {
        format!("{}/v2/vitrine/backup-versions?log={}&size={}", planes.vitrine_base, B64URL.encode(id), head.tree_size)
    };
    let answer: BackupVersionsJson = reqwest::get(lookup(key.log_id())).await.unwrap().json().await.unwrap();
    let found = verify_backup_versions(&answer, &key.public(), head.tree_size, &head.root).unwrap();
    assert_eq!((found.latest(), found.forged), (Some((2, blob)), 0));
    let none: BackupVersionsJson = reqwest::get(lookup(other.log_id())).await.unwrap().json().await.unwrap();
    assert!(none.versions.is_empty());
    let too_big = format!("{}/v2/vitrine/backup-versions?log={}&size={}", planes.vitrine_base, B64URL.encode(key.log_id()), head.tree_size + 1);
    assert_eq!(reqwest::get(too_big).await.unwrap().status(), reqwest::StatusCode::BAD_REQUEST);
    // The public append path of the Vitrine itself needs the bearer secret.
    let direct = reqwest::Client::new()
        .post(format!("{}/v2/vitrine/backup-version", planes.vitrine_base))
        .json(&serde_json::json!({ "public_key": "", "version": 1, "blob_sha256": "", "signature": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(direct.status(), reqwest::StatusCode::UNAUTHORIZED);
    rpc.close().await;
    planes.cleanup().await;
}

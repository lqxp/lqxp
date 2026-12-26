//! A backup the server changed is refused: one flipped byte in the
//! stored slot no longer matches the digest in the transparency log, so
//! the restore fails with an alarm, before anything is opened or applied.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{NativePlatform, Options, Planes};
use qxp_core::client::{Client, ClientEvent};
use qxp_core::CoreError;
use sqlx::Row;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tampered_backup_is_refused() {
    let planes = Planes::start(Options::default()).await;
    let mut a = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    a.register("alice", "alice long password", "Alice").await.unwrap();
    let setup = a.recovery_generate().unwrap();
    let answers: Vec<String> = setup.confirm.iter().map(|p| setup.words[usize::from(*p)].clone()).collect();
    a.recovery_confirm("alice long password", &answers).await.unwrap();
    let words = setup.words.join(" ");
    assert_eq!(a.backup_now().await.unwrap(), 1);

    let mut poste = planes.poste_db().await;
    let row = sqlx::query("SELECT id, idx, content FROM backup_parts").fetch_one(&mut poste).await.unwrap();
    let mut content: Vec<u8> = row.get("content");
    let at = content.len() / 2;
    content[at] ^= 0x01;
    sqlx::query("UPDATE backup_parts SET content = $1 WHERE id = $2 AND idx = $3")
        .bind(&content)
        .bind(row.get::<Vec<u8>, _>("id"))
        .bind(row.get::<i16, _>("idx"))
        .execute(&mut poste)
        .await
        .unwrap();

    let mut fresh = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    fresh.recover("alice", &words, "alice new password").await.unwrap();
    assert_eq!(fresh.restore_backup(&words).await.unwrap_err(), CoreError::Rollback);
    assert!(fresh.drain_events().iter().any(|e| matches!(e, ClientEvent::Alarm { kind } if kind == "backup-log-mismatch")));
    assert!(fresh.state().contacts.is_empty());
    assert_eq!(fresh.profile().display_name, "", "nothing of the tampered backup applied");
    planes.cleanup().await;
}

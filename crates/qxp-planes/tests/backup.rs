//! Account backups on the real planes: an anonymous Poste
//! slot of the recovery words, restored on a fresh device with the same
//! identity and address book; versions only grow; a rollback is caught by
//! a device that saw a newer version, and by one that did not through the
//! transparency log (`backup_log.rs`); the slot goes with the account.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, NativePlatform, Options, Planes};
use qxp_core::client::backup::Freshness;
use qxp_core::client::Client;
use qxp_core::model::{Profile, ProfileBlock, SeedColor, Status, StatusKind, TimeZone};
use qxp_core::CoreError;
use sqlx::Row;

fn client(planes: &Planes) -> Client {
    Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap()
}

/// Sets the recovery words of `c` (password `password`); returns them.
async fn set_words(c: &mut Client, password: &str) -> String {
    let setup = c.recovery_generate().unwrap();
    let answers: Vec<String> = setup.confirm.iter().map(|p| setup.words[usize::from(*p)].clone()).collect();
    c.recovery_confirm(password, &answers).await.unwrap();
    setup.words.join(" ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_restore_identity_and_address_book_and_catch_rollbacks() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, b) = pair(&planes).await;
    assert!(!a.client.backup_enabled());
    let words = set_words(&mut a.client, "alice long password").await;
    assert!(a.client.backup_enabled());
    let identity = a.client.identity_public().unwrap();
    let profile = Profile {
        display_name: "Alice".into(),
        bio: Some("Grimpe le week-end.".into()),
        pronouns: Some("elle".into()),
        accent: SeedColor::new(0x006a6a),
        status: Some(Status { kind: StatusKind::DoNotDisturb, text: Some("en voyage".into()), expires_at_ms: None }),
        blocks: vec![
            ProfileBlock::TimeZone { zone: TimeZone::parse("Europe/Paris").unwrap() },
            ProfileBlock::Unknown { code: 900, data: vec![1, 2] },
            ProfileBlock::Badges,
        ],
        layout: None,
        picture_shape: None,
    };
    a.client.set_profile(profile.clone()).unwrap();
    assert_eq!(a.client.backup_now().await.unwrap(), 1);

    // The Poste holds one slot: no account, no login, no clear name.
    let mut poste = planes.poste_db().await;
    let rows = sqlx::query("SELECT b.version, b.parts, p.content FROM backups b JOIN backup_parts p ON p.id = b.id")
        .fetch_all(&mut poste)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<i64, _>("version"), 1);
    assert_eq!(rows[0].get::<i16, _>("parts"), 1);
    let content: Vec<u8> = rows[0].get("content");
    assert_eq!(content.len(), qxp_wire::body::BACKUP_CHUNK_LEN);
    for clear in [&b"Alice"[..], b"Bob", b"alice", b"bob", b"Grimpe", b"voyage"] {
        assert!(!content.windows(clear.len()).any(|w| w == clear), "clear text in the slot");
    }
    let columns: Vec<String> = sqlx::query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'backups'",
    )
    .fetch_all(&mut poste)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("column_name"))
    .collect();
    assert!(columns.iter().all(|c| ["id", "write_cap_hash", "version", "parts", "updated_day"].contains(&c.as_str())), "{columns:?}");

    // A fresh device: recovery login, then the backup: same identity
    // (same safety number), the address book to reconnect.
    let mut fresh = client(&planes);
    fresh.recover("alice", &words, "alice new password").await.unwrap();
    // Neither the account nor the backup says what Alice had chosen: the
    // strictest until she chooses, and the restore does not answer for her.
    let restored = fresh.restore_backup(&words).await.unwrap();
    assert_eq!(restored.version, 1);
    assert!(restored.identity_restored);
    assert_eq!(fresh.settings(), qxp_core::model::Settings::of_profile(qxp_core::model::PrivacyProfile::Maximum));
    assert!(fresh.profile_choice_due());
    let chosen = fresh.apply_privacy_profile(qxp_core::model::PrivacyProfile::Standard);
    assert_eq!(restored.freshness, Freshness::Logged, "first contact with the slot, version logged");
    assert_eq!(restored.display_name, "Alice");
    assert_eq!(restored.contacts.len(), 1);
    assert_eq!(restored.contacts[0].display_name, "Bob");
    assert_eq!(fresh.identity_public().unwrap(), identity);
    assert_eq!(fresh.profile(), profile, "bio, pronouns, accent and status come back");
    assert_eq!(fresh.state().ext.restored_contacts.len(), 1);
    // A second restore on that device is verified.
    assert_eq!(fresh.restore_backup(&words).await.unwrap().freshness, Freshness::Verified);
    // Nor does it take back what she chose since.
    assert_eq!((fresh.settings(), fresh.profile_choice_due()), (chosen, false));

    // Wrong words: no slot.
    let mut stranger = client(&planes);
    stranger.register("stranger", "a long password", "S").await.unwrap();
    let other_words = set_words(&mut stranger, "a long password").await;
    assert_eq!(stranger.restore_backup(&other_words).await.unwrap_err(), CoreError::NotFound);

    // Rollback: keep version 1, let Alice write version 2, then make the
    // Poste serve version 1 again.
    let saved = sqlx::query("SELECT id, version, parts, idx, content FROM backup_parts").fetch_one(&mut poste).await.unwrap();
    a.client.block(&a.contact).unwrap();
    assert_eq!(a.client.backup_now().await.unwrap(), 2);
    sqlx::query("UPDATE backups SET version = 1")
        .execute(&mut poste)
        .await
        .unwrap();
    sqlx::query("DELETE FROM backup_parts").execute(&mut poste).await.unwrap();
    sqlx::query("INSERT INTO backup_parts (id, version, parts, idx, content) VALUES ($1, $2, $3, $4, $5)")
        .bind(saved.get::<Vec<u8>, _>("id"))
        .bind(saved.get::<i64, _>("version"))
        .bind(saved.get::<i16, _>("parts"))
        .bind(saved.get::<i16, _>("idx"))
        .bind(saved.get::<Vec<u8>, _>("content"))
        .execute(&mut poste)
        .await
        .unwrap();
    assert_eq!(a.client.restore_backup(&words).await.unwrap_err(), CoreError::Rollback);
    assert!(a.client.drain_events().iter().any(|e| matches!(e, qxp_core::client::ClientEvent::Alarm { kind } if kind == "backup-rollback")));
    // A device that never saw version 2 learns it from the log.
    let mut third = client(&planes);
    third.recover("alice", &words, "alice third password").await.unwrap();
    assert_eq!(third.restore_backup(&words).await.unwrap_err(), CoreError::Rollback);
    // Alice's next write stays above what she saw (3, not 2).
    assert_eq!(a.client.backup_now().await.unwrap(), 3);
    assert_eq!(third.restore_backup(&words).await.unwrap().version, 3);
    // Two devices of the account write in turn: versions keep growing
    // (the one behind learns the committed version from the conflict).
    assert_eq!(fresh.backup_now().await.unwrap(), 4);
    assert_eq!(a.client.backup_now().await.unwrap(), 5);
    let version: i64 = sqlx::query("SELECT version FROM backups").fetch_one(&mut poste).await.unwrap().get("version");
    assert_eq!(version, 5);

    // The slot goes with the account (deleted from the latest device).
    third.delete_account("alice third password").await.unwrap();
    let left: i64 = sqlx::query("SELECT count(*) AS n FROM backups").fetch_one(&mut poste).await.unwrap().get("n");
    assert_eq!(left, 0, "the stranger never wrote one");
    drop(poste);
    drop(b);
    planes.cleanup().await;
}

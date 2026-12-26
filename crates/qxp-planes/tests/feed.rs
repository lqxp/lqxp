//! Feed behaviour across epochs, reconnections and retention (PostgreSQL
//! required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, received, send, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::{Client, ClientEvent};
use sqlx::Row;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epochs_new_subscriber_reconnection_and_retention() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        // Carol watches nothing: she follows the head through the periodic
        // checkpoint only (15 min in production).
        checkpoint_push_ms: 2_000,
        ..Options::default()
    })
    .await;
    let (mut alice, mut bob) = pair(&planes).await;

    // 20 messages: the feed rotates its epoch at least once meanwhile.
    for i in 0..20 {
        send(&mut alice.client, &alice.contact, &format!("m{i}")).await;
    }
    sync_until(&mut bob.client, &mut bob.feed, "bob gets 20", |c| received(c, &bob.contact, "m19")).await;
    for i in 0..20 {
        assert!(received(&bob.client, &bob.contact, &format!("m{i}")), "m{i}");
    }
    assert!(bob.client.feed_state().epoch >= 1, "epoch rotated");

    // A new subscriber starts from the latest checkpoint and follows.
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    sync_until(&mut carol, &mut carol_feed, "carol initialized", |c| c.feed_state().initialized).await;
    let start = carol.feed_state().clone();
    assert!(start.epoch >= 1, "carol starts in the current epoch");
    send(&mut alice.client, &alice.contact, "for carol to see pass").await;
    sync_until(&mut carol, &mut carol_feed, "carol follows", |c| {
        c.feed_state().first_seq + c.feed_state().tree_size() > start.first_seq + start.tree_size()
    })
    .await;

    // Bob leaves; Alice sends across another rotation; Bob's next
    // connection of the slot gets the slot again, across the epochs.
    bob.feed.close().await;
    for i in 0..20 {
        send(&mut alice.client, &alice.contact, &format!("away{i}")).await;
    }
    let mut feed = bob.client.connect_feed().await.unwrap();
    sync_until(&mut bob.client, &mut feed, "bob reconnects", |c| {
        (0..20).all(|i| received(c, &bob.contact, &format!("away{i}")))
    })
    .await;
    for i in 0..20 {
        assert!(received(&bob.client, &bob.contact, &format!("away{i}")), "away{i}");
    }
    assert_eq!(bob.client.diagnostics().drops.too_old, 0);
    bob.feed = feed;

    // Retention: Bob leaves again, old epochs are purged before he comes
    // back. What was purged never arrives; Bob sees the counters it skipped
    // (the withheld-message alarm follows after its delay), the connection
    // goes on and later messages arrive.
    let saved_epoch = bob.client.feed_state().epoch;
    bob.feed.close().await;
    for i in 0..20 {
        send(&mut alice.client, &alice.contact, &format!("lost{i}")).await;
    }
    // Wait until the feed rotated past Bob's epoch, then purge.
    let mut poste = planes.poste_db().await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let current: i64 = sqlx::query("SELECT max(epoch) AS e FROM feed_epochs")
            .fetch_one(&mut poste)
            .await
            .unwrap()
            .get("e");
        if u64::try_from(current).unwrap() > saved_epoch {
            sqlx::query("DELETE FROM feed_items WHERE epoch < $1")
                .bind(current)
                .execute(&mut poste)
                .await
                .unwrap();
            break;
        }
        assert!(std::time::Instant::now() < deadline, "no rotation");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    drop(poste);
    let mut feed = bob.client.connect_feed().await.unwrap();
    let status = bob.client.sync_feed(&mut feed, 2_000).await.unwrap();
    assert_eq!(status, qxp_core::client::feedconn::FeedStatus::Continue);
    send(&mut alice.client, &alice.contact, "after the gap").await;
    sync_until(&mut bob.client, &mut feed, "bob after gap", |c| received(c, &bob.contact, "after the gap")).await;
    let lost = (0..20).filter(|i| !received(&bob.client, &bob.contact, &format!("lost{i}"))).count();
    assert!(lost > 0, "nothing was purged");
    assert!(bob.client.diagnostics().counter_gaps > 0, "{:?}", bob.client.diagnostics());

    // No alarm anywhere.
    for events in [alice.client.drain_events(), bob.client.drain_events(), carol.drain_events()] {
        assert!(!events.iter().any(|e| matches!(e, ClientEvent::Alarm { .. })), "{events:?}");
    }
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_purges_checkpoint_times_but_keeps_epoch_bounds() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        ..Options::default()
    })
    .await;
    let (mut alice, mut bob) = pair(&planes).await;
    for i in 0..24 {
        send(&mut alice.client, &alice.contact, &format!("m{i}")).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    sync_until(&mut bob.client, &mut bob.feed, "bob gets 24", |c| received(c, &bob.contact, "m23")).await;
    let mut poste = planes.poste_db().await;
    let count = |rows: &[sqlx::postgres::PgRow]| rows.len();
    let before = sqlx::query("SELECT epoch, tree_size FROM checkpoints").fetch_all(&mut poste).await.unwrap();
    let epochs: Vec<i64> = sqlx::query("SELECT epoch FROM feed_epochs ORDER BY epoch")
        .fetch_all(&mut poste)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("epoch"))
        .collect();
    assert!(epochs.len() >= 2, "the feed rotated");
    assert!(count(&before) > 2 * epochs.len(), "intermediate checkpoints exist");

    // Within retention nothing is removed.
    planes.poste.hub.purge().await.unwrap();
    let kept = sqlx::query("SELECT 1 FROM checkpoints").fetch_all(&mut poste).await.unwrap();
    assert!(count(&kept) >= count(&before));

    // Eight days later (retention: 7): per epoch, only the empty first
    // checkpoint and the last one remain; no other signed time is kept.
    let now = qxp_planes::now_ms();
    for day in 1..=8 {
        planes.poste.hub.purge_at(now + day * 86_400_000).await.unwrap();
    }
    for epoch in &epochs {
        let sizes: Vec<i64> = sqlx::query("SELECT tree_size FROM checkpoints WHERE epoch = $1 ORDER BY tree_size")
            .bind(epoch)
            .fetch_all(&mut poste)
            .await
            .unwrap()
            .iter()
            .map(|r| r.get("tree_size"))
            .collect();
        let last_before = before
            .iter()
            .filter(|r| r.get::<i64, _>("epoch") == *epoch)
            .map(|r| r.get::<i64, _>("tree_size"))
            .max()
            .unwrap();
        assert!(sizes.len() <= 2, "epoch {epoch}: {sizes:?}");
        assert_eq!(sizes.first(), Some(&0), "epoch {epoch}: first checkpoint kept");
        assert!(*sizes.last().unwrap() >= last_before, "epoch {epoch}: last checkpoint kept");
    }
    drop(poste);
    // Still verifiable: the stored bounds of each epoch serve resumption,
    // and a client that was away catches up without any alarm.
    for epoch in &epochs {
        let e = u64::try_from(*epoch).unwrap();
        assert!(planes.poste.hub.stored_checkpoint(e, false).await.unwrap().is_some());
        assert!(planes.poste.hub.stored_checkpoint(e, true).await.unwrap().is_some());
    }
    bob.feed.close().await;
    send(&mut alice.client, &alice.contact, "after purge").await;
    let mut feed = bob.client.connect_feed().await.unwrap();
    sync_until(&mut bob.client, &mut feed, "bob after purge", |c| received(c, &bob.contact, "after purge")).await;
    for events in [alice.client.drain_events(), bob.client.drain_events()] {
        assert!(!events.iter().any(|e| matches!(e, ClientEvent::Alarm { .. })), "{events:?}");
    }
    planes.cleanup().await;
}

/// The feed epoch rotates at least
/// daily (first checkpointed item of a new day) so retention deletes whole
/// days, and stored times are hours.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feed_rotates_daily_and_stores_hours_only() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    let planes = Planes::start(Options::default()).await;
    let minimal: qxp_planes::PlanesConfig =
        toml::from_str("key_dir = \"/k\"\nvitrine_url = \"http://v\"\nissuer = \"i\"\norigin = \"o\"\n").unwrap();
    assert_eq!(minimal.retention_days, 7, "decision D-20");
    let mut longer = minimal.clone();
    longer.retention_days = 8;
    assert!(longer.validate().is_err(), "7 days at most (D-20)");
    let (mut alice, mut bob) = pair(&planes).await;
    send(&mut alice.client, &alice.contact, "day one").await;
    sync_until(&mut bob.client, &mut bob.feed, "day one", |c| received(c, &bob.contact, "day one")).await;
    let before = planes.poste.hub.snapshot().await.epoch;
    // Same day: no rotation.
    planes.poste.hub.tick().await.unwrap();
    assert_eq!(planes.poste.hub.snapshot().await.epoch, before);
    // The next day, the checkpointer rotates (the epoch has items).
    planes.poste.hub.tick_at(qxp_planes::now_ms() + 86_400_000).await.unwrap();
    let after = planes.poste.hub.snapshot().await;
    assert_eq!(after.epoch, before + 1);
    assert_eq!(after.next_seq, after.first_seq, "the new epoch starts empty");
    // An empty epoch does not rotate again.
    planes.poste.hub.tick_at(qxp_planes::now_ms() + 2 * 86_400_000).await.unwrap();
    assert_eq!(planes.poste.hub.snapshot().await.epoch, before + 1);

    let mut poste = planes.poste_db().await;
    // Hour numbers and days only: no column of the
    // Poste schema holds a time finer than an hour.
    let now_hour = i64::try_from(qxp_planes::now_ms() / 3_600_000).unwrap();
    for (table, column) in [("deposits", "created_hour"), ("generation_ids", "created_hour"), ("objects", "expires_hour")] {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {column} AS t FROM {table}")))
            .fetch_all(&mut poste)
            .await
            .unwrap();
        assert!(!rows.is_empty(), "{table}");
        for row in rows {
            let hour: i64 = row.get("t");
            assert!((now_hour - 1..=now_hour + 24 * 7 + 1).contains(&hour), "{table}.{column} is an hour number: {hour}");
        }
    }
    let fine: Vec<String> = sqlx::query(
        "SELECT table_name || '.' || column_name AS c FROM information_schema.columns
         WHERE table_schema = 'poste' AND column_name LIKE '%\\_ms' ESCAPE '\\'",
    )
    .fetch_all(&mut poste)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("c"))
    .collect();
    assert!(fine.is_empty(), "millisecond columns in the Poste schema: {fine:?}");
    drop(poste);
    alice.feed.close().await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// Send-time shaping: "send" queues the message; its deposit leaves
/// only after a random delay, from the maintenance, and is then delivered
/// normally. The held deposit survives a reload of the state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_are_deposited_after_the_shaping_delay() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    let planes = Planes::start(Options::default()).await;
    let (alice, mut bob) = pair(&planes).await;
    let mut config = planes.client_config();
    config.send_delay_ms = Some((1_500, 2_000));
    let saved = { let mut a = alice; a.feed.close().await; a.client.export_state().unwrap() };
    let mut a = Client::new(config.clone(), NativePlatform::boxed(), Some(&saved)).unwrap();
    let contact = a.contacts()[0].id.clone();
    let started = std::time::Instant::now();
    a.send_text(&contact, "shaped").await.unwrap();
    let pending = |c: &Client| c.state().pending.iter().filter(|p| p.acked_seq.is_none()).map(|p| p.sends).collect::<Vec<_>>();
    assert_eq!(pending(&a), vec![0], "queued, not sent");
    a.maintenance().await.unwrap();
    assert_eq!(pending(&a), vec![0], "still held before its time");
    // Held across a reload.
    let saved = a.export_state().unwrap();
    let mut a = Client::new(config, NativePlatform::boxed(), Some(&saved)).unwrap();
    while !pending(&a).is_empty() {
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "never deposited");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        a.maintenance().await.unwrap();
    }
    assert!(started.elapsed() >= std::time::Duration::from_millis(1_500), "not before the delay");
    sync_until(&mut bob.client, &mut bob.feed, "bob receives the shaped message", |c| received(c, &bob.contact, "shaped")).await;
    bob.feed.close().await;
    planes.cleanup().await;
}

/// The server keeps the feed (items, deposits, generation
/// ids, spent tokens past their validity) and the objects 7 days at most.
/// Six days later everything is still there; eight days later (after the
/// daily rotation) nothing of the conversation is left on the Poste.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_poste_forgets_everything_after_seven_days() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    send(&mut alice.client, &alice.contact, "ephemeral").await;
    sync_until(&mut bob.client, &mut bob.feed, "bob receives", |c| received(c, &bob.contact, "ephemeral")).await;
    alice.feed.close().await;
    bob.feed.close().await;
    let mut poste = planes.poste_db().await;
    let tables = ["feed_items", "deposits", "generation_ids", "spent_tokens", "objects"];
    async fn counts(conn: &mut sqlx::PgConnection, tables: &[&str]) -> Vec<i64> {
        let mut out = Vec::new();
        for table in tables {
            let n: i64 = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT count(*) AS n FROM {table}")))
                .fetch_one(&mut *conn)
                .await
                .unwrap()
                .get("n");
            out.push(n);
        }
        out
    }
    let before = counts(&mut poste, &tables).await;
    assert!(before.iter().all(|n| *n > 0), "{tables:?}: {before:?}");
    let day = 86_400_000;
    let now = qxp_planes::now_ms();
    // Six days later: within retention, the feed and the objects stay
    // (the objects of this conversation live 7 days).
    planes.poste.hub.tick_at(now + 6 * day).await.unwrap();
    for d in 1..=6 {
        planes.poste.hub.purge_at(now + d * day).await.unwrap();
    }
    let kept = counts(&mut poste, &tables).await;
    assert_eq!(kept[0], before[0], "feed items kept within 7 days");
    assert_eq!(kept[4], before[4], "objects kept within their lifetime");
    // Eight days later: nothing left.
    planes.poste.hub.tick_at(now + 8 * day).await.unwrap();
    for d in 1..=8 {
        planes.poste.hub.purge_at(now + d * day).await.unwrap();
    }
    assert_eq!(counts(&mut poste, &tables).await, vec![0; tables.len()], "{tables:?}");
    drop(poste);
    planes.cleanup().await;
}

/// The clock is set back an hour: checkpoints still go out, their signed
/// times still grow, and they join the clock again once it is past them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_set_back_does_not_stop_the_checkpoints() {
    let planes = Planes::start(Options::default()).await;
    let hub = &planes.poste.hub;
    let now = qxp_planes::now_ms();
    // Signed an hour ahead, before the clock was set right.
    hub.tick_at(now + 3_600_000).await.unwrap();
    let ahead = hub.snapshot().await.checkpoint;
    assert!(ahead.time_ms > now + 3_000_000);
    let mut last = ahead.time_ms;
    for _ in 0..2 {
        let seq = common::Deposit::new().send(hub).await.unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            hub.tick_at(qxp_planes::now_ms()).await.unwrap();
            let cp = hub.snapshot().await.checkpoint;
            if cp.first_seq + cp.tree_size > seq {
                assert!(cp.time_ms > last);
                last = cp.time_ms;
                break;
            }
            assert!(std::time::Instant::now() < deadline, "no checkpoint covers the deposit");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    // Slower than the clock, which catches up.
    assert!(last - ahead.time_ms < 30_000, "{} ms", last - ahead.time_ms);
    planes.cleanup().await;
}

/// The date jumps, by days or by a year: nothing that is not out of date is
/// deleted, whatever its retention: the spent tokens of today would be good
/// for a second use once the date is set right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_date_deletes_no_stored_data() {
    let planes = Planes::start(Options::default()).await;
    let hub = &planes.poste.hub;
    common::Deposit::new().send(hub).await.unwrap();
    let mut db = planes.poste_db().await;
    let (day, hour) = (i32::try_from(qxp_planes::today()).unwrap(), i64::try_from(qxp_planes::now_ms() / 3_600_000).unwrap());
    sqlx::query("INSERT INTO backups (id, write_cap_hash, version, parts, updated_day) VALUES ($1, $1, 1, 1, $2)")
        .bind(&[1u8; 32][..])
        .bind(day)
        .execute(&mut db)
        .await
        .unwrap();
    for (id, minute) in [(1u8, None), (2, Some(hour * 60 + 70))] {
        sqlx::query("INSERT INTO objects (id, class, content, read_cap_hash, delete_cap_hash, reads_left, expires_hour, expires_minute) VALUES ($1, 0, $1, $1, $1, 1, $2, $3)")
            .bind(&[id; 32][..])
            .bind(hour + 24)
            .bind(minute)
            .execute(&mut db)
            .await
            .unwrap();
    }
    // The feed items of a past epoch, which the purge takes.
    sqlx::query("INSERT INTO feed_epochs (epoch, first_seq) VALUES (-1, -9)").execute(&mut db).await.unwrap();
    sqlx::query("INSERT INTO feed_items (seq, epoch, label, envelope, created_day) VALUES (-9, -1, $1, $2, $3)")
        .bind(&[3u8; 32][..])
        .bind(&[3u8; 4096][..])
        .bind(day)
        .execute(&mut db)
        .await
        .unwrap();
    for jump in [3, 6, 30, 365] {
        let wrong = qxp_planes::now_ms() + jump * 86_400_000;
        hub.purge_at(wrong).await.unwrap();
        hub.purge_short_objects(wrong).await.unwrap();
        for (table, rows) in [("backups", 1), ("spent_tokens", 1), ("deposits", 1), ("generation_ids", 1), ("feed_items WHERE epoch < 0", 1), ("objects", 2)] {
            let n: i64 = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT count(*) AS n FROM {table}"))).fetch_one(&mut db).await.unwrap().get("n");
            assert_eq!(n, rows, "{table} after a jump of {jump} days");
        }
        // The date is set right.
        hub.purge().await.unwrap();
    }
    drop(db);
    planes.cleanup().await;
}

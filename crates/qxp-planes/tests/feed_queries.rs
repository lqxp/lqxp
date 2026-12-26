//! The catch-up read and the batched retention purges return and delete
//! exactly what the single statements they replaced did, on random data
//! (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::BTreeSet;

use common::{Options, Planes};
use qxp_planes::poste::feed::{item_message, CATCH_UP_SQL, PURGE_BATCH};
use qxp_wire::body::{WatchEntry, ENVELOPE_LEN, LABEL_LEN};
use sqlx::Row;

const PG: &str = "QXP_TEST_POSTGRES_URL";
/// Synthetic rows live far above what the running feed writes.
const BASE_SEQ: i64 = 1 << 40;
const EPOCH: i64 = 1 << 30;

/// The catch-up statement before the label index was used per range.
const OLD_CATCH_UP: &str = "SELECT DISTINCT ON (f.seq) f.seq, f.label, f.envelope FROM feed_items f
     JOIN unnest($1::bytea[], $2::bytea[], $3::bigint[]) AS w(lo, hi, from_seq)
       ON f.label >= w.lo AND f.label < w.hi
     WHERE f.seq >= w.from_seq AND f.seq >= $4 AND f.seq < $5 ORDER BY f.seq LIMIT $6";

/// SplitMix64: reproducible from the seed printed on failure.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_be_bytes()[..chunk.len()]);
        }
    }
}

fn seed() -> u64 {
    std::env::var("QXP_TEST_SEED").map_or_else(|_| qxp_planes::now_ms(), |s| s.parse().unwrap())
}

type Page = Vec<(u64, [u8; LABEL_LEN], Vec<u8>)>;

async fn old_catch_up(conn: &mut sqlx::PgConnection, entries: &[(WatchEntry, u64)], after: u64, to: u64, limit: usize) -> Page {
    if entries.is_empty() || after >= to || limit == 0 {
        return Vec::new();
    }
    let mut los = Vec::new();
    let mut his = Vec::new();
    let mut froms = Vec::new();
    for (entry, from) in entries {
        let (lo, hi) = entry.label_range();
        los.push(lo.to_vec());
        his.push(hi.map_or_else(|| vec![0xff; LABEL_LEN + 1], |h| h.to_vec()));
        froms.push(i64::try_from(*from).unwrap());
    }
    let rows = sqlx::query(OLD_CATCH_UP)
        .bind(&los)
        .bind(&his)
        .bind(&froms)
        .bind(i64::try_from(after).unwrap())
        .bind(i64::try_from(to).unwrap())
        .bind(i64::try_from(limit).unwrap())
        .fetch_all(conn)
        .await
        .unwrap();
    rows.iter()
        .map(|r| {
            let seq = u64::try_from(r.get::<i64, _>("seq")).unwrap();
            let label: [u8; LABEL_LEN] = r.get::<Vec<u8>, _>("label").try_into().unwrap();
            let envelope: Vec<u8> = r.get("envelope");
            (seq, label, item_message(seq, &label, &envelope).unwrap())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catch_up_returns_what_the_old_query_returned() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let seed = seed();
    let mut rng = Rng(seed);
    let planes = Planes::start(Options::default()).await;
    let mut conn = planes.poste_db().await;

    // Label heads drawn from a small pool, some sharing their high bits, so
    // that short entries match many items and entries overlap.
    let heads: Vec<u64> = (0..40).map(|_| rng.next()).collect();
    let n: i64 = 4_000;
    let mut seqs = Vec::new();
    let mut labels = Vec::new();
    let mut envelopes = Vec::new();
    for i in 0..n {
        let head = if rng.below(10) < 7 {
            heads[usize::try_from(rng.below(40)).unwrap()] ^ (rng.next() >> (48 + rng.below(16)))
        } else {
            rng.next()
        };
        let mut label = [0u8; LABEL_LEN];
        label[..8].copy_from_slice(&head.to_be_bytes());
        rng.bytes(&mut label[8..]);
        let mut envelope = vec![0u8; ENVELOPE_LEN];
        rng.bytes(&mut envelope);
        seqs.push(BASE_SEQ + i);
        labels.push(label.to_vec());
        envelopes.push(envelope);
    }
    sqlx::query("INSERT INTO feed_epochs (epoch, first_seq) VALUES ($1, $2)")
        .bind(EPOCH)
        .bind(BASE_SEQ)
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO feed_items (seq, epoch, label, envelope, created_day)
         SELECT s, $4, l, e, 0 FROM unnest($1::bigint[], $2::bytea[], $3::bytea[]) AS t(s, l, e)",
    )
    .bind(&seqs)
    .bind(&labels)
    .bind(&envelopes)
    .bind(EPOCH)
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query("ANALYZE feed_items").execute(&mut conn).await.unwrap();

    let base = u64::try_from(BASE_SEQ).unwrap();
    let span = u64::try_from(n).unwrap();
    let mut nonempty = 0;
    for case in 0..400 {
        let count = 1 + rng.below(24);
        let entries: Vec<(WatchEntry, u64)> = (0..count)
            .map(|_| {
                let bits = if rng.below(2) == 0 { 64 } else { u8::try_from(1 + rng.below(64)).unwrap() };
                let head = if rng.below(10) < 8 { heads[usize::try_from(rng.below(40)).unwrap()] } else { rng.next() };
                let entry = WatchEntry::new(bits, head & WatchEntry::mask(bits)).unwrap();
                (entry, base + rng.below(span + 10))
            })
            .collect();
        let after = base + rng.below(span);
        let to = after + rng.below(span + 20);
        let limit = [1, 2, 7, 256, 5_000][usize::try_from(rng.below(5)).unwrap()];
        let old = old_catch_up(&mut conn, &entries, after, to, limit).await;
        let new = planes.poste.hub.items_of_entries(&entries, after, to, limit).await.unwrap();
        assert!(old == new, "seed {seed} case {case}: {} items before, {} now", old.len(), new.len());
        nonempty += usize::from(!old.is_empty());
    }
    assert!(nonempty > 100, "seed {seed}: only {nonempty} cases returned items");
    drop(conn);
    planes.cleanup().await;
}

/// Even when planned before the ranges are known, every range is read
/// from the label index, never by walking the primary key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catch_up_reads_each_range_from_the_label_index() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let mut conn = planes.poste_db().await;
    sqlx::query("INSERT INTO feed_epochs (epoch, first_seq) VALUES ($1, $2)")
        .bind(EPOCH)
        .bind(BASE_SEQ)
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO feed_items (seq, epoch, label, envelope, created_day)
         SELECT $1 + i, $2, sha256(int8send(i)), decode(repeat(md5(i::text), 256), 'hex'), 0
         FROM generate_series(0, 49999) i",
    )
    .bind(BASE_SEQ)
    .bind(EPOCH)
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query("ANALYZE feed_items").execute(&mut conn).await.unwrap();
    // Simple protocol: the parameters stay unbound, as in a generic plan.
    let rows = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("EXPLAIN (GENERIC_PLAN, COSTS OFF) {CATCH_UP_SQL}")))
        .fetch_all(&mut conn)
        .await
        .unwrap();
    let plan = rows.iter().map(|r| r.get::<String, _>(0)).collect::<Vec<_>>().join("\n");
    assert!(plan.contains("feed_items_label_seq"), "{plan}");
    assert!(!plan.contains("Filter: ((label"), "labels filtered out of a key walk:\n{plan}");
    drop(conn);
    planes.cleanup().await;
}

async fn keys(conn: &mut sqlx::PgConnection, sql: &str) -> BTreeSet<Vec<u8>> {
    sqlx::query_scalar::<_, Vec<u8>>(sqlx::AssertSqlSafe(sql.to_owned())).fetch_all(conn).await.unwrap().into_iter().collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batched_purges_delete_what_the_single_statements_deleted() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let seed = seed();
    let mut rng = Rng(seed);
    let planes = Planes::start(Options::default()).await;
    let mut conn = planes.poste_db().await;
    let now = qxp_planes::now_ms();
    let today = i64::try_from(now / 86_400_000).unwrap();
    let hour = i64::try_from(now / 3_600_000).unwrap();
    let batch = i64::from(PURGE_BATCH);

    // More rows to delete than one batch in every table.
    let rows = 3 * batch;
    sqlx::query(
        "INSERT INTO spent_tokens (nonce, day)
         SELECT sha256(int8send($1 + i)), $2 - (i % 5) FROM generate_series(0, $3 - 1) i",
    )
    .bind(i64::try_from(rng.next() >> 2).unwrap())
    .bind(today)
    .bind(rows)
    .execute(&mut conn)
    .await
    .unwrap();
    for table in ["deposits", "generation_ids"] {
        let sql = if table == "deposits" {
            "INSERT INTO deposits (id, digest, seq, created_hour)
             SELECT substr(sha256(int8send($1 + i)), 1, 16), sha256(int8send(i)), i, $2 - (i % 100)
             FROM generate_series(0, $3 - 1) i"
        } else {
            "INSERT INTO generation_ids (id, created_hour)
             SELECT sha256(int8send($1 + i)), $2 - (i % 100) FROM generate_series(0, $3 - 1) i"
        };
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(i64::try_from(rng.next() >> 2).unwrap())
            .bind(hour)
            .bind(rows)
            .execute(&mut conn)
            .await
            .unwrap();
    }
    // Four epochs of 8 000 checkpoints, each over two days, from 10 days
    // ago: the horizon (7 days) falls inside the second one.
    sqlx::query(
        "INSERT INTO checkpoints (epoch, tree_size, first_seq, root, day, body)
         SELECT $1 + i / 8000, i % 8000, 0, sha256(int8send(i)), $2 - 10 + 2 * (i / 8000) + (i % 8000) / 4000, '\\x00'
         FROM generate_series(0, 4 * 8000 - 1) i",
    )
    .bind(EPOCH)
    .bind(today)
    .execute(&mut conn)
    .await
    .unwrap();

    let horizon = today - 7;
    let window = hour - 49;
    // What the former single statements kept.
    let expected = [
        keys(&mut conn, &format!("SELECT nonce FROM spent_tokens WHERE NOT day < {}", today - 2)).await,
        keys(&mut conn, &format!("SELECT id FROM deposits WHERE NOT created_hour < {window}")).await,
        keys(&mut conn, &format!("SELECT id FROM generation_ids WHERE NOT created_hour < {window}")).await,
        keys(
            &mut conn,
            &format!(
                "SELECT int8send(epoch) || int8send(tree_size) FROM checkpoints c WHERE epoch >= {EPOCH}
                 AND NOT (c.day < {horizon} AND c.tree_size > 0
                 AND c.tree_size < (SELECT max(m.tree_size) FROM checkpoints m WHERE m.epoch = c.epoch))"
            ),
        )
        .await,
    ];
    let deleted = |all: i64, kept: &BTreeSet<Vec<u8>>| all - i64::try_from(kept.len()).unwrap();
    for kept in &expected[..3] {
        assert!(deleted(rows, kept) > batch, "seed {seed}");
    }
    assert!(deleted(4 * 8000, &expected[3]) > batch, "seed {seed}");

    planes.poste.hub.purge_at(now).await.unwrap();

    let after = [
        keys(&mut conn, "SELECT nonce FROM spent_tokens").await,
        keys(&mut conn, "SELECT id FROM deposits").await,
        keys(&mut conn, "SELECT id FROM generation_ids").await,
        keys(&mut conn, &format!("SELECT int8send(epoch) || int8send(tree_size) FROM checkpoints WHERE epoch >= {EPOCH}")).await,
    ];
    for (i, table) in ["spent_tokens", "deposits", "generation_ids", "checkpoints"].iter().enumerate() {
        assert!(after[i] == expected[i], "seed {seed}: {table}: {} rows kept, {} expected", after[i].len(), expected[i].len());
    }
    drop(conn);
    planes.cleanup().await;
}

/// After a long stop the store holds many expired objects. The disk of
/// this test takes 0.1 ms for each object deleted (a trigger), so deleting
/// them all in one statement passes the statement limit, is rolled back
/// and frees nothing, at every purge. They go by batches: each fits the
/// limit, and none is larger than the purge batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_objects_past_the_statement_limit_are_purged_by_batches() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options { db_statement_timeout_ms: 2_000, ..Options::default() }).await;
    let mut conn = planes.poste_db().await;
    let now = qxp_planes::now_ms();
    let hour = i64::try_from(now / 3_600_000).unwrap();
    let expired = 5 * i64::from(PURGE_BATCH) / 2;
    // Half expire this very hour, half long ago; ten more live one hour on.
    sqlx::query(
        "INSERT INTO objects (id, class, content, read_cap_hash, delete_cap_hash, reads_left, expires_hour)
         SELECT sha256(int8send(i)), 1, '\\x00', sha256('r'), sha256('d'), 1,
                CASE WHEN i >= $2 THEN $1 + 1 ELSE $1 - (i % 2) * 100 END
         FROM generate_series(0, $2 + 9) i",
    )
    .bind(hour)
    .bind(expired)
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::raw_sql(
        "CREATE TABLE deleted_rows (n BIGINT NOT NULL);
         CREATE FUNCTION slow_disk() RETURNS trigger LANGUAGE plpgsql AS $$
         DECLARE rows BIGINT;
         BEGIN
             SELECT count(*) INTO rows FROM gone;
             PERFORM pg_sleep(rows / 10000.0);
             INSERT INTO deleted_rows VALUES (rows);
             RETURN NULL;
         END $$;
         CREATE TRIGGER slow_disk AFTER DELETE ON objects REFERENCING OLD TABLE AS gone
         FOR EACH STATEMENT EXECUTE FUNCTION slow_disk();",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    let purged = planes.poste.hub.purge_at(now).await;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM objects WHERE expires_hour <= $1").bind(hour).fetch_one(&mut conn).await.unwrap();
    assert!(purged.is_ok() && left == 0, "{left} expired objects left of {expired}: {purged:?}");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM objects").fetch_one(&mut conn).await.unwrap();
    assert_eq!(kept, 10, "objects still alive");
    let batches: Vec<i64> = sqlx::query_scalar("SELECT n FROM deleted_rows WHERE n > 0 ORDER BY n DESC").fetch_all(&mut conn).await.unwrap();
    let batch = i64::from(PURGE_BATCH);
    assert_eq!(batches, [batch, batch, batch / 2]);
    drop(conn);
    planes.cleanup().await;
}

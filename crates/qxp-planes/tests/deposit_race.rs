//! deposits raced against each other on the feed hub: the token is
//! spent once, a replay gets the same sequence number, a refused deposit
//! writes nothing, and the feed stays contiguous (PostgreSQL required, see
//! `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use common::{Options, Planes};
use qxp_planes::poste::feed::{DepositReq, FeedHub};
use qxp_wire::body::ErrorCode;
use sqlx::Row;

struct Owned {
    id: [u8; 16],
    label: [u8; 32],
    envelope: Vec<u8>,
    generation: [u8; 32],
    digest: [u8; 32],
    nonce: [u8; 32],
}

impl Owned {
    fn new(n: u32) -> Self {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        let mut generation = [0x47u8; 32];
        generation[..4].copy_from_slice(&n.to_be_bytes());
        let mut nonce = [0x4eu8; 32];
        nonce[..4].copy_from_slice(&n.to_be_bytes());
        Self {
            id,
            label: qxp_core::kdf::sha256(&[b"label", &n.to_be_bytes()]),
            envelope: vec![n as u8; 4096],
            generation,
            digest: qxp_core::kdf::sha256(&[b"digest", &n.to_be_bytes()]),
            nonce,
        }
    }

    fn req(&self) -> DepositReq<'_> {
        DepositReq {
            id: &self.id,
            label: &self.label,
            envelope: &self.envelope,
            generation_id: &self.generation,
            digest: self.digest,
            nonce: self.nonce,
            token_day: qxp_planes::today(),
        }
    }
}

/// Runs every deposit at once; returns the results in input order and how
/// many times the global rate was charged.
async fn race(hub: &Arc<FeedHub>, deposits: Vec<Owned>) -> (Vec<Result<u64, (ErrorCode, u32)>>, u32) {
    let charged = Arc::new(AtomicU32::new(0));
    let start = Arc::new(tokio::sync::Barrier::new(deposits.len()));
    let tasks: Vec<_> = deposits
        .into_iter()
        .map(|d| {
            let (hub, charged, start) = (hub.clone(), charged.clone(), start.clone());
            tokio::spawn(async move {
                start.wait().await;
                hub.deposit(&d.req(), || {
                    charged.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
            })
        })
        .collect();
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap());
    }
    (out, charged.load(Ordering::SeqCst))
}

async fn count(planes: &Planes, table: &str) -> i64 {
    let mut db = planes.poste_db().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("SELECT count(*) AS n FROM {table}")))
        .fetch_one(&mut db)
        .await
        .unwrap()
        .get("n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn raced_deposits_spend_each_token_once_and_keep_the_feed_contiguous() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    let planes = Planes::start(Options::default()).await;
    let hub = planes.poste.hub.clone();
    let first = hub.snapshot().await.next_seq;
    let tables = ["feed_items", "deposits", "spent_tokens", "generation_ids"];
    let mut before = Vec::new();
    for t in tables {
        before.push(count(&planes, t).await);
    }

    // One token under 48 different deposit ids: exactly one is accepted.
    let same_token: Vec<Owned> = (0..48)
        .map(|n| {
            let mut d = Owned::new(1_000 + n);
            d.nonce = [0xaa; 32];
            d
        })
        .collect();
    let (results, charged) = race(&hub, same_token).await;
    let ok: Vec<u64> = results.iter().filter_map(|r| r.as_ref().ok().copied()).collect();
    assert_eq!(ok, vec![first], "{results:?}");
    assert_eq!(results.iter().filter(|r| **r == Err((ErrorCode::DoubleSpend, 0))).count(), 47);
    // Only the accepted deposit is charged: a double spend is refused
    // before the global rate, so replaying a token never drains it.
    assert_eq!(charged, 1);

    // The same deposit 48 times at once: one item, one answer.
    let (results, charged) = race(&hub, (0..48).map(|_| Owned::new(2_000)).collect()).await;
    assert!(results.iter().all(|r| *r == Ok(first + 1)), "{results:?}");
    assert_eq!(charged, 1, "a replay never takes the global rate");

    // 200 distinct deposits at once: 200 consecutive sequence numbers.
    let (results, _) = race(&hub, (0..200).map(|n| Owned::new(3_000 + n)).collect()).await;
    let mut seqs: Vec<u64> = results.into_iter().map(Result::unwrap).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (first + 2..first + 202).collect::<Vec<_>>());
    assert_eq!(hub.snapshot().await.next_seq, first + 202);

    // Same id, other content: conflict, nothing spent.
    let mut other = Owned::new(2_000);
    other.digest = [9; 32];
    other.nonce = [0xbb; 32];
    assert_eq!(hub.deposit(&other.req(), || Ok(())).await, Err((ErrorCode::Conflict, 0)));
    // A reused generation id rolls the token back: the token works after.
    let mut reused = Owned::new(4_000);
    reused.generation = Owned::new(3_000).generation;
    assert_eq!(hub.deposit(&reused.req(), || Ok(())).await, Err((ErrorCode::Conflict, 0)));
    // An empty global rate refuses before anything is kept.
    let fresh = Owned::new(4_000);
    assert_eq!(hub.deposit(&fresh.req(), || Err((ErrorCode::Quota, 1_234))).await, Err((ErrorCode::Quota, 1_234)));
    assert_eq!(hub.deposit(&fresh.req(), || Ok(())).await, Ok(first + 202));

    let mut after = Vec::new();
    for t in tables {
        after.push(count(&planes, t).await);
    }
    // 1 + 1 + 200 + 1 accepted deposits, each with its token and
    // generation id; nothing from the refused ones.
    assert_eq!(after, before.iter().map(|n| n + 203).collect::<Vec<_>>());
    let mut db = planes.poste_db().await;
    let row = sqlx::query("SELECT min(seq) AS lo, max(seq) AS hi, count(*) AS n FROM feed_items WHERE seq >= $1")
        .bind(i64::try_from(first).unwrap())
        .fetch_one(&mut db)
        .await
        .unwrap();
    let (lo, hi, n): (i64, i64, i64) = (row.get("lo"), row.get("hi"), row.get("n"));
    assert_eq!((lo, hi - lo + 1, n), (i64::try_from(first).unwrap(), 203, 203));
    // Every deposit row points at its own item.
    let orphans: i64 = sqlx::query("SELECT count(*) AS n FROM deposits d LEFT JOIN feed_items f ON f.seq = d.seq WHERE f.seq IS NULL")
        .fetch_one(&mut db)
        .await
        .unwrap()
        .get("n");
    assert_eq!(orphans, 0);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn checkpoints_signed_while_deposits_run_cover_exactly_their_prefix() {
    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    // The checkpointer runs every 200 ms with the local witness attached.
    let planes = Planes::start(Options::default()).await;
    let hub = planes.poste.hub.clone();
    let tasks: Vec<_> = (0..8u32)
        .map(|t| {
            let hub = hub.clone();
            tokio::spawn(async move {
                let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
                let mut n = 0;
                while std::time::Instant::now() < until {
                    hub.deposit(&Owned::new(t * 100_000 + n).req(), || Ok(())).await.unwrap();
                    n += 1;
                }
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    hub.tick_at(qxp_planes::now_ms() + 5_000).await.unwrap();
    let snapshot = hub.snapshot().await;
    assert_eq!(snapshot.checkpoint.tree_size, snapshot.next_seq - snapshot.first_seq, "the last tick covers every item");
    assert_eq!(snapshot.frontier.root(), snapshot.checkpoint.root);

    let key = qxp_core::sig::MlDsa65Public::from_bytes(&hub.checkpoint_key()).unwrap();
    let mut db = planes.poste_db().await;
    let items = sqlx::query("SELECT seq, label, envelope FROM feed_items WHERE epoch = $1 ORDER BY seq")
        .bind(i64::try_from(snapshot.epoch).unwrap())
        .fetch_all(&mut db)
        .await
        .unwrap();
    let mut roots = vec![qxp_core::merkle::ProofTree::<[u8; qxp_core::merkle::LEAF_DATA_LEN]>::new().root()];
    let mut tree = qxp_core::merkle::ProofTree::new();
    for row in &items {
        let seq = u64::try_from(row.get::<i64, _>("seq")).unwrap();
        let label: [u8; 32] = row.get::<Vec<u8>, _>("label").try_into().unwrap();
        tree.push(qxp_core::merkle::leaf_data(seq, &label, &row.get::<Vec<u8>, _>("envelope"))).unwrap();
        roots.push(tree.root());
    }
    let stored = sqlx::query("SELECT tree_size, body FROM checkpoints WHERE epoch = $1 ORDER BY tree_size")
        .bind(i64::try_from(snapshot.epoch).unwrap())
        .fetch_all(&mut db)
        .await
        .unwrap();
    assert!(stored.len() >= 5, "only {} checkpoints in 3 s", stored.len());
    let mut last_time = 0;
    for row in &stored {
        let cp = qxp_core::checkpoint::SignedCheckpoint::verify(&row.get::<Vec<u8>, _>("body"), &key).unwrap();
        let size = usize::try_from(cp.tree_size).unwrap();
        assert_eq!(cp.root, roots[size], "checkpoint of {size} items");
        assert_eq!(cp.first_seq, snapshot.first_seq);
        assert!(cp.time_ms > last_time, "checkpoints are signed in order");
        last_time = cp.time_ms;
        // The local witness cosigns the anchors of the witnesses before
        // they go out (and the checkpoint current when it starts, the
        // empty one here), and nothing between them: those are trusted
        // on the Poste's signature and their consistency.
        let cosigned = planes.vitrine.feed_cosignatures(planes.config.feed_id, cp.epoch, cp.tree_size).await.unwrap();
        let anchor = cp.time_ms.is_multiple_of(planes.config.witness_anchor_ms().unwrap());
        assert_eq!(!cosigned.is_empty(), anchor || size == 0, "checkpoint of {size} items, anchor {anchor}");
    }
    planes.cleanup().await;
}

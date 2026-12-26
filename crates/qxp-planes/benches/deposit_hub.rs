//! Deposit throughput of the feed hub against a real PostgreSQL.
//!
//! `CONCURRENCY` tasks deposit `DEPOSITS` items (4 096-byte envelopes,
//! fresh ids, nonces and generation ids) straight into a `FeedHub`, with
//! the checkpointer running (one checkpoint every 2 s) and a local feed
//! witness attached. `VITRINE` says where the witness cosignatures go:
//! `down` (connection refused at once) or `slow` (a listener that accepts
//! and never answers: every checkpoint waits for the publish timeout).
//!
//!   QXP_TEST_POSTGRES_URL=... cargo bench -p qxp-planes --bench deposit_hub
//!
//! Prints deposits per second and deposit latency (p50, p99, max).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use qxp_core::checkpoint::CheckpointSigner;
use qxp_core::sig::{MlDsa65Key, MlDsa65Public};
use qxp_planes::db::{RoleSpec, Schema};
use qxp_planes::poste::feed::{DepositReq, FeedHub, FeedSettings};
use qxp_planes::vitrine::Publisher;
use qxp_planes::witness::FeedWitness;
use sqlx::Connection;

fn env_or(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let admin = std::env::var("QXP_TEST_POSTGRES_URL").expect("QXP_TEST_POSTGRES_URL");
    let concurrency = env_or("CONCURRENCY", 32);
    let deposits = env_or("DEPOSITS", 5_000);
    let vitrine = std::env::var("VITRINE").unwrap_or_else(|_| "down".into());

    let tag = hex(&qxp_core::kdf::random::<6>().unwrap());
    let name = format!("qxp_bench_hub_{tag}");
    let role = format!("{name}_poste");
    let password = hex(&qxp_core::kdf::random::<16>().unwrap());
    let (base, _) = admin.rsplit_once('/').unwrap();
    let mut conn = sqlx::PgConnection::connect(&admin).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut conn).await.unwrap();
    let mut db_admin = sqlx::PgConnection::connect(&format!("{base}/{name}")).await.unwrap();
    qxp_planes::db::provision(&mut db_admin, &name, &[RoleSpec { schema: Schema::Poste, role: &role, password: &password }])
        .await
        .unwrap();
    db_admin.close().await.unwrap();
    let host = base.rsplit_once('@').map_or(base, |(_, h)| h);
    let url = format!("postgres://{role}:{password}@{host}/{name}");
    let pool = qxp_planes::db::connect(&url, Schema::Poste, 16).await.unwrap();

    let signer = CheckpointSigner::new(MlDsa65Key::from_seed(&qxp_core::kdf::random::<32>().unwrap()));
    let hub = FeedHub::start(
        pool,
        signer,
        FeedSettings {
            feed_id: 1,
            checkpoint_interval_ms: 2_000,
            heartbeat_ms: 60_000,
            epoch_max_items: 1 << 22,
            retention_days: 7,
            backup_keep_days: 180,
            report_keep_days: 30,
            live_queue: 4_096,
            deposits_per_second: 1_000_000,
            anchor_ms: qxp_planes::poste::subscriber::CHECKPOINT_PUSH_MS,
            witness_anchor_ms: 3_600_000,
        },
        std::sync::Arc::new(qxp_planes::db::PurgeClock::last_run(qxp_planes::today())),
    )
    .await
    .unwrap();
    // A port nobody listens on, or a listener that never answers.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    if vitrine == "slow" {
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for s in listener.incoming() {
                held.push(s);
            }
        });
    } else {
        drop(listener);
    }
    let state = std::env::temp_dir().join(format!("{name}-witness.json"));
    let witness_key = MlDsa65Key::from_seed(&qxp_core::kdf::random::<32>().unwrap());
    let counted = (vec![base64::Engine::encode(&base64::engine::general_purpose::STANDARD, witness_key.public())], 1);
    let witness = FeedWitness::new(
        witness_key,
        MlDsa65Public::from_bytes(&hub.checkpoint_key()).unwrap(),
        state.clone(),
    )
    .unwrap();
    let publisher = Publisher::new(&format!("http://127.0.0.1:{port}"), zeroize::Zeroizing::new([7u8; 32])).unwrap();
    hub.attach_witness(Arc::new(witness), publisher, Vec::new(), counted).await.unwrap();
    hub.spawn_tasks();

    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..concurrency {
        let hub = hub.clone();
        let next = next.clone();
        tasks.push(tokio::spawn(async move {
            let mut lat = Vec::new();
            let envelope = qxp_core::kdf::random::<4096>().unwrap();
            while next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < deposits {
                let id = qxp_core::kdf::random::<16>().unwrap();
                let label = qxp_core::kdf::random::<32>().unwrap();
                let generation = qxp_core::kdf::random::<32>().unwrap();
                let req = DepositReq {
                    id: &id,
                    label: &label,
                    envelope: &envelope,
                    generation_id: &generation,
                    digest: qxp_core::kdf::random::<32>().unwrap(),
                    nonce: qxp_core::kdf::random::<32>().unwrap(),
                    token_day: qxp_planes::today(),
                };
                let t = Instant::now();
                hub.deposit(&req, || Ok(())).await.unwrap();
                lat.push(t.elapsed());
            }
            lat
        }));
    }
    let mut lat = Vec::new();
    for t in tasks {
        lat.extend(t.await.unwrap());
    }
    let wall = started.elapsed();
    lat.sort();
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    println!(
        "vitrine={vitrine} concurrency={concurrency} deposits={} wall={:.2}s rate={:.0}/s p50={:.2}ms p99={:.2}ms max={:.1}ms load={}",
        lat.len(),
        wall.as_secs_f64(),
        lat.len() as f64 / wall.as_secs_f64(),
        percentile(&lat, 0.5).as_secs_f64() * 1e3,
        percentile(&lat, 0.99).as_secs_f64() * 1e3,
        lat.last().unwrap().as_secs_f64() * 1e3,
        load.split_whitespace().take(3).collect::<Vec<_>>().join(" "),
    );
    let _ = std::fs::remove_file(&state);
    let mut conn = sqlx::PgConnection::connect(&admin).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))).execute(&mut conn).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {role}"))).execute(&mut conn).await.unwrap();
    std::process::exit(0);
}

//! How long a token issuance burst delays other work on the async
//! workers.
//!
//! A runtime of `WORKERS` threads serves `REQUESTS` concurrent TOKENS
//! requests of 32 RSA blind signatures each while a probe task asks to
//! wake every millisecond. `MODE=inline` signs on the async workers (the
//! path before), `MODE=offload` through `qxp_planes::offload`. Prints the
//! probe's wake-up delay (p50, p99, max) and the burst's wall time.
//!
//!   MODE=offload cargo bench -p qxp-planes --bench issue_stall

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use qxp_core::tokens::{self, Challenge, Context};
use qxp_planes::guichet::issuer::IssuerSecret;

fn env_or(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn main() {
    let workers = env_or("WORKERS", 4);
    let requests = env_or("REQUESTS", 64);
    let offload = std::env::var("MODE").is_ok_and(|m| m == "offload");
    let issuer = Arc::new(IssuerSecret::generate().unwrap());
    let challenge = Challenge::new("guichet.test", "poste.test", Context::Deposit, 20_000).unwrap();
    let batch: Vec<Vec<u8>> = (0..32).map(|_| tokens::request(issuer.public(), &challenge).unwrap().0.to_vec()).collect();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).enable_all().build().unwrap();
    rt.block_on(async move {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe_done = done.clone();
        let probe = tokio::spawn(async move {
            let mut late = Vec::new();
            while !probe_done.load(std::sync::atomic::Ordering::Relaxed) {
                let asked = Instant::now();
                tokio::time::sleep(Duration::from_millis(1)).await;
                late.push(asked.elapsed().saturating_sub(Duration::from_millis(1)));
            }
            late
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = Instant::now();
        let tasks: Vec<_> = (0..requests)
            .map(|_| {
                let (issuer, batch) = (issuer.clone(), batch.clone());
                tokio::spawn(async move {
                    if offload {
                        qxp_planes::offload(move || batch.iter().filter(|r| issuer.issue(r).is_ok()).count()).await.unwrap()
                    } else {
                        batch.iter().filter(|r| issuer.issue(r).is_ok()).count()
                    }
                })
            })
            .collect();
        for t in tasks {
            assert_eq!(t.await.unwrap(), 32);
        }
        let wall = started.elapsed();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut late = probe.await.unwrap();
        late.sort();
        let at = |p: f64| late[((late.len() - 1) as f64 * p) as usize].as_secs_f64() * 1e3;
        let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        println!(
            "mode={} workers={workers} requests={requests} burst={:.0}ms probe_late p50={:.2}ms p99={:.2}ms max={:.1}ms load={}",
            if offload { "offload" } else { "inline" },
            wall.as_secs_f64() * 1e3,
            at(0.5),
            at(0.99),
            late.last().unwrap().as_secs_f64() * 1e3,
            load.split_whitespace().take(3).collect::<Vec<_>>().join(" "),
        );
    });
}

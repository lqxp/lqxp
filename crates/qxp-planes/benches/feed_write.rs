//! Server cost of pushing feed items over one WebSocket on loopback.
//!
//! `MODE=send`: every 4 608-byte item copied out of its shared buffer and
//! flushed alone (the write path before batching). `MODE=queue`: items
//! queued as shared `Bytes` and flushed every `BATCH` items, as a
//! subscriber does when it drains its live queue.
//!
//!   MODE=queue cargo bench -p qxp-planes --bench feed_write
//!
//! Prints the server thread's CPU time per item (from its schedstat) and
//! the throughput.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::ws::WebSocketUpgrade;
use futures::StreamExt;
use qxp_planes::ws::{Conn, MAX_WRITE_BUFFER, WRITE_BUFFER};

const ITEM: usize = 4_608;

fn env_or(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Nanoseconds this thread has run.
fn thread_cpu_ns() -> u64 {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap();
    stat.split_whitespace().next().unwrap().parse().unwrap()
}

fn main() {
    let items = env_or("ITEMS", 200_000);
    let batch = env_or("BATCH", 16);
    let queue = std::env::var("MODE").is_ok_and(|m| m == "queue");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let cpu = Arc::new(Mutex::new(0u64));
    let server_cpu = cpu.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let app = axum::Router::new().route(
                "/",
                axum::routing::get(move |ws: WebSocketUpgrade| {
                    let cpu = server_cpu.clone();
                    async move {
                        ws.write_buffer_size(WRITE_BUFFER)
                            .max_write_buffer_size(MAX_WRITE_BUFFER)
                            .on_upgrade(move |socket| async move {
                                let mut conn = Conn::new(socket);
                                let shared = bytes::Bytes::from(vec![0x5au8; ITEM]);
                                let start = thread_cpu_ns();
                                for i in 0..items {
                                    let ok = if queue {
                                        conn.queue(shared.clone()).await && ((i + 1) % batch != 0 || conn.flush().await)
                                    } else {
                                        conn.send(shared.to_vec()).await
                                    };
                                    assert!(ok);
                                }
                                assert!(conn.flush().await);
                                *cpu.lock().unwrap() = thread_cpu_ns() - start;
                                conn.close().await;
                            })
                    }
                }),
            );
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, app).await.unwrap();
        });
    });
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async move {
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/"), stream).await.unwrap();
        let started = Instant::now();
        let mut got = 0;
        while got < items {
            match ws.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(frame))) => {
                    assert_eq!(frame.len(), ITEM);
                    got += 1;
                }
                other => panic!("frame {got}: {other:?}"),
            }
        }
        let wall = started.elapsed().as_secs_f64();
        while ws.next().await.is_some() {}
        let ns = *cpu.lock().unwrap();
        let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        println!(
            "mode={} batch={batch} items={items} server_cpu={:.2}us/item rate={:.0}MB/s load={}",
            if queue { "queue" } else { "send" },
            ns as f64 / items as f64 / 1e3,
            (items * ITEM) as f64 / wall / 1e6,
            load.split_whitespace().take(3).collect::<Vec<_>>().join(" "),
        );
    });
}

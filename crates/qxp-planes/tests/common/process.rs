//! The planes in a runtime of their own, as in their own process: stopping
//! it drops every task, listener and connection of the server at once
//! (what a crash or a restart of `qxp` does), while the clients of the
//! test keep running. Its threads are named [`SERVER_THREAD`] so captured
//! logs can be told apart from the clients'.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::Duration;

use super::{Database, Options, Planes, Ports};

/// Name of every thread of a server runtime.
pub const SERVER_THREAD: &str = "qxp-server";

pub struct ServerProcess {
    runtime: Option<tokio::runtime::Runtime>,
    pub planes: Option<Planes>,
}

impl ServerProcess {
    /// Starts the planes on a new runtime.
    pub async fn start(options: Options) -> Self {
        tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name(SERVER_THREAD)
                .enable_all()
                .build()
                .unwrap();
            let planes = runtime.block_on(Planes::start(options));
            Self {
                runtime: Some(runtime),
                planes: Some(planes),
            }
        })
        .await
        .unwrap()
    }

    pub fn planes(&self) -> &Planes {
        self.planes.as_ref().unwrap()
    }

    /// Writes the Guichet's pending sessions and login weeks now.
    pub async fn flush_account_writes(&self) {
        let guichet = self.planes().guichet.clone();
        let runtime = self.runtime.as_ref().unwrap().handle().clone();
        runtime.spawn(async move { guichet.flush_account_writes().await.unwrap() }).await.unwrap();
    }

    /// Stops the server as on SIGTERM: the Guichet writes its pending
    /// sessions, then every task is dropped, so every listener and
    /// connection closes. Returns what a restart needs (the database, the
    /// key directory and the addresses).
    pub async fn stop(mut self) -> (Database, PathBuf, Ports) {
        let planes = self.planes.take().unwrap();
        let runtime = self.runtime.take().unwrap();
        let kept = (planes.database.clone(), planes.key_dir.clone(), planes.ports);
        tokio::task::spawn_blocking(move || {
            runtime.block_on(async move {
                planes.guichet.flush_account_writes().await.unwrap();
                drop(planes);
            });
            runtime.shutdown_timeout(Duration::from_secs(10));
        })
        .await
        .unwrap();
        kept
    }

    /// Restarts the server on the same database, keys and addresses.
    pub async fn restart(self, options: Options) -> Self {
        let (database, key_dir, ports) = self.stop().await;
        Self::start(Options {
            existing: Some((database, key_dir)),
            ports: Some(ports),
            ..options
        })
        .await
    }

    /// Stops the server and drops its database.
    pub async fn cleanup(self) {
        let (database, key_dir, _) = self.stop().await;
        database.drop().await;
        let _ = std::fs::remove_dir_all(&key_dir);
    }
}

impl Drop for ServerProcess {
    /// A test that panics still stops its server (never a runtime dropped
    /// inside the test's runtime).
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            drop(self.planes.take());
            runtime.shutdown_background();
        }
    }
}

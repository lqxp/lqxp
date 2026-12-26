//! Platform abstraction of the client: WebSocket, HTTP GET, clock, sleep.
//! Implemented natively (tokio) for tests and native clients, and with the
//! browser APIs in the WebAssembly worker. Everything above this trait is
//! shared code.

use async_trait::async_trait;
use futures::future::LocalBoxFuture;

use crate::{CoreError, Result};

/// Longest wait for a public document, applied by each platform with its
/// real clock: every WASM call is serialised, so a held response would
/// stall sending and the feed.
pub const HTTP_TIMEOUT_MS: u64 = 30_000;
/// Largest public document read; a page of 1 024 log entries stays below
/// 4 MiB.
pub const HTTP_MAX_BODY: usize = 8 << 20;

/// One WebSocket connection carrying binary frames only.
#[async_trait(?Send)]
pub trait Socket {
    /// Sends one binary frame.
    async fn send(&mut self, frame: Vec<u8>) -> Result<()>;
    /// Next binary frame; `Ok(None)` when the peer closed; `Err(Timeout)`
    /// after `timeout_ms` without any frame (a ping seen restarts it).
    async fn recv(&mut self, timeout_ms: u64) -> Result<Option<Vec<u8>>>;
    /// Closes the connection.
    async fn close(&mut self);
}

/// Platform services.
#[async_trait(?Send)]
pub trait Platform {
    /// Opens a WebSocket with the `qxp.2` sub-protocol.
    async fn connect(&self, url: &str) -> Result<Box<dyn Socket>>;
    /// HTTP GET of a public document (transparency log). Gives up after
    /// [`HTTP_TIMEOUT_MS`] and should not read more than [`HTTP_MAX_BODY`].
    async fn http_get(&self, url: &str) -> Result<Vec<u8>>;
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
    /// Sleeps.
    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()>;
    /// What the sockets show of the control frames (native: seen).
    fn control_frames(&self) -> super::feedconn::ControlFrames {
        super::feedconn::ControlFrames::Seen
    }
    /// Called during a proof of work after each evaluation, with the count
    /// so far and the `2^bits` expected, so a user interface can show that
    /// the device is working (the solve blocks the client meanwhile).
    fn pow_progress(&self, _tried: u64, _expected: u64) {}
}

/// UTC day number (days since 1970-01-01).
#[must_use]
pub fn day_of(ms: u64) -> u32 {
    u32::try_from(ms / 86_400_000).unwrap_or(u32::MAX)
}

/// [`Platform::http_get`], refusing a body over [`HTTP_MAX_BODY`].
///
/// # Errors
/// A body over the cap, or the platform's error.
pub async fn http_get(platform: &dyn Platform, url: &str) -> Result<Vec<u8>> {
    let body = platform.http_get(url).await?;
    if body.len() > HTTP_MAX_BODY {
        return Err(CoreError::Network("response too large"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use super::*;

    /// A server answering `body` bytes.
    struct Sized {
        body: usize,
    }

    #[async_trait(?Send)]
    impl Platform for Sized {
        async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
            Err(CoreError::Network("offline"))
        }
        async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
            Ok(vec![0; self.body])
        }
        fn now_ms(&self) -> u64 {
            0
        }
        fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    fn poll_once(platform: &Sized) -> Poll<Result<Vec<u8>>> {
        let get = http_get(platform, "https://qxp.test/v2/vitrine/head");
        std::pin::pin!(get).as_mut().poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn public_documents_are_bounded_in_size() {
        assert!(matches!(poll_once(&Sized { body: HTTP_MAX_BODY + 1 }), Poll::Ready(Err(CoreError::Network(_)))));
        assert_eq!(poll_once(&Sized { body: 16 }), Poll::Ready(Ok(vec![0; 16])));
    }
}

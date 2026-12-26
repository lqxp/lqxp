//! Log capture for the tests that search the server's logs: every
//! `tracing` event, split by the kind of thread that wrote it (server
//! runtimes of [`super::process`] are named [`SERVER_THREAD`]).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;

use super::process::SERVER_THREAD;

/// Log output: the server through the filter of `qxp`, the server
/// without it, the clients.
#[derive(Default)]
pub struct Logs {
    pub server: Mutex<Vec<u8>>,
    pub server_unfiltered: Mutex<Vec<u8>>,
    pub client: Mutex<Vec<u8>>,
}

#[derive(Clone, Copy)]
enum Sink {
    Server,
    ServerUnfiltered,
    Client,
}

struct LogWriter {
    logs: Arc<Logs>,
    sink: Sink,
}

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let sink = match self.sink {
            Sink::Server => &self.logs.server,
            Sink::ServerUnfiltered => &self.logs.server_unfiltered,
            Sink::Client => &self.logs.client,
        };
        sink.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Installs the capture as the global subscriber: server threads log
/// through the filter `qxp` installs, with RUST_LOG=trace, and (positive
/// control) at plain trace; client threads at plain trace. Once per test
/// binary.
pub fn capture() -> Arc<Logs> {
    use tracing_subscriber::filter::{filter_fn, FilterExt};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer;
    fn on_server() -> bool {
        std::thread::current().name().is_some_and(|n| n.starts_with(SERVER_THREAD))
    }
    let logs = Arc::new(Logs::default());
    let writer = |sink: Sink| {
        let logs = logs.clone();
        move || LogWriter { logs: logs.clone(), sink }
    };
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer(Sink::Server))
                .with_filter(qxp_planes::log_filter("trace").and(filter_fn(|_| on_server()))),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer(Sink::ServerUnfiltered))
                .with_filter(filter_fn(|_| on_server())),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer(Sink::Client))
                .with_filter(filter_fn(|_| !on_server())),
        )
        .try_init()
        .expect("first subscriber of this test binary");
    logs
}

/// Every way a 32- or 16-byte value could be printed in a log line or a
/// row: hex (both cases), base64 (both alphabets) and a `Debug` byte list.
pub fn renderings(bytes: &[u8]) -> Vec<String> {
    let hex = hex::encode(bytes);
    let head = &bytes[..16.min(bytes.len())];
    let mut out = vec![
        hex.clone(),
        hex.to_uppercase(),
        B64.encode(bytes).trim_end_matches('=').to_owned(),
        B64URL.encode(bytes),
        head.iter().map(u8::to_string).collect::<Vec<_>>().join(", "),
    ];
    // A watch entry prefix, as the integer it is on the wire.
    if let Ok(prefix) = <[u8; 8]>::try_from(bytes) {
        out.push(u64::from_be_bytes(prefix).to_string());
    }
    out
}

/// The renderings of `values` found in `text`.
pub fn found(text: &str, values: &[Vec<u8>]) -> Vec<String> {
    values.iter().flat_map(|v| renderings(v)).filter(|r| text.contains(r.as_str())).collect()
}

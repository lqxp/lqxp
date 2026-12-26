//! WebSocket transport of the planes: sub-protocol `qxp.2`,
//! binary frames only, `Origin` allowlist, budgets (first message of
//! at most 4 096 bytes within 5 s; the first flight is exactly one `HELLO`
//! alone at the 512-byte tier, otherwise the connection is closed without
//! an answer), and the Noise hybridNK responder of the request planes.

use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::SinkExt;
use qxp_core::client::rpc::plane_name;
use qxp_core::noise::{Channel, Responder, StaticKeys};
use qxp_wire::body::{ErrorBody, ErrorCode, Hello, Welcome};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane, PROTOCOL_VERSION, SUBPROTOCOL, TIERS};

/// Budget of the first message.
pub const FIRST_MESSAGE_MAX: usize = 4_096;
pub const FIRST_MESSAGE_TIMEOUT_MS: u64 = 5_000;
/// Timeout of a single send (a client that does not read is dropped).
pub const SEND_TIMEOUT_MS: u64 = 10_000;
/// Read buffer of a WebSocket, grown on demand up to the largest frame.
/// The default of 128 KiB was allocated per connection: about 149 KiB of
/// resident memory per idle feed connection, 1.5 GB for 10 000.
pub const READ_BUFFER: usize = 4 * 1024;
/// Frames are written to the socket once this much is buffered...
pub const WRITE_BUFFER: usize = 64 * 1024;
/// ...and never more than this is held for one connection: a client that
/// does not read makes `send` wait (then time out), the server does not
/// keep its feed in memory (load test finding: the WebSocket default is
/// unbounded).
pub const MAX_WRITE_BUFFER: usize = 256 * 1024;
/// Largest frame of a request plane: largest tier plus the AEAD tag.
pub const RPC_MAX_FRAME: usize = 61_440 + 16;
/// Largest frame a feed client may send: its `WATCH_*` batches
/// use the largest tier.
pub const FEED_MAX_FRAME: usize = 61_440;

/// Checks the upgrade request: `qxp.2` offered, `Origin` allowed or absent.
pub fn check_upgrade(headers: &HeaderMap, allowed_origins: &[String]) -> Result<(), StatusCode> {
    let offers_qxp2 = headers
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|p| p.trim() == SUBPROTOCOL);
    if !offers_qxp2 {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Some(origin) = headers.get("origin") {
        let origin = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        if !allowed_origins.iter().any(|o| o == origin) {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

/// Answer to an upgrade while every connection slot of the endpoint is
/// taken.
#[must_use]
pub fn busy() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "5")]).into_response()
}

/// Result of waiting for a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Recv {
    Frame(Vec<u8>),
    Closed,
    Timeout,
    /// Text frame or transport error: the connection must be closed.
    Bad,
}

/// A WebSocket connection carrying binary frames.
pub struct Conn {
    socket: WebSocket,
    /// Last frame received from the client (a pong included).
    heard: Instant,
    /// Last binary frame the socket accepted.
    sent: Instant,
}

impl Conn {
    #[must_use]
    pub fn new(socket: WebSocket) -> Self {
        Self {
            socket,
            heard: Instant::now(),
            sent: Instant::now(),
        }
    }

    pub async fn recv(&mut self, timeout_ms: u64) -> Recv {
        self.recv_until(tokio::time::Instant::now() + Duration::from_millis(timeout_ms)).await
    }

    /// Waits for a binary frame until `deadline`. Pings and pongs are
    /// absorbed without moving it: otherwise a client pinging every few
    /// seconds would hold the connection without ever sending a frame.
    pub async fn recv_until(&mut self, deadline: tokio::time::Instant) -> Recv {
        loop {
            let next = tokio::time::timeout_at(deadline, self.socket.recv()).await;
            if matches!(next, Ok(Some(Ok(_)))) {
                self.heard = Instant::now();
            }
            return match next {
                Err(_) => Recv::Timeout,
                Ok(None | Some(Ok(Message::Close(_)))) => Recv::Closed,
                Ok(Some(Ok(Message::Binary(bytes)))) => Recv::Frame(bytes.into()),
                // Pings are answered by the WebSocket layer.
                Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
                Ok(Some(Ok(Message::Text(_)) | Err(_))) => Recv::Bad,
            };
        }
    }

    /// Time since the client last sent anything.
    #[must_use]
    pub fn silence(&self) -> Duration {
        self.heard.elapsed()
    }

    /// Time since a binary frame was last accepted by the socket. A slow
    /// reader answers pings late, behind the data queued before them; a
    /// dead one stops accepting data and `send` times out.
    #[must_use]
    pub fn since_sent(&self) -> Duration {
        self.sent.elapsed()
    }

    /// Sends an empty WebSocket ping (RFC 6455 §5.5.2); false when the
    /// client is gone or too slow.
    pub async fn ping(&mut self) -> bool {
        matches!(
            tokio::time::timeout(Duration::from_millis(SEND_TIMEOUT_MS), self.socket.send(Message::Ping(Bytes::new()))).await,
            Ok(Ok(()))
        )
    }

    /// Sends one binary frame; false when the client is gone or too slow.
    pub async fn send(&mut self, frame: impl Into<Bytes>) -> bool {
        let ok = matches!(
            tokio::time::timeout(Duration::from_millis(SEND_TIMEOUT_MS), self.socket.send(Message::Binary(frame.into()))).await,
            Ok(Ok(()))
        );
        if ok {
            self.sent = Instant::now();
        }
        ok
    }

    /// Queues one binary frame without flushing: frames go out together
    /// once [`WRITE_BUFFER`] is reached or at the next [`Self::flush`] or
    /// [`Self::send`]. False when the client is gone or too slow.
    pub async fn queue(&mut self, frame: impl Into<Bytes>) -> bool {
        matches!(
            tokio::time::timeout(Duration::from_millis(SEND_TIMEOUT_MS), self.socket.feed(Message::Binary(frame.into()))).await,
            Ok(Ok(()))
        )
    }

    /// Writes out the queued frames; false when the client is gone or too slow.
    pub async fn flush(&mut self) -> bool {
        let ok = matches!(
            tokio::time::timeout(Duration::from_millis(SEND_TIMEOUT_MS), self.socket.flush()).await,
            Ok(Ok(()))
        );
        if ok {
            self.sent = Instant::now();
        }
        ok
    }

    pub async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_millis(1_000), self.socket.send(Message::Close(None))).await;
    }
}

/// Validates the first flight: exactly one `HELLO` record, alone, in a
/// 512-byte message, for `plane`, accepting version 2. Returns its rid.
#[must_use]
pub fn parse_first_flight(msg: &[u8], plane: Plane) -> Option<u64> {
    if msg.len() != TIERS[0] {
        return None;
    }
    let parsed = decode_message(msg, Direction::ClientToServer).ok()?;
    if parsed.len() != 1 {
        return None;
    }
    let first = parsed.first()?;
    if first.op != op::HELLO {
        return None;
    }
    let hello = Hello::decode(first.body).ok()?;
    if hello.plane != plane || hello.version_min > PROTOCOL_VERSION || hello.version_max < PROTOCOL_VERSION {
        return None;
    }
    // Unknown optional records are skipped by the decoder: require the
    // canonical encoding (the HELLO then normative padding, nothing else).
    let mut canonical = MessageBuilder::new(Direction::ClientToServer);
    canonical.push(op::HELLO, first.flags, first.rid, first.body).ok()?;
    if canonical.finish().ok()? != msg {
        return None;
    }
    Some(first.rid)
}

/// One-record server message (padded to its tier).
pub fn reply(code: u8, rid: u64, body: &[u8]) -> Option<Vec<u8>> {
    let mut builder = MessageBuilder::new(Direction::ServerToClient);
    builder.push(code, Flags::NONE, rid, body).ok()?;
    builder.finish().ok()
}

/// `ERROR` answers built since start, by code (index = code value; a
/// count, nothing about whom or what).
pub static ERRORS_SENT: [std::sync::atomic::AtomicU64; 16] = [const { std::sync::atomic::AtomicU64::new(0) }; 16];

/// `ERROR` answers of `code` given since start, all planes together.
#[must_use]
pub fn errors_sent(code: ErrorCode) -> u64 {
    ERRORS_SENT[usize::from(code as u16).min(ERRORS_SENT.len() - 1)].load(std::sync::atomic::Ordering::Relaxed)
}

/// An `ERROR` message, counted. Never reflects request content.
#[must_use]
pub fn error_message(rid: u64, code: ErrorCode, retry_after_ms: u32) -> Vec<u8> {
    ERRORS_SENT[usize::from(code as u16).min(ERRORS_SENT.len() - 1)].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let body = ErrorBody::new(code, retry_after_ms).encode();
    // ERROR fits the smallest tier: cannot fail.
    reply(op::ERROR, rid, &body).unwrap_or_default()
}

/// The `WELCOME` message answering a `HELLO`.
#[must_use]
pub fn welcome_message(rid: u64, welcome: &Welcome) -> Vec<u8> {
    reply(op::WELCOME, rid, &welcome.encode()).unwrap_or_default()
}

/// A request plane connection after the handshake.
pub struct NoiseConn {
    pub conn: Conn,
    pub channel: Channel,
}

/// A request record, owned.
#[derive(Debug, Clone)]
pub struct Request {
    pub op: u8,
    pub rid: u64,
    pub body: Vec<u8>,
}

/// What the next request frame contained.
pub enum NextRequest {
    Records(Vec<Request>),
    /// Closed, timed out or invalid: close without answering.
    End,
}

/// Runs the responder side of the handshake. Any deviation closes the
/// connection without an answer (no oracle on the static key).
pub async fn accept_noise(mut conn: Conn, plane: Plane, keys: &StaticKeys, welcome: &Welcome) -> Option<NoiseConn> {
    let Recv::Frame(first) = conn.recv(FIRST_MESSAGE_TIMEOUT_MS).await else {
        conn.close().await;
        return None;
    };
    if first.len() > FIRST_MESSAGE_MAX {
        conn.close().await;
        return None;
    }
    let mut responder = Responder::new(plane_name(plane), keys).ok()?;
    let welcome = *welcome;
    // ML-KEM decapsulation, encapsulation and X25519 off the async workers.
    let done = crate::offload_or_shed(move || {
        let payload = responder.read_first(&first).ok()?;
        let rid = parse_first_flight(&payload, plane)?;
        responder.write_second(&welcome_message(rid, &welcome)).ok()
    })
    .await
    .ok()
    .flatten()
    .flatten();
    let Some((second, channel)) = done else {
        conn.close().await;
        return None;
    };
    if !conn.send(second).await {
        return None;
    }
    Some(NoiseConn { conn, channel })
}

impl NoiseConn {
    /// Next request message, received before `deadline`: decrypted,
    /// decoded, every record of `plane`.
    pub async fn next(&mut self, plane: Plane, deadline: tokio::time::Instant) -> NextRequest {
        let Recv::Frame(frame) = self.conn.recv_until(deadline).await else {
            return NextRequest::End;
        };
        let Ok(plain) = self.channel.open(&frame) else {
            return NextRequest::End;
        };
        let Ok(parsed) = decode_message(&plain, Direction::ClientToServer) else {
            return NextRequest::End;
        };
        let mut out = Vec::with_capacity(parsed.len());
        for record in parsed.records() {
            match Plane::of_code(record.op) {
                Some(p) if p == plane || p == Plane::Common => {}
                // Never two planes on one connection.
                _ => return NextRequest::End,
            }
            out.push(Request {
                op: record.op,
                rid: record.rid,
                body: record.body.to_vec(),
            });
        }
        NextRequest::Records(out)
    }

    /// Encrypts and sends a server message.
    pub async fn send(&mut self, msg: &[u8]) -> bool {
        match self.channel.seal(msg) {
            Ok(frame) => self.conn.send(frame).await,
            Err(_) => false,
        }
    }

    #[must_use]
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.channel.handshake_hash()
    }
}

/// `WELCOME` of a plane.
#[must_use]
pub fn plane_welcome(max_tier: usize, credits: u32, checkpoint_interval_ms: u32, config_digest: [u8; 32]) -> Welcome {
    Welcome {
        version: PROTOCOL_VERSION,
        features: 0,
        server_time_ms: crate::now_ms(),
        max_tier: u32::try_from(max_tier).unwrap_or(u32::MAX),
        credits,
        checkpoint_interval_ms,
        config_digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qxp_core::client::rpc::hello_message;

    #[test]
    fn every_error_answer_is_counted_by_code() {
        let (expired, quota) = (errors_sent(ErrorCode::Expired), errors_sent(ErrorCode::Quota));
        for _ in 0..3 {
            assert!(!error_message(1, ErrorCode::Expired, 0).is_empty());
        }
        // Other tests of this binary may count concurrently: at least.
        assert!(errors_sent(ErrorCode::Expired) >= expired + 3);
        assert!(errors_sent(ErrorCode::Quota) >= quota);
    }

    #[test]
    fn first_flight_must_be_exactly_one_hello() {
        let hello = hello_message(Plane::Poste).unwrap();
        assert_eq!(parse_first_flight(&hello, Plane::Poste), Some(1));
        // Wrong plane.
        assert_eq!(parse_first_flight(&hello, Plane::Guichet), None);
        // A PING beside the HELLO.
        let mut b = MessageBuilder::new(Direction::ClientToServer);
        let h = Hello {
            version_min: 2,
            version_max: 2,
            features: 0,
            plane: Plane::Poste,
        };
        b.push(op::HELLO, Flags::must_understand(), 1, &h.encode()).unwrap();
        b.push(op::PING, Flags::NONE, 2, &[0u8; 8]).unwrap();
        assert_eq!(parse_first_flight(&b.finish().unwrap(), Plane::Poste), None);
        // HELLO at a larger tier.
        let mut b = MessageBuilder::new(Direction::ClientToServer);
        b.push(op::HELLO, Flags::must_understand(), 1, &h.encode()).unwrap();
        assert_eq!(parse_first_flight(&b.finish_at_least(4_608).unwrap(), Plane::Poste), None);
        // Version range without 2.
        let old = Hello {
            version_min: 1,
            version_max: 1,
            ..h
        };
        let mut b = MessageBuilder::new(Direction::ClientToServer);
        b.push(op::HELLO, Flags::must_understand(), 1, &old.encode()).unwrap();
        assert_eq!(parse_first_flight(&b.finish().unwrap(), Plane::Poste), None);
        // Truncated.
        assert_eq!(parse_first_flight(&hello[..511], Plane::Poste), None);
    }

    #[tokio::test]
    async fn queued_frames_leave_together_at_the_flush_in_order() {
        use axum::extract::ws::WebSocketUpgrade;
        use futures::StreamExt;
        use std::sync::{Arc, Mutex};
        use tokio_tungstenite::tungstenite::Message as ClientMessage;

        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let go = Arc::new(Mutex::new(Some(go_rx)));
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(move |ws: WebSocketUpgrade| {
                let go = go.lock().unwrap().take();
                async move {
                    ws.write_buffer_size(WRITE_BUFFER).on_upgrade(move |socket| async move {
                        let mut conn = Conn::new(socket);
                        for i in 0..3u8 {
                            assert!(conn.queue(vec![i; 600]).await);
                        }
                        go.unwrap().await.unwrap();
                        assert!(conn.flush().await);
                        conn.close().await;
                    })
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/")).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), ws.next()).await.is_err(),
            "a queued frame left before the flush"
        );
        go_tx.send(()).unwrap();
        for i in 0..3u8 {
            match ws.next().await {
                Some(Ok(ClientMessage::Binary(frame))) => assert_eq!(frame, vec![i; 600]),
                other => panic!("frame {i}: {other:?}"),
            }
        }
    }

    #[test]
    fn upgrade_requires_subprotocol_and_allowed_origin() {
        let mut h = HeaderMap::new();
        assert_eq!(check_upgrade(&h, &[]), Err(StatusCode::BAD_REQUEST));
        h.insert("sec-websocket-protocol", "chat, qxp.2".parse().unwrap());
        assert_eq!(check_upgrade(&h, &[]), Ok(()));
        h.insert("origin", "https://evil.example".parse().unwrap());
        assert_eq!(check_upgrade(&h, &["https://qxp.example".into()]), Err(StatusCode::FORBIDDEN));
        h.insert("origin", "https://qxp.example".parse().unwrap());
        assert_eq!(check_upgrade(&h, &["https://qxp.example".into()]), Ok(()));
        h.insert("sec-websocket-protocol", "qxp.20".parse().unwrap());
        assert_eq!(check_upgrade(&h, &["https://qxp.example".into()]), Err(StatusCode::BAD_REQUEST));
    }
}

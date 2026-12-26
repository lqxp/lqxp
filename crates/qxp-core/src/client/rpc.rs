//! Request/response connection over the inner Noise channel (Guichet and
//! Poste request planes). The first flight is exactly one `HELLO`,
//! alone, at the 512-byte tier, inside Noise message 1; `WELCOME` comes back
//! in Noise message 2; operations start only after that.

use qxp_wire::body::{ErrorBody, ErrorCode, Hello, Welcome};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane, PROTOCOL_VERSION};

pub use qxp_wire::{PROTOCOL_VERSION as WIRE_VERSION, SUBPROTOCOL};

use super::transport::{Platform, Socket};
use crate::noise::{Channel, Initiator, StaticPublic};
use crate::{CoreError, Result};

/// Timeout of a single request.
pub const REQUEST_TIMEOUT_MS: u64 = 30_000;
/// Timeout of the handshake reply.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 10_000;

/// Plane name bound into the Noise prologue.
#[must_use]
pub const fn plane_name(plane: Plane) -> &'static str {
    match plane {
        Plane::Guichet => "guichet",
        Plane::Poste => "poste",
        Plane::Studio => "studio",
        Plane::Common => "common",
    }
}

/// The `HELLO` message of a client (512-byte tier).
pub fn hello_message(plane: Plane) -> Result<Vec<u8>> {
    let mut builder = MessageBuilder::new(Direction::ClientToServer);
    let hello = Hello {
        version_min: PROTOCOL_VERSION,
        version_max: PROTOCOL_VERSION,
        features: 0,
        plane,
    };
    builder.push(op::HELLO, Flags::must_understand(), 1, &hello.encode())?;
    let msg = builder.finish()?;
    if msg.len() != qxp_wire::TIERS[0] {
        return Err(CoreError::Invalid);
    }
    Ok(msg)
}

/// Parses a `WELCOME` message (exactly one `WELCOME` record).
pub fn parse_welcome(msg: &[u8]) -> Result<Welcome> {
    let parsed = decode_message(msg, Direction::ServerToClient)?;
    let first = parsed.first().ok_or(CoreError::Invalid)?;
    if parsed.len() != 1 {
        return Err(CoreError::Invalid);
    }
    match first.op {
        op::WELCOME => {
            let welcome = Welcome::decode(first.body)?;
            if welcome.version != PROTOCOL_VERSION {
                return Err(CoreError::Remote(qxp_wire::body::ErrorCode::Upgrade as u16));
            }
            Ok(welcome)
        }
        op::ERROR => Err(CoreError::Remote(ErrorBody::decode(first.body)?.code)),
        _ => Err(CoreError::Invalid),
    }
}

/// An established request connection.
pub struct Rpc {
    socket: Box<dyn Socket>,
    channel: Channel,
    next_rid: u64,
    pub welcome: Welcome,
}

/// A response record, owned.
#[derive(Debug, Clone)]
pub struct Response {
    pub op: u8,
    pub body: Vec<u8>,
}

impl Rpc {
    /// Connects, runs the Noise handshake against the pinned static key and
    /// exchanges `HELLO`/`WELCOME`.
    pub async fn open(platform: &dyn Platform, url: &str, plane: Plane, server: &StaticPublic) -> Result<Self> {
        let mut socket = platform.connect(url).await?;
        let mut initiator = Initiator::new(plane_name(plane), server)?;
        let first = initiator.write_first(&hello_message(plane)?)?;
        socket.send(first).await?;
        let second = socket
            .recv(HANDSHAKE_TIMEOUT_MS)
            .await?
            .ok_or(CoreError::Network("closed during handshake"))?;
        let (payload, channel) = initiator.read_second(&second)?;
        let welcome = parse_welcome(&payload)?;
        Ok(Self {
            socket,
            channel,
            next_rid: 2,
            welcome,
        })
    }

    /// Handshake hash of the channel (session binding).
    #[must_use]
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.channel.handshake_hash()
    }

    /// Sends one request and waits for the record answering it.
    pub async fn call(&mut self, code: u8, body: &[u8]) -> Result<Response> {
        self.exchange(code, body, 1).await?.pop().ok_or(CoreError::Invalid)
    }

    /// Sends one request answered by up to `max` records, one per message,
    /// the last one flagged `END`.
    pub async fn call_until_end(&mut self, code: u8, body: &[u8], max: usize) -> Result<Vec<Response>> {
        self.exchange(code, body, max).await
    }

    async fn exchange(&mut self, code: u8, body: &[u8], max: usize) -> Result<Vec<Response>> {
        let rid = self.next_rid;
        self.next_rid += 1;
        let mut builder = MessageBuilder::new(Direction::ClientToServer);
        builder.push(code, Flags::NONE, rid, body)?;
        let msg = builder.finish()?;
        let frame = self.channel.seal(&msg)?;
        self.socket.send(frame).await?;
        let mut answers = Vec::new();
        loop {
            let frame = self
                .socket
                .recv(REQUEST_TIMEOUT_MS)
                .await?
                .ok_or(CoreError::Network("closed"))?;
            let plain = self.channel.open(&frame)?;
            let parsed = decode_message(&plain, Direction::ServerToClient)?;
            for record in parsed.records() {
                if record.op == op::ERROR {
                    let err = ErrorBody::decode(record.body)?;
                    if record.rid == rid || record.rid == 0 {
                        if err.code == ErrorCode::PowRequired as u16 {
                            // The difficulty travels in `retry_after_ms`.
                            let bits = u8::try_from(err.retry_after_ms).unwrap_or(u8::MAX);
                            return Err(CoreError::PowRequired(bits));
                        }
                        return Err(CoreError::Remote(err.code));
                    }
                    continue;
                }
                if record.op == op::GOAWAY {
                    return Err(CoreError::Network("goaway"));
                }
                if record.rid == rid {
                    answers.push(Response {
                        op: record.op,
                        body: record.body.to_vec(),
                    });
                    if max == 1 || record.flags.is_end() {
                        return Ok(answers);
                    }
                    if answers.len() >= max {
                        return Err(CoreError::Invalid);
                    }
                }
            }
        }
    }

    /// Sends one record without waiting for an answer (planes that push
    /// records, the Studio). Returns its rid.
    pub async fn push(&mut self, code: u8, body: &[u8]) -> Result<u64> {
        let rid = self.next_rid;
        self.next_rid += 1;
        let mut builder = MessageBuilder::new(Direction::ClientToServer);
        builder.push(code, Flags::NONE, rid, body)?;
        let frame = self.channel.seal(&builder.finish()?)?;
        self.socket.send(frame).await?;
        Ok(rid)
    }

    /// Next server message, decrypted (not decoded); `None` when the
    /// server closed, `Err(Timeout)` after `timeout_ms` of silence.
    pub async fn receive(&mut self, timeout_ms: u64) -> Result<Option<Vec<u8>>> {
        match self.socket.recv(timeout_ms).await? {
            Some(frame) => Ok(Some(self.channel.open(&frame)?)),
            None => Ok(None),
        }
    }

    /// Whether the server closed the connection, or sent something nobody
    /// asked for (a GOAWAY), while it sat idle. Looks only at what already
    /// arrived; a link that died without a word is not seen here.
    pub async fn closed_while_idle(&mut self) -> bool {
        !matches!(self.socket.recv(0).await, Err(CoreError::Timeout))
    }

    /// Closes the connection (the Guichet connection is never kept open).
    pub async fn close(mut self) {
        self.socket.close().await;
    }
}

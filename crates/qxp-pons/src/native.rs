//! The `NativeTor` stream type: app members reach Pons over one reliable
//! byte stream (TLS 1.3 through Tor in production, ALPN `qxp-media/1`)
//! instead of WebRTC over UDP, because Tor carries TCP only. They send and
//! receive whole SFrame frames; Pons forwards them to the other members,
//! as RTP for browsers.
//!
//! Records are `type:u8 len:u24 body`, big-endian. The first record from
//! the member is `HELLO` with the token Pons handed out at admission; Pons
//! closes the stream on anything else, on a length above [`MAX_RECORD`] and
//! on a record that does not parse.

use std::sync::Arc;
use std::time::Duration;

use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{PeerNo, StreamId, TrackKind};

/// Largest record body: a video key frame of the highest layer.
pub const MAX_RECORD: usize = 131_072;
/// Largest payload that goes on to browsers as one datagram: that of every
/// sound frame.
pub const MAX_PACKET: usize = 1_200;
/// Time a connection has to present its token.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Sending tracks per native member (microphone, camera, screen and its audio).
pub const MAX_TRACKS: usize = 4;

const HELLO: u8 = 0x01;
const TRACK: u8 = 0x02;
const FRAME: u8 = 0x03;
const CHANNEL: u8 = 0x04;
const KEYFRAME: u8 = 0x05;
const FRAME_DOWN: u8 = 0x81;
const CHANNEL_DOWN: u8 = 0x82;
const KEYFRAME_DOWN: u8 = 0x83;

/// `Down::Frame` flag: the payload is one RTP payload of a WebRTC sender
/// (a piece of a frame, codec-packetized), not a whole frame.
pub const FLAG_PACKET: u8 = 0b01;
/// `Down::Frame` flag: RTP marker bit (last packet of a frame).
pub const FLAG_MARKER: u8 = 0b10;

/// What a native member presents to attach: `id` finds the member, `secret`
/// is compared in constant time.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeToken {
    pub id: [u8; 16],
    pub secret: [u8; 16],
}

impl std::fmt::Debug for NativeToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeToken(..)")
    }
}

impl NativeToken {
    pub(crate) fn secret_matches(&self, other: &[u8; 16]) -> bool {
        self.secret.ct_eq(other).into()
    }
}

/// Member to Pons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Up {
    Hello(NativeToken),
    /// Declares a sending track; `layers` is 1 for audio, 1 to 3 for video.
    Track { track: u8, kind: TrackKind, layers: u8 },
    /// One encrypted frame; on a sound track at most [`MAX_PACKET`] bytes.
    Frame { track: u8, layer: u8, timestamp: u32, payload: Vec<u8> },
    /// A data-channel message (frame statement).
    Channel(Vec<u8>),
    /// Asks the sender of `stream` for a key frame.
    Keyframe { stream: StreamId },
}

/// Pons to member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Down {
    Frame { stream: StreamId, layer: u8, flags: u8, seq: u16, timestamp: u32, payload: Arc<[u8]> },
    Channel { sender: PeerNo, data: Vec<u8> },
    Keyframe { track: u8, layer: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed native record")]
pub struct Malformed;

fn record(kind: u8, body_len: usize) -> Vec<u8> {
    let mut r = Vec::with_capacity(4 + body_len);
    r.push(kind);
    r.extend_from_slice(&(body_len as u32).to_be_bytes()[1..]);
    r
}

fn kind_byte(kind: TrackKind) -> u8 {
    match kind {
        TrackKind::Audio => 0,
        TrackKind::Video => 1,
    }
}

impl Up {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Hello(t) => {
                let mut r = record(HELLO, 32);
                r.extend_from_slice(&t.id);
                r.extend_from_slice(&t.secret);
                r
            }
            Self::Track { track, kind, layers } => {
                let mut r = record(TRACK, 3);
                r.extend_from_slice(&[*track, kind_byte(*kind), *layers]);
                r
            }
            Self::Frame { track, layer, timestamp, payload } => {
                let mut r = record(FRAME, 6 + payload.len());
                r.extend_from_slice(&[*track, *layer]);
                r.extend_from_slice(&timestamp.to_be_bytes());
                r.extend_from_slice(payload);
                r
            }
            Self::Channel(data) => {
                let mut r = record(CHANNEL, data.len());
                r.extend_from_slice(data);
                r
            }
            Self::Keyframe { stream } => {
                let mut r = record(KEYFRAME, 4);
                r.extend_from_slice(&stream.0.to_be_bytes());
                r
            }
        }
    }

    pub fn decode(kind: u8, body: &[u8]) -> Result<Self, Malformed> {
        match (kind, body.len()) {
            (HELLO, 32) => {
                let (id, secret) = body.split_at(16);
                Ok(Self::Hello(NativeToken {
                    id: id.try_into().map_err(|_| Malformed)?,
                    secret: secret.try_into().map_err(|_| Malformed)?,
                }))
            }
            (TRACK, 3) => {
                let kind = match body[1] {
                    0 => TrackKind::Audio,
                    1 => TrackKind::Video,
                    _ => return Err(Malformed),
                };
                Ok(Self::Track { track: body[0], kind, layers: body[2] })
            }
            (FRAME, 7..) => Ok(Self::Frame {
                track: body[0],
                layer: body[1],
                timestamp: u32::from_be_bytes([body[2], body[3], body[4], body[5]]),
                payload: body[6..].to_vec(),
            }),
            (CHANNEL, 1..) => Ok(Self::Channel(body.to_vec())),
            (KEYFRAME, 4) => Ok(Self::Keyframe { stream: StreamId(u32::from_be_bytes([body[0], body[1], body[2], body[3]])) }),
            _ => Err(Malformed),
        }
    }
}

impl Down {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Frame { stream, layer, flags, seq, timestamp, payload } => {
                let mut r = record(FRAME_DOWN, 12 + payload.len());
                r.extend_from_slice(&stream.0.to_be_bytes());
                r.extend_from_slice(&[*layer, *flags]);
                r.extend_from_slice(&seq.to_be_bytes());
                r.extend_from_slice(&timestamp.to_be_bytes());
                r.extend_from_slice(payload);
                r
            }
            Self::Channel { sender, data } => {
                let mut r = record(CHANNEL_DOWN, 4 + data.len());
                r.extend_from_slice(&sender.0.to_be_bytes());
                r.extend_from_slice(data);
                r
            }
            Self::Keyframe { track, layer } => {
                let mut r = record(KEYFRAME_DOWN, 2);
                r.extend_from_slice(&[*track, *layer]);
                r
            }
        }
    }

    pub fn decode(kind: u8, body: &[u8]) -> Result<Self, Malformed> {
        let be32 = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        match (kind, body.len()) {
            (FRAME_DOWN, 13..) => Ok(Self::Frame {
                stream: StreamId(be32(&body[0..4])),
                layer: body[4],
                flags: body[5],
                seq: u16::from_be_bytes([body[6], body[7]]),
                timestamp: be32(&body[8..12]),
                payload: body[12..].into(),
            }),
            (CHANNEL_DOWN, 5..) => Ok(Self::Channel { sender: PeerNo(be32(&body[0..4])), data: body[4..].to_vec() }),
            (KEYFRAME_DOWN, 2) => Ok(Self::Keyframe { track: body[0], layer: body[1] }),
            _ => Err(Malformed),
        }
    }
}

/// Reads one record as `(type, body)`. The length is checked before the
/// body is allocated. Not cancel-safe: run it in a task of its own.
pub async fn read_record<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let len = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
    if len > MAX_RECORD {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok((header[0], body))
}

/// Reads the first record of a connection, which must be `HELLO`. Its
/// type and length are checked before anything else is read, so an
/// unauthenticated sender cannot make Pons allocate a large body.
pub async fn read_hello<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<NativeToken> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    if header != [HELLO, 0, 0, 32] {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut body = [0u8; 32];
    reader.read_exact(&mut body).await?;
    match Up::decode(HELLO, &body) {
        Ok(Up::Hello(token)) => Ok(token),
        _ => Err(std::io::ErrorKind::InvalidData.into()),
    }
}

/// Writes `records` and flushes once: Tor streams hold a partial cell
/// until flushed.
pub async fn write_records<W: AsyncWrite + Unpin>(writer: &mut W, records: &[Vec<u8>]) -> std::io::Result<()> {
    for r in records {
        writer.write_all(r).await?;
    }
    writer.flush().await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip() {
        let ups = [
            Up::Hello(NativeToken { id: [1; 16], secret: [2; 16] }),
            Up::Track { track: 3, kind: TrackKind::Video, layers: 3 },
            Up::Frame { track: 0, layer: 1, timestamp: 0xDEAD_BEEF, payload: vec![9; 300] },
            Up::Channel(vec![7; 50]),
            Up::Keyframe { stream: StreamId(42) },
        ];
        for u in ups {
            let r = u.encode();
            assert_eq!(r.len() - 4, u32::from_be_bytes([0, r[1], r[2], r[3]]) as usize);
            assert_eq!(Up::decode(r[0], &r[4..]), Ok(u));
        }
        let downs = [
            Down::Frame { stream: StreamId(5), layer: 2, flags: FLAG_PACKET | FLAG_MARKER, seq: 65_535, timestamp: 1, payload: vec![1; 9].into() },
            Down::Channel { sender: PeerNo(8), data: vec![3; 20] },
            Down::Keyframe { track: 1, layer: 0 },
        ];
        for d in downs {
            let r = d.encode();
            assert_eq!(Down::decode(r[0], &r[4..]), Ok(d));
        }
    }

    #[test]
    fn hostile_records_are_refused() {
        for (kind, body) in [
            (HELLO, vec![0; 31]),
            (HELLO, vec![0; 33]),
            (TRACK, vec![0, 2, 1]),
            (FRAME, vec![0; 6]),
            (CHANNEL, vec![]),
            (KEYFRAME, vec![0; 5]),
            (FRAME_DOWN, vec![0; 20]),
            (0x00, vec![]),
            (0xFF, vec![0; 100]),
        ] {
            assert_eq!(Up::decode(kind, &body), Err(Malformed), "type {kind:#x} len {}", body.len());
        }
    }

    #[tokio::test]
    async fn oversize_length_is_refused_before_allocation() {
        let mut stream: &[u8] = &[FRAME, 0xFF, 0xFF, 0xFF];
        let e = read_record(&mut stream).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        let mut truncated: &[u8] = &[FRAME, 0, 0, 10, 1, 2];
        assert_eq!(read_record(&mut truncated).await.unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
    }
}

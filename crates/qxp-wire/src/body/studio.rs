//! Studio bodies (0x50-0x59): call signalling relayed between the members
//! of one call. The relay sees a call reference, anonymous per-call peer
//! numbers and sealed boxes of fixed length; every body has one fixed
//! length so its size says nothing beyond the operation.

use super::{Reader, Writer, TOKEN_LEN};
use crate::WireError;

/// Call reference: a hash of the call capability, never the capability.
pub const CALL_REF_LEN: usize = 32;
/// Random session id the Studio hands out on join.
pub const CALL_SESSION_LEN: usize = 16;
/// Sealed signal: nonce, AEAD tag and a padded plaintext. Large enough for
/// an SDP offer (up to 12 000 bytes) and an entry announcement.
pub const SIGNAL_BOX_LEN: usize = 12_288;
/// Sealed media state (microphone, camera, hand raised...).
pub const MEDIA_STATE_BOX_LEN: usize = 400;
/// Streams in one `LAYER_SELECT`.
pub const LAYER_SELECT_MAX: usize = 64;
/// `LAYER_SELECT` value that stops a stream.
pub const LAYER_OFF: u8 = 0xff;
/// Roster changes in one `CALL_ROSTER`.
pub const ROSTER_MAX: usize = 512;

pub const CALL_JOIN_LEN: usize = CALL_REF_LEN + TOKEN_LEN + 1 + 1;
pub const CALL_SIGNAL_LEN: usize = 4 + SIGNAL_BOX_LEN;
pub const MEDIA_STATE_LEN: usize = 4 + MEDIA_STATE_BOX_LEN;
pub const LAYER_SELECT_LEN: usize = 1 + LAYER_SELECT_MAX * 5;
pub const CALL_LEAVE_LEN: usize = CALL_SESSION_LEN;
pub const CALL_JOINED_LEN: usize = CALL_SESSION_LEN + 4 + 4 + 2;
pub const CALL_ROSTER_LEN: usize = 2 + ROSTER_MAX * 5;
pub const CALL_TOKEN_LEN: usize = TOKEN_LEN;
pub const CALL_REFUSED_LEN: usize = 1 + 4;

/// Media a member may send. Bits: audio 1, video 2, screen 4.
pub const MEDIA_AUDIO: u8 = 1;
pub const MEDIA_VIDEO: u8 = 2;
pub const MEDIA_SCREEN: u8 = 4;
const MEDIA_ALL: u8 = MEDIA_AUDIO | MEDIA_VIDEO | MEDIA_SCREEN;

/// Stage role in a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CallRole {
    Speaker = 1,
    Listener = 2,
}

impl CallRole {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Speaker),
            2 => Some(Self::Listener),
            _ => None,
        }
    }
}

/// Why the Studio refused or ended a membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RefusalReason {
    /// The server is at its call limit.
    CapacityFull = 1,
    /// The call token did not verify or was spent.
    TokenInvalid = 2,
    /// The call has its maximum number of members.
    SessionFull = 3,
    /// No renewal token came in time.
    Expired = 4,
    /// A member closed the call reference (`CALL_CLOSE`): every member
    /// was dropped from it.
    Closed = 5,
}

impl RefusalReason {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::CapacityFull),
            2 => Some(Self::TokenInvalid),
            3 => Some(Self::SessionFull),
            4 => Some(Self::Expired),
            5 => Some(Self::Closed),
            _ => None,
        }
    }
}

/// `CALL_JOIN`: enter the call `call_ref`, paid with a call token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallJoin<'a> {
    pub call_ref: [u8; CALL_REF_LEN],
    pub token: &'a [u8],
    pub role: CallRole,
    pub media: u8,
}

impl<'a> CallJoin<'a> {
    pub fn encode(&self, out: &mut [u8; CALL_JOIN_LEN]) -> Result<(), WireError> {
        if self.token.len() != TOKEN_LEN || self.media & !MEDIA_ALL != 0 {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(&self.call_ref);
        w.put(self.token);
        w.put(&[self.role as u8, self.media]);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, CALL_JOIN_LEN)?;
        let call_ref = r.array()?;
        let token = r.bytes(TOKEN_LEN)?;
        let role = CallRole::from_u8(r.u8()?).ok_or(WireError::BadField)?;
        let media = r.u8()?;
        if media & !MEDIA_ALL != 0 {
            return Err(WireError::BadField);
        }
        Ok(Self { call_ref, token, role, media })
    }
}

/// A peer number and a sealed box: `CALL_SIGNAL` and `MEDIA_STATE`. From a
/// client, `peer` is the recipient (0: every other member); from the
/// Studio, the sender (never 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed<'a, const N: usize> {
    pub peer: u32,
    pub sealed: &'a [u8],
}

/// `CALL_SIGNAL` body.
pub type CallSignal<'a> = Sealed<'a, SIGNAL_BOX_LEN>;
/// `MEDIA_STATE` body.
pub type MediaState<'a> = Sealed<'a, MEDIA_STATE_BOX_LEN>;

impl<'a, const N: usize> Sealed<'a, N> {
    pub const LEN: usize = 4 + N;

    /// Encodes into `out`, which must be exactly [`Self::LEN`] bytes.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), WireError> {
        if self.sealed.len() != N || out.len() != Self::LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(&self.peer.to_be_bytes());
        w.put(self.sealed);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, Self::LEN)?;
        Ok(Self { peer: r.u32()?, sealed: r.bytes(N)? })
    }
}

/// One stream a receiver asks for, or stops ([`LAYER_OFF`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerChoice {
    pub stream: u32,
    pub layer: u8,
}

/// `LAYER_SELECT`: `count:u8 || (stream:u32 layer:u8)[64]`, entries past
/// `count` all zero, streams distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerSelect {
    count: u8,
    choices: [LayerChoice; LAYER_SELECT_MAX],
}

impl LayerSelect {
    pub fn new(choices: &[LayerChoice]) -> Result<Self, WireError> {
        if choices.len() > LAYER_SELECT_MAX {
            return Err(WireError::BadField);
        }
        let mut all = [LayerChoice { stream: 0, layer: 0 }; LAYER_SELECT_MAX];
        all[..choices.len()].copy_from_slice(choices);
        let select = Self { count: u8::try_from(choices.len()).map_err(|_| WireError::BadField)?, choices: all };
        select.check()?;
        Ok(select)
    }

    fn check(&self) -> Result<(), WireError> {
        let used = self.choices();
        for (i, a) in used.iter().enumerate() {
            if used[i + 1..].iter().any(|b| b.stream == a.stream) {
                return Err(WireError::BadField);
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn choices(&self) -> &[LayerChoice] {
        &self.choices[..usize::from(self.count)]
    }

    #[must_use]
    pub fn encode(&self) -> [u8; LAYER_SELECT_LEN] {
        let mut out = [0u8; LAYER_SELECT_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&[self.count]);
        for c in &self.choices {
            w.put(&c.stream.to_be_bytes());
            w.put(&[c.layer]);
        }
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, LAYER_SELECT_LEN)?;
        let count = r.u8()?;
        if usize::from(count) > LAYER_SELECT_MAX {
            return Err(WireError::BadField);
        }
        let mut choices = [LayerChoice { stream: 0, layer: 0 }; LAYER_SELECT_MAX];
        for (i, c) in choices.iter_mut().enumerate() {
            *c = LayerChoice { stream: r.u32()?, layer: r.u8()? };
            if i >= usize::from(count) && (c.stream != 0 || c.layer != 0) {
                return Err(WireError::BadField);
            }
        }
        let select = Self { count, choices };
        select.check()?;
        Ok(select)
    }
}

/// `CALL_LEAVE`, and `CALL_CLOSE` with the same body: the session id the
/// join returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallLeave {
    pub session: [u8; CALL_SESSION_LEN],
}

impl CallLeave {
    #[must_use]
    pub fn encode(&self) -> [u8; CALL_LEAVE_LEN] {
        self.session
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, CALL_LEAVE_LEN)?;
        Ok(Self { session: r.array()? })
    }
}

/// `CALL_JOINED`: the member's session id and peer number, when the next
/// call token is due, and the member limit of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallJoined {
    pub session: [u8; CALL_SESSION_LEN],
    pub peer: u32,
    pub token_renew_ms: u32,
    pub max_peers: u16,
}

impl CallJoined {
    #[must_use]
    pub fn encode(&self) -> [u8; CALL_JOINED_LEN] {
        let mut out = [0u8; CALL_JOINED_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.session);
        w.put(&self.peer.to_be_bytes());
        w.put(&self.token_renew_ms.to_be_bytes());
        w.put(&self.max_peers.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, CALL_JOINED_LEN)?;
        let joined = Self { session: r.array()?, peer: r.u32()?, token_renew_ms: r.u32()?, max_peers: r.u16()? };
        if joined.peer == 0 || joined.max_peers == 0 {
            return Err(WireError::BadField);
        }
        Ok(joined)
    }
}

/// What happened to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RosterChange {
    Joined = 1,
    Left = 2,
}

/// One roster line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterEntry {
    pub peer: u32,
    pub change: RosterChange,
}

/// `CALL_ROSTER`: `count:u16 || (peer:u32 change:u8)[512]`, entries past
/// `count` all zero. Borrows the message buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallRoster<'a> {
    lines: &'a [u8],
}

impl<'a> CallRoster<'a> {
    /// Encodes `entries` (at most [`ROSTER_MAX`], peers non-zero).
    pub fn encode(entries: &[RosterEntry], out: &mut [u8; CALL_ROSTER_LEN]) -> Result<(), WireError> {
        if entries.len() > ROSTER_MAX || entries.iter().any(|e| e.peer == 0) {
            return Err(WireError::BadField);
        }
        out.fill(0);
        let count = u16::try_from(entries.len()).map_err(|_| WireError::BadField)?;
        let mut w = Writer::new(out);
        w.put(&count.to_be_bytes());
        for e in entries {
            w.put(&e.peer.to_be_bytes());
            w.put(&[e.change as u8]);
        }
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, CALL_ROSTER_LEN)?;
        let count = usize::from(r.u16()?);
        if count > ROSTER_MAX {
            return Err(WireError::BadField);
        }
        for i in 0..ROSTER_MAX {
            let peer = r.u32()?;
            let change = r.u8()?;
            let valid = if i < count { peer != 0 && matches!(change, 1 | 2) } else { peer == 0 && change == 0 };
            if !valid {
                return Err(WireError::BadField);
            }
        }
        Ok(Self { lines: &body[2..2 + count * 5] })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.lines.len() / 5
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// The entries, in order (validated by `decode`).
    pub fn iter(&self) -> impl Iterator<Item = RosterEntry> + 'a {
        self.lines.as_chunks::<5>().0.iter().map(|c| RosterEntry {
            peer: u32::from_be_bytes([c[0], c[1], c[2], c[3]]),
            change: if c[4] == 1 { RosterChange::Joined } else { RosterChange::Left },
        })
    }
}

/// `CALL_REFUSED`: typed reason and when a retry may succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallRefused {
    pub reason: RefusalReason,
    pub retry_after_ms: u32,
}

impl CallRefused {
    #[must_use]
    pub fn encode(&self) -> [u8; CALL_REFUSED_LEN] {
        let mut out = [0u8; CALL_REFUSED_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&[self.reason as u8]);
        w.put(&self.retry_after_ms.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, CALL_REFUSED_LEN)?;
        let reason = RefusalReason::from_u8(r.u8()?).ok_or(WireError::BadField)?;
        Ok(Self { reason, retry_after_ms: r.u32()? })
    }
}


/// Peer number of the media relay itself. A `CALL_SIGNAL` to or from it
/// carries a [`RelayBox`] in clear (inside the Noise channel) in place of a
/// sealed box: the relay must read SDP to answer it. The Studio never gives
/// this number to a member.
pub const RELAY_PEER: u32 = u32::MAX;
/// Content bytes of one [`RelayBox`].
pub const RELAY_CONTENT_MAX: usize = SIGNAL_BOX_LEN - 3;
/// Lines in one [`RelayKind::Streams`] box.
pub const STREAMS_MAX: usize = 256;
/// Longest receive-slot name (an SDP `a=mid`) in a stream line.
pub const SLOT_MAX: usize = 16;
/// Longest TURN username or password in a [`TurnGrant`].
pub const TURN_FIELD_MAX: usize = 128;
/// Longest TURN URL list in a [`TurnGrant`].
pub const TURN_URLS_MAX: usize = 1_024;

/// What a [`RelayBox`] carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RelayKind {
    /// Client: open a media session (admission). The content is one
    /// [`MediaTransport`] byte; answered by `Turn` or `Native`.
    Open = 1,
    /// Client: the one SDP offer of the session, answered by `Answer`.
    Offer = 2,
    /// Relay: TURN credentials, a [`TurnGrant`].
    Turn = 3,
    /// Relay: the SDP answer.
    Answer = 4,
    /// Relay: streams added to or removed from the member's receive slots.
    Streams = 5,
    /// Relay: the [`NATIVE_TOKEN_LEN`]-byte token a native member presents
    /// first on its media stream (`id:16 || secret:16`).
    Native = 6,
    /// Client: admit a screen line in a call joined without video (empty
    /// content), answered by `ScreenAdmission`.
    Screen = 7,
    /// Relay: one byte, 1 the screen was admitted, 0 refused.
    ScreenAdmission = 8,
}

/// Bytes of a [`RelayKind::Native`] content.
pub const NATIVE_TOKEN_LEN: usize = 32;

/// How a member carries its media, chosen per call when it opens its
/// session. The relay cannot tell which network a member came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MediaTransport {
    /// WebRTC over UDP to the relay, through TURN or directly.
    WebRtc = 0,
    /// Whole frames on one reliable stream (TLS, ALPN `qxp-media/1`),
    /// which can cross Tor.
    Native = 1,
}

impl MediaTransport {
    /// The transport an [`RelayKind::Open`] content names.
    pub fn decode(content: &[u8]) -> Result<Self, WireError> {
        match content {
            [0] => Ok(Self::WebRtc),
            [1] => Ok(Self::Native),
            _ => Err(WireError::BadField),
        }
    }
}

impl RelayKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Open),
            2 => Some(Self::Offer),
            3 => Some(Self::Turn),
            4 => Some(Self::Answer),
            5 => Some(Self::Streams),
            6 => Some(Self::Native),
            7 => Some(Self::Screen),
            8 => Some(Self::ScreenAdmission),
            _ => None,
        }
    }

    /// Whether a client may send this kind.
    #[must_use]
    pub const fn from_client(self) -> bool {
        matches!(self, Self::Open | Self::Offer | Self::Screen)
    }
}

/// `kind:u8 || len:u16 || content || zeros`, exactly [`SIGNAL_BOX_LEN`]
/// bytes, so a relay message has the length of a sealed signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayBox<'a> {
    pub kind: RelayKind,
    pub content: &'a [u8],
}

impl<'a> RelayBox<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<(), WireError> {
        if out.len() != SIGNAL_BOX_LEN || self.content.len() > RELAY_CONTENT_MAX {
            return Err(WireError::BadField);
        }
        out.fill(0);
        let mut w = Writer::new(out);
        w.put(&[self.kind as u8]);
        w.put(&(self.content.len() as u16).to_be_bytes());
        w.put(self.content);
        Ok(())
    }

    pub fn decode(sealed: &'a [u8]) -> Result<Self, WireError> {
        if sealed.len() != SIGNAL_BOX_LEN {
            return Err(WireError::BadBodyLength);
        }
        let kind = RelayKind::from_u8(sealed[0]).ok_or(WireError::BadField)?;
        let len = usize::from(u16::from_be_bytes([sealed[1], sealed[2]]));
        if len > RELAY_CONTENT_MAX || sealed[3 + len..].iter().any(|b| *b != 0) {
            return Err(WireError::BadField);
        }
        Ok(Self { kind, content: &sealed[3..3 + len] })
    }
}

/// TURN credentials of a media session (time-limited, HMAC of the TURN
/// server's secret) and the TURN URLs to use, separated by spaces.
/// `expiry:u64 || u8 len || username || u8 len || password || u16 len || urls`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnGrant<'a> {
    pub expires: u64,
    pub username: &'a str,
    pub password: &'a str,
    pub urls: &'a str,
}

impl<'a> TurnGrant<'a> {
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, WireError> {
        if self.username.len() > TURN_FIELD_MAX || self.password.len() > TURN_FIELD_MAX || self.urls.len() > TURN_URLS_MAX {
            return Err(WireError::BadField);
        }
        let mut out = alloc::vec::Vec::with_capacity(13 + self.username.len() + self.password.len() + self.urls.len());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.push(self.username.len() as u8);
        out.extend_from_slice(self.username.as_bytes());
        out.push(self.password.len() as u8);
        out.extend_from_slice(self.password.as_bytes());
        out.extend_from_slice(&(self.urls.len() as u16).to_be_bytes());
        out.extend_from_slice(self.urls.as_bytes());
        Ok(out)
    }

    pub fn decode(content: &'a [u8]) -> Result<Self, WireError> {
        let mut rest = content;
        let expires = u64::from_be_bytes(take(&mut rest, 8)?.try_into().map_err(|_| WireError::BadField)?);
        let n = usize::from(take(&mut rest, 1)?[0]);
        let username = text(take(&mut rest, n)?, TURN_FIELD_MAX)?;
        let n = usize::from(take(&mut rest, 1)?[0]);
        let password = text(take(&mut rest, n)?, TURN_FIELD_MAX)?;
        let n = take(&mut rest, 2)?;
        let n = usize::from(u16::from_be_bytes([n[0], n[1]]));
        let urls = text(take(&mut rest, n)?, TURN_URLS_MAX)?;
        if !rest.is_empty() {
            return Err(WireError::BadField);
        }
        Ok(Self { expires, username, password, urls })
    }
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], WireError> {
    if rest.len() < n {
        return Err(WireError::BadField);
    }
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    Ok(head)
}

/// Printable ASCII only: credentials, URLs and slot names go to WebRTC APIs.
fn text(bytes: &[u8], max: usize) -> Result<&str, WireError> {
    if bytes.len() > max || !bytes.iter().all(|b| (0x20..0x7f).contains(b)) {
        return Err(WireError::BadField);
    }
    core::str::from_utf8(bytes).map_err(|_| WireError::BadField)
}

/// What a stream carries: `0` audio, `1` camera video, `2` the owner's
/// shared screen (its second video track).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamKind {
    Audio = 0,
    Video = 1,
    Screen = 2,
}

impl StreamKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Audio),
            1 => Some(Self::Video),
            2 => Some(Self::Screen),
            _ => None,
        }
    }
}

/// One change of a member's receive slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamLine<'a> {
    /// Stream `stream` of peer `owner` now arrives on slot `slot`.
    Added { stream: u32, owner: u32, kind: StreamKind, slot: &'a str },
    /// Stream `stream` stopped; its slot is free.
    Removed { stream: u32 },
}

/// [`RelayKind::Streams`] content: `count:u16 || lines`, a line being
/// `1 || stream:u32 || owner:u32 || kind:u8 || len:u8 || slot` or
/// `2 || stream:u32`.
pub struct StreamLines;

impl StreamLines {
    pub fn encode(lines: &[StreamLine<'_>]) -> Result<alloc::vec::Vec<u8>, WireError> {
        if lines.len() > STREAMS_MAX {
            return Err(WireError::BadField);
        }
        let mut out = alloc::vec::Vec::with_capacity(2 + lines.len() * (11 + SLOT_MAX));
        out.extend_from_slice(&(lines.len() as u16).to_be_bytes());
        for line in lines {
            match *line {
                StreamLine::Added { stream, owner, kind, slot } => {
                    if owner == 0 || owner == RELAY_PEER || slot.is_empty() {
                        return Err(WireError::BadField);
                    }
                    text(slot.as_bytes(), SLOT_MAX)?;
                    out.push(1);
                    out.extend_from_slice(&stream.to_be_bytes());
                    out.extend_from_slice(&owner.to_be_bytes());
                    out.push(kind as u8);
                    out.push(slot.len() as u8);
                    out.extend_from_slice(slot.as_bytes());
                }
                StreamLine::Removed { stream } => {
                    out.push(2);
                    out.extend_from_slice(&stream.to_be_bytes());
                }
            }
        }
        Ok(out)
    }

    pub fn decode(content: &[u8]) -> Result<alloc::vec::Vec<StreamLine<'_>>, WireError> {
        let mut rest = content;
        let n = take(&mut rest, 2)?;
        let count = usize::from(u16::from_be_bytes([n[0], n[1]]));
        if count > STREAMS_MAX {
            return Err(WireError::BadField);
        }
        let mut lines = alloc::vec::Vec::with_capacity(count);
        for _ in 0..count {
            let tag = take(&mut rest, 1)?[0];
            let s = take(&mut rest, 4)?;
            let stream = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
            lines.push(match tag {
                1 => {
                    let o = take(&mut rest, 4)?;
                    let owner = u32::from_be_bytes([o[0], o[1], o[2], o[3]]);
                    let kind = StreamKind::from_u8(take(&mut rest, 1)?[0]).ok_or(WireError::BadField)?;
                    let len = usize::from(take(&mut rest, 1)?[0]);
                    let slot = text(take(&mut rest, len)?, SLOT_MAX)?;
                    if owner == 0 || owner == RELAY_PEER || slot.is_empty() {
                        return Err(WireError::BadField);
                    }
                    StreamLine::Added { stream, owner, kind, slot }
                }
                2 => StreamLine::Removed { stream },
                _ => return Err(WireError::BadField),
            });
        }
        if !rest.is_empty() {
            return Err(WireError::BadField);
        }
        Ok(lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{tier_for, MAX_VARINT_LEN};

    #[test]
    fn relay_boxes_have_the_signal_length_and_refuse_junk() {
        let mut out = alloc::vec![0u8; SIGNAL_BOX_LEN];
        RelayBox { kind: RelayKind::Offer, content: b"v=0\r\n" }.encode(&mut out).unwrap();
        let back = RelayBox::decode(&out).unwrap();
        assert_eq!((back.kind, back.content), (RelayKind::Offer, &b"v=0\r\n"[..]));
        let mut trailing = out.clone();
        trailing[SIGNAL_BOX_LEN - 1] = 1;
        assert_eq!(RelayBox::decode(&trailing), Err(WireError::BadField));
        let mut kind = out.clone();
        kind[0] = 9;
        assert_eq!(RelayBox::decode(&kind), Err(WireError::BadField));
        let mut long = out.clone();
        long[1..3].copy_from_slice(&((RELAY_CONTENT_MAX + 1) as u16).to_be_bytes());
        assert_eq!(RelayBox::decode(&long), Err(WireError::BadField));
        assert_eq!(RelayBox::decode(&out[1..]), Err(WireError::BadBodyLength));
        let full = alloc::vec![7u8; RELAY_CONTENT_MAX];
        assert!(RelayBox { kind: RelayKind::Answer, content: &full }.encode(&mut out).is_ok());
        assert!(RelayBox { kind: RelayKind::Answer, content: &[full.as_slice(), &[1]].concat() }.encode(&mut out).is_err());
        assert!(RelayKind::Open.from_client() && !RelayKind::Streams.from_client() && !RelayKind::Turn.from_client());
        assert!(!RelayKind::Native.from_client());
        assert!(RelayKind::Screen.from_client() && !RelayKind::ScreenAdmission.from_client());
        assert!(RelayKind::from_u8(7) == Some(RelayKind::Screen) && RelayKind::from_u8(8) == Some(RelayKind::ScreenAdmission) && RelayKind::from_u8(9).is_none());
    }

    #[test]
    fn open_names_one_transport() {
        assert_eq!(MediaTransport::decode(&[0]), Ok(MediaTransport::WebRtc));
        assert_eq!(MediaTransport::decode(&[1]), Ok(MediaTransport::Native));
        for junk in [&[][..], &[2], &[0, 0], &[1, 0], &[0xFF]] {
            assert_eq!(MediaTransport::decode(junk), Err(WireError::BadField), "{junk:?}");
        }
        let token = [0xA5u8; NATIVE_TOKEN_LEN];
        let mut out = alloc::vec![0u8; SIGNAL_BOX_LEN];
        RelayBox { kind: RelayKind::Native, content: &token }.encode(&mut out).unwrap();
        assert_eq!(&out[..3], &[6, 0, 32]);
        let back = RelayBox::decode(&out).unwrap();
        assert_eq!((back.kind, back.content), (RelayKind::Native, &token[..]));
        out[0] = 9;
        assert_eq!(RelayBox::decode(&out), Err(WireError::BadField));
    }

    #[test]
    fn turn_grants_and_stream_lines_round_trip() {
        let grant = TurnGrant { expires: 1_700_007_200, username: "1700007200:AAECAwQFBgcICQoLDA0ODw==", password: "6yex994KduY4TeXwZZo3v86EhmE=", urls: "turn:example.org:3478?transport=udp turns:example.org:443" };
        let bytes = grant.encode().unwrap();
        assert_eq!(TurnGrant::decode(&bytes).unwrap(), grant);
        assert!(TurnGrant::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(TurnGrant::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
        let mut control = bytes.clone();
        control[9] = b'\n';
        assert!(TurnGrant::decode(&control).is_err());

        let lines = [StreamLine::Added { stream: 9, owner: 7, kind: StreamKind::Screen, slot: "3" }, StreamLine::Removed { stream: 4 }];
        let bytes = StreamLines::encode(&lines).unwrap();
        assert_eq!(StreamLines::decode(&bytes).unwrap(), lines);
        // A line may not name the relay or nobody as owner.
        for owner in [0, RELAY_PEER] {
            assert!(StreamLines::encode(&[StreamLine::Added { stream: 1, owner, kind: StreamKind::Audio, slot: "1" }]).is_err());
            let mut forged = bytes.clone();
            forged[7..11].copy_from_slice(&owner.to_be_bytes());
            assert!(StreamLines::decode(&forged).is_err());
        }
        let mut count = bytes.clone();
        count[..2].copy_from_slice(&((STREAMS_MAX + 1) as u16).to_be_bytes());
        assert!(StreamLines::decode(&count).is_err());
        assert!(StreamLines::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(StreamLines::encode(&[StreamLine::Added { stream: 1, owner: 2, kind: StreamKind::Audio, slot: "12345678901234567" }]).is_err());
        // Unknown stream kind.
        let mut kind = bytes.clone();
        kind[11] = 3;
        assert!(StreamLines::decode(&kind).is_err());
    }

    #[test]
    fn studio_bodies_sit_in_the_plan_tiers() {
        let framed = |len: usize| tier_for(2 + MAX_VARINT_LEN + crate::varint_len(len as u64) + len);
        assert_eq!(framed(CALL_JOIN_LEN), Some(512));
        assert_eq!(framed(CALL_SIGNAL_LEN), Some(16_384));
        assert_eq!(framed(MEDIA_STATE_LEN), Some(512));
        assert_eq!(framed(LAYER_SELECT_LEN), Some(512));
        assert_eq!(framed(CALL_LEAVE_LEN), Some(512));
        assert_eq!(framed(CALL_JOINED_LEN), Some(512));
        assert_eq!(framed(CALL_ROSTER_LEN), Some(4_608));
        assert_eq!(framed(CALL_TOKEN_LEN), Some(512));
        assert_eq!(framed(CALL_REFUSED_LEN), Some(512));
    }

    #[test]
    fn join_round_trips_and_refuses_unknown_role_and_media() {
        let token = [5u8; TOKEN_LEN];
        let join = CallJoin { call_ref: [1; 32], token: &token, role: CallRole::Listener, media: MEDIA_AUDIO | MEDIA_SCREEN };
        let mut out = [0u8; CALL_JOIN_LEN];
        join.encode(&mut out).unwrap();
        assert_eq!(CallJoin::decode(&out).unwrap(), join);
        let mut bad = out;
        bad[CALL_REF_LEN + TOKEN_LEN] = 3;
        assert_eq!(CallJoin::decode(&bad), Err(WireError::BadField));
        let mut bad = out;
        bad[CALL_JOIN_LEN - 1] = 8;
        assert_eq!(CallJoin::decode(&bad), Err(WireError::BadField));
        assert_eq!(CallJoin::decode(&out[..CALL_JOIN_LEN - 1]), Err(WireError::BadBodyLength));
        assert!(CallJoin { media: 0x10, ..join }.encode(&mut out).is_err());
    }

    #[test]
    fn sealed_bodies_have_one_length() {
        let sealed = [9u8; SIGNAL_BOX_LEN];
        let mut out = alloc::vec![0u8; CALL_SIGNAL_LEN];
        CallSignal { peer: 7, sealed: &sealed }.encode(&mut out).unwrap();
        let back = CallSignal::decode(&out).unwrap();
        assert_eq!((back.peer, back.sealed), (7, &sealed[..]));
        assert_eq!(CallSignal::decode(&out[..100]), Err(WireError::BadBodyLength));
        assert!(CallSignal { peer: 7, sealed: &sealed[1..] }.encode(&mut out).is_err());
        let mut small = [0u8; MEDIA_STATE_LEN];
        MediaState { peer: 0, sealed: &[1; MEDIA_STATE_BOX_LEN] }.encode(&mut small).unwrap();
        assert_eq!(MediaState::decode(&small).unwrap().peer, 0);
        assert_eq!(MediaState::decode(&out), Err(WireError::BadBodyLength));
    }

    #[test]
    fn layer_select_is_canonical_and_distinct() {
        let s = LayerSelect::new(&[LayerChoice { stream: 1, layer: 0 }, LayerChoice { stream: 2, layer: LAYER_OFF }]).unwrap();
        let bytes = s.encode();
        assert_eq!(LayerSelect::decode(&bytes).unwrap().choices(), s.choices());
        let mut tail = bytes;
        tail[LAYER_SELECT_LEN - 1] = 1;
        assert_eq!(LayerSelect::decode(&tail), Err(WireError::BadField));
        let mut over = bytes;
        over[0] = 65;
        assert_eq!(LayerSelect::decode(&over), Err(WireError::BadField));
        assert!(LayerSelect::new(&[LayerChoice { stream: 1, layer: 0 }, LayerChoice { stream: 1, layer: 1 }]).is_err());
    }

    #[test]
    fn roster_and_replies_round_trip() {
        let entries = [
            RosterEntry { peer: 3, change: RosterChange::Joined },
            RosterEntry { peer: 9, change: RosterChange::Left },
        ];
        let mut bytes = [0u8; CALL_ROSTER_LEN];
        CallRoster::encode(&entries, &mut bytes).unwrap();
        let roster = CallRoster::decode(&bytes).unwrap();
        assert_eq!(roster.iter().collect::<alloc::vec::Vec<_>>(), entries);
        let mut bad = bytes;
        bad[2 + 4] = 3;
        assert_eq!(CallRoster::decode(&bad), Err(WireError::BadField));
        let mut bad = bytes;
        bad[CALL_ROSTER_LEN - 1] = 1;
        assert_eq!(CallRoster::decode(&bad), Err(WireError::BadField));
        let mut bad = bytes;
        bad[0..2].copy_from_slice(&513u16.to_be_bytes());
        assert_eq!(CallRoster::decode(&bad), Err(WireError::BadField));
        assert!(CallRoster::encode(&[RosterEntry { peer: 0, change: RosterChange::Joined }], &mut bytes).is_err());

        let joined = CallJoined { session: [4; 16], peer: 11, token_renew_ms: 300_000, max_peers: 1_000 };
        assert_eq!(CallJoined::decode(&joined.encode()).unwrap(), joined);
        assert_eq!(CallJoined::decode(&CallJoined { peer: 0, ..joined }.encode()), Err(WireError::BadField));
        let refused = CallRefused { reason: RefusalReason::SessionFull, retry_after_ms: 5 };
        assert_eq!(CallRefused::decode(&refused.encode()).unwrap(), refused);
        assert_eq!(CallRefused::decode(&[0, 0, 0, 0, 0]), Err(WireError::BadField));
        let leave = CallLeave { session: [8; 16] };
        assert_eq!(CallLeave::decode(&leave.encode()).unwrap(), leave);
    }
}

//! Call capability, call references and the boxes the Studio relays.
//!
//! A call is named by a 32-byte capability that only its members hold:
//! drawn by the caller and sent inside the MLS invitation, or, for a voice
//! room, exported from the group for one epoch and one UTC day. The Studio
//! sees `call_ref = SHA-256("qxp/call-ref/v1" || cap)` and nothing else
//! about the call.
//!
//! Signals and media states are sealed with XChaCha20-Poly1305 under keys
//! derived from the capability, so the relay cannot read them (the entry
//! announcement inside names the member's MLS leaf, which the random KID
//! hides from the relay). The additional data binds the call reference and
//! the sender's peer number the Studio assigned; the plaintext carries the
//! recipient, a random stream id per membership and a sequence number, so
//! a box moved to another call, member or recipient, or replayed, is
//! refused.
//!
//! ```text
//! box       = nonce(24) || AEAD(key, nonce, aad, plaintext) || tag(16)
//! aad       = domain || call_ref || u32 from
//! signal    = u8 version || u8 kind || u32 to || u64 stream || u64 seq
//!             || u16 len || payload || zeros
//! state     = u8 version || u32 to || u64 stream || u64 seq || u8 flags
//!             || u8 reaction || zeros
//! ```

use std::collections::{HashMap, HashSet};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use qxp_wire::body::{MEDIA_STATE_BOX_LEN, SIGNAL_BOX_LEN};
use zeroize::Zeroizing;

use crate::mls::Provider;
use crate::model::CallCounts;
use crate::{kdf, Result};

use super::keys::CallRef;
use super::{CallError, CallGroup};

/// Domain of the call reference hash.
pub const CALL_REF_DOMAIN: &[u8] = b"qxp/call-ref/v1";
/// MLS exporter label of a voice room capability.
pub const ROOM_EXPORTER_LABEL: &str = "qxp room call";
/// MLS exporter label of the capability of an invited call.
pub const CALL_EXPORTER_LABEL: &str = "qxp call cap";
const SIGNAL_KEY_INFO: &[u8] = b"qxp/call-signal/v1";
const STATE_KEY_INFO: &[u8] = b"qxp/call-state/v1";
const SIGNAL_AAD: &[u8] = b"qxp/call-signal-aad/v1";
const STATE_AAD: &[u8] = b"qxp/call-state-aad/v1";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const SIGNAL_HEADER: usize = 1 + 1 + 4 + 8 + 8 + 2;
const STATE_HEADER: usize = 1 + 4 + 8 + 8 + 1 + 1;
/// Largest payload of one signal.
pub const MAX_SIGNAL_PAYLOAD: usize = SIGNAL_BOX_LEN - NONCE_LEN - TAG_LEN - SIGNAL_HEADER;
/// Member streams a receiver tracks during one call, open and closed
/// together. A stream is only let in while it has a place among the closed
/// ones for later, so a departed member's boxes never open again; past the
/// limit new members are refused instead (a hostile relay could otherwise
/// churn members until the oldest closed streams are forgotten).
pub const MAX_STREAMS_PER_CALL: usize = 4_096;

/// Random part of an invited call's capability, sent in the invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallNonce(pub [u8; 32]);

impl CallNonce {
    pub fn random() -> Result<Self> {
        Ok(Self(kdf::random()?))
    }
}

/// Secret that names a call; whoever holds it may join.
#[derive(Clone)]
pub struct CallCap(Zeroizing<[u8; 32]>);

impl PartialEq for CallCap {
    fn eq(&self, other: &Self) -> bool {
        kdf::ct_eq(self.0.as_slice(), other.0.as_slice())
    }
}

impl Eq for CallCap {}

impl CallCap {
    pub fn random() -> Result<Self> {
        Ok(Self(Zeroizing::new(kdf::random()?)))
    }

    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The capability of an invited call, from `group`'s current epoch:
    /// a member removed before that epoch cannot derive it, and the same
    /// nonce gives another call in another epoch or conversation.
    pub fn invited(group: &dyn CallGroup, provider: &Provider, nonce: &CallNonce) -> Result<Self> {
        Ok(Self(Zeroizing::new(group.export_with(provider, CALL_EXPORTER_LABEL, &nonce.0)?)))
    }

    /// The voice room capability of `group` in its current epoch on UTC
    /// `day`: it changes with each epoch and each day, so the relay cannot
    /// follow a room across them.
    pub fn room(group: &dyn CallGroup, provider: &Provider, day: u32) -> Result<Self> {
        let mut suffix = [0u8; 12];
        suffix[..8].copy_from_slice(&group.epoch().to_be_bytes());
        suffix[8..].copy_from_slice(&day.to_be_bytes());
        Ok(Self(Zeroizing::new(group.export_with(provider, ROOM_EXPORTER_LABEL, &suffix)?)))
    }

    #[must_use]
    pub fn call_ref(&self) -> CallRef {
        CallRef(kdf::sha256(&[CALL_REF_DOMAIN, self.0.as_slice()]))
    }

    fn key(&self, info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        Ok(Zeroizing::new(kdf::hkdf(self.0.as_slice(), b"", info)?))
    }
}

/// What a signal carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SignalKind {
    /// A `SignedAnnouncement` of the sender's entry.
    Announce = 1,
    /// Session data for the media layer (SDP, ICE restart).
    Session = 2,
}

impl SignalKind {
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Announce),
            2 => Some(Self::Session),
            _ => None,
        }
    }
}

/// An opened signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub kind: SignalKind,
    pub payload: Vec<u8>,
}

/// Sealing side of one membership: its stream id and counters.
pub struct SignalSender {
    signal_key: Zeroizing<[u8; 32]>,
    state_key: Zeroizing<[u8; 32]>,
    call_ref: CallRef,
    from: u32,
    stream: u64,
    seq: u64,
}

impl SignalSender {
    /// `from` is our peer number in the call (`CALL_JOINED`).
    pub fn new(cap: &CallCap, from: u32) -> Result<Self> {
        Ok(Self {
            signal_key: cap.key(SIGNAL_KEY_INFO)?,
            state_key: cap.key(STATE_KEY_INFO)?,
            call_ref: cap.call_ref(),
            from,
            stream: u64::from_be_bytes(kdf::random()?),
            seq: 0,
        })
    }

    /// Seals a signal for `to` (0: every other member).
    pub fn seal_signal(&mut self, to: u32, kind: SignalKind, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > MAX_SIGNAL_PAYLOAD {
            return Err(crate::CoreError::TooLarge);
        }
        self.seq += 1;
        let mut plain = Zeroizing::new(vec![0u8; SIGNAL_BOX_LEN - NONCE_LEN - TAG_LEN]);
        plain[0] = VERSION;
        plain[1] = kind as u8;
        plain[2..6].copy_from_slice(&to.to_be_bytes());
        plain[6..14].copy_from_slice(&self.stream.to_be_bytes());
        plain[14..22].copy_from_slice(&self.seq.to_be_bytes());
        // At most MAX_SIGNAL_PAYLOAD bytes, below u16::MAX.
        plain[22..24].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        plain[SIGNAL_HEADER..SIGNAL_HEADER + payload.len()].copy_from_slice(payload);
        seal(&self.signal_key, &aad(SIGNAL_AAD, &self.call_ref, self.from), &plain)
    }

    /// Seals our media flags for every other member, with a reaction
    /// (0: none) shown once by the receivers.
    pub fn seal_state(&mut self, flags: u8, reaction: u8) -> Result<Vec<u8>> {
        self.seq += 1;
        let mut plain = Zeroizing::new(vec![0u8; MEDIA_STATE_BOX_LEN - NONCE_LEN - TAG_LEN]);
        plain[0] = VERSION;
        plain[5..13].copy_from_slice(&self.stream.to_be_bytes());
        plain[13..21].copy_from_slice(&self.seq.to_be_bytes());
        plain[21] = flags;
        plain[22] = reaction;
        seal(&self.state_key, &aad(STATE_AAD, &self.call_ref, self.from), &plain)
    }
}

fn aad(domain: &[u8], call_ref: &CallRef, from: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 36);
    out.extend_from_slice(domain);
    out.extend_from_slice(&call_ref.0);
    out.extend_from_slice(&from.to_be_bytes());
    out
}

fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce: [u8; NONCE_LEN] = kdf::random()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let sealed = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| crate::CoreError::Invalid)?;
    let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8], len: usize) -> core::result::Result<Zeroizing<Vec<u8>>, CallError> {
    if sealed.len() != len {
        return Err(CallError::Malformed);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad })
        .map(Zeroizing::new)
        .map_err(|_| CallError::AuthFailed)
}

/// Opening side: the call keys, our peer number and, per sender, its
/// stream and last sequence number.
pub struct SignalReceiver {
    signal_key: Zeroizing<[u8; 32]>,
    state_key: Zeroizing<[u8; 32]>,
    call_ref: CallRef,
    me: u32,
    streams: HashMap<u32, (u64, u64)>,
    closed: HashSet<u64>,
    counts: CallCounts,
}

impl SignalReceiver {
    pub fn new(cap: &CallCap, me: u32) -> Result<Self> {
        Ok(Self {
            signal_key: cap.key(SIGNAL_KEY_INFO)?,
            state_key: cap.key(STATE_KEY_INFO)?,
            call_ref: cap.call_ref(),
            me,
            streams: HashMap::new(),
            closed: HashSet::new(),
            counts: CallCounts::default(),
        })
    }

    /// Refusals so far, by reason.
    #[must_use]
    pub fn counts(&self) -> CallCounts {
        self.counts
    }

    /// Opens a `CALL_SIGNAL` box the Studio relayed from `from`.
    pub fn open_signal(&mut self, from: u32, sealed: &[u8]) -> core::result::Result<Signal, CallError> {
        let opened = open(&self.signal_key, &aad(SIGNAL_AAD, &self.call_ref, from), sealed, SIGNAL_BOX_LEN);
        let plain = self.count(opened)?;
        let parsed = parse_signal(&plain);
        let (kind, to, stream, seq, payload) = self.count(parsed)?;
        let fresh = self.accept(from, to, stream, seq);
        self.count(fresh)?;
        Ok(Signal { kind, payload: payload.to_vec() })
    }

    /// Opens a `MEDIA_STATE` box; returns the flag and reaction bytes.
    pub fn open_state(&mut self, from: u32, sealed: &[u8]) -> core::result::Result<(u8, u8), CallError> {
        let opened = open(&self.state_key, &aad(STATE_AAD, &self.call_ref, from), sealed, MEDIA_STATE_BOX_LEN);
        let plain = self.count(opened)?;
        let parsed = parse_state(&plain);
        let (to, stream, seq, flags, reaction) = self.count(parsed)?;
        let fresh = self.accept(from, to, stream, seq);
        self.count(fresh)?;
        Ok((flags, reaction))
    }

    /// The member left: its stream may never be used again.
    pub fn peer_left(&mut self, peer: u32) {
        // `accept` kept a place for it.
        if let Some((stream, _)) = self.streams.remove(&peer) {
            self.closed.insert(stream);
        }
    }

    /// Counts an announcement that did not verify.
    pub fn announcement_refused(&mut self) {
        self.counts.announcements_refused += 1;
    }

    fn count<T>(&mut self, r: core::result::Result<T, CallError>) -> core::result::Result<T, CallError> {
        if let Err(e) = &r {
            match e {
                CallError::AuthFailed => self.counts.forged += 1,
                CallError::Replayed => self.counts.replayed += 1,
                CallError::Inconsistent => self.counts.misdirected += 1,
                _ => self.counts.malformed += 1,
            }
        }
        r
    }

    fn accept(&mut self, from: u32, to: u32, stream: u64, seq: u64) -> core::result::Result<(), CallError> {
        if to != 0 && to != self.me {
            return Err(CallError::Inconsistent);
        }
        if self.closed.contains(&stream) {
            return Err(CallError::Replayed);
        }
        match self.streams.get_mut(&from) {
            Some((known, last)) => {
                if *known != stream || seq <= *last {
                    return Err(CallError::Replayed);
                }
                *last = seq;
            }
            None => {
                if self.streams.values().any(|(s, _)| *s == stream) {
                    return Err(CallError::Replayed);
                }
                if self.streams.len() + self.closed.len() >= MAX_STREAMS_PER_CALL {
                    return Err(CallError::Full);
                }
                self.streams.insert(from, (stream, seq));
            }
        }
        Ok(())
    }
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_be_bytes(a)
}

type ParsedSignal<'a> = (SignalKind, u32, u64, u64, &'a [u8]);

fn parse_signal(plain: &[u8]) -> core::result::Result<ParsedSignal<'_>, CallError> {
    if plain.len() != SIGNAL_BOX_LEN - NONCE_LEN - TAG_LEN {
        return Err(CallError::Malformed);
    }
    if plain[0] != VERSION {
        return Err(CallError::UnknownVersion);
    }
    let kind = SignalKind::from_u8(plain[1]).ok_or(CallError::Malformed)?;
    let len = usize::from(u16::from_be_bytes([plain[22], plain[23]]));
    if len > MAX_SIGNAL_PAYLOAD || plain[SIGNAL_HEADER + len..].iter().any(|b| *b != 0) {
        return Err(CallError::Malformed);
    }
    Ok((kind, be_u32(&plain[2..]), be_u64(&plain[6..]), be_u64(&plain[14..]), &plain[SIGNAL_HEADER..SIGNAL_HEADER + len]))
}

fn parse_state(plain: &[u8]) -> core::result::Result<(u32, u64, u64, u8, u8), CallError> {
    if plain.len() != MEDIA_STATE_BOX_LEN - NONCE_LEN - TAG_LEN {
        return Err(CallError::Malformed);
    }
    if plain[0] != VERSION {
        return Err(CallError::UnknownVersion);
    }
    if plain[STATE_HEADER..].iter().any(|b| *b != 0) {
        return Err(CallError::Malformed);
    }
    Ok((be_u32(&plain[1..]), be_u64(&plain[5..]), be_u64(&plain[13..]), plain[21], plain[22]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (CallCap, SignalSender, SignalReceiver) {
        let cap = CallCap::random().unwrap();
        let sender = SignalSender::new(&cap, 7).unwrap();
        let receiver = SignalReceiver::new(&cap, 9).unwrap();
        (cap, sender, receiver)
    }

    #[test]
    fn boxes_open_once_for_their_recipient() {
        let (_, mut tx, mut rx) = pair();
        let sealed = tx.seal_signal(0, SignalKind::Session, b"v=0").unwrap();
        assert_eq!(sealed.len(), SIGNAL_BOX_LEN);
        let signal = rx.open_signal(7, &sealed).unwrap();
        assert_eq!((signal.kind, signal.payload.as_slice()), (SignalKind::Session, &b"v=0"[..]));
        assert_eq!(rx.open_signal(7, &sealed), Err(CallError::Replayed));
        let to_other = tx.seal_signal(5, SignalKind::Session, b"x").unwrap();
        assert_eq!(rx.open_signal(7, &to_other), Err(CallError::Inconsistent));
        let to_me = tx.seal_signal(9, SignalKind::Session, b"y").unwrap();
        assert_eq!(rx.open_signal(7, &to_me).unwrap().payload, b"y");
        let state = tx.seal_state(0b1_0001, 3).unwrap();
        assert_eq!(state.len(), MEDIA_STATE_BOX_LEN);
        assert_eq!(rx.open_state(7, &state), Ok((0b1_0001, 3)));
        assert_eq!(rx.open_state(7, &state), Err(CallError::Replayed));
        let c = rx.counts();
        assert_eq!((c.replayed, c.misdirected, c.forged), (2, 1, 0));
    }

    #[test]
    fn boxes_bound_to_call_and_sender() {
        let (_, mut tx, mut rx) = pair();
        let sealed = tx.seal_signal(0, SignalKind::Session, b"a").unwrap();
        // Attributed by the relay to another member.
        assert_eq!(rx.open_signal(8, &sealed), Err(CallError::AuthFailed));
        // Another call.
        let mut stranger = SignalReceiver::new(&CallCap::random().unwrap(), 9).unwrap();
        assert_eq!(stranger.open_signal(7, &sealed), Err(CallError::AuthFailed));
        let mut flipped = sealed.clone();
        flipped[100] ^= 1;
        assert_eq!(rx.open_signal(7, &flipped), Err(CallError::AuthFailed));
        assert_eq!(rx.open_signal(7, &sealed[1..]), Err(CallError::Malformed));
        assert_eq!((rx.counts().forged, rx.counts().malformed), (2, 1));
        assert_eq!(stranger.counts().forged, 1);
        assert!(tx.seal_signal(0, SignalKind::Session, &vec![0; MAX_SIGNAL_PAYLOAD + 1]).is_err());
        assert!(tx.seal_signal(0, SignalKind::Session, &vec![1; MAX_SIGNAL_PAYLOAD]).is_ok());
    }

    #[test]
    fn a_left_members_stream_stays_closed() {
        let (cap, mut tx, mut rx) = pair();
        let first = tx.seal_signal(0, SignalKind::Session, b"1").unwrap();
        let second = tx.seal_signal(0, SignalKind::Session, b"2").unwrap();
        rx.open_signal(7, &first).unwrap();
        rx.peer_left(7);
        // The relay hands the old peer number to someone else and replays.
        assert_eq!(rx.open_signal(7, &second), Err(CallError::Replayed));
        // A real rejoin draws a new stream and works under a new number.
        let mut again = SignalSender::new(&cap, 7).unwrap();
        let fresh = again.seal_signal(0, SignalKind::Session, b"3").unwrap();
        assert_eq!(rx.open_signal(7, &fresh).unwrap().payload, b"3");
    }

    #[test]
    fn departed_streams_never_reopen_once_the_memory_is_full() {
        // A hostile Studio churns through members until the receiver's
        // memory of closed streams is full, then replays a box of a member
        // that left under that member's old peer number.
        let cap = CallCap::random().unwrap();
        let mut rx = SignalReceiver::new(&cap, 1).unwrap();
        let mut peer = 2u32;
        let mut opened = 0usize;
        loop {
            let mut tx = SignalSender::new(&cap, peer).unwrap();
            let first = tx.seal_signal(0, SignalKind::Session, b"hi").unwrap();
            let later = tx.seal_signal(0, SignalKind::Session, b"again").unwrap();
            let accepted = rx.open_signal(peer, &first).is_ok();
            rx.peer_left(peer);
            assert!(rx.open_signal(peer, &later).is_err(), "stream of peer {peer} reopened after {opened} departures");
            if !accepted {
                break;
            }
            opened += 1;
            peer += 1;
        }
        assert_eq!(opened, MAX_STREAMS_PER_CALL);
        // Memory stays bounded: nothing more is tracked once full.
        assert_eq!(rx.closed.len() + rx.streams.len(), MAX_STREAMS_PER_CALL);
    }

    #[test]
    fn call_ref_hides_the_capability() {
        let cap = CallCap::from_bytes([3; 32]);
        let r = cap.call_ref();
        assert_ne!(r.0, [3; 32]);
        assert_eq!(r, CallCap::from_bytes([3; 32]).call_ref());
        assert_ne!(r, CallCap::from_bytes([4; 32]).call_ref());
    }
}

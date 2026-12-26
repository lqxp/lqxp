//! Origin of call frames: signed entry announcements and per-second
//! statements over per-layer frame digest lists.
//!
//! The announcement binds `(call_ref, leaf, nonce, epoch, KID)` and a fresh
//! ML-DSA-44 statement key to the MLS leaf key. Every second the entry signs
//! a [`Statement`]: the CTR range it used and, for each (track, layer), the
//! hash of a [`DigestList`] of `(CTR, digest)` for the frames sent in that
//! second. The relay forwards the statement with only the lists of the
//! layers a receiver takes. A list per layer and a CTR range per statement,
//! not a hash chain: RTP loses packets and receivers skip layers, which
//! would break a chain, while a lost frame simply never needs checking.
//!
//! The leaf key signs only announcements, through the OpenMLS signer (empty
//! FIPS 204 context). The announcement message starts with
//! [`ANNOUNCEMENT_DOMAIN`]; read as an MLS `SignContent` its first bytes
//! would announce a label that does not start with "MLS 1.0 ", so it can
//! never be taken for an MLS signature. Statements use the statement key
//! with their own FIPS 204 context.
//!
//! An announcement says nothing about where it travels, so any member
//! could relay another's as its own on the Studio. The statement key also
//! signs the entry's peer number there ([`FrameSigner::sign_peer`]); a
//! member cannot sign for a statement key it did not draw.

use std::collections::{BTreeMap, VecDeque};

use qxp_wire::{decode_varint, encode_varint};

use crate::mls::Provider;
use crate::sig::{MlDsa44Key, MlDsa44Public, MLDSA44_PK_LEN, MLDSA44_SIG_LEN};
use crate::{kdf, Result};

use super::keys::{BaseKey, CallRef, EntryNonce, Kid, SenderEntry};
use super::{CallError, CallGroup, LeafSigner};

pub const FORMAT_VERSION: u8 = 1;
/// Domain prefix of the announcement message signed by the leaf key.
pub const ANNOUNCEMENT_DOMAIN: &[u8] = b"qxp/call-announce/v1";
/// Domain prefix of the statement message.
pub const STATEMENT_DOMAIN: &[u8] = b"qxp/call-auth/v1";
/// FIPS 204 context of statement signatures.
pub const STATEMENT_CONTEXT: &[u8] = b"qxp/call-auth/v1";
/// Domain prefix of frame digests.
pub const DIGEST_DOMAIN: &[u8] = b"qxp/call-frame/v1";
/// Domain prefix of digest list hashes.
pub const LIST_DOMAIN: &[u8] = b"qxp/call-digests/v1";

/// Truncated SHA-256 per frame: a quantum second-preimage search still
/// costs about 2^64 (Grover).
pub const DIGEST_LEN: usize = 16;
pub const ANNOUNCEMENT_LEN: usize = 1 + 32 + 4 + 8 + 16 + 8 + MLDSA44_PK_LEN + MLDSA44_SIG_LEN;
/// Statements are sealed once per second.
pub const STATEMENT_PERIOD_MS: u64 = 1_000;
/// Largest encoded bundle: the relay forwards 4 096 bytes in one
/// data-channel message, whose first byte says what it carries. A sender
/// seals early rather than exceed it.
pub const MAX_BUNDLE_LEN: usize = 4_095;
/// Most a [`FrameSigner::record`] adds to the bundle: a new layer (entry
/// in the statement, list header) and one frame with a 10-byte CTR.
pub const MAX_RECORD_LEN: usize = LAYER_ENTRY_LEN + 2 + 2 + 2 + 10 + DIGEST_LEN;
/// A frame not covered by a statement after this long stops the stream.
pub const STATEMENT_TIMEOUT_MS: u64 = 3_000;
/// Tracks times simulcast layers of one entry.
pub const MAX_LAYERS: usize = 8;
/// Frames of one layer in one statement: 120 frames/s, twice.
pub const MAX_FRAMES_PER_LIST: usize = 240;
/// How far past the end of the last statement a frame's CTR may be: the
/// frames of every period that can still be waiting for a statement (the
/// timeout, plus the one being sealed), each at most every layer's full list.
/// 4 periods * 8 layers * 240 frames = 7 680.
pub const FAR_AHEAD_BOUND: u64 = (STATEMENT_TIMEOUT_MS / STATEMENT_PERIOD_MS + 1) * (MAX_LAYERS * MAX_FRAMES_PER_LIST) as u64;
/// Frames a receiver keeps waiting for their statement.
pub const MAX_PENDING: usize = 2_048;
/// Statements whose ranges and digests a receiver keeps for late frames.
pub const KEPT_STATEMENTS: usize = 8;

const STATEMENT_FIXED_LEN: usize = 1 + 8 * 5 + 1;
const LAYER_ENTRY_LEN: usize = 2 + 32;

/// Digest of one SFrame frame as sent (header, ciphertext, tag), so that a
/// receiver can check it before decrypting.
#[must_use]
pub fn frame_digest(frame: &[u8]) -> [u8; DIGEST_LEN] {
    let full = kdf::sha256(&[DIGEST_DOMAIN, frame]);
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&full[..DIGEST_LEN]);
    out
}

/// Consumes a byte string exactly.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> core::result::Result<&'a [u8], CallError> {
        if self.0.len() < n {
            return Err(CallError::Malformed);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> core::result::Result<[u8; N], CallError> {
        self.take(N)?.try_into().map_err(|_| CallError::Malformed)
    }

    fn u8(&mut self) -> core::result::Result<u8, CallError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> core::result::Result<u16, CallError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> core::result::Result<u32, CallError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> core::result::Result<u64, CallError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn varint(&mut self) -> core::result::Result<u64, CallError> {
        let (value, n) = decode_varint(self.0).map_err(|_| CallError::Malformed)?;
        self.0 = &self.0[n..];
        Ok(value)
    }

    fn version(&mut self) -> core::result::Result<(), CallError> {
        if self.u8()? == FORMAT_VERSION {
            Ok(())
        } else {
            Err(CallError::UnknownVersion)
        }
    }

    fn end(&self) -> core::result::Result<(), CallError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CallError::Malformed)
        }
    }
}

fn put_varint(out: &mut Vec<u8>, value: u64) {
    let mut buf = [0u8; 10];
    // A 10-byte buffer holds every u64.
    if let Ok(n) = encode_varint(value, &mut buf) {
        out.extend_from_slice(&buf[..n]);
    }
}

/// What an entry announces about itself.
#[derive(Clone)]
pub struct Announcement {
    pub call_ref: CallRef,
    pub leaf: u32,
    pub epoch: u64,
    pub nonce: EntryNonce,
    pub kid: Kid,
    pub statement_key: MlDsa44Public,
}

impl Announcement {
    fn put_fields(&self, out: &mut Vec<u8>) {
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&self.call_ref.0);
        out.extend_from_slice(&self.leaf.to_be_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.nonce.0);
        out.extend_from_slice(&self.kid.0.to_be_bytes());
        out.extend_from_slice(self.statement_key.bytes());
    }

    fn message(&self) -> Vec<u8> {
        let mut msg = ANNOUNCEMENT_DOMAIN.to_vec();
        self.put_fields(&mut msg);
        msg
    }
}

/// An announcement with the leaf signature.
#[derive(Clone)]
pub struct SignedAnnouncement {
    pub announcement: Announcement,
    signature: [u8; MLDSA44_SIG_LEN],
}

/// An announcement checked against the group: its key and statement key.
pub struct VerifiedEntry {
    pub base: BaseKey,
    pub leaf: u32,
    pub statement_key: MlDsa44Public,
}

impl SignedAnnouncement {
    /// Announces `entry` in its current epoch with a fresh statement key,
    /// signed by the device's leaf key. Called on join and on every rekey.
    pub fn sign(entry: &SenderEntry, device: &dyn LeafSigner) -> Result<(Self, FrameSigner)> {
        let statement_key = MlDsa44Key::generate()?;
        let announcement = Announcement {
            call_ref: entry.call_ref(),
            leaf: entry.leaf(),
            epoch: entry.epoch(),
            nonce: entry.nonce(),
            kid: entry.kid(),
            statement_key: MlDsa44Public::from_bytes(&statement_key.public())?,
        };
        let signature = device
            .sign_with_leaf_key(&announcement.message())?
            .try_into()
            .map_err(|_| crate::CoreError::Invalid)?;
        let signer = FrameSigner::new(statement_key, entry.kid(), entry.epoch());
        Ok((Self { announcement, signature }, signer))
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ANNOUNCEMENT_LEN);
        self.announcement.put_fields(&mut out);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> core::result::Result<Self, CallError> {
        if bytes.len() != ANNOUNCEMENT_LEN {
            return Err(CallError::Malformed);
        }
        let mut r = Reader(bytes);
        r.version()?;
        let announcement = Announcement {
            call_ref: CallRef(r.array()?),
            leaf: r.u32()?,
            epoch: r.u64()?,
            nonce: EntryNonce(r.array()?),
            kid: Kid(r.u64()?),
            statement_key: MlDsa44Public::from_bytes(r.take(MLDSA44_PK_LEN)?).map_err(|_| CallError::Malformed)?,
        };
        let signature = r.array()?;
        r.end()?;
        Ok(Self { announcement, signature })
    }

    /// Checks the leaf signature in the group's current epoch and that the
    /// KID is the one the exporter gives for this leaf and nonce.
    pub fn verify(&self, group: &dyn CallGroup, provider: &Provider, call_ref: &CallRef) -> core::result::Result<VerifiedEntry, CallError> {
        let a = &self.announcement;
        if a.call_ref != *call_ref {
            return Err(CallError::Inconsistent);
        }
        if a.epoch != group.epoch() {
            return Err(CallError::EpochMismatch);
        }
        let leaf_key = group.leaf_signature_key(a.leaf).ok_or(CallError::NotMember)?;
        MlDsa44Public::from_bytes(&leaf_key)
            .and_then(|k| k.verify(&a.message(), b"", &self.signature))
            .map_err(|_| CallError::BadSignature)?;
        let base = BaseKey::derive(group, provider, call_ref, a.leaf, &a.nonce).map_err(|_| CallError::Malformed)?;
        if base.kid() != a.kid {
            return Err(CallError::Inconsistent);
        }
        Ok(VerifiedEntry { base, leaf: a.leaf, statement_key: a.statement_key.clone() })
    }
}

/// One encoded stream of an entry: a track and its simulcast or SVC layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LayerId {
    pub track: u8,
    pub layer: u8,
}

/// `(CTR, digest)` of the frames of one layer in one statement period,
/// CTRs strictly increasing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestList {
    pub layer: LayerId,
    pub frames: Vec<(u64, [u8; DIGEST_LEN])>,
}

impl DigestList {
    /// `track | layer | u16 count | (varint CTR delta | digest)*`; the
    /// first delta is the absolute CTR.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.frames.len() * (DIGEST_LEN + 2));
        out.push(self.layer.track);
        out.push(self.layer.layer);
        out.extend_from_slice(&(self.frames.len() as u16).to_be_bytes());
        let mut prev = 0;
        for (i, (ctr, digest)) in self.frames.iter().enumerate() {
            put_varint(&mut out, if i == 0 { *ctr } else { ctr - prev });
            out.extend_from_slice(digest);
            prev = *ctr;
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> core::result::Result<Self, CallError> {
        let mut r = Reader(bytes);
        let layer = LayerId { track: r.u8()?, layer: r.u8()? };
        let count = usize::from(r.u16()?);
        if count > MAX_FRAMES_PER_LIST {
            return Err(CallError::Full);
        }
        let mut frames = Vec::with_capacity(count);
        let mut prev: Option<u64> = None;
        for _ in 0..count {
            let delta = r.varint()?;
            let ctr = match prev {
                None => delta,
                Some(_) if delta == 0 => return Err(CallError::CounterOrder),
                Some(p) => p.checked_add(delta).ok_or(CallError::CounterOrder)?,
            };
            frames.push((ctr, r.array()?));
            prev = Some(ctr);
        }
        r.end()?;
        Ok(Self { layer, frames })
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        kdf::sha256(&[LIST_DOMAIN, &self.encode()])
    }
}

/// What an entry signs every second.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub kid: Kid,
    pub epoch: u64,
    pub seq: u64,
    /// The statement covers the CTRs in `ctr_start..ctr_end`.
    pub ctr_start: u64,
    pub ctr_end: u64,
    /// Hash of each layer's digest list, sorted by layer.
    pub layers: Vec<(LayerId, [u8; 32])>,
}

impl Statement {
    fn put_fields(&self, out: &mut Vec<u8>) {
        out.push(FORMAT_VERSION);
        for v in [self.kid.0, self.epoch, self.seq, self.ctr_start, self.ctr_end] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.push(self.layers.len() as u8);
        for (layer, hash) in &self.layers {
            out.push(layer.track);
            out.push(layer.layer);
            out.extend_from_slice(hash);
        }
    }

    fn message(&self) -> Vec<u8> {
        let mut msg = STATEMENT_DOMAIN.to_vec();
        self.put_fields(&mut msg);
        msg
    }

    fn read(r: &mut Reader<'_>) -> core::result::Result<Self, CallError> {
        r.version()?;
        let (kid, epoch, seq, ctr_start, ctr_end) = (Kid(r.u64()?), r.u64()?, r.u64()?, r.u64()?, r.u64()?);
        let n = usize::from(r.u8()?);
        if n > MAX_LAYERS {
            return Err(CallError::Full);
        }
        let mut layers = Vec::with_capacity(n);
        for _ in 0..n {
            let layer = LayerId { track: r.u8()?, layer: r.u8()? };
            if layers.last().is_some_and(|(prev, _)| *prev >= layer) {
                return Err(CallError::Malformed);
            }
            layers.push((layer, r.array()?));
        }
        if ctr_start > ctr_end {
            return Err(CallError::CounterOrder);
        }
        Ok(Self { kid, epoch, seq, ctr_start, ctr_end, layers })
    }
}

/// A signed statement and the digest lists forwarded with it.
#[derive(Clone)]
pub struct StatementBundle {
    pub statement: Statement,
    signature: [u8; MLDSA44_SIG_LEN],
    pub lists: Vec<DigestList>,
}

impl StatementBundle {
    /// `u16 statement length | statement | signature | u8 count | (u16 length | list)*`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut statement = Vec::with_capacity(STATEMENT_FIXED_LEN + self.statement.layers.len() * LAYER_ENTRY_LEN);
        self.statement.put_fields(&mut statement);
        let mut out = Vec::new();
        out.extend_from_slice(&(statement.len() as u16).to_be_bytes());
        out.extend_from_slice(&statement);
        out.extend_from_slice(&self.signature);
        out.push(self.lists.len() as u8);
        for list in &self.lists {
            let bytes = list.encode();
            out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            out.extend_from_slice(&bytes);
        }
        out
    }

    /// Parses a bundle; the signature is not checked here.
    pub fn decode(bytes: &[u8]) -> core::result::Result<Self, CallError> {
        let mut r = Reader(bytes);
        let len = usize::from(r.u16()?);
        let mut inner = Reader(r.take(len)?);
        let statement = Statement::read(&mut inner)?;
        inner.end()?;
        let signature = r.array()?;
        let n = usize::from(r.u8()?);
        if n > statement.layers.len() {
            return Err(CallError::Malformed);
        }
        let mut lists = Vec::with_capacity(n);
        for _ in 0..n {
            let len = usize::from(r.u16()?);
            lists.push(DigestList::decode(r.take(len)?)?);
        }
        r.end()?;
        Ok(Self { statement, signature, lists })
    }

    /// The same bundle with only the lists of `layers`, as the relay
    /// forwards it to a receiver of those layers.
    #[must_use]
    pub fn for_layers(&self, layers: &[LayerId]) -> Self {
        let mut out = self.clone();
        out.lists.retain(|l| layers.contains(&l.layer));
        out
    }

    fn verify_signature(&self, key: &MlDsa44Public) -> bool {
        key.verify(&self.statement.message(), STATEMENT_CONTEXT, &self.signature).is_ok()
    }
}

/// Domain and FIPS 204 context of the peer binding.
pub const PEER_BINDING_DOMAIN: &[u8] = b"qxp/call-peer/v1";

fn peer_message(call_ref: &CallRef, kid: Kid, peer: u32) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PEER_BINDING_DOMAIN.len() + 32 + 8 + 4);
    msg.extend_from_slice(PEER_BINDING_DOMAIN);
    msg.extend_from_slice(&call_ref.0);
    msg.extend_from_slice(&kid.0.to_be_bytes());
    msg.extend_from_slice(&peer.to_be_bytes());
    msg
}

impl VerifiedEntry {
    /// Checks that the entry itself claims Studio peer number `peer`.
    pub fn verify_peer(&self, call_ref: &CallRef, peer: u32, signature: &[u8]) -> core::result::Result<(), CallError> {
        self.statement_key
            .verify(&peer_message(call_ref, self.base.kid(), peer), PEER_BINDING_DOMAIN, signature)
            .map_err(|_| CallError::BadSignature)
    }
}

/// The sending side of frame authentication for one entry and epoch.
pub struct FrameSigner {
    key: MlDsa44Key,
    kid: Kid,
    epoch: u64,
    seq: u64,
    ctr_start: u64,
    next_ctr: u64,
    lists: BTreeMap<LayerId, Vec<(u64, [u8; DIGEST_LEN])>>,
    /// Bytes the recorded layers and frames add to the bundle.
    listed: usize,
}

impl FrameSigner {
    fn new(key: MlDsa44Key, kid: Kid, epoch: u64) -> Self {
        Self { key, kid, epoch, seq: 0, ctr_start: 0, next_ctr: 0, lists: BTreeMap::new(), listed: 0 }
    }

    /// Binds this entry to `peer`, its number in the Studio call `call_ref`.
    pub fn sign_peer(&self, call_ref: &CallRef, peer: u32) -> Result<[u8; MLDSA44_SIG_LEN]> {
        self.key.sign(&peer_message(call_ref, self.kid, peer), PEER_BINDING_DOMAIN)
    }

    /// Records a frame just encrypted with CTR `ctr` on `layer`.
    pub fn record(&mut self, layer: LayerId, ctr: u64, frame: &[u8]) -> core::result::Result<(), CallError> {
        if ctr < self.next_ctr {
            return Err(CallError::CounterOrder);
        }
        if !self.lists.contains_key(&layer) && self.lists.len() >= MAX_LAYERS {
            return Err(CallError::Full);
        }
        let new_layer = !self.lists.contains_key(&layer);
        let list = self.lists.entry(layer).or_default();
        if list.len() >= MAX_FRAMES_PER_LIST {
            return Err(CallError::Full);
        }
        let delta = list.last().map_or(ctr, |&(prev, _)| ctr - prev);
        self.listed += usize::from(new_layer) * (LAYER_ENTRY_LEN + 2 + 2 + 2)
            + DIGEST_LEN
            + (64 - delta.leading_zeros() as usize).div_ceil(7).max(1);
        list.push((ctr, frame_digest(frame)));
        self.next_ctr = ctr + 1;
        Ok(())
    }

    /// Length of the bundle [`Self::seal`] would make now.
    #[must_use]
    pub fn bundle_len(&self) -> usize {
        2 + STATEMENT_FIXED_LEN + MLDSA44_SIG_LEN + 1 + self.listed
    }

    /// Signs the statement of the frames recorded since the last one, with
    /// every list. Called every [`STATEMENT_PERIOD_MS`], frames or not.
    pub fn seal(&mut self) -> Result<StatementBundle> {
        let lists: Vec<DigestList> =
            std::mem::take(&mut self.lists).into_iter().map(|(layer, frames)| DigestList { layer, frames }).collect();
        let statement = Statement {
            kid: self.kid,
            epoch: self.epoch,
            seq: self.seq,
            ctr_start: self.ctr_start,
            ctr_end: self.next_ctr,
            layers: lists.iter().map(|l| (l.layer, l.hash())).collect(),
        };
        let signature = match self.key.sign(&statement.message(), STATEMENT_CONTEXT) {
            Ok(signature) => signature,
            Err(e) => {
                // Kept for the next try: a statement without these digests
                // would read as forged frames.
                self.lists = lists.into_iter().map(|l| (l.layer, l.frames)).collect();
                return Err(e);
            }
        };
        self.listed = 0;
        self.seq += 1;
        self.ctr_start = self.next_ctr;
        Ok(StatementBundle { statement, signature, lists })
    }
}

/// Why a stream was stopped. Raised once, then every call returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallAlarm {
    /// A frame does not match the signed digests of its sender.
    FrameForged { kid: Kid },
    /// Frames stayed without a covering statement past the timeout.
    StatementMissing { kid: Kid },
    /// A statement failed its signature or contradicts an earlier one.
    BadStatement { kid: Kid },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyState {
    /// No statement verified yet: the UI shows the sender as verifying.
    Verifying,
    Verified,
    Stopped(CallAlarm),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameCheck {
    Verified,
    /// Waiting for its statement; played as unverified meanwhile.
    Pending,
    /// Never checkable, counted: older than every statement kept, or of a
    /// layer whose list was not forwarded.
    Unverifiable,
}

/// Counters of the frame verifier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifierDiagnostics {
    pub verified_frames: u64,
    pub statements: u64,
    pub replayed_statements: u64,
    /// Frames received before the first statement's range, never checkable.
    pub before_first_statement: u64,
    /// Frames older than every kept statement.
    pub late_frames: u64,
    /// Frames in a statement's range whose layer list was not forwarded
    /// (a layer this receiver does not take, e.g. after a simulcast
    /// switch): nothing to check them against.
    pub unlisted_frames: u64,
    /// Frames refused for a CTR beyond [`FAR_AHEAD_BOUND`]: no statement
    /// can cover them, so they are forgeries.
    pub far_ahead_frames: u64,
    pub alarms: u64,
}

/// The receiving side of frame authentication for one entry and epoch.
pub struct FrameVerifier {
    key: MlDsa44Public,
    kid: Kid,
    epoch: u64,
    last: Option<(u64, u64)>,
    /// CTR ranges of the kept statements, and whether every layer list of
    /// the statement was forwarded.
    covered: VecDeque<(u64, u64, bool)>,
    digests: BTreeMap<u64, [u8; DIGEST_LEN]>,
    pending: BTreeMap<u64, ([u8; DIGEST_LEN], u64)>,
    state: VerifyState,
    diagnostics: VerifierDiagnostics,
}

impl FrameVerifier {
    #[must_use]
    pub fn new(entry: &VerifiedEntry) -> Self {
        Self {
            key: entry.statement_key.clone(),
            kid: entry.base.kid(),
            epoch: entry.base.epoch(),
            last: None,
            covered: VecDeque::with_capacity(KEPT_STATEMENTS),
            digests: BTreeMap::new(),
            pending: BTreeMap::new(),
            state: VerifyState::Verifying,
            diagnostics: VerifierDiagnostics::default(),
        }
    }

    #[must_use]
    pub fn state(&self) -> VerifyState {
        self.state
    }

    /// Key id of the entry whose frames this checks.
    #[must_use]
    pub fn kid(&self) -> Kid {
        self.kid
    }

    #[must_use]
    pub fn diagnostics(&self) -> VerifierDiagnostics {
        self.diagnostics
    }

    fn stopped(&self) -> core::result::Result<(), CallAlarm> {
        match self.state {
            VerifyState::Stopped(alarm) => Err(alarm),
            _ => Ok(()),
        }
    }

    fn stop(&mut self, alarm: CallAlarm) -> CallAlarm {
        self.state = VerifyState::Stopped(alarm);
        self.diagnostics.alarms += 1;
        self.pending.clear();
        alarm
    }

    /// Whether a kept statement covers `ctr`, and if so whether it came
    /// with every layer list.
    fn covering(&self, ctr: u64) -> Option<bool> {
        self.covered.iter().find(|&&(start, end, _)| (start..end).contains(&ctr)).map(|&(_, _, all)| all)
    }

    /// Checks a frame covered by a statement against the signed digests.
    /// Without a digest it is forged only when every list was forwarded.
    fn check_covered(&mut self, ctr: u64, digest: &[u8; DIGEST_LEN], all_lists: bool) -> core::result::Result<(), CallAlarm> {
        match self.digests.get(&ctr) {
            Some(signed) if kdf::ct_eq(signed, digest) => {
                self.diagnostics.verified_frames += 1;
                Ok(())
            }
            None if !all_lists => {
                self.diagnostics.unlisted_frames += 1;
                Ok(())
            }
            _ => Err(self.stop(CallAlarm::FrameForged { kid: self.kid })),
        }
    }

    /// Checks a received frame (as received, before or after decryption)
    /// of CTR `ctr`. Frames whose statement has not arrived are kept.
    pub fn on_frame(&mut self, ctr: u64, frame: &[u8], now_ms: u64) -> core::result::Result<FrameCheck, CallAlarm> {
        self.stopped()?;
        let digest = frame_digest(frame);
        if let Some(all_lists) = self.covering(ctr) {
            let listed = self.digests.contains_key(&ctr);
            self.check_covered(ctr, &digest, all_lists)?;
            return Ok(if listed { FrameCheck::Verified } else { FrameCheck::Unverifiable });
        }
        if self.covered.front().is_some_and(|&(start, _, _)| ctr < start) {
            self.diagnostics.late_frames += 1;
            return Ok(FrameCheck::Unverifiable);
        }
        if ctr > self.last.map_or(0, |(_, end)| end).saturating_add(FAR_AHEAD_BOUND) {
            self.diagnostics.far_ahead_frames += 1;
            return Err(self.stop(CallAlarm::FrameForged { kid: self.kid }));
        }
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&ctr) {
            return Err(self.stop(CallAlarm::StatementMissing { kid: self.kid }));
        }
        self.pending.insert(ctr, (digest, now_ms));
        Ok(FrameCheck::Pending)
    }

    /// Applies a statement bundle from the relay. Returns the CTRs of the
    /// waiting frames it verified.
    pub fn on_bundle(&mut self, bytes: &[u8]) -> core::result::Result<Vec<u64>, CallAlarm> {
        self.stopped()?;
        let bad = CallAlarm::BadStatement { kid: self.kid };
        let Ok(bundle) = StatementBundle::decode(bytes) else { return Err(self.stop(bad)) };
        let s = &bundle.statement;
        if s.kid != self.kid || s.epoch != self.epoch || !bundle.verify_signature(&self.key) {
            return Err(self.stop(bad));
        }
        if let Some((last_seq, last_end)) = self.last {
            if s.seq <= last_seq {
                self.diagnostics.replayed_statements += 1;
                return Ok(Vec::new());
            }
            if s.ctr_start < last_end || (s.seq == last_seq + 1 && s.ctr_start != last_end) {
                return Err(self.stop(bad));
            }
        }
        let mut digests = BTreeMap::new();
        let mut seen = Vec::with_capacity(bundle.lists.len());
        for list in &bundle.lists {
            let signed = s.layers.iter().find(|(layer, _)| *layer == list.layer);
            let consistent = signed.is_some_and(|(_, hash)| kdf::ct_eq(hash, &list.hash()))
                && !seen.contains(&list.layer)
                && list.frames.iter().all(|(ctr, _)| (s.ctr_start..s.ctr_end).contains(ctr));
            if !consistent {
                return Err(self.stop(bad));
            }
            seen.push(list.layer);
            for (ctr, digest) in &list.frames {
                if digests.insert(*ctr, *digest).is_some() {
                    return Err(self.stop(bad));
                }
            }
        }
        let (start, end) = (s.ctr_start, s.ctr_end);
        if self.last.is_none() {
            let before: Vec<u64> = self.pending.range(..start).map(|(ctr, _)| *ctr).collect();
            self.diagnostics.before_first_statement += before.len() as u64;
            for ctr in before {
                self.pending.remove(&ctr);
            }
        }
        self.last = Some((s.seq, end));
        self.diagnostics.statements += 1;
        if self.covered.len() == KEPT_STATEMENTS {
            self.covered.pop_front();
        }
        // Lists are of distinct signed layers: as many lists, all of them.
        let all_lists = bundle.lists.len() == s.layers.len();
        self.covered.push_back((start, end, all_lists));
        if let Some(&(oldest, _, _)) = self.covered.front() {
            self.digests = self.digests.split_off(&oldest);
        }
        self.digests.extend(digests);

        let waiting: Vec<(u64, [u8; DIGEST_LEN])> =
            self.pending.range(start..end).map(|(ctr, (digest, _))| (*ctr, *digest)).collect();
        let mut verified = Vec::with_capacity(waiting.len());
        for (ctr, digest) in waiting {
            self.pending.remove(&ctr);
            self.check_covered(ctr, &digest, all_lists)?;
            if self.digests.contains_key(&ctr) {
                verified.push(ctr);
            }
        }
        self.state = VerifyState::Verified;
        Ok(verified)
    }

    /// Stops the stream when a frame waited [`STATEMENT_TIMEOUT_MS`]
    /// without a statement. Called on a timer.
    pub fn poll(&mut self, now_ms: u64) -> core::result::Result<(), CallAlarm> {
        self.stopped()?;
        let overdue = self.pending.values().any(|&(_, at)| now_ms.saturating_sub(at) >= STATEMENT_TIMEOUT_MS);
        if overdue {
            return Err(self.stop(CallAlarm::StatementMissing { kid: self.kid }));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (FrameSigner, FrameVerifier) {
        let key = MlDsa44Key::from_seed(&[3; 32]);
        let public = MlDsa44Public::from_bytes(&key.public()).unwrap();
        let kid = Kid(0x1234 << 2 | 1);
        let verifier = FrameVerifier {
            key: public,
            kid,
            epoch: 1,
            last: None,
            covered: VecDeque::new(),
            digests: BTreeMap::new(),
            pending: BTreeMap::new(),
            state: VerifyState::Verifying,
            diagnostics: VerifierDiagnostics::default(),
        };
        (FrameSigner::new(key, kid, 1), verifier)
    }

    #[test]
    fn overlapping_or_gapped_ranges_from_the_sender_are_refused() {
        let (mut signer, mut verifier) = pair();
        signer.record(LayerId { track: 0, layer: 0 }, 0, b"f0").unwrap();
        signer.record(LayerId { track: 0, layer: 0 }, 1, b"f1").unwrap();
        verifier.on_bundle(&signer.seal().unwrap().encode()).unwrap();
        signer.ctr_start = 1;
        let kid = verifier.kid;
        assert_eq!(verifier.on_bundle(&signer.seal().unwrap().encode()), Err(CallAlarm::BadStatement { kid }));

        let (mut signer, mut verifier) = pair();
        verifier.on_bundle(&signer.seal().unwrap().encode()).unwrap();
        signer.ctr_start = 5;
        signer.next_ctr = 5;
        assert_eq!(verifier.on_bundle(&signer.seal().unwrap().encode()), Err(CallAlarm::BadStatement { kid }));
    }

    #[test]
    fn bundle_len_is_the_encoded_length() {
        let (mut signer, _) = pair();
        assert_eq!(signer.bundle_len(), signer.seal().unwrap().encode().len());
        for (i, ctr) in [3u64, 4, 200, 70_000, 70_001].into_iter().enumerate() {
            signer.record(LayerId { track: (i % 2) as u8, layer: 0 }, ctr, b"frame").unwrap();
        }
        let len = signer.bundle_len();
        assert_eq!(len, signer.seal().unwrap().encode().len());
        assert_eq!(signer.bundle_len(), signer.seal().unwrap().encode().len());
    }

    #[test]
    fn signer_refuses_decreasing_ctr_and_unbounded_lists() {
        let (mut signer, _) = pair();
        let audio = LayerId { track: 0, layer: 0 };
        signer.record(audio, 4, b"x").unwrap();
        assert_eq!(signer.record(audio, 4, b"y"), Err(CallError::CounterOrder));
        for ctr in 5..(5 + MAX_FRAMES_PER_LIST as u64 - 1) {
            signer.record(audio, ctr, b"z").unwrap();
        }
        assert_eq!(signer.record(audio, 10_000, b"z"), Err(CallError::Full));
        for track in 1..MAX_LAYERS as u8 {
            signer.record(LayerId { track, layer: 0 }, 10_000 + u64::from(track), b"v").unwrap();
        }
        assert_eq!(signer.record(LayerId { track: 99, layer: 0 }, 20_000, b"v"), Err(CallError::Full));
    }

    #[test]
    fn frames_older_than_every_kept_statement_are_unverifiable() {
        let (mut signer, mut verifier) = pair();
        let audio = LayerId { track: 0, layer: 0 };
        for ctr in 0..(KEPT_STATEMENTS as u64 + 1) {
            signer.record(audio, ctr, b"f").unwrap();
            verifier.on_bundle(&signer.seal().unwrap().encode()).unwrap();
        }
        assert_eq!(verifier.on_frame(0, b"f", 0), Ok(FrameCheck::Unverifiable));
        assert_eq!(verifier.on_frame(1, b"f", 0), Ok(FrameCheck::Verified));
        assert_eq!(verifier.diagnostics().late_frames, 1);
        assert_eq!(verifier.state(), VerifyState::Verified);
    }

    #[test]
    fn reordering_within_the_bound_plays_and_beyond_it_is_forged() {
        let (mut signer, mut verifier) = pair();
        let audio = LayerId { track: 0, layer: 0 };
        signer.record(audio, 0, b"f0").unwrap();
        verifier.on_bundle(&signer.seal().unwrap().encode()).unwrap();
        let kid = verifier.kid;
        // A frame at the very edge arrives before an earlier one.
        let edge = 1 + FAR_AHEAD_BOUND;
        assert_eq!(verifier.on_frame(edge, b"far", 0), Ok(FrameCheck::Pending));
        assert_eq!(verifier.on_frame(7, b"near", 0), Ok(FrameCheck::Pending));
        signer.record(audio, 7, b"near").unwrap();
        signer.record(audio, edge, b"far").unwrap();
        assert_eq!(verifier.on_bundle(&signer.seal().unwrap().encode()), Ok(vec![7, edge]));
        // One past the bound is refused at once, and counted.
        let (_, mut fresh) = pair();
        assert_eq!(fresh.on_frame(FAR_AHEAD_BOUND, b"f", 0), Ok(FrameCheck::Pending));
        assert_eq!(fresh.on_frame(FAR_AHEAD_BOUND + 1, b"f", 0), Err(CallAlarm::FrameForged { kid }));
        assert_eq!(fresh.diagnostics().far_ahead_frames, 1);
    }

    #[test]
    fn pending_frames_are_bounded() {
        let (_, mut verifier) = pair();
        for ctr in 0..MAX_PENDING as u64 {
            assert_eq!(verifier.on_frame(ctr, b"f", 0), Ok(FrameCheck::Pending));
        }
        let kid = verifier.kid;
        assert_eq!(verifier.on_frame(MAX_PENDING as u64, b"f", 0), Err(CallAlarm::StatementMissing { kid }));
    }
}

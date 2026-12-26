//! Go Live manifests: the publisher of a broadcast signs, every
//! [`MANIFEST_PERIOD_MS`], what it sends with an ML-DSA-65 key drawn for
//! that broadcast. Viewers show nothing until a manifest verifies and stop
//! the broadcast when manifests stop, go backwards, fork or name another
//! sender entry.
//!
//! The manifest key is bound to the publisher's MLS leaf by a leaf
//! signature over [`LIVE_KEY_DOMAIN`] (the same rule as call announcements:
//! the leaf key signs only domain-prefixed messages that cannot read as an
//! MLS `SignContent`). Each manifest names the SHA-256 of the entry's
//! announcement, so the frame statements the viewer checks frames
//! against are the publisher's, and chains to the previous manifest, so a
//! relay can drop manifests but never reorder or splice two broadcasts.

use crate::kdf;
use crate::sig::{MlDsa44Public, MlDsa65Key, MlDsa65Public, MLDSA44_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN};
use crate::Result;

use super::keys::{CallRef, Kid};
use super::{CallError, CallGroup, LeafSigner};

pub const LIVE_FORMAT_VERSION: u8 = 1;
/// Domain prefix of the leaf signature over the manifest key.
pub const LIVE_KEY_DOMAIN: &[u8] = b"qxp/live-key/v1";
/// FIPS 204 context of manifest signatures.
pub const MANIFEST_CONTEXT: &[u8] = b"qxp/live-manifest/v1";
/// A manifest every 2 s.
pub const MANIFEST_PERIOD_MS: u64 = 2_000;
/// No verified manifest for this long stops the broadcast on the viewer.
pub const MANIFEST_TIMEOUT_MS: u64 = 6_000;
/// Tracks a broadcast may carry (camera, screen, sound).
pub const MAX_LIVE_TRACKS: usize = 4;

pub const LIVE_KEY_LEN: usize = 1 + 32 + 4 + 8 + MLDSA65_PK_LEN + MLDSA44_SIG_LEN;
const MANIFEST_FIXED_LEN: usize = 1 + 32 + 8 + 32 + 8 + 8 + 32 + 1;

/// One track of the broadcast: its number, whether it is video, and its
/// simulcast layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveTrack {
    pub track: u8,
    pub video: bool,
    pub layers: u8,
}

/// The publisher's manifest key, signed by its leaf key.
#[derive(Clone)]
pub struct LiveKey {
    pub call_ref: CallRef,
    pub leaf: u32,
    pub kid: Kid,
    pub key: MlDsa65Public,
    signature: [u8; MLDSA44_SIG_LEN],
}

impl LiveKey {
    fn message(call_ref: &CallRef, leaf: u32, kid: Kid, key: &MlDsa65Public) -> Vec<u8> {
        let mut m = Vec::with_capacity(LIVE_KEY_DOMAIN.len() + LIVE_KEY_LEN);
        m.extend_from_slice(LIVE_KEY_DOMAIN);
        m.push(LIVE_FORMAT_VERSION);
        m.extend_from_slice(&call_ref.0);
        m.extend_from_slice(&leaf.to_be_bytes());
        m.extend_from_slice(&kid.0.to_be_bytes());
        m.extend_from_slice(key.bytes());
        m
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Self::message(&self.call_ref, self.leaf, self.kid, &self.key);
        out.drain(..LIVE_KEY_DOMAIN.len());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> core::result::Result<Self, CallError> {
        if bytes.len() != LIVE_KEY_LEN {
            return Err(CallError::Malformed);
        }
        if bytes[0] != LIVE_FORMAT_VERSION {
            return Err(CallError::UnknownVersion);
        }
        let (call_ref, rest) = bytes[1..].split_at(32);
        let (leaf, rest) = rest.split_at(4);
        let (kid, rest) = rest.split_at(8);
        let (key, signature) = rest.split_at(MLDSA65_PK_LEN);
        Ok(Self {
            call_ref: CallRef(call_ref.try_into().map_err(|_| CallError::Malformed)?),
            leaf: u32::from_be_bytes(leaf.try_into().map_err(|_| CallError::Malformed)?),
            kid: Kid(u64::from_be_bytes(kid.try_into().map_err(|_| CallError::Malformed)?)),
            key: MlDsa65Public::from_bytes(key).map_err(|_| CallError::Malformed)?,
            signature: signature.try_into().map_err(|_| CallError::Malformed)?,
        })
    }

    /// Checks the leaf signature in the group's current epoch, for this
    /// call and the sender entry whose frames the viewer will take.
    pub fn verify(&self, group: &dyn CallGroup, call_ref: &CallRef, kid: Kid) -> core::result::Result<(), CallError> {
        if self.call_ref != *call_ref || self.kid != kid {
            return Err(CallError::Inconsistent);
        }
        let leaf_key = group.leaf_signature_key(self.leaf).ok_or(CallError::NotMember)?;
        MlDsa44Public::from_bytes(&leaf_key)
            .and_then(|k| k.verify(&Self::message(&self.call_ref, self.leaf, self.kid, &self.key), b"", &self.signature))
            .map_err(|_| CallError::BadSignature)
    }
}

/// What one manifest says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub call_ref: CallRef,
    pub kid: Kid,
    /// SHA-256 of the entry's encoded signed announcement.
    pub announcement: [u8; 32],
    pub seq: u64,
    pub time_ms: u64,
    /// SHA-256 of the previous encoded manifest (zeros for the first).
    pub prev: [u8; 32],
    pub tracks: Vec<LiveTrack>,
}

impl Manifest {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(LIVE_FORMAT_VERSION);
        out.extend_from_slice(&self.call_ref.0);
        out.extend_from_slice(&self.kid.0.to_be_bytes());
        out.extend_from_slice(&self.announcement);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.time_ms.to_be_bytes());
        out.extend_from_slice(&self.prev);
        out.push(self.tracks.len() as u8);
        for t in &self.tracks {
            out.extend_from_slice(&[t.track, u8::from(t.video), t.layers]);
        }
    }
}

/// The publisher side: draws the manifest key and signs one manifest per
/// period, each chained to the one before.
pub struct ManifestSigner {
    key: MlDsa65Key,
    call_ref: CallRef,
    kid: Kid,
    announcement: [u8; 32],
    tracks: Vec<LiveTrack>,
    seq: u64,
    prev: [u8; 32],
}

impl ManifestSigner {
    /// Draws the key of one broadcast and binds it to the leaf of the
    /// sender entry `kid`, announced as `announcement` (encoded).
    pub fn start(
        call_ref: CallRef,
        leaf: u32,
        kid: Kid,
        announcement: &[u8],
        tracks: &[LiveTrack],
        device: &dyn LeafSigner,
    ) -> Result<(Self, LiveKey)> {
        if tracks.len() > MAX_LIVE_TRACKS || tracks.iter().any(|t| t.layers == 0 || t.layers > 3) {
            return Err(crate::CoreError::Invalid);
        }
        let key = MlDsa65Key::generate()?;
        let public = MlDsa65Public::from_bytes(&key.public())?;
        let signature = device
            .sign_with_leaf_key(&LiveKey::message(&call_ref, leaf, kid, &public))?
            .try_into()
            .map_err(|_| crate::CoreError::Invalid)?;
        let live_key = LiveKey { call_ref, leaf, kid, key: public, signature };
        let signer = Self {
            key,
            call_ref,
            kid,
            announcement: kdf::sha256(&[announcement]),
            tracks: tracks.to_vec(),
            seq: 0,
            prev: [0; 32],
        };
        Ok((signer, live_key))
    }

    /// The next signed manifest.
    pub fn sign(&mut self, time_ms: u64) -> Result<Vec<u8>> {
        let manifest = Manifest {
            call_ref: self.call_ref,
            kid: self.kid,
            announcement: self.announcement,
            seq: self.seq,
            time_ms,
            prev: self.prev,
            tracks: self.tracks.clone(),
        };
        let mut out = Vec::with_capacity(MANIFEST_FIXED_LEN + 3 * self.tracks.len() + MLDSA65_SIG_LEN);
        manifest.put(&mut out);
        let signature = self.key.sign(&out, MANIFEST_CONTEXT)?;
        out.extend_from_slice(&signature);
        self.prev = kdf::sha256(&[&out]);
        self.seq += 1;
        Ok(out)
    }
}

/// Why a viewer stopped a broadcast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveAlarm {
    /// A manifest failed its signature, named another call, entry or
    /// announcement, or broke the chain.
    BadManifest,
    /// No verified manifest for [`MANIFEST_TIMEOUT_MS`].
    ManifestMissing,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ManifestDiagnostics {
    pub verified: u64,
    /// Older or repeated manifests (a replaying relay): ignored.
    pub replayed: u64,
    /// Manifests skipped by the chain (lost or dropped on the way).
    pub skipped: u64,
    pub alarms: u64,
}

/// The viewer side.
pub struct ManifestVerifier {
    key: MlDsa65Public,
    call_ref: CallRef,
    kid: Kid,
    announcement: [u8; 32],
    last: Option<(u64, u64, [u8; 32])>,
    last_ok_ms: Option<u64>,
    tracks: Vec<LiveTrack>,
    stopped: bool,
    diagnostics: ManifestDiagnostics,
}

impl ManifestVerifier {
    /// For a [`LiveKey`] already verified against the group, and the
    /// encoded announcement of the entry it names.
    #[must_use]
    pub fn new(key: &LiveKey, announcement: &[u8], now_ms: u64) -> Self {
        Self {
            key: key.key.clone(),
            call_ref: key.call_ref,
            kid: key.kid,
            announcement: kdf::sha256(&[announcement]),
            last: None,
            last_ok_ms: Some(now_ms),
            tracks: Vec::new(),
            stopped: false,
            diagnostics: ManifestDiagnostics::default(),
        }
    }

    #[must_use]
    pub fn diagnostics(&self) -> ManifestDiagnostics {
        self.diagnostics
    }

    /// Whether a manifest verified and the broadcast was not stopped.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.last.is_some() && !self.stopped
    }

    /// Tracks of the last verified manifest.
    #[must_use]
    pub fn tracks(&self) -> &[LiveTrack] {
        &self.tracks
    }

    fn alarm(&mut self, alarm: LiveAlarm) -> core::result::Result<(), LiveAlarm> {
        self.stopped = true;
        self.diagnostics.alarms += 1;
        Err(alarm)
    }

    pub fn on_manifest(&mut self, bytes: &[u8], now_ms: u64) -> core::result::Result<(), LiveAlarm> {
        if self.stopped {
            return Err(LiveAlarm::BadManifest);
        }
        let Some(m) = parse(bytes) else { return self.alarm(LiveAlarm::BadManifest) };
        let signed = &bytes[..bytes.len() - MLDSA65_SIG_LEN];
        if self.key.verify(signed, MANIFEST_CONTEXT, &bytes[signed.len()..]).is_err()
            || m.call_ref != self.call_ref
            || m.kid != self.kid
            || m.announcement != self.announcement
        {
            return self.alarm(LiveAlarm::BadManifest);
        }
        let hash = kdf::sha256(&[bytes]);
        match self.last {
            Some((seq, _, _)) if m.seq <= seq => {
                self.diagnostics.replayed += 1;
                return Ok(());
            }
            // The next one must chain to ours; after a gap the chain cannot
            // be checked, but time must still move forward.
            Some((seq, _, prev)) if m.seq == seq + 1 && m.prev != prev => return self.alarm(LiveAlarm::BadManifest),
            Some((_, time, _)) if m.time_ms <= time => return self.alarm(LiveAlarm::BadManifest),
            Some((seq, _, _)) => self.diagnostics.skipped += m.seq - seq - 1,
            None => {}
        }
        self.last = Some((m.seq, m.time_ms, hash));
        self.last_ok_ms = Some(now_ms);
        self.tracks = m.tracks;
        self.diagnostics.verified += 1;
        Ok(())
    }

    /// Call on a timer: stops the broadcast when manifests stopped.
    pub fn poll(&mut self, now_ms: u64) -> core::result::Result<(), LiveAlarm> {
        if self.stopped {
            return Err(LiveAlarm::ManifestMissing);
        }
        if self.last_ok_ms.is_some_and(|t| now_ms.saturating_sub(t) > MANIFEST_TIMEOUT_MS) {
            return self.alarm(LiveAlarm::ManifestMissing);
        }
        Ok(())
    }
}

fn parse(bytes: &[u8]) -> Option<Manifest> {
    let body = bytes.get(..bytes.len().checked_sub(MLDSA65_SIG_LEN)?)?;
    if body.len() < MANIFEST_FIXED_LEN || body[0] != LIVE_FORMAT_VERSION {
        return None;
    }
    let arr32 = |at: usize| -> Option<[u8; 32]> { body.get(at..at + 32)?.try_into().ok() };
    let u64_at = |at: usize| -> Option<u64> { Some(u64::from_be_bytes(body.get(at..at + 8)?.try_into().ok()?)) };
    let count = usize::from(body[MANIFEST_FIXED_LEN - 1]);
    if count > MAX_LIVE_TRACKS || body.len() != MANIFEST_FIXED_LEN + 3 * count {
        return None;
    }
    let tracks = body[MANIFEST_FIXED_LEN..]
        .as_chunks::<3>()
        .0
        .iter()
        .map(|t| (t[1] <= 1 && (1..=3).contains(&t[2])).then_some(LiveTrack { track: t[0], video: t[1] == 1, layers: t[2] }))
        .collect::<Option<Vec<_>>>()?;
    Some(Manifest {
        call_ref: CallRef(arr32(1)?),
        kid: Kid(u64_at(33)?),
        announcement: arr32(41)?,
        seq: u64_at(73)?,
        time_ms: u64_at(81)?,
        prev: arr32(89)?,
        tracks,
    })
}

//! SFrame keys of a call entry (RFC 9605) from the MLS exporter.
//!
//! Each join of a call is an *entry* with a fresh 16-byte nonce. Its base
//! key is
//!
//! ```text
//! base_key = MLS-Exporter("qxp sframe",
//!                         context_hash || call_ref || u32 leaf || nonce || u64 epoch, 32)
//! entry_id = first 62 bits of SHA-256("qxp/sframe-entry/v1" || base_key)
//! KID      = entry_id << 2 | (epoch mod 4)
//! ```
//!
//! and `sframe_key`/`sframe_salt` follow RFC 9605 §4.4.2 in the `sframe`
//! crate. The call reference, the leaf, the nonce and the epoch are all in
//! the exporter context, so two devices, two tabs, a rejoin after a crash or
//! two calls never share a base key, and no counter has to survive a
//! restart.
//!
//! Unlike RFC 9605 §5.2 the KID carries no leaf index: the relay forwards
//! frames by KID, and a leaf index in clear would let it follow a member
//! across calls. Members learn which leaf owns a KID from the signed entry
//! announcement (`call::auth`).

use std::collections::{BTreeMap, HashMap};

use sframe::frame::validation::{FrameValidation, ReplayAttackProtection, ReplayToken, Tolerance, UnvalidatedFrame};
use sframe::frame::{EncryptedFrameView, MediaFrameView, MonotonicCounter};
use sframe::header::SframeHeader;
use sframe::key::{DecryptionKey, EncryptionKey};
use sframe::CipherSuite;
use zeroize::Zeroizing;

use crate::mls::Provider;
use crate::{kdf, CoreError, Result};

use super::{CallError, CallGroup};

/// RFC 9605 §4.5 `AES_256_GCM_SHA512_128` (0x0005): 256-bit keys keep
/// about 128-bit security against Grover.
pub const SFRAME_SUITE: CipherSuite = CipherSuite::AesGcm256Sha512;
/// MLS exporter label of the base key.
pub const EXPORTER_LABEL: &str = "qxp sframe";
/// Domain prefix of the entry id hash.
pub const ENTRY_ID_DOMAIN: &[u8] = b"qxp/sframe-entry/v1";
/// Last CTR a sender uses before it must re-enter with a new nonce.
pub const MAX_CTR: u64 = (1 << 40) - 1;
/// Frames a receiver accepts out of order per KID (RFC 9605 §9.3).
pub const REPLAY_WINDOW: usize = 256;
/// Decrypted frames per KID kept until their sender's statement covers
/// them (a few seconds of video).
pub const MAX_UNVERIFIED: usize = 512;
/// How long the keys of a previous epoch stay usable for frames in flight.
pub const PREVIOUS_EPOCH_GRACE_MS: u64 = 10_000;
/// Keys a receiver holds at once: two epochs of a 1 000-device room, twice.
pub const MAX_RECEIVER_KEYS: usize = 4_096;

/// Opaque reference of one call, shared by its members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallRef(pub [u8; 32]);

/// Fresh randomness of one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryNonce(pub [u8; 16]);

impl EntryNonce {
    pub fn random() -> Result<Self> {
        Ok(Self(kdf::random()?))
    }
}

/// SFrame key id: 62-bit entry id, then the epoch modulo 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Kid(pub u64);

impl Kid {
    #[must_use]
    pub fn entry_id(self) -> u64 {
        self.0 >> 2
    }

    #[must_use]
    pub fn epoch_bits(self) -> u8 {
        (self.0 & 3) as u8
    }
}

/// Base key of one entry in one epoch.
pub struct BaseKey {
    key: Zeroizing<[u8; 32]>,
    kid: Kid,
    epoch: u64,
}

impl BaseKey {
    /// Derives the base key of `(call_ref, leaf, nonce)` in the group's
    /// current epoch.
    pub fn derive(group: &dyn CallGroup, provider: &Provider, call_ref: &CallRef, leaf: u32, nonce: &EntryNonce) -> Result<Self> {
        let epoch = group.epoch();
        let mut suffix = Vec::with_capacity(32 + 4 + 16 + 8);
        suffix.extend_from_slice(&call_ref.0);
        suffix.extend_from_slice(&leaf.to_be_bytes());
        suffix.extend_from_slice(&nonce.0);
        suffix.extend_from_slice(&epoch.to_be_bytes());
        let key = Zeroizing::new(group.export_with(provider, EXPORTER_LABEL, &suffix)?);
        Ok(Self::from_secret(key, epoch))
    }

    /// Base key from exporter output already computed (known-answer tests).
    #[must_use]
    pub fn from_secret(key: Zeroizing<[u8; 32]>, epoch: u64) -> Self {
        let digest = kdf::sha256(&[ENTRY_ID_DOMAIN, key.as_slice()]);
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        let entry_id = u64::from_be_bytes(first) >> 2;
        let kid = Kid(entry_id << 2 | (epoch & 3));
        Self { key, kid, epoch }
    }

    #[must_use]
    pub fn kid(&self) -> Kid {
        self.kid
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Raw key bytes, for known-answer tests only.
    #[must_use]
    pub fn secret(&self) -> &[u8; 32] {
        &self.key
    }

    fn encryption_key(&self) -> Result<EncryptionKey> {
        EncryptionKey::derive_from(SFRAME_SUITE, self.kid.0, self.key.as_slice()).map_err(|_| CoreError::Invalid)
    }

    fn decryption_key(&self) -> Result<DecryptionKey> {
        DecryptionKey::derive_from(SFRAME_SUITE, self.kid.0, self.key.as_slice()).map_err(|_| CoreError::Invalid)
    }
}

/// Parses the SFrame header at the start of `frame` (RFC 9605 §4.3) and
/// returns `(KID, CTR, header length)`. Refuses encodings that are not the
/// shortest, so that one (KID, CTR) has exactly one header.
pub fn parse_header(frame: &[u8]) -> core::result::Result<(Kid, u64, usize), CallError> {
    let parsed = SframeHeader::deserialize(frame).map_err(|_| CallError::Malformed)?;
    // A parsed header re-serializes as it was read; rebuild it from the
    // values to get the shortest form.
    let header = SframeHeader::new(parsed.key_id(), parsed.counter());
    let len = header.len();
    let mut canonical = [0u8; 17];
    header.serialize(&mut canonical[..len]).map_err(|_| CallError::Malformed)?;
    if parsed.len() != len || frame.get(..len) != Some(&canonical[..len]) {
        return Err(CallError::Malformed);
    }
    Ok((Kid(header.key_id()), header.counter(), len))
}

/// The sending side of one entry. CTR starts at 0 for every base key and
/// only grows; past [`MAX_CTR`] the entry refuses to encrypt.
pub struct SenderEntry {
    call_ref: CallRef,
    leaf: u32,
    nonce: EntryNonce,
    epoch: u64,
    kid: Kid,
    key: EncryptionKey,
    counter: MonotonicCounter,
}

impl SenderEntry {
    /// Enters a call: draws a fresh nonce and derives the keys of the
    /// current epoch.
    pub fn join(group: &dyn CallGroup, provider: &Provider, call_ref: CallRef) -> Result<Self> {
        Self::with_nonce(group, provider, call_ref, EntryNonce::random()?)
    }

    fn with_nonce(group: &dyn CallGroup, provider: &Provider, call_ref: CallRef, nonce: EntryNonce) -> Result<Self> {
        let leaf = group.own_leaf();
        let base = BaseKey::derive(group, provider, &call_ref, leaf, &nonce)?;
        Ok(Self {
            call_ref,
            leaf,
            nonce,
            epoch: base.epoch,
            kid: base.kid,
            key: base.encryption_key()?,
            counter: MonotonicCounter::new(MAX_CTR),
        })
    }

    /// Moves to the group's new epoch: same nonce, new base key and KID,
    /// CTR back to 0 under the new key.
    pub fn rekey(&mut self, group: &dyn CallGroup, provider: &Provider) -> Result<()> {
        if group.epoch() == self.epoch {
            return Ok(());
        }
        *self = Self::with_nonce(group, provider, self.call_ref, self.nonce)?;
        Ok(())
    }

    /// Encrypts one media frame; returns the SFrame ciphertext with its
    /// header and the CTR used.
    pub fn encrypt(&mut self, payload: &[u8]) -> Result<(Vec<u8>, u64)> {
        let frame = MediaFrameView::try_new(&mut self.counter, payload)
            .map_err(|_| CoreError::State("sframe counter exhausted"))?;
        let ctr = frame.counter();
        let encrypted = frame.encrypt(&self.key).map_err(|_| CoreError::Invalid)?;
        Ok((encrypted.as_ref().to_vec(), ctr))
    }

    #[must_use]
    pub fn kid(&self) -> Kid {
        self.kid
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub fn leaf(&self) -> u32 {
        self.leaf
    }

    #[must_use]
    pub fn nonce(&self) -> EntryNonce {
        self.nonce
    }

    #[must_use]
    pub fn call_ref(&self) -> CallRef {
        self.call_ref
    }
}

struct ReceiverEntry {
    key: DecryptionKey,
    /// Window over the frames verified against their sender's signed
    /// digests only. Every member holds this key, so a frame that merely
    /// decrypts may be a member's forgery: one with a CTR near `MAX_CTR`
    /// would otherwise move the window past every genuine frame to come.
    replay: ReplayAttackProtection,
    /// Newest verified CTR.
    newest: Option<u64>,
    /// Frames decrypted but not verified yet, refused if seen again.
    unverified: BTreeMap<u64, ReplayToken>,
    leaf: u32,
    epoch: u64,
    expires_at_ms: Option<u64>,
}

/// A frame that decrypted under a verified entry key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedFrame {
    pub kid: Kid,
    pub leaf: u32,
    pub ctr: u64,
    pub payload: Vec<u8>,
}

/// Counters of dropped frames and refused keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiverDiagnostics {
    pub malformed: u64,
    pub unknown_kid: u64,
    pub replayed: u64,
    pub auth_failed: u64,
    pub refused_keys: u64,
    pub expired_keys: u64,
    /// Unverified frames forgotten for room (the highest CTR goes first:
    /// far ahead of the stream is where a forgery sits).
    pub unverified_evicted: u64,
    /// Frames of one member that came on another member's stream.
    pub wrong_sender: u64,
}

/// Decryption keys of the other entries of a call, by KID.
#[derive(Default)]
pub struct ReceiverKeys {
    entries: HashMap<Kid, ReceiverEntry>,
    diagnostics: ReceiverDiagnostics,
}

impl ReceiverKeys {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn diagnostics(&self) -> ReceiverDiagnostics {
        self.diagnostics
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Installs the key of a verified entry. Installing the same entry again
    /// is a no-op; a KID already held by another leaf or epoch is refused.
    pub fn install(&mut self, base: &BaseKey, leaf: u32) -> core::result::Result<(), CallError> {
        if let Some(held) = self.entries.get(&base.kid) {
            if held.leaf == leaf && held.epoch == base.epoch {
                return Ok(());
            }
            self.diagnostics.refused_keys += 1;
            return Err(CallError::KidCollision);
        }
        if self.entries.len() >= MAX_RECEIVER_KEYS {
            self.diagnostics.refused_keys += 1;
            return Err(CallError::Full);
        }
        let key = base.decryption_key().map_err(|_| CallError::Malformed)?;
        let tolerance = Tolerance::try_new(REPLAY_WINDOW).map_err(|_| CallError::Malformed)?;
        self.entries.insert(
            base.kid,
            ReceiverEntry {
                key,
                replay: ReplayAttackProtection::new(base.kid.0, tolerance),
                newest: None,
                unverified: BTreeMap::new(),
                leaf,
                epoch: base.epoch,
                expires_at_ms: None,
            },
        );
        Ok(())
    }

    /// The group moved to `epoch`: keys of earlier epochs stay for
    /// [`PREVIOUS_EPOCH_GRACE_MS`], then [`Self::expire`] erases them.
    pub fn retire_before(&mut self, epoch: u64, now_ms: u64) {
        let deadline = now_ms.saturating_add(PREVIOUS_EPOCH_GRACE_MS);
        for entry in self.entries.values_mut().filter(|e| e.epoch < epoch && e.expires_at_ms.is_none()) {
            entry.expires_at_ms = Some(deadline);
        }
    }

    /// Erases the keys whose grace period ended.
    pub fn expire(&mut self, now_ms: u64) {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.expires_at_ms.is_none_or(|t| now_ms < t));
        self.diagnostics.expired_keys += (before - self.entries.len()) as u64;
    }

    /// Decrypts one SFrame frame. Every refusal is counted.
    pub fn decrypt(&mut self, frame: &[u8], now_ms: u64) -> core::result::Result<ReceivedFrame, CallError> {
        self.decrypt_from(frame, None, now_ms)
    }

    /// Decrypts a frame that came on the stream of the member at `leaf`
    /// (`None`: any member). A relay that moves one member's frames onto
    /// another's stream is refused before the frame touches the replay
    /// window of its true sender.
    pub fn decrypt_from(&mut self, frame: &[u8], leaf: Option<u32>, now_ms: u64) -> core::result::Result<ReceivedFrame, CallError> {
        let refused = self.try_decrypt(frame, leaf, now_ms);
        if let Err(err) = &refused {
            let d = &mut self.diagnostics;
            match err {
                CallError::UnknownKid => d.unknown_kid += 1,
                CallError::Replayed => d.replayed += 1,
                CallError::AuthFailed => d.auth_failed += 1,
                CallError::WrongSender => d.wrong_sender += 1,
                _ => d.malformed += 1,
            }
        }
        refused
    }

    fn try_decrypt(&mut self, frame: &[u8], leaf: Option<u32>, now_ms: u64) -> core::result::Result<ReceivedFrame, CallError> {
        let (kid, ctr, _) = parse_header(frame)?;
        self.expire(now_ms);
        let entry = self.entries.get_mut(&kid).ok_or(CallError::UnknownKid)?;
        if leaf.is_some_and(|l| l != entry.leaf) {
            return Err(CallError::WrongSender);
        }
        let view = EncryptedFrameView::try_new(frame).map_err(|_| CallError::Malformed)?;
        let screened = entry.replay.screen(UnvalidatedFrame::from(&view)).map_err(|_| CallError::Replayed)?;
        if entry.unverified.contains_key(&ctr) {
            return Err(CallError::Replayed);
        }
        let media = view.decrypt(&entry.key).map_err(|_| CallError::AuthFailed)?;
        if entry.unverified.len() >= MAX_UNVERIFIED {
            entry.unverified.pop_last();
            self.diagnostics.unverified_evicted += 1;
        }
        entry.unverified.insert(ctr, screened);
        Ok(ReceivedFrame { kid, leaf: entry.leaf, ctr, payload: media.payload().to_vec() })
    }

    /// Records a frame that its sender's signed digests verified
    /// ([`super::FrameVerifier`]): only such frames move the replay window.
    pub fn authenticated(&mut self, kid: Kid, ctr: u64) {
        let Some(entry) = self.entries.get_mut(&kid) else {
            return;
        };
        let Some(token) = entry.unverified.remove(&ctr) else {
            return;
        };
        entry.replay.record(token);
        let newest = entry.newest.map_or(ctr, |n| n.max(ctr));
        entry.newest = Some(newest);
        // Older ones are now refused by the window itself.
        let oldest = newest.saturating_sub(REPLAY_WINDOW as u64 - 1);
        entry.unverified = entry.unverified.split_off(&oldest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mls::{Device, Group};

    #[test]
    fn sender_refuses_to_encrypt_past_max_ctr() {
        let p = Provider::default();
        let d = Device::create(&p, 20_400).unwrap();
        let g = Group::create(&p, &d).unwrap();
        let mut entry = SenderEntry::join(&g, &p, CallRef([1; 32])).unwrap();
        entry.counter = MonotonicCounter::with_start_value(MAX_CTR - 1, MAX_CTR);
        assert_eq!(entry.encrypt(b"a").unwrap().1, MAX_CTR - 1);
        assert_eq!(entry.encrypt(b"b").unwrap().1, MAX_CTR);
        assert_eq!(entry.encrypt(b"c"), Err(CoreError::State("sframe counter exhausted")));
        assert_eq!(entry.encrypt(b"d"), Err(CoreError::State("sframe counter exhausted")));
        // Re-entering draws a new nonce, so a new key, and starts at 0.
        let again = SenderEntry::join(&g, &p, CallRef([1; 32])).unwrap();
        assert_ne!(again.kid(), entry.kid());
    }
}

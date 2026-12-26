//! Typing signals (`SIGNAL`): relayed by the Poste to the feed connections
//! watching their label, never stored and never in the Merkle feed.
//!
//! The label is a slot label of the conversation's epoch and the key
//! comes from it (`EpochKeys::signal_key`), apart from the envelope key of
//! the same label; the sealed time counts from the start of a 10-minute
//! window. Only members can address or open a signal, and the Poste can drop one but not forge or alter it.
//! A signal is never shown as message content.
//!
//! Sealed form: `nonce:12 ‖ ChaCha20-Poly1305(key, nonce, aad = "qxp/signal/v1" ‖ label,
//! kind:u8 ‖ at:u32) ‖ tag:16`. `kind` is 1 (the inviter types) or 2 (the
//! accepter types), the sides of [`KtRole`] as in message ids; any other
//! value is refused. `at` is the send time in
//! milliseconds from the start of the window. Receivers take only a time
//! later than the last one of the same leaf and window (no replay) and
//! close to their own clock.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use qxp_wire::body::{LABEL_LEN, SIGNAL_SEALED_LEN};

use crate::translog::KtRole;
use crate::{kdf, CoreError, Result};

/// Length of a signal window: label and key change at each one.
pub const WINDOW_MS: u64 = 600_000;
const NONCE_LEN: usize = 12;
const PLAIN_LEN: usize = 5;
const TAG_LEN: usize = 16;
const AAD_PREFIX: &[u8] = b"qxp/signal/v1";

const _: () = assert!(NONCE_LEN + PLAIN_LEN + TAG_LEN == SIGNAL_SEALED_LEN);
const _: () = assert!(WINDOW_MS <= u32::MAX as u64);

/// What a signal says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalKind {
    /// Someone types on this side of the 1:1.
    Typing(KtRole),
}

impl SignalKind {
    const fn code(self) -> u8 {
        match self {
            Self::Typing(side) => side.code(),
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        KtRole::from_code(code).map(Self::Typing)
    }
}

/// An opened signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    pub kind: SignalKind,
    pub window: u64,
    /// Send time, milliseconds from the start of the window.
    pub at: u32,
}

impl Opened {
    /// Send time in Unix milliseconds.
    #[must_use]
    pub const fn sent_ms(&self) -> u64 {
        self.window * WINDOW_MS + self.at as u64
    }
}

/// Window of a Unix time in milliseconds.
#[must_use]
pub const fn window_of(now_ms: u64) -> u64 {
    now_ms / WINDOW_MS
}

fn aad(label: &[u8; LABEL_LEN]) -> [u8; AAD_PREFIX.len() + LABEL_LEN] {
    let mut out = [0u8; AAD_PREFIX.len() + LABEL_LEN];
    out[..AAD_PREFIX.len()].copy_from_slice(AAD_PREFIX);
    out[AAD_PREFIX.len()..].copy_from_slice(label);
    out
}

/// Seals a signal sent at `now_ms` under the label and key of its window.
pub fn seal(key: &[u8; 32], label: &[u8; LABEL_LEN], kind: SignalKind, now_ms: u64) -> Result<[u8; SIGNAL_SEALED_LEN]> {
    let at = u32::try_from(now_ms % WINDOW_MS).map_err(|_| CoreError::Invalid)?;
    let mut plain = [0u8; PLAIN_LEN];
    plain[0] = kind.code();
    plain[1..].copy_from_slice(&at.to_be_bytes());
    let nonce: [u8; NONCE_LEN] = kdf::random()?;
    let sealed = ChaCha20Poly1305::new(key.into())
        .encrypt(&nonce.into(), Payload { msg: &plain, aad: &aad(label) })
        .map_err(|_| CoreError::Invalid)?;
    let mut out = [0u8; SIGNAL_SEALED_LEN];
    out[..NONCE_LEN].copy_from_slice(&nonce);
    out[NONCE_LEN..].copy_from_slice(&sealed);
    Ok(out)
}

/// Opens a signal of `window` received under `label`.
///
/// # Errors
/// `AuthFailed` when the AEAD does not open (another key, label or epoch, or
/// altered bytes), `Invalid` for a wrong length, an unknown kind or a time
/// outside the window.
pub fn open(key: &[u8; 32], label: &[u8; LABEL_LEN], window: u64, sealed: &[u8]) -> Result<Opened> {
    if sealed.len() != SIGNAL_SEALED_LEN {
        return Err(CoreError::Invalid);
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let plain = ChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg: ciphertext, aad: &aad(label) })
        .map_err(|_| CoreError::AuthFailed)?;
    let [code, a, b, c, d] = plain[..] else {
        return Err(CoreError::Invalid);
    };
    let kind = SignalKind::from_code(code).ok_or(CoreError::Invalid)?;
    let at = u32::from_be_bytes([a, b, c, d]);
    if u64::from(at) >= WINDOW_MS {
        return Err(CoreError::Invalid);
    }
    Ok(Opened { kind, window, at })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const LABEL: [u8; 32] = [9; 32];

    #[test]
    fn seal_and_open_round_trip_with_the_send_time() {
        let now = 1_761_955_200_123;
        let sealed = seal(&KEY, &LABEL, SignalKind::Typing(KtRole::Inviter), now).unwrap();
        let opened = open(&KEY, &LABEL, window_of(now), &sealed).unwrap();
        assert_eq!(opened.kind, SignalKind::Typing(KtRole::Inviter));
        assert_eq!(opened.sent_ms(), now);
        // A fresh nonce each time: two signals never repeat bytes.
        assert_ne!(seal(&KEY, &LABEL, SignalKind::Typing(KtRole::Inviter), now).unwrap(), sealed);
    }

    #[test]
    fn hostile_signals_are_refused() {
        let sealed = seal(&KEY, &LABEL, SignalKind::Typing(KtRole::Accepter), 5_000).unwrap();
        assert_eq!(open(&[8; 32], &LABEL, 0, &sealed), Err(CoreError::AuthFailed));
        assert_eq!(open(&KEY, &[1; 32], 0, &sealed), Err(CoreError::AuthFailed));
        for i in 0..SIGNAL_SEALED_LEN {
            let mut altered = sealed;
            altered[i] ^= 1;
            assert_eq!(open(&KEY, &LABEL, 0, &altered), Err(CoreError::AuthFailed), "byte {i}");
        }
        assert_eq!(open(&KEY, &LABEL, 0, &sealed[1..]), Err(CoreError::Invalid));
        assert_eq!(open(&KEY, &LABEL, 0, &[0; SIGNAL_SEALED_LEN]), Err(CoreError::AuthFailed));
    }

    #[test]
    fn unknown_kinds_and_times_outside_the_window_are_refused() {
        let forge = |plain: [u8; PLAIN_LEN]| {
            let nonce = [3u8; NONCE_LEN];
            let ct = ChaCha20Poly1305::new((&KEY).into())
                .encrypt(&nonce.into(), Payload { msg: &plain, aad: &aad(&LABEL) })
                .unwrap();
            [&nonce[..], &ct].concat()
        };
        for (kind, side) in [(1, KtRole::Inviter), (2, KtRole::Accepter)] {
            assert_eq!(open(&KEY, &LABEL, 0, &forge([kind, 0, 0, 0, 1])).unwrap().kind, SignalKind::Typing(side));
        }
        for kind in (0..=u8::MAX).filter(|k| !(1..=2).contains(k)) {
            assert_eq!(open(&KEY, &LABEL, 0, &forge([kind, 0, 0, 0, 1])), Err(CoreError::Invalid), "{kind}");
        }
        let beyond = u32::try_from(WINDOW_MS).unwrap().to_be_bytes();
        assert_eq!(
            open(&KEY, &LABEL, 0, &forge([1, beyond[0], beyond[1], beyond[2], beyond[3]])),
            Err(CoreError::Invalid)
        );
        let last = u32::try_from(WINDOW_MS - 1).unwrap().to_be_bytes();
        assert!(open(&KEY, &LABEL, 0, &forge([1, last[0], last[1], last[2], last[3]])).is_ok());
    }
}

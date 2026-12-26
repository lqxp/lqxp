//! Payloads of the QR codes (CON): what a QR code carries, as
//! text. Every payload is versioned; a decoder refuses versions it does not
//! know (`Unsupported`) instead of guessing.
//!
//! * Invitation: the invitation link itself (`…#invite=<secret>`), so a
//!   phone camera opens it; the secret stays in the URL fragment (never
//!   sent to a server).
//! * Safety number: `QXSN:<base64url(version ‖ mine ‖ theirs)>`, version 1
//!   = 32-byte key hash of the scanner's peer (the shower) ‖ 32-byte key
//!   hash the shower holds for the scanner. Scanning compares both with the
//!   local view of the conversation (per-conversation keys).

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;

use crate::{CoreError, Result};

/// Prefix of a safety-number payload.
pub const SAFETY_PREFIX: &str = "QXSN:";
/// Version of the safety-number payload this core writes.
pub const SAFETY_VERSION: u8 = 1;
const SAFETY_V1_LEN: usize = 1 + 32 + 32;
/// Longest payload accepted (a QR code of version 40 holds 2 953 bytes).
pub const MAX_PAYLOAD: usize = 2_048;

/// A decoded QR payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QrPayload {
    /// An invitation link with its secret.
    Invite { link: String, secret: [u8; 32] },
    /// The safety-number view of the device that shows the code.
    SafetyNumber { version: u8, shower: [u8; 32], scanner: [u8; 32] },
}

/// Safety-number payload shown by a device: its own key hash in the
/// conversation, then the one it holds for the peer.
#[must_use]
pub fn encode_safety(own: &[u8; 32], peer: &[u8; 32]) -> String {
    let mut bytes = Vec::with_capacity(SAFETY_V1_LEN);
    bytes.push(SAFETY_VERSION);
    bytes.extend_from_slice(own);
    bytes.extend_from_slice(peer);
    format!("{SAFETY_PREFIX}{}", B64URL.encode(bytes))
}

/// Decodes the text of a scanned QR code.
pub fn decode(text: &str) -> Result<QrPayload> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_PAYLOAD {
        return Err(CoreError::Invalid);
    }
    if let Some(rest) = text.strip_prefix(SAFETY_PREFIX) {
        let bytes = B64URL.decode(rest).map_err(|_| CoreError::Invalid)?;
        let (&version, body) = bytes.split_first().ok_or(CoreError::Invalid)?;
        if version != 1 {
            return Err(CoreError::Unsupported);
        }
        if bytes.len() != SAFETY_V1_LEN {
            return Err(CoreError::Invalid);
        }
        let mut shower = [0u8; 32];
        let mut scanner = [0u8; 32];
        shower.copy_from_slice(&body[..32]);
        scanner.copy_from_slice(&body[32..]);
        return Ok(QrPayload::SafetyNumber { version, shower, scanner });
    }
    if text.contains("invite=") {
        let secret = crate::client::decode_invite(text)?;
        return Ok(QrPayload::Invite {
            link: text.to_owned(),
            secret,
        });
    }
    Err(CoreError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Version 1 bytes as this format was first written (pinned).
    #[test]
    fn safety_v1_pinned_bytes_decode() {
        let text = encode_safety(&[1; 32], &[2; 32]);
        assert_eq!(
            text,
            "QXSN:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
        );
        assert_eq!(
            decode(&text).unwrap(),
            QrPayload::SafetyNumber {
                version: 1,
                shower: [1; 32],
                scanner: [2; 32]
            }
        );
    }

    #[test]
    fn unknown_versions_and_hostile_payloads_are_refused() {
        let mut v2 = vec![2u8];
        v2.extend_from_slice(&[0; 64]);
        assert_eq!(
            decode(&format!("QXSN:{}", B64URL.encode(&v2))).unwrap_err(),
            CoreError::Unsupported
        );
        assert!(decode("QXSN:AQ").is_err());
        assert!(decode("QXSN:!!!").is_err());
        assert!(decode("").is_err());
        assert!(decode(&"a".repeat(MAX_PAYLOAD + 1)).is_err());
        assert!(decode("https://evil.test/").is_err());
        assert!(decode("https://qxp.test/#invite=short").is_err());
    }

    #[test]
    fn invitation_links_decode_with_their_secret() {
        let link = format!("https://qxp.test/#invite={}", crate::client::encode_invite(&[9; 32]));
        assert_eq!(
            decode(&format!(" {link} ")).unwrap(),
            QrPayload::Invite {
                link: link.clone(),
                secret: [9; 32]
            }
        );
    }
}

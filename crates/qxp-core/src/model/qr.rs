//! QR code boundary types (CON).

use serde::{Deserialize, Serialize};

use crate::client::contacts::QrCheck;
use crate::qr::QrPayload;

/// What a scanned QR code is (`qrDecode`), so the page can route it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum QrContent {
    /// An invitation link: pass it to `acceptInvite`.
    Invite { link: String },
    /// A safety-number code: pass it to `verifyQr` in its conversation.
    SafetyNumber { version: u8 },
}

impl QrContent {
    #[must_use]
    pub fn from_payload(payload: QrPayload) -> Self {
        match payload {
            QrPayload::Invite { link, .. } => Self::Invite { link },
            QrPayload::SafetyNumber { version, .. } => Self::SafetyNumber { version },
        }
    }
}

/// Outcome of `verifyQr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum QrVerification {
    /// Both keys match: the contact is now verified.
    Match,
    /// Different keys: nothing changed (wrong conversation, or a key that
    /// is not the one this device sees: possible interception).
    Mismatch,
}

impl From<QrCheck> for QrVerification {
    fn from(c: QrCheck) -> Self {
        match c {
            QrCheck::Match => Self::Match,
            QrCheck::Mismatch => Self::Mismatch,
        }
    }
}

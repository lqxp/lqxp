//! Errors as the boundary sees them: a closed code, never a free-form
//! string (every method rejects with `QxpError`).

use serde::{Deserialize, Serialize};

use super::ids::{ContactKeyId, ConversationId};
use crate::CoreError;
use qxp_wire::body::ErrorCode as Wire;

/// Error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "code", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ErrorCode {
    Unauthorized,
    Quota,
    Conflict,
    Unavailable,
    NotFound,
    Invalid,
    Unsupported,
    PowRequired { bits: u8 },
    Locked,
    Offline,
    /// The server or a contact misbehaved (an alarm is raised too).
    Untrusted,
    /// The contact is blocked on this device.
    Blocked,
    /// The key of `contact` changed since the user verified it, and
    /// nothing was sent: verify again, or confirm `key` (`confirmKey`),
    /// then ask again.
    KeyUnconfirmed { contact: ConversationId, key: ContactKeyId },
    /// The message cannot be edited: not ours, not a text, more than 24
    /// hours old, or already edited 10 times.
    NotEditable,
    /// The signed configuration was refused (shown to the user, e.g.
    /// "configuration rolled back").
    Config { reason: crate::signedconfig::ConfigFault },
    /// The server served an older backup than one this device already
    /// saw: nothing was restored.
    Rollback,
    /// The saved client state cannot be opened: restore from the account
    /// backup with the recovery words.
    StateCorrupted,
    /// The Studio refused to let this device into the call.
    CallRefused { refusal: super::call::CallRefusal },
    Internal,
}

impl ErrorCode {
    /// The code's name alone, as serialized: nothing of what it carries.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Quota => "quota",
            Self::Conflict => "conflict",
            Self::Unavailable => "unavailable",
            Self::NotFound => "notFound",
            Self::Invalid => "invalid",
            Self::Unsupported => "unsupported",
            Self::PowRequired { .. } => "powRequired",
            Self::Locked => "locked",
            Self::Offline => "offline",
            Self::Untrusted => "untrusted",
            Self::Blocked => "blocked",
            Self::KeyUnconfirmed { .. } => "keyUnconfirmed",
            Self::NotEditable => "notEditable",
            Self::Config { .. } => "config",
            Self::Rollback => "rollback",
            Self::StateCorrupted => "stateCorrupted",
            Self::CallRefused { .. } => "callRefused",
            Self::Internal => "internal",
        }
    }
}

/// Error of a boundary method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct QxpError {
    pub error: ErrorCode,
}

impl From<&CoreError> for ErrorCode {
    fn from(e: &CoreError) -> Self {
        match e {
            CoreError::PowRequired(bits) => Self::PowRequired { bits: *bits },
            CoreError::Remote(code) => match Wire::from_u16(*code) {
                Some(Wire::Unauthorized | Wire::Expired) => Self::Unauthorized,
                Some(Wire::Quota) => Self::Quota,
                Some(Wire::Conflict | Wire::DoubleSpend) => Self::Conflict,
                Some(Wire::Unavailable | Wire::WrongSlot) => Self::Unavailable,
                Some(Wire::NotFound) => Self::NotFound,
                Some(Wire::Invalid | Wire::WrongPlane) => Self::Invalid,
                Some(Wire::Unsupported | Wire::Upgrade) => Self::Unsupported,
                Some(Wire::PowRequired) => Self::PowRequired { bits: 0 },
                None => Self::Internal,
            },
            CoreError::Network(_) | CoreError::Timeout | CoreError::Noise => Self::Offline,
            CoreError::NoToken => Self::Unavailable,
            CoreError::NotFound => Self::NotFound,
            CoreError::Conflict(_) => Self::Conflict,
            CoreError::NotLoggedIn => Self::Unauthorized,
            CoreError::TooLarge | CoreError::Invalid => Self::Invalid,
            CoreError::AuthFailed => Self::Unauthorized,
            CoreError::Blocked => Self::Blocked,
            CoreError::KeyUnconfirmed { contact, key } => Self::KeyUnconfirmed { contact: *contact, key: *key },
            CoreError::NotEditable => Self::NotEditable,
            CoreError::Rollback => Self::Rollback,
            CoreError::StateCorrupted => Self::StateCorrupted,
            CoreError::Unsupported => Self::Unsupported,
            CoreError::Config(reason) => Self::Config { reason: *reason },
            CoreError::CallRefused(reason) => Self::CallRefused { refusal: (*reason).into() },
            CoreError::UntrustedKey | CoreError::MerkleMismatch | CoreError::BadToken | CoreError::BadSignature | CoreError::ForeignIdentity => {
                Self::Untrusted
            }
            _ => Self::Internal,
        }
    }
}

impl From<&CoreError> for QxpError {
    fn from(e: &CoreError) -> Self {
        Self { error: e.into() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_map_to_closed_codes() {
        assert_eq!(ErrorCode::from(&CoreError::PowRequired(13)), ErrorCode::PowRequired { bits: 13 });
        assert_eq!(ErrorCode::from(&CoreError::Remote(Wire::Unauthorized as u16)), ErrorCode::Unauthorized);
        assert_eq!(ErrorCode::from(&CoreError::Remote(60_000)), ErrorCode::Internal);
        assert_eq!(ErrorCode::from(&CoreError::Network("x")), ErrorCode::Offline);
        assert_eq!(ErrorCode::from(&CoreError::StateCorrupted), ErrorCode::StateCorrupted);
        assert_eq!(ErrorCode::from(&CoreError::ForeignIdentity), ErrorCode::Untrusted);
        assert_eq!(ErrorCode::from(&CoreError::Conflict("a group change is in progress")), ErrorCode::Conflict);
        let json = serde_json::to_value(QxpError::from(&CoreError::StateCorrupted)).unwrap();
        assert_eq!(json, serde_json::json!({ "error": { "code": "stateCorrupted" } }));
        let json = serde_json::to_value(QxpError::from(&CoreError::PowRequired(9))).unwrap();
        assert_eq!(json, serde_json::json!({ "error": { "code": "powRequired", "bits": 9 } }));
    }
}

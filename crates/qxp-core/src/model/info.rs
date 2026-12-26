//! Message info: who has one of our messages and who has read it.

use serde::{Deserialize, Serialize};

use super::group::MemberRef;
use super::ids::MessageId;
use super::views::MessageState;

/// One of our messages as its recipients have it, for the "Info" sheet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MessageInfo {
    pub message: MessageId,
    /// As `MessageView.status`.
    pub status: MessageState,
    /// Our clock when it was sent.
    pub sent_at_ms: u64,
    /// The contact of a one-to-one conversation, or every other member
    /// of a group in member order. Empty where receipts are not exchanged
    /// (a blocked contact, a group of more than 32 devices).
    pub recipients: Vec<RecipientInfo>,
}

/// Where one recipient is with one of our messages. It comes from their
/// end-to-end encrypted receipts: `read` is always false while our own
/// read receipts are off. The times are this device's clock when the
/// receipt arrived (receipts wait before they leave, so the recipient had
/// the message somewhat earlier); absent when the receipt came before
/// this version kept times, or too long ago.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct RecipientInfo {
    /// The group member; absent for the contact of a one-to-one
    /// conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub member: Option<MemberRef>,
    pub delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub delivered_at_ms: Option<u64>,
    pub read: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub read_at_ms: Option<u64>,
}

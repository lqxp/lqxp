//! Kinds of conversations.

use serde::{Deserialize, Serialize};

/// Kind of a conversation (one MLS group each).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "kind", content = "group", rename_all = "camelCase")]
pub enum ConversationKind {
    Direct,
    Group(GroupKind),
    PublicChannel,
    Household,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum GroupKind {
    Classic,
    Community,
    /// A room of a Kêr: its members' rights come from the Kêr state log.
    KerRoom,
}

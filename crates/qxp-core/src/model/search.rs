//! Local search (SRC): what the user interface asks and gets back.

use serde::{Deserialize, Serialize};

use super::ids::ConversationId;
use super::views::MessageView;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct SearchQuery {
    /// At most 256 UTF-8 bytes; every word of 2 characters or more must
    /// start a word of the message (case, accents and look-alike letters
    /// ignored).
    pub text: String,
    /// Search this conversation only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub conversation: Option<ConversationId>,
    /// 1 to 200 messages.
    pub limit: u32,
    /// Matches to skip, newest first: the next page starts at the number
    /// of messages already shown. At most 10 000.
    #[serde(default)]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub offset: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct SearchResults {
    /// Conversations whose contact name matches (none when the query
    /// names a conversation).
    pub conversations: Vec<ConversationId>,
    /// Matching messages, newest first.
    pub messages: Vec<MessageView>,
}

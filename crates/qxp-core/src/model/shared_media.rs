//! Shared media of a conversation: what the user interface asks and
//! gets back.

use serde::{Deserialize, Serialize};

use super::ids::{ConversationId, MessageId};
use super::views::MessageView;

/// One tab of the shared media screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum SharedMediaKind {
    /// Photos and videos.
    Media,
    /// Files and audio files.
    Files,
    /// Texts with at least one `https` link.
    Links,
    /// Voice memos.
    Voice,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct SharedMediaQuery {
    pub conversation: ConversationId,
    pub kind: SharedMediaKind,
    /// `next` of the page before; absent for the newest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub before: Option<MessageId>,
    /// 1 to 100 messages.
    pub limit: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct SharedMediaItem {
    pub message: MessageView,
    /// The links of the text, in order, each once (kind `links` only).
    /// Text to show: nothing ever fetches them.
    pub links: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct SharedMediaPage {
    /// Newest first.
    pub items: Vec<SharedMediaItem>,
    /// Pass as `before` for the older page; absent on the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub next: Option<MessageId>,
}

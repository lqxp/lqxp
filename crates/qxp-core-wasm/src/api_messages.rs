//! Messages API (MSG, RPL, EDT, REA, RCP, EPH, NOT, SRC): typed content,
//! pages of a conversation, edit history, reactions, read receipts, unread
//! counts, local search, and the message store the vault keeps beside the
//! state blob.
//! Methods throw / reject with a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::{Emoji, MessageId, OutgoingContent, PageRequest, SearchQuery};
use qxp_core::CoreError;
use serde::de::DeserializeOwned;
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

pub(crate) fn from_js<T: DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| error(&CoreError::Invalid))
}

#[wasm_bindgen]
impl QxpClient {
    /// Sends content; resolves with its message id (queued when offline or
    /// without a token: the maintenance sends it).
    #[wasm_bindgen(unchecked_return_type = "MessageId")]
    pub async fn send(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "OutgoingContent")] content: JsValue,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let content: OutgoingContent = from_js(content)?;
        let message = self.client.send(id, content).await.map_err(|e| error(&e))?;
        to_js(&message)
    }

    /// At most `limit` (1 to 200) messages older than `before` (the newest
    /// when absent), oldest first.
    #[wasm_bindgen(js_name = messagePage, unchecked_return_type = "MessageView[]")]
    pub fn message_page(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "PageRequest")] request: JsValue,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let request: PageRequest = from_js(request)?;
        let limit = usize::try_from(request.limit).map_err(|_| error(&CoreError::Invalid))?;
        let page = self.client.message_page(id, request.before, limit).map_err(|e| error(&e))?;
        to_js(&self.client.message_views(&page))
    }

    /// A thread, oldest first: its first message when still kept, then
    /// every reply in it. Rejects `notFound` for an unknown conversation.
    #[wasm_bindgen(js_name = threadMessages, unchecked_return_type = "MessageView[]")]
    pub fn thread_messages(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] root: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let root = MessageId::from_text(&root).map_err(|e| error(&e))?;
        let thread = self.client.thread(id, root).map_err(|e| error(&e))?;
        to_js(&self.client.message_views(&thread))
    }

    /// Adds our reaction `emoji` on `target`, or removes it when we have
    /// it; resolves with whether it is ours now. Rejects `notFound` for a
    /// message this conversation does not have, `invalid` for an emoji
    /// outside the allow-list or a 65th distinct emoji on the message.
    #[wasm_bindgen(js_name = toggleReaction)]
    pub async fn toggle_reaction(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] target: String,
        #[wasm_bindgen(unchecked_param_type = "Emoji")] emoji: String,
    ) -> Result<bool, JsValue> {
        let id = conversation(&id)?;
        let target = MessageId::from_text(&target).map_err(|e| error(&e))?;
        let emoji = Emoji::parse(&emoji).map_err(|e| error(&e))?;
        self.client.toggle_reaction(id, target, emoji).await.map_err(|e| error(&e))
    }

    /// The versions of a message, oldest first: the original text, then
    /// each edit. Rejects `notFound` for a message this conversation does
    /// not have.
    #[wasm_bindgen(js_name = editHistory, unchecked_return_type = "MessageVersion[]")]
    pub fn edit_history(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] message: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let message = MessageId::from_text(&message).map_err(|e| error(&e))?;
        let versions = self.client.edit_history(id, message).map_err(|e| error(&e))?;
        to_js(&versions)
    }

    /// The conversation (one-to-one or group) is on screen up to `upTo`,
    /// a message of someone else: it and what came before stop counting
    /// as unread. With read receipts on, one receipt leaves a few seconds
    /// later from `maintenance()`; nothing is sent with them off. Call it
    /// only while the page is visible. Rejects `notFound` for an unknown
    /// message, `invalid` for one of ours, `blocked` for a blocked contact.
    #[wasm_bindgen(js_name = markRead)]
    pub fn mark_read(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] up_to: String,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let up_to = MessageId::from_text(&up_to).map_err(|e| error(&e))?;
        self.client.mark_read(id, up_to).map_err(|e| error(&e))
    }

    /// Unseen messages of the contact in every conversation, in contact
    /// order (for badges and the page title).
    #[wasm_bindgen(js_name = unreadCounts, unchecked_return_type = "UnreadCount[]")]
    pub fn unread_counts(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.unread_counts())
    }

    /// The conversation's disappearing-message timer as its menu shows
    /// it (our last change, even before the feed orders it). Rejects
    /// `notFound` for an unknown conversation.
    #[wasm_bindgen(js_name = expiryTimer, unchecked_return_type = "ExpiryTimer")]
    pub fn expiry_timer(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let timer = self.client.expiry_timer(id).map_err(|e| error(&e))?;
        to_js(&timer)
    }

    /// Local search: matching messages kept on this device, newest
    /// first, and conversations whose contact name matches. Nothing leaves
    /// the device. Throws `invalid` for a query over 256 bytes or a limit
    /// outside 1 to 200, `notFound` for an unknown conversation.
    #[wasm_bindgen(unchecked_return_type = "SearchResults")]
    pub fn search(&self, #[wasm_bindgen(unchecked_param_type = "SearchQuery")] query: JsValue) -> Result<JsValue, JsValue> {
        let query: SearchQuery = from_js(query)?;
        to_js(&self.client.search(&query).map_err(|e| error(&e))?)
    }

    /// Pages of the message store changed since the last call: write each
    /// `bytes` under (`conversation`, `index`) in the vault, delete the
    /// entry when `bytes` is absent. Call it with `exportState()`.
    #[wasm_bindgen(js_name = exportMessagePages, unchecked_return_type = "MessagePageBlob[]")]
    pub fn export_message_pages(&mut self) -> Result<JsValue, JsValue> {
        let pages = self.client.export_message_pages().map_err(|e| error(&e))?;
        to_js(&pages)
    }

    /// Loads one page blob written by `exportMessagePages` (every stored
    /// page, after `new QxpClient`, before anything else).
    #[wasm_bindgen(js_name = importMessagePage)]
    pub fn import_message_page(&mut self, bytes: Vec<u8>) -> Result<(), JsValue> {
        self.client.import_message_store(&bytes).map_err(|e| error(&e))
    }

    /// As `importMessagePage`, for a page of the vault: without `bytes`
    /// when the vault could not open it. A page that cannot be read costs
    /// its own messages only and is never written over; `storeRepairs()`
    /// counts it.
    #[wasm_bindgen(js_name = loadMessagePage)]
    pub fn load_message_page(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        index: u32,
        bytes: Option<Vec<u8>>,
    ) -> Result<(), JsValue> {
        self.client.import_message_page(conversation(&id)?, index, bytes.as_deref()).map_err(|e| error(&e))
    }

    /// What loading the message pages repaired and lost.
    #[wasm_bindgen(js_name = storeRepairs, unchecked_return_type = "StoreRepairs")]
    pub fn store_repairs(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.store_repairs())
    }

    /// The texts of one page blob, for an account whose state cannot be
    /// opened (what can still be read is exported). Messages that have
    /// disappeared since are left out.
    #[wasm_bindgen(js_name = readableMessages, unchecked_return_type = "ReadableMessage[]")]
    pub fn readable_messages(bytes: Vec<u8>) -> Result<JsValue, JsValue> {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let now = js_sys::Date::now() as u64;
        to_js(&qxp_core::client::message_store::readable_messages(&bytes, now))
    }

    /// The conversation shown to the user (`undefined`: none). Only its
    /// typing indicator is followed (`typingChanged` events).
    #[wasm_bindgen(js_name = setOpenConversation)]
    pub fn set_open_conversation(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId | undefined")] id: Option<String>,
    ) -> Result<(), JsValue> {
        let id = id.as_deref().map(conversation).transpose()?;
        self.client.set_open_conversation(id);
        Ok(())
    }

    /// Call on every keystroke in the composer: sends a typing signal at
    /// most every 3 s; resolves with whether one was sent (never in the
    /// Maximum profile, never queued).
    pub async fn typing(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<bool, JsValue> {
        let id = conversation(&id)?;
        self.client.typing(id).await.map_err(|e| error(&e))
    }
}

/// How long a `typingChanged` indicator stays shown without a new event.
#[wasm_bindgen(js_name = typingShowMs)]
#[must_use]
pub fn typing_show_ms() -> u32 {
    u32::try_from(qxp_core::client::typing::TYPING_SHOW_MS).unwrap_or(u32::MAX)
}

//! Typed API: values are the generated TypeScript types
//! of `qxp_core::model` (tsify), errors reject with a `QxpError`
//! (`{ error: ErrorCode }`), never a string. The web client uses these;
//! their JSON-string predecessors (`contacts`, `messages`, `drainEvents`,
//! `feedHead`, `badges`, `sendText`) were removed once it had moved.

use qxp_core::model::{ClientEvent, ContactView, ConversationId, FeedHeadView, MessageId, QxpError};
use qxp_core::CoreError;
use serde::Serialize;
use wasm_bindgen::prelude::*;

use crate::QxpClient;

pub(crate) fn to_js<T: Serialize + ?Sized>(value: &T) -> Result<JsValue, JsValue> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true))
        .map_err(|_| error(&CoreError::Serialization))
}

/// Why no client was made: with a stored `state`, all but a refused
/// configuration, a newer format and missing randomness is damage of it.
pub(crate) fn refused(e: &CoreError, state: bool) -> JsValue {
    match e {
        CoreError::Config(_) | CoreError::Unsupported | CoreError::Random => error(e),
        _ if state => error(&CoreError::StateCorrupted),
        _ => error(e),
    }
}

/// A rejection value: the `QxpError` object.
pub(crate) fn error(e: &CoreError) -> JsValue {
    QxpError::from(e)
        .serialize(&serde_wasm_bindgen::Serializer::new())
        .unwrap_or(JsValue::NULL)
}

pub(crate) fn conversation(text: &str) -> Result<ConversationId, JsValue> {
    ConversationId::from_text(text).map_err(|e| error(&e))
}

#[wasm_bindgen]
impl QxpClient {
    /// Contacts (direct conversations).
    #[wasm_bindgen(js_name = contactList, unchecked_return_type = "ContactView[]")]
    pub fn contact_list(&self) -> Result<JsValue, JsValue> {
        let list: Vec<ContactView> = self
            .client
            .contacts()
            .iter()
            .filter_map(|c| ContactView::from_state(c, self.client.is_blocked(&c.id), self.client.key_changed(&c.id), self.client.key_changed_ms(&c.id), self.client.last_check_failed(&c.id)))
            .collect();
        to_js(&list)
    }

    /// Messages of a conversation, oldest first.
    #[wasm_bindgen(js_name = messageList, unchecked_return_type = "MessageView[]")]
    pub fn message_list(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.message_views(&self.client.messages(&id.to_text())))
    }

    /// Events since the last call.
    #[wasm_bindgen(js_name = takeEvents, unchecked_return_type = "ClientEvent[]")]
    pub fn take_events(&mut self) -> Result<JsValue, JsValue> {
        let events: Vec<ClientEvent> = self.client.take_events();
        to_js(&events)
    }

    /// Badges of the account (sorted ids, from the last login).
    #[wasm_bindgen(js_name = badgeList, unchecked_return_type = "string[]")]
    pub fn badge_list(&self) -> Result<JsValue, JsValue> {
        to_js(self.client.badges())
    }

    /// The verified feed as followed.
    #[wasm_bindgen(js_name = feedHeadView, unchecked_return_type = "FeedHeadView")]
    pub fn feed_head_view(&self) -> Result<JsValue, JsValue> {
        to_js(&FeedHeadView::from_state(self.client.feed_state()))
    }

    /// Sends a text; resolves with its message id (queued when offline or
    /// without a token: the maintenance sends it). Kept until the web
    /// client calls `send`.
    #[wasm_bindgen(js_name = sendTextTo, unchecked_return_type = "MessageId")]
    pub async fn send_text_to(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        text: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let message = self.client.send_text(&id.to_text(), &text).await.map_err(|e| error(&e))?;
        to_js(&MessageId::from_text(&message).map_err(|e| error(&e))?)
    }

    /// Background work: token refills at a random time,
    /// queued deposits, gossip proofs. Call it every few seconds while the
    /// client runs; cheap when nothing is due.
    pub async fn maintenance(&mut self) -> Result<(), JsValue> {
        self.client.maintenance().await.map_err(|e| error(&e))
    }
}

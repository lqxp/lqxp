//! Saved messages API: star and unstar a message on this device only,
//! and the "Saved" list over every conversation.
//! Methods throw a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::MessageId;
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Stars or unstars `message` on this device: nothing is sent, the other
    /// members never see it and no group role is needed. `messageChanged`
    /// tells the interface to draw the message again; persist the state and
    /// the message pages after it, so the vault keeps the star. Throws
    /// `notFound` for an unknown conversation or message, a message deleted
    /// for everyone, a timer line or view-once content. A mark that changes
    /// nothing is a no-op.
    #[wasm_bindgen(js_name = setSaved)]
    pub fn set_saved(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] message: String,
        saved: bool,
    ) -> Result<(), JsValue> {
        let message = MessageId::from_text(&message).map_err(|e| error(&e))?;
        self.client
            .set_saved(conversation(&id)?, message, saved)
            .map_err(|e| error(&e))
    }

    /// Every starred message of every conversation, the newest first: the
    /// "Saved messages" view. One deleted for everyone, expired or view once
    /// leaves the list. Read it again on `messageChanged` and `messageExpired`.
    #[wasm_bindgen(js_name = savedMessages, unchecked_return_type = "MessageView[]")]
    pub fn saved_messages(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.saved_messages())
    }
}

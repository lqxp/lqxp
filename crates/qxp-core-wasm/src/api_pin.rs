//! Pinned messages API: pin and unpin a message for everyone in a
//! conversation, and the list the pinned bar shows.
//! Methods throw / reject with a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::MessageId;
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Pins `message` for everyone in the conversation; pinning one
    /// already pinned moves it first. One-to-one: both sides may pin and
    /// the pin shows once the feed ordered it (`messageChanged`). Group:
    /// owner, admins and moderators only (`canPinMessages`), shown at
    /// once. Rejects `notFound` (conversation or message not here, or
    /// deleted), `tooLarge` (`maxPins` messages pinned), `conflict` (our
    /// role may not), `blocked`.
    #[wasm_bindgen(js_name = pinMessage)]
    pub async fn pin_message(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] message: String,
    ) -> Result<(), JsValue> {
        let message = MessageId::from_text(&message).map_err(|e| error(&e))?;
        self.client.pin_message(conversation(&id)?, message).await.map_err(|e| error(&e))
    }

    /// Unpins `message` for everyone in the conversation. Rejects as
    /// `pinMessage`, without `tooLarge`.
    #[wasm_bindgen(js_name = unpinMessage)]
    pub async fn unpin_message(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] message: String,
    ) -> Result<(), JsValue> {
        let message = MessageId::from_text(&message).map_err(|e| error(&e))?;
        self.client.unpin_message(conversation(&id)?, message).await.map_err(|e| error(&e))
    }

    /// The pinned messages of a conversation, the last pinned first, at
    /// most `maxPins`. Read it again on `messageChanged`, `messageExpired`
    /// and `groupChanged` of the conversation. Rejects `notFound` for an
    /// unknown conversation.
    #[wasm_bindgen(js_name = pinnedMessages, unchecked_return_type = "MessageView[]")]
    pub fn pinned_messages(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        to_js(&self.client.pinned_messages(conversation(&id)?).map_err(|e| error(&e))?)
    }

    /// Whether this user may pin and unpin in the conversation (hide the
    /// action otherwise); `false` for an unknown conversation.
    #[wasm_bindgen(js_name = canPinMessages)]
    pub fn can_pin_messages(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<bool, JsValue> {
        Ok(self.client.can_pin_messages(conversation(&id)?))
    }

    /// How many pinned messages a conversation shows.
    #[wasm_bindgen(js_name = maxPins)]
    pub fn max_pins() -> u32 {
        u32::try_from(qxp_core::client::Client::MAX_PINS).unwrap_or(u32::MAX)
    }
}

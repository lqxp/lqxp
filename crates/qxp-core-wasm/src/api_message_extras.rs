//! Message basics beside `api_messages`: delete for me, message info
//! (who has received and read one of ours) and the first unread message.
//! Methods throw a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::MessageId;
use wasm_bindgen::prelude::*;

use crate::api_messages::from_js;
use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Delete for me: removes messages from this device only (the copy,
    /// its search entry, its cached file, its notification not yet
    /// shown). Nothing is sent and it cannot be undone. Returns how many
    /// were removed; ids the conversation does not have are skipped.
    /// Throws `invalid` for no id, `notFound` for an unknown
    /// conversation, `notEditable` when one of ours has not left yet.
    #[wasm_bindgen(js_name = deleteLocal)]
    pub fn delete_local(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId[]")] messages: JsValue,
    ) -> Result<u32, JsValue> {
        let messages: Vec<MessageId> = from_js(messages)?;
        self.client.delete_local(conversation(&id)?, &messages).map_err(|e| error(&e))
    }

    /// Who has received and read one of our messages, with the time this
    /// device learned it. Throws `notFound` for an unknown message,
    /// `invalid` for a message of someone else.
    #[wasm_bindgen(js_name = messageInfo, unchecked_return_type = "MessageInfo")]
    pub fn message_info(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] message: String,
    ) -> Result<JsValue, JsValue> {
        let info = self.client.message_info(conversation(&id)?, MessageId::from_text(&message).map_err(|e| error(&e))?).map_err(|e| error(&e))?;
        to_js(&info)
    }

    /// The oldest message not seen yet (see `markRead`): the "new
    /// messages" divider goes above it. Undefined when nothing is unread.
    #[wasm_bindgen(js_name = firstUnread, unchecked_return_type = "MessageId | undefined")]
    pub fn first_unread(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<JsValue, JsValue> {
        let first = self.client.first_unread(conversation(&id)?).map_err(|e| error(&e))?;
        to_js(&first)
    }
}

//! Chat-list flags: pin, archive, mark unread,
//! the local name of a contact, marking read from the list and clearing a
//! conversation's history. All of it stays on the user's devices.
//! Methods throw a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::client::chat_flags::ChatFlags;
use wasm_bindgen::prelude::*;

use crate::api_messages::from_js;
use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Every conversation whose flags differ from the defaults.
    #[wasm_bindgen(js_name = chatFlags, unchecked_return_type = "ConversationFlags[]")]
    pub fn chat_flags(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.all_chat_flags())
    }

    /// Stores the flags of a conversation as given. Rejects `notFound`
    /// for an unknown conversation, `invalid` for a nickname that is
    /// empty, over 64 bytes, padded with spaces, holding a control
    /// character, or set on a group.
    #[wasm_bindgen(js_name = setChatFlags)]
    pub fn set_chat_flags(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "ChatFlags")] flags: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let flags: ChatFlags = from_js(flags)?;
        self.client.set_chat_flags(id, flags).map_err(|e| error(&e))
    }

    /// Marks a conversation read from the chat list. No read receipt is
    /// sent, whatever the settings say.
    #[wasm_bindgen(js_name = markChatRead)]
    pub fn mark_chat_read(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.mark_chat_read(id).map_err(|e| error(&e))
    }

    /// The flags of every conversation as one snapshot for the user's
    /// other devices, to be sealed by the household group (at most 4 096
    /// entries). Nothing carries it yet: the web has no household group.
    #[wasm_bindgen(js_name = chatFlagsSync)]
    pub fn chat_flags_sync(&self) -> Result<Vec<u8>, JsValue> {
        self.client.chat_flags_sync().map(|b| b.to_vec()).map_err(|e| error(&e))
    }

    /// Erases the messages of a conversation on this device; the
    /// conversation stays and the other side keeps its copy.
    #[wasm_bindgen(js_name = clearHistory)]
    pub fn clear_history(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.clear_history(id).map_err(|e| error(&e))
    }
}

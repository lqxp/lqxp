//! Silent send: a text the contact's devices notify without sound.

use qxp_core::model::OutgoingContent;
use wasm_bindgen::prelude::*;

use crate::api_messages::from_js;
use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// As `send` for a text, marked silent; rejects `invalid` for any other
    /// content.
    #[wasm_bindgen(js_name = sendSilently, unchecked_return_type = "MessageId")]
    pub async fn send_silently(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "OutgoingContent")] content: JsValue,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let content: OutgoingContent = from_js(content)?;
        let message = self.client.send_silently(id, content).await.map_err(|e| error(&e))?;
        to_js(&message)
    }
}

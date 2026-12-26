//! Shared media of a conversation: photos and videos, files, links
//! and voice memos, listed from the messages kept on this device. Errors
//! are `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::SharedMediaQuery;
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// One page of a conversation's shared media of one kind, newest
    /// first; `next` is the `before` of the older page. Deleted and
    /// expired messages and view-once files are left out, and a
    /// conversation this account is not in gives an empty page. Reads the
    /// local message store only: nothing leaves the device and no link is
    /// fetched. Throws `invalid` for a limit outside 1 to 100, `notFound`
    /// when `before` is no longer a message of the conversation.
    #[wasm_bindgen(js_name = sharedMedia, unchecked_return_type = "SharedMediaPage")]
    pub fn shared_media(&self, #[wasm_bindgen(unchecked_param_type = "SharedMediaQuery")] query: JsValue) -> Result<JsValue, JsValue> {
        let query: SharedMediaQuery = serde_wasm_bindgen::from_value(query).map_err(|_| error(&CoreError::Invalid))?;
        to_js(&self.client.shared_media(&query).map_err(|e| error(&e))?)
    }
}

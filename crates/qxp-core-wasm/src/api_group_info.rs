//! Group info API: the description and the image of a group, changed by
//! a member who may manage its policy and kept for later joiners.
//! Methods throw / reject with a `QxpError` (`{ error: ErrorCode }`).

use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// The description and the image of a group (`image`: a media cache
    /// entry for `openMedia`, absent while it is fetched; `groupChanged`
    /// once it is), and whether we may change them. Throws `notFound`.
    #[wasm_bindgen(js_name = groupInfo, unchecked_return_type = "GroupInfoView")]
    pub fn group_info(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        to_js(&self.client.group_info(conversation(&id)?).map_err(|e| error(&e))?)
    }

    /// Sets the description (empty: none), at most 512 bytes. Rejects
    /// `tooLarge`, `conflict` (our role may not manage the policy),
    /// `notFound`.
    #[wasm_bindgen(js_name = setGroupDescription)]
    pub async fn set_group_description(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String, description: String) -> Result<(), JsValue> {
        self.client.set_group_description(conversation(&id)?, &description).await.map_err(|e| error(&e))
    }

    /// Sets the image, or removes it with `undefined`: a WebP of at most
    /// 512 × 512 pixels in one object, its metadata removed here; it is
    /// put on the Poste before the change is sent. Rejects `conflict`
    /// (checked first), `invalid`, `tooLarge`, `unsupported` as
    /// `setAvatar`, and the Poste's errors.
    #[wasm_bindgen(js_name = setGroupImage)]
    pub async fn set_group_image(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String, image: Option<Vec<u8>>) -> Result<(), JsValue> {
        self.client.set_group_image(conversation(&id)?, image).await.map_err(|e| error(&e))
    }
}

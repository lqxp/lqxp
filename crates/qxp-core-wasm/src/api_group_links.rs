//! Invite links before joining (`qxp_core::client::group_invites`): what
//! a link's group is, read from its card. Rejects with a `QxpError`.

use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// The group of an invite link, without asking to join: title, kind,
    /// approval, uses and last day. Spends one read of the link's card.
    #[wasm_bindgen(js_name = previewGroupLink, unchecked_return_type = "GroupLinkPreview")]
    pub async fn preview_group_link(&mut self, link: String) -> Result<JsValue, JsValue> {
        to_js(&self.client.preview_group_link(&link).await.map_err(|e| error(&e))?)
    }
}

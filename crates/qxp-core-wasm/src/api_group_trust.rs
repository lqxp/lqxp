//! Group members beyond the roster (`qxp_core::client::group_trust`):
//! names the admin log keeps, per-group verification and the badges shown
//! to a group. Methods throw / reject with a `QxpError`.

use qxp_core::model::MemberRef;
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

fn member(value: JsValue) -> Result<MemberRef, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| error(&CoreError::Invalid))
}

#[wasm_bindgen]
impl QxpClient {
    /// Names of the members and of former members the admin log names,
    /// as `[member, name]` pairs.
    #[wasm_bindgen(js_name = groupLogNames, unchecked_return_type = "[MemberRef, string][]")]
    pub fn group_log_names(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        to_js(&self.client.group_log_names(conversation(&id)?).map_err(|e| error(&e))?)
    }

    /// Badges the members show in the group, verified now: `[member,
    /// names]` pairs, members without any left out.
    #[wasm_bindgen(js_name = groupMemberBadges, unchecked_return_type = "[MemberRef, string[]][]")]
    pub fn group_member_badges(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        to_js(&self.client.group_member_badges(conversation(&id)?).map_err(|e| error(&e))?)
    }

    /// The safety number shared with a group member (60 digits).
    #[wasm_bindgen(js_name = groupMemberSafetyNumber)]
    pub fn group_member_safety_number(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] who: JsValue,
    ) -> Result<String, JsValue> {
        self.client.group_member_safety_number(conversation(&id)?, member(who)?).map_err(|e| error(&e))
    }

    /// The same safety number as 8 words.
    #[wasm_bindgen(js_name = groupMemberSafetyWords)]
    pub fn group_member_safety_words(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] who: JsValue,
    ) -> Result<Vec<String>, JsValue> {
        self.client.group_member_safety_words(conversation(&id)?, member(who)?).map_err(|e| error(&e))
    }

    /// Words of the group's member list in the current epoch, for
    /// members to compare out of band.
    #[wasm_bindgen(js_name = groupMemberListFingerprint, unchecked_return_type = "MemberListFingerprint")]
    pub fn group_member_list_fingerprint(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        to_js(&self.client.group_member_list_fingerprint(conversation(&id)?).map_err(|e| error(&e))?)
    }

    /// Marks a group member verified, or not, on this device.
    #[wasm_bindgen(js_name = setGroupMemberVerified)]
    pub fn set_group_member_verified(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] who: JsValue,
        verified: bool,
    ) -> Result<(), JsValue> {
        self.client.set_group_member_verified(conversation(&id)?, member(who)?, verified).map_err(|e| error(&e))
    }

    /// Badges this account shows in the group.
    #[wasm_bindgen(js_name = shownGroupBadges)]
    pub fn shown_group_badges(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<Vec<String>, JsValue> {
        self.client.shown_group_badges(conversation(&id)?).map_err(|e| error(&e))
    }

    /// Shows one of the account's badges to the group.
    #[wasm_bindgen(js_name = showGroupBadge)]
    pub async fn show_group_badge(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String, name: String) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.show_group_badge(id, &name).await.map_err(|e| error(&e))
    }

    /// Stops showing a badge to the group.
    #[wasm_bindgen(js_name = hideGroupBadge)]
    pub async fn hide_group_badge(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String, name: String) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.hide_group_badge(id, &name).await.map_err(|e| error(&e))
    }
}

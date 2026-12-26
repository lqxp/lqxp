//! Host controls of group calls (waiting room, admit, deny, mute-all,
//! remove). Events come from `takeEvents()` as
//! `{ type: "callHost", call, event: CallHostEvent }`. A one-to-one call
//! has no host: every method rejects with `invalid` and `callHostView`
//! returns `undefined`., "Call host controls".

use qxp_core::model::{CallId, CallMedia, MemberRef};
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

fn call_id(text: &str) -> Result<CallId, JsValue> {
    CallId::from_text(text).map_err(|e| error(&e))
}

fn from_js<T: serde::de::DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| error(&CoreError::Invalid))
}

#[wasm_bindgen]
impl QxpClient {
    /// Calls a group with a waiting room; only a host may (`conflict`
    /// otherwise). Then `connectCall`.
    #[wasm_bindgen(js_name = startCallWithWaitingRoom, unchecked_return_type = "CallId")]
    pub async fn start_call_with_waiting_room(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "CallMedia")] media: JsValue,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let media: CallMedia = from_js(media)?;
        let call = self.client.start_call_with_waiting_room(&id.to_text(), media).await.map_err(|e| error(&e))?;
        to_js(&call)
    }

    /// The waiting list, the removed members and what this device may do;
    /// `undefined` for an unknown or one-to-one call.
    #[wasm_bindgen(js_name = callHostView, unchecked_return_type = "CallHostView | undefined")]
    pub fn call_host_view(&self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<JsValue, JsValue> {
        let call = call_id(&call)?;
        self.client.call_host_view(&call).map_or(Ok(JsValue::UNDEFINED), |view| to_js(&view))
    }

    /// Asks for the key of a call this device has none of
    /// (`callHostView().mustAsk`); `admitted` follows once a host let us in.
    #[wasm_bindgen(js_name = sendJoinRequest)]
    pub async fn send_join_request(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<(), JsValue> {
        let call = call_id(&call)?;
        self.client.send_join_request(&call).await.map_err(|e| error(&e))
    }

    #[wasm_bindgen(js_name = admitToCall)]
    pub async fn admit_to_call(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "CallId")] call: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] member: JsValue,
    ) -> Result<(), JsValue> {
        let (call, member) = (call_id(&call)?, from_js::<MemberRef>(member)?);
        self.client.admit_to_call(&call, member).await.map_err(|e| error(&e))
    }

    #[wasm_bindgen(js_name = denyFromCall)]
    pub async fn deny_from_call(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "CallId")] call: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] member: JsValue,
    ) -> Result<(), JsValue> {
        let (call, member) = (call_id(&call)?, from_js::<MemberRef>(member)?);
        self.client.deny_from_call(&call, member).await.map_err(|e| error(&e))
    }

    /// Asks every other member to turn its microphone off (a request).
    #[wasm_bindgen(js_name = muteAllInCall)]
    pub async fn mute_all_in_call(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<(), JsValue> {
        let call = call_id(&call)?;
        self.client.mute_all_in_call(&call).await.map_err(|e| error(&e))
    }

    /// Removes a member: the call moves to keys it does not get.
    #[wasm_bindgen(js_name = removeFromCall)]
    pub async fn remove_from_call(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "CallId")] call: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] member: JsValue,
    ) -> Result<(), JsValue> {
        let (call, member) = (call_id(&call)?, from_js::<MemberRef>(member)?);
        self.client.remove_from_call(&call, member).await.map_err(|e| error(&e))
    }
}

//! Settings API (SET): the account's settings and privacy profile, this
//! device's settings, per-conversation overrides.
//! Methods throw a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::{ConversationSettings, DeviceSettings, PrivacyProfile, Settings};
use wasm_bindgen::prelude::*;

use crate::api_messages::from_js;
use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    #[wasm_bindgen(unchecked_return_type = "Settings")]
    pub fn settings(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.settings())
    }

    /// Stores the settings as given (switches changed after a profile keep
    /// the profile). Rejects `invalid` for a value that is not `Settings`.
    #[wasm_bindgen(js_name = setSettings)]
    pub fn set_settings(&mut self, #[wasm_bindgen(unchecked_param_type = "Settings")] settings: JsValue) -> Result<(), JsValue> {
        let settings: Settings = from_js(settings)?;
        self.client.set_settings(settings);
        Ok(())
    }

    /// Whether the user still has to choose a privacy profile on this
    /// device, before any conversation is shown.
    #[wasm_bindgen(js_name = profileChoiceDue)]
    #[must_use]
    pub fn profile_choice_due(&self) -> bool {
        self.client.profile_choice_due()
    }

    /// Resets every switch to the profile's values and returns them.
    #[wasm_bindgen(js_name = applyPrivacyProfile, unchecked_return_type = "Settings")]
    pub fn apply_privacy_profile(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "PrivacyProfile")] profile: JsValue,
    ) -> Result<JsValue, JsValue> {
        let profile: PrivacyProfile = from_js(profile)?;
        to_js(&self.client.apply_privacy_profile(profile))
    }

    #[wasm_bindgen(js_name = deviceSettings, unchecked_return_type = "DeviceSettings")]
    pub fn device_settings(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.device_settings())
    }

    /// Rejects `invalid` when `mediaCacheMb` is outside 128 to 16 384.
    #[wasm_bindgen(js_name = setDeviceSettings)]
    pub fn set_device_settings(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "DeviceSettings")] settings: JsValue,
    ) -> Result<(), JsValue> {
        let settings: DeviceSettings = from_js(settings)?;
        self.client.set_device_settings(settings).map_err(|e| error(&e))
    }

    /// Rejects `notFound` for an unknown conversation.
    #[wasm_bindgen(js_name = conversationSettings, unchecked_return_type = "ConversationSettings")]
    pub fn conversation_settings(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.conversation_settings(id).map_err(|e| error(&e))?)
    }

    #[wasm_bindgen(js_name = setConversationSettings)]
    pub fn set_conversation_settings(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "ConversationSettings")] settings: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let settings: ConversationSettings = from_js(settings)?;
        self.client.set_conversation_settings(id, settings).map_err(|e| error(&e))
    }
}

//! Call display choices of this device (the self view): kept in the
//! device's state, never synced.

use qxp_core::client::call_prefs::CallSelfView;
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Whether our own picture is hidden in calls, and its corner.
    #[wasm_bindgen(js_name = callSelfView, unchecked_return_type = "CallSelfView")]
    pub fn call_self_view(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.call_self_view())
    }

    /// Rejects `invalid` for a value that is not `CallSelfView`.
    #[wasm_bindgen(js_name = setCallSelfView)]
    pub fn set_call_self_view(&mut self, #[wasm_bindgen(unchecked_param_type = "CallSelfView")] view: JsValue) -> Result<(), JsValue> {
        let view: CallSelfView = serde_wasm_bindgen::from_value(view).map_err(|_| error(&CoreError::Invalid))?;
        self.client.set_call_self_view(view);
        Ok(())
    }
}

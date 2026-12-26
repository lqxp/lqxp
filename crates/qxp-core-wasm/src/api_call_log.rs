//! Call history API: the calls this device placed or that rang
//! here, kept only in the encrypted state. Methods throw / reject with a
//! `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::CallId;
use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// The call history, newest first (at most `maxCallLog` entries),
    /// without entries whose disappearing time has come. Read it again
    /// on `callState` (ended) and `callMissed`.
    #[wasm_bindgen(js_name = callLog, unchecked_return_type = "CallLogEntry[]")]
    pub fn call_log(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.call_log())
    }

    /// Deletes one entry. Throws `notFound` when it is not there.
    #[wasm_bindgen(js_name = deleteCallLogEntry)]
    pub fn delete_call_log_entry(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] id: String) -> Result<(), JsValue> {
        let id = CallId::from_text(&id).map_err(|e| error(&e))?;
        self.client.delete_call_log_entry(&id).map_err(|e| error(&e))
    }

    /// Deletes the whole call history.
    #[wasm_bindgen(js_name = clearCallLog)]
    pub fn clear_call_log(&mut self) {
        self.client.clear_call_log();
    }

    /// How many entries the history keeps; the oldest gives way.
    #[wasm_bindgen(js_name = maxCallLog)]
    pub fn max_call_log() -> u32 {
        u32::try_from(qxp_core::client::call_log::MAX_CALL_LOG).unwrap_or(u32::MAX)
    }
}

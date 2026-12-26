//! Signed configuration and release checks. Errors are
//! `QxpError`; a refused configuration is `{ error: { code: "config",
//! reason } }` with `reason` a `ConfigFault`.

use qxp_core::client::Client;
use qxp_core::model::ReleaseStatus;
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{error, refused, to_js};
use crate::{BrowserPlatform, QxpClient};

#[wasm_bindgen]
impl QxpClient {
    /// Creates a client from the signed configuration (`signedConfig` of
    /// `runtime-config.json`, base64-decoded) and the decrypted state.
    /// Throws a `QxpError` when the configuration is refused (rollback,
    /// expired, other log key, other configuration under the same number).
    #[wasm_bindgen(js_name = fromSignedConfig)]
    pub fn from_signed_config(signed: &[u8], state: Option<Vec<u8>>) -> Result<QxpClient, JsValue> {
        let client = Client::from_signed_config(signed, Box::new(BrowserPlatform), state.as_deref()).map_err(|e| refused(&e, state.is_some()))?;
        Ok(Self { client, feed: None, channel: None, call: None })
    }

    /// Sequence number of the signed configuration in use.
    #[wasm_bindgen(js_name = configSeq)]
    pub fn config_seq(&self) -> Option<f64> {
        // Sequence numbers stay far below 2^53.
        #[allow(clippy::cast_precision_loss)]
        self.client.config_seq().map(|s| s as f64)
    }

    /// A plane announced another configuration: fetch it again and create
    /// the client with it (it must pass the same checks).
    #[wasm_bindgen(js_name = configOutdated)]
    pub fn config_outdated(&self) -> bool {
        self.client.config_outdated()
    }

    /// Checks the served web release (`version` and hex SHA-256 of its
    /// manifest, from `/.well-known/qxchat-web.json`) against the public
    /// log and the minimum version of the configuration.
    #[wasm_bindgen(js_name = checkRelease, unchecked_return_type = "ReleaseStatus")]
    pub async fn check_release(&mut self, version: String, manifest_sha256: String) -> Result<JsValue, JsValue> {
        let digest = parse_hex32(&manifest_sha256).ok_or_else(|| error(&CoreError::Invalid))?;
        let status = self.client.check_release(&version, &digest).await.map_err(|e| error(&e))?;
        to_js(&ReleaseStatus::from(status))
    }
}

fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

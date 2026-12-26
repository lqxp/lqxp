//! Linked devices: the end of a pairing on both sides and the
//! revocation of a device, beside the pairing steps of `api_household`.

use wasm_bindgen::prelude::*;

use crate::api_typed::error;
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Device of the account, after `householdPairChoose`: adds the new
    /// device to the household and sends its Welcome; `false` while its
    /// KeyPackage is not written yet. `ownName` names this device.
    #[wasm_bindgen(js_name = householdLinkFinish)]
    pub async fn household_link_finish(&mut self, own_name: String) -> Result<bool, JsValue> {
        self.client.household_link_finish(&own_name).await.map_err(|e| error(&e))
    }

    /// New device, after `householdPairConfirm`: `true` once it joined the
    /// household (it then lists itself and the device of the account).
    #[wasm_bindgen(js_name = householdLinkJoined)]
    pub async fn household_link_joined(&mut self, own_name: String) -> Result<bool, JsValue> {
        self.client.household_link_joined(&own_name).await.map_err(|e| error(&e))
    }

    /// Device of the account: revokes device `id` (`HouseholdDeviceView.id`).
    /// `foreignIdentity` on a device without the account's identity key,
    /// `invalid` for this device, `notFound` for an unknown id.
    #[wasm_bindgen(js_name = householdRevoke)]
    pub async fn household_revoke(&mut self, id: String) -> Result<(), JsValue> {
        self.client.household_revoke(&id).await.map_err(|e| error(&e))
    }
}

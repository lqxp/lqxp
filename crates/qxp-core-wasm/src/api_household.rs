//! Household devices. The authority device offers the 1:1
//! conversations to a new device, certifies the keys it asks for (logged
//! in key transparency), adds it to a conversation, certifies its leaf
//! again after a rotation, and checks that the peer's devices are logged
//! by its household. The new device asks for its keys, joins each
//! conversation from its Welcome and asks for the new certificate after a
//! rotation. Any device shares the household's Guichet session, sends a
//! new device the recent history, and lists the user's devices. Payloads
//! are the encoded household messages; errors are
//! `QxpError` (`invalid` for a refused request).

use js_sys::{Array, Uint8Array};
use qxp_core::household::enrol::{CertifyError, Urgency};
use qxp_core::model::PeerDevices;
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Conversations offered to a new household device, one payload per
    /// batch.
    #[wasm_bindgen(js_name = householdOffer, unchecked_return_type = "Uint8Array[]")]
    pub fn household_offer(&self) -> Result<JsValue, JsValue> {
        let batches = self.client.household_offer().map_err(|e| error(&e))?;
        Ok(batches.iter().map(|b| Uint8Array::from(b.as_slice())).collect::<Array>().into())
    }

    /// Certifies the keys a household device asked for; `requester` is its
    /// household signature key. Returns the certificates payload.
    #[wasm_bindgen(js_name = householdCertify)]
    pub async fn household_certify(&mut self, requester: Vec<u8>, request: Vec<u8>) -> Result<Vec<u8>, JsValue> {
        self.client.household_certify(&requester, &request).await.map_err(|e| match e {
            CertifyError::Refused(_) => error(&CoreError::Invalid),
            CertifyError::Core(e) => error(&e),
        })
    }

    /// Adds a certified household device to a conversation; returns the
    /// Welcome it joins with once the commit is ordered.
    #[wasm_bindgen(js_name = householdAddDevice)]
    pub async fn household_add_device(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        key_package: Vec<u8>,
    ) -> Result<Vec<u8>, JsValue> {
        let id = conversation(&id)?;
        self.client.household_add_device(&id.to_text(), &key_package).await.map_err(|e| error(&e))
    }

    /// Looks the peer's device certificates up now (maintenance also does
    /// it at random times).
    #[wasm_bindgen(js_name = ktCheckPeerDevices, unchecked_return_type = "PeerDevices")]
    pub async fn kt_check_peer_devices(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let found: PeerDevices = self.client.kt_check_peer_devices(&id.to_text()).await.map_err(|e| error(&e))?;
        to_js(&found)
    }

    /// Certifies again, under the current contact key, the leaf a household
    /// device holds in a conversation whose key rotated since; returns the
    /// certificates payload.
    #[wasm_bindgen(js_name = householdRecertify)]
    pub async fn household_recertify(&mut self, requester: Vec<u8>, request: Vec<u8>) -> Result<Vec<u8>, JsValue> {
        self.client.household_recertify(&requester, &request).await.map_err(|e| match e {
            CertifyError::Refused(_) => error(&CoreError::Invalid),
            CertifyError::Core(e) => error(&e),
        })
    }

    /// Key-transparency state of a conversation, sent with the Welcome of
    /// a household device added to it.
    #[wasm_bindgen(js_name = householdTransparency)]
    pub fn household_transparency(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<Vec<u8>, JsValue> {
        let id = conversation(&id)?;
        self.client.household_transparency(&id.to_text()).map_err(|e| error(&e))
    }

    /// New device: the key requests for the conversations offered.
    #[wasm_bindgen(js_name = householdEnrol, unchecked_return_type = "Uint8Array[]")]
    pub fn household_enrol(&mut self, #[wasm_bindgen(unchecked_param_type = "Uint8Array[]")] offers: Array) -> Result<JsValue, JsValue> {
        let offers: Vec<Vec<u8>> = offers.iter().map(|o| Uint8Array::new(&o).to_vec()).collect();
        let requests = self.client.household_enrol(&offers).map_err(|e| error(&e))?;
        Ok(requests.iter().map(|r| Uint8Array::from(r.as_slice())).collect::<Array>().into())
    }

    /// New device: takes the certificates and returns the KeyPackages.
    #[wasm_bindgen(js_name = householdEnrolled, unchecked_return_type = "Uint8Array[]")]
    pub fn household_enrolled(&mut self, certificates: Vec<u8>) -> Result<JsValue, JsValue> {
        let kps = self.client.household_enrolled(&certificates).map_err(|e| error(&e))?;
        Ok(kps.iter().map(|k| Uint8Array::from(k.as_slice())).collect::<Array>().into())
    }

    /// New device: joins a conversation from its Welcome and
    /// key-transparency state; returns the conversation.
    #[wasm_bindgen(js_name = householdJoin, unchecked_return_type = "ConversationId")]
    pub fn household_join(&mut self, welcome: Vec<u8>, transparency: Vec<u8>) -> Result<String, JsValue> {
        self.client.household_join(&welcome, &transparency).map_err(|e| error(&e))
    }

    /// Household device: the request for a new certificate of our leaf
    /// after the contact key rotated.
    #[wasm_bindgen(js_name = householdRecertifyRequest)]
    pub fn household_recertify_request(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<Vec<u8>, JsValue> {
        let id = conversation(&id)?;
        self.client.household_recertify_request(&id.to_text()).map_err(|e| error(&e))
    }

    /// Household device: commits the new certificate of our leaf.
    #[wasm_bindgen(js_name = householdRecertified)]
    pub async fn household_recertified(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        granted: Vec<u8>,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.household_recertified(&id.to_text(), &granted).await.map_err(|e| error(&e))
    }

    /// After a restore from the words: asks every contact of the backup
    /// to take this device back in its conversation, under a new contact
    /// key logged as our next generation. Returns how many were asked.
    #[wasm_bindgen(js_name = rejoinContacts)]
    pub async fn rejoin_contacts(&mut self) -> Result<u32, JsValue> {
        let asked = self.client.rejoin_all().await.map_err(|e| error(&e))?;
        u32::try_from(asked).map_err(|_| error(&CoreError::Invalid))
    }

    /// The household's Guichet session as a household message for the
    /// other devices.
    #[wasm_bindgen(js_name = householdSession)]
    pub fn household_session(&mut self) -> Result<Vec<u8>, JsValue> {
        self.client.household_session().map(|m| m.to_vec()).map_err(|e| error(&e))
    }

    /// Takes the session another household device sent.
    #[wasm_bindgen(js_name = adoptHouseholdSession)]
    pub async fn adopt_household_session(&mut self, message: Vec<u8>) -> Result<(), JsValue> {
        self.client.adopt_household_session(&message).await.map_err(|e| error(&e))
    }

    /// Rotates the household session (after removing a device); returns
    /// the household message for the devices that stay.
    #[wasm_bindgen(js_name = rotateHouseholdSession)]
    pub async fn rotate_household_session(&mut self) -> Result<Vec<u8>, JsValue> {
        self.client.rotate_household_session().await.map(|m| m.to_vec()).map_err(|e| error(&e))
    }

    /// Uploads the address book, settings and last 7 days for a new
    /// household device; returns the household message that points to it.
    /// Paced (a random start within ten minutes, 2 MiB a minute) unless
    /// `now`: the call returns once every chunk is up.
    #[wasm_bindgen(js_name = householdTransfer)]
    pub async fn household_transfer(&mut self, source: String, now: bool) -> Result<Vec<u8>, JsValue> {
        let urgency = if now { Urgency::Now } else { Urgency::Spread };
        self.client.household_transfer(&source, urgency).await.map(|m| m.to_vec()).map_err(|e| error(&e))
    }

    /// Applies a transfer from another household device; returns how many
    /// messages it carried.
    #[wasm_bindgen(js_name = householdImport)]
    pub async fn household_import(&mut self, message: Vec<u8>) -> Result<u32, JsValue> {
        let imported = self.client.household_import(&message).await.map_err(|e| error(&e))?;
        Ok(u32::try_from(imported.messages).unwrap_or(u32::MAX))
    }

    /// The messages of a conversation that came from another device of the
    /// user when this one was linked (shown among the others, marked as
    /// imported); `undefined` when none is kept.
    #[wasm_bindgen(js_name = importedHistory, unchecked_return_type = "ImportedHistoryView | undefined")]
    pub fn imported_history(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        match self.client.imported_history_view(id) {
            Some(view) => to_js(&view),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// The user's devices for the "my devices" page.
    #[wasm_bindgen(js_name = householdDevices, unchecked_return_type = "HouseholdDeviceView[]")]
    pub fn household_devices(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.household_devices())
    }

    /// Records a device of the household by its household signature key.
    #[wasm_bindgen(js_name = noteHouseholdDevice)]
    pub fn note_household_device(&mut self, signature_key: Vec<u8>, name: String, this_device: bool) -> Result<(), JsValue> {
        self.client.note_household_device(&signature_key, &name, this_device).map_err(|e| error(&e))
    }

    /// Forgets a device removed from the household.
    #[wasm_bindgen(js_name = forgetHouseholdDevice)]
    pub fn forget_household_device(&mut self, signature_key: Vec<u8>) {
        self.client.forget_household_device(&signature_key);
    }

    /// Authority device: starts pairing a new device; returns the code to
    /// show (at most three pairings in ten minutes).
    #[wasm_bindgen(js_name = householdPairStart)]
    pub fn household_pair_start(&mut self, name: String) -> Result<String, JsValue> {
        self.client.household_pair_start(&name).map_err(|e| error(&e))
    }

    /// Authority device: the three codes to offer once the new device
    /// answered; `undefined` while it has not.
    #[wasm_bindgen(js_name = householdPairCodes, unchecked_return_type = "string[] | undefined")]
    pub async fn household_pair_codes(&mut self) -> Result<JsValue, JsValue> {
        match self.client.household_pair_codes().await.map_err(|e| error(&e))? {
            Some(codes) => Ok(codes.into_iter().map(JsValue::from).collect::<Array>().into()),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// Authority device: the user picked code `index`; a wrong one ends
    /// the pairing (`authFailed`).
    #[wasm_bindgen(js_name = householdPairChoose)]
    pub async fn household_pair_choose(&mut self, index: u32) -> Result<(), JsValue> {
        let index = usize::try_from(index).map_err(|_| error(&CoreError::Invalid))?;
        self.client.household_pair_choose(index).await.map_err(|e| error(&e))
    }

    /// Authority device: the new device's household KeyPackage, once
    /// written.
    #[wasm_bindgen(js_name = householdPairKeyPackage, unchecked_return_type = "Uint8Array | undefined")]
    pub async fn household_pair_key_package(&mut self) -> Result<JsValue, JsValue> {
        match self.client.household_pair_key_package().await.map_err(|e| error(&e))? {
            Some(kp) => Ok(Uint8Array::from(kp.as_slice()).into()),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// Authority device: sends the household group's Welcome.
    #[wasm_bindgen(js_name = householdPairWelcome)]
    pub async fn household_pair_welcome(&mut self, welcome: Vec<u8>) -> Result<(), JsValue> {
        self.client.household_pair_welcome(&welcome).await.map_err(|e| error(&e))
    }

    /// New device: uses the code typed by the user.
    #[wasm_bindgen(js_name = householdPairScan)]
    pub async fn household_pair_scan(&mut self, code: String, name: String) -> Result<(), JsValue> {
        self.client.household_pair_scan(&code, &name).await.map_err(|e| error(&e))
    }

    /// New device: the code to show, once the authority device answered.
    #[wasm_bindgen(js_name = householdPairCode)]
    pub async fn household_pair_code(&mut self) -> Result<Option<String>, JsValue> {
        self.client.household_pair_code().await.map_err(|e| error(&e))
    }

    /// New device: the user saw the same code on both devices.
    #[wasm_bindgen(js_name = householdPairConfirm)]
    pub fn household_pair_confirm(&mut self) -> Result<(), JsValue> {
        self.client.household_pair_confirm().map_err(|e| error(&e))
    }

    /// New device: `true` once it joined the household group.
    #[wasm_bindgen(js_name = householdPairJoin)]
    pub async fn household_pair_join(&mut self) -> Result<bool, JsValue> {
        self.client.household_pair_join().await.map_err(|e| error(&e))
    }
}

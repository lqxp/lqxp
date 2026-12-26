//! Contacts API (CON): block, unblock, removal, QR codes, badges.
//! Methods throw / reject with a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::{ContactKeyId, QrContent, QrVerification, SafetyView};
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Blocks a contact on this device: its messages are dropped unseen,
    /// nothing is sent to it, its invitations are refused. Idempotent.
    pub fn block(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.block(&id.to_text()).map_err(|e| error(&e))
    }

    /// Lifts a block (messages received meanwhile are gone).
    pub fn unblock(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.unblock(&id.to_text()).map_err(|e| error(&e))
    }

    /// Removes a contact and its conversation from this device.
    #[wasm_bindgen(js_name = removeContact)]
    pub fn remove_contact(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.remove_contact(&id.to_text()).map_err(|e| error(&e))
    }

    /// Text of this conversation's safety-number QR code (render it).
    #[wasm_bindgen(js_name = safetyQr)]
    pub fn safety_qr(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<String, JsValue> {
        let id = conversation(&id)?;
        self.client.safety_qr(&id.to_text()).map_err(|e| error(&e))
    }

    /// This conversation's safety number as 8 words (4 per side, the same
    /// on both devices): show them in two rows of 4.
    #[wasm_bindgen(js_name = safetyWords)]
    pub fn safety_words(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<Vec<String>, JsValue> {
        let id = conversation(&id)?;
        self.client.safety_words(&id.to_text()).map_err(|e| error(&e))
    }

    /// This conversation's safety number in its three forms and the key it
    /// is of, from one read.
    #[wasm_bindgen(js_name = safety, unchecked_return_type = "SafetyView")]
    pub fn safety(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&SafetyView::from(self.client.safety(&id.to_text()).map_err(|e| error(&e))?))
    }

    /// Marks a contact verified after the user compared the safety number
    /// of `key` (the one `safety` gave), or not verified (no key). Throws
    /// `conflict` when the contact's key changed since: show the new
    /// number.
    #[wasm_bindgen(js_name = setVerified)]
    pub fn set_verified(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "ContactKeyId | null")] key: Option<String>,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let key = key.map(|k| ContactKeyId::from_text(&k)).transpose().map_err(|e| error(&e))?;
        self.client.set_verified(&id.to_text(), key.as_ref()).map_err(|e| error(&e))
    }

    /// Accepts to write to a contact under `key`, the one the `keyUnconfirmed` error named,
    /// without comparing the safety number: for this contact and this key
    /// only (`conflict` when the key changed again meanwhile).
    #[wasm_bindgen(js_name = confirmKey)]
    pub fn confirm_key(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "ContactKeyId")] key: String,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let key = ContactKeyId::from_text(&key).map_err(|e| error(&e))?;
        self.client.confirm_key(&id.to_text(), &key).map_err(|e| error(&e))
    }

    /// The user compared the safety number of `key` and it did not match:
    /// a verified contact loses its mark and is held like one whose key
    /// changed. Throws `conflict` when the key changed since.
    #[wasm_bindgen(js_name = checkFailed)]
    pub fn check_failed(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "ContactKeyId")] key: String,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let key = ContactKeyId::from_text(&key).map_err(|e| error(&e))?;
        self.client.check_failed(&id.to_text(), &key).map_err(|e| error(&e))
    }

    /// Compares a scanned safety-number code with this conversation; a
    /// match marks the contact verified, a mismatch is a failed check.
    #[wasm_bindgen(js_name = verifyQr, unchecked_return_type = "QrVerification")]
    pub fn verify_qr(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        scanned: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let check = self.client.verify_qr(&id.to_text(), &scanned).map_err(|e| error(&e))?;
        to_js(&QrVerification::from(check))
    }
}

/// What a scanned QR code holds (invitation or safety number); unknown
/// payload versions throw `unsupported`, anything else `invalid`.
#[wasm_bindgen(js_name = qrDecode, unchecked_return_type = "QrContent")]
pub fn qr_decode(text: &str) -> Result<JsValue, JsValue> {
    let payload = qxp_core::qr::decode(text).map_err(|e| error(&e))?;
    to_js(&QrContent::from_payload(payload))
}

#[wasm_bindgen]
impl QxpClient {
    /// Creates a short invite code, valid 10 minutes and once. The
    /// Poste stores only an Argon2id-derived id and the encrypted link
    /// secret. Rejects like `createInvite`.
    #[wasm_bindgen(js_name = createInviteCode, unchecked_return_type = "InviteCode")]
    pub async fn create_invite_code(&mut self) -> Result<JsValue, JsValue> {
        let (code, expires_at_ms) = self.client.create_invite_code().await.map_err(|e| error(&e))?;
        to_js(&qxp_core::model::InviteCode { code, expires_at_ms })
    }

    /// Accepts a short invite code typed by the user; resolves with the new
    /// contact id. A malformed code rejects with `invalid` (no network
    /// use); an unknown, used or expired one with `notFound`. Takes about a
    /// second (Argon2id over up to four time windows).
    #[wasm_bindgen(js_name = acceptInviteCode)]
    pub async fn accept_invite_code(&mut self, code: String) -> Result<String, JsValue> {
        self.client.accept_invite_code(&code).await.map_err(|e| error(&e))
    }

    /// Shows one of the account's badges (`badges()`, or `seniority`) to
    /// this contact: a proof valid only in this conversation and from this
    /// account's key in it, sent in a new profile. At most two badges per
    /// conversation (`invalid` beyond); a badge the account does not hold
    /// rejects with `notFound` or `unauthorized`.
    #[wasm_bindgen(js_name = showBadge)]
    pub async fn show_badge(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        badge: String,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.show_badge(&id.to_text(), &badge).await.map_err(|e| error(&e))
    }

    /// Stops showing a badge to this contact (a new profile without it).
    #[wasm_bindgen(js_name = hideBadge)]
    pub async fn hide_badge(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        badge: String,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.hide_badge(&id.to_text(), &badge).await.map_err(|e| error(&e))
    }

    /// Badges this device shows to the contact (sorted names).
    #[wasm_bindgen(js_name = shownBadges)]
    pub fn shown_badges(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<Vec<String>, JsValue> {
        let id = conversation(&id)?;
        Ok(self.client.shown_badges(&id.to_text()))
    }

    /// Badges the contact shows in this conversation, each verified against
    /// the conversation, the contact's key and the logged badge key
    /// (sorted names; expired and copied proofs are left out).
    #[wasm_bindgen(js_name = contactBadges)]
    pub fn contact_badges(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<Vec<String>, JsValue> {
        let id = conversation(&id)?;
        Ok(self.client.contact_badges(&id.to_text()))
    }
}

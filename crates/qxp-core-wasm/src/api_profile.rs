//! Profile API (PRE): our profile and manual status, what each
//! contact shared. Sharing per contact is `ConversationSettings.profile`.
//! Methods throw a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::{BadgeLook, Profile};
use wasm_bindgen::prelude::*;

use crate::api_messages::from_js;
use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Our profile; an expired status is absent. Badges are `badgeList`.
    #[wasm_bindgen(unchecked_return_type = "Profile")]
    pub fn profile(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.profile())
    }

    /// Stores our profile; each contact receives it at its own random time
    /// within 30 minutes. Throws `invalid` for a field over its bound
    /// (name 64 characters, bio 190 bytes, pronouns 32, status text 64,
    /// 4 links of at most 128 bytes, `https` only, with a name of at most
    /// 80), an empty name, a status expiry not within the next 30 days, a
    /// kind of block listed twice, a link name that reads like another
    /// address or a value that is not a `Profile`. `blocks` stand in the
    /// order of the page; give back the `unknown` ones and `layout` as
    /// read. Without a `voice` block the voice hello is erased.
    #[wasm_bindgen(js_name = setProfile)]
    pub fn set_profile(&mut self, #[wasm_bindgen(unchecked_param_type = "Profile")] profile: JsValue) -> Result<(), JsValue> {
        let profile: Profile = from_js(profile)?;
        self.client.set_profile(profile).map_err(|e| error(&e))
    }

    /// Sets our avatar, or removes it with `undefined`: a WebP of at most
    /// 512 × 512 pixels that fits one object (59 376 bytes); its metadata
    /// is removed here. Throws `invalid` for anything but a well-formed
    /// WebP, `tooLarge` past 512 pixels or one object, `unsupported` for
    /// metadata that cannot be removed.
    #[wasm_bindgen(js_name = setAvatar)]
    pub fn set_avatar(&mut self, image: Option<Vec<u8>>) -> Result<(), JsValue> {
        self.client.set_avatar(image).map_err(|e| error(&e))
    }

    /// Our avatar as sent (WebP without metadata), if any.
    #[must_use]
    pub fn avatar(&self) -> Option<Vec<u8>> {
        self.client.avatar()
    }

    /// Sets our banner, or removes it with `undefined`, like `setAvatar`:
    /// a WebP of at most 1 024 × 512 pixels in one object (59 376 bytes).
    /// Throws as `setAvatar`, `tooLarge` past 1 024 × 512.
    #[wasm_bindgen(js_name = setBanner)]
    pub fn set_banner(&mut self, image: Option<Vec<u8>>) -> Result<(), JsValue> {
        self.client.set_banner(image).map_err(|e| error(&e))
    }

    /// Our banner as sent (WebP without metadata), if any.
    #[must_use]
    pub fn banner(&self) -> Option<Vec<u8>> {
        self.client.banner()
    }

    /// Order, places and colours of our badges (`BadgeLook`).
    #[wasm_bindgen(js_name = badgeLook, unchecked_return_type = "BadgeLook")]
    pub fn badge_look(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.badge_look())
    }

    /// Arranges and colours our badges: at most 8, 3 beside the name,
    /// colours 0 to 11. Throws `invalid` or `tooLarge` for anything else.
    #[wasm_bindgen(js_name = setBadgeLook)]
    pub fn set_badge_look(&mut self, #[wasm_bindgen(unchecked_param_type = "BadgeLook")] look: JsValue) -> Result<(), JsValue> {
        let look: BadgeLook = from_js(look)?;
        self.client.set_badge_look(&look).map_err(|e| error(&e))
    }

    /// The contact's proven badges, as they are to be drawn.
    #[wasm_bindgen(js_name = contactBadgeStyles, unchecked_return_type = "BadgeStyle[]")]
    pub fn contact_badge_styles(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        to_js(&self.client.contact_badge_styles(&conversation(&id)?.to_text()))
    }

    /// Sets our voice hello, or removes it and its block with `undefined`:
    /// a memo of `packVoice` of at most 15 s and exactly 48 wave heights.
    /// A page without a `voice` block gets one, last. Throws `invalid` for
    /// anything else, `tooLarge` past 15 s.
    #[wasm_bindgen(js_name = setVoiceHello)]
    pub fn set_voice_hello(&mut self, memo: Option<Vec<u8>>, waveform: Option<Vec<u8>>) -> Result<(), JsValue> {
        self.client.set_voice_hello(memo.map(|m| (m, waveform.unwrap_or_default()))).map_err(|e| error(&e))
    }

    /// Our voice hello as recorded (for `voiceFrames`), if any.
    #[wasm_bindgen(js_name = voiceHello)]
    #[must_use]
    pub fn voice_hello(&self) -> Option<Vec<u8>> {
        self.client.voice_hello()
    }

    /// Fetches a contact's voice hello when the user plays it; resolves to
    /// its `MediaId`, opened with `openMediaPiece`. Rejects `notFound` for
    /// an unknown conversation or a contact without one, `invalid` when
    /// the object is not the recording announced.
    #[wasm_bindgen(js_name = fetchVoiceHello, unchecked_return_type = "MediaId")]
    pub async fn fetch_voice_hello(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.fetch_voice_hello(id).await.map_err(|e| error(&e))?)
    }

    /// What the contact of a conversation shared; an expired status is
    /// absent. Throws `notFound` for an unknown conversation.
    #[wasm_bindgen(js_name = contactProfile, unchecked_return_type = "ContactProfile")]
    pub fn contact_profile(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.contact_profile(id).map_err(|e| error(&e))?)
    }
}

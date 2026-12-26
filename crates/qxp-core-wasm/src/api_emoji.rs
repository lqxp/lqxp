//! Emoji picker preferences: the recently used emoji and the
//! skin tone, kept in the core state on this device.
//! Methods throw a `QxpError` (`{ error: ErrorCode }`).

use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// Recently used emoji (most recent first, at most 24) and the skin
    /// tone (0 default, 1 to 5).
    #[wasm_bindgen(js_name = emojiPrefs, unchecked_return_type = "EmojiPrefs")]
    pub fn emoji_prefs(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.emoji_prefs())
    }

    /// Puts `emoji` first in the recently used list. Throws `invalid`
    /// unless it is exactly one fully-qualified RGI emoji.
    #[wasm_bindgen(js_name = noteEmojiUsed, unchecked_return_type = "EmojiPrefs")]
    pub fn note_emoji_used(&mut self, emoji: &str) -> Result<JsValue, JsValue> {
        to_js(&self.client.note_emoji_used(emoji).map_err(|e| error(&e))?)
    }

    /// Throws `invalid` above 5.
    #[wasm_bindgen(js_name = setEmojiTone, unchecked_return_type = "EmojiPrefs")]
    pub fn set_emoji_tone(&mut self, tone: u8) -> Result<JsValue, JsValue> {
        to_js(&self.client.set_emoji_tone(tone).map_err(|e| error(&e))?)
    }

    /// Empties the recently used list; the tone stays.
    #[wasm_bindgen(js_name = clearRecentEmoji, unchecked_return_type = "EmojiPrefs")]
    pub fn clear_recent_emoji(&mut self) -> Result<JsValue, JsValue> {
        to_js(&self.client.clear_recent_emoji())
    }
}

//! Emoji picker preferences:
//! the emoji used last and the skin tone. They stay in the client state,
//! sealed with it on this device, never in the page's storage nor on a
//! server: what a person reacts with is part of what they say.
//!
//! The stored list is read back through [`Emoji::parse`], so an entry an
//! older or a modified build left behind is dropped, never shown.

use serde::{Deserialize, Serialize};

use super::Client;
use crate::model::Emoji;
use crate::{CoreError, Result};

/// Emoji kept in the recently used list.
pub const MAX_RECENT_EMOJI: usize = 24;
/// Skin tones: 0 is the default yellow, 1 to 5 the Fitzpatrick modifiers
/// U+1F3FB to U+1F3FF.
pub const MAX_SKIN_TONE: u8 = 5;

/// What the state keeps. Plain strings so that a state is never refused
/// for an entry this build does not know.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EmojiPrefsState {
    recent: Vec<String>,
    tone: u8,
}

impl EmojiPrefsState {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.recent.is_empty() && self.tone == 0
    }
}

/// The picker's preferences, checked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct EmojiPrefs {
    /// Most recent first, at most [`MAX_RECENT_EMOJI`], no duplicate.
    pub recent: Vec<Emoji>,
    /// 0 (default) to [`MAX_SKIN_TONE`].
    pub tone: u8,
}

impl Client {
    #[must_use]
    pub fn emoji_prefs(&self) -> EmojiPrefs {
        let stored = &self.state.ext.emoji;
        let mut recent: Vec<Emoji> = Vec::new();
        for e in stored.recent.iter().filter_map(|e| Emoji::parse(e).ok()) {
            if recent.len() < MAX_RECENT_EMOJI && !recent.contains(&e) {
                recent.push(e);
            }
        }
        EmojiPrefs { recent, tone: if stored.tone <= MAX_SKIN_TONE { stored.tone } else { 0 } }
    }

    /// Puts `emoji` first in the recently used list. `Invalid` unless it
    /// is exactly one fully-qualified RGI emoji.
    pub fn note_emoji_used(&mut self, emoji: &str) -> Result<EmojiPrefs> {
        let emoji = Emoji::parse(emoji)?;
        let mut prefs = self.emoji_prefs();
        prefs.recent.retain(|e| *e != emoji);
        prefs.recent.insert(0, emoji);
        prefs.recent.truncate(MAX_RECENT_EMOJI);
        self.store_emoji_prefs(&prefs);
        Ok(prefs)
    }

    /// `Invalid` above [`MAX_SKIN_TONE`].
    pub fn set_emoji_tone(&mut self, tone: u8) -> Result<EmojiPrefs> {
        if tone > MAX_SKIN_TONE {
            return Err(CoreError::Invalid);
        }
        let prefs = EmojiPrefs { tone, ..self.emoji_prefs() };
        self.store_emoji_prefs(&prefs);
        Ok(prefs)
    }

    /// Empties the recently used list; the tone stays.
    pub fn clear_recent_emoji(&mut self) -> EmojiPrefs {
        let prefs = EmojiPrefs { recent: Vec::new(), ..self.emoji_prefs() };
        self.store_emoji_prefs(&prefs);
        prefs
    }

    fn store_emoji_prefs(&mut self, prefs: &EmojiPrefs) {
        let state = EmojiPrefsState { recent: prefs.recent.iter().map(|e| e.as_str().to_owned()).collect(), tone: prefs.tone };
        if self.state.ext.emoji != state {
            self.state.ext.emoji = state;
            self.dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use async_trait::async_trait;
    use futures::future::LocalBoxFuture;

    use super::*;
    use crate::client::{ClientConfig, Platform, Socket};

    const P2: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p2");

    struct Offline;

    #[async_trait(?Send)]
    impl Platform for Offline {
        async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
            Err(CoreError::Network("offline"))
        }
        async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
            Err(CoreError::Network("offline"))
        }
        fn now_ms(&self) -> u64 {
            1_761_264_000_000
        }
        fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    fn load(blob: Option<&[u8]>) -> Client {
        let p2 = |n: &str| std::fs::read(std::path::Path::new(P2).join(n)).unwrap();
        let config: ClientConfig = serde_json::from_slice(&p2("client-config.json")).unwrap();
        let config = ClientConfig { witnesses: vec![config.checkpoint_key.clone()], witness_threshold: 1, ..config };
        let state = p2("alice.state");
        Client::new(config, Box::new(Offline), Some(blob.unwrap_or(&state))).unwrap()
    }

    fn strs(p: &EmojiPrefs) -> Vec<&str> {
        p.recent.iter().map(Emoji::as_str).collect()
    }

    #[test]
    fn refuses_what_is_not_one_rgi_emoji() {
        let mut c = load(None);
        for bad in ["", "a", "👍👍", "👍 ", "\u{2764}", "\u{1f3fb}", "<b>", "\u{1f1eb}", &"👍".repeat(20)] {
            assert_eq!(c.note_emoji_used(bad).unwrap_err(), CoreError::Invalid, "{bad:?}");
        }
        assert_eq!(c.set_emoji_tone(6).unwrap_err(), CoreError::Invalid);
        assert_eq!(c.set_emoji_tone(u8::MAX).unwrap_err(), CoreError::Invalid);
        assert_eq!(c.emoji_prefs(), EmojiPrefs::default());
        assert!(c.state.ext.emoji.is_empty());
    }

    #[test]
    fn drops_stored_entries_that_are_not_rgi() {
        let mut c = load(None);
        c.state.ext.emoji = EmojiPrefsState {
            recent: ["👍", "x", "👍", "\u{2764}", "🎉"].iter().map(|s| (*s).to_owned()).chain((0..40).map(|_| "😀".to_owned())).collect(),
            tone: 9,
        };
        let p = c.emoji_prefs();
        assert_eq!(strs(&p), ["👍", "🎉", "😀"]);
        assert_eq!(p.tone, 0);
    }

    #[test]
    fn recents_move_to_the_front_and_stop_at_the_limit() {
        let mut c = load(None);
        c.note_emoji_used("👍").unwrap();
        c.note_emoji_used("🎉").unwrap();
        let p = c.note_emoji_used("👍").unwrap();
        assert_eq!(strs(&p), ["👍", "🎉"]);
        let all: Vec<&str> = Emoji::listed().iter().copied().take(30).collect();
        for e in &all {
            c.note_emoji_used(e).unwrap();
        }
        let p = c.emoji_prefs();
        assert_eq!(p.recent.len(), MAX_RECENT_EMOJI);
        assert_eq!(p.recent[0].as_str(), all[29]);
        assert_eq!(c.clear_recent_emoji().recent, []);
    }

    #[test]
    fn survive_a_restart() {
        let mut c = load(None);
        c.note_emoji_used("❤\u{fe0f}").unwrap();
        c.set_emoji_tone(3).unwrap();
        let blob = c.export_state().unwrap();
        let again = load(Some(&blob));
        assert_eq!(strs(&again.emoji_prefs()), ["❤\u{fe0f}"]);
        assert_eq!(again.emoji_prefs().tone, 3);
    }
}

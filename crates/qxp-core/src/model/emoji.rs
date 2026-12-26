//! Reaction emoji. A reaction carries one fully-qualified emoji of the
//! Unicode RGI set (UTS #51), checked against a table generated at build
//! time from the Unicode emoji test data (`build.rs`): no free text, no
//! unqualified or invented sequence, one form per emoji.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{CoreError, Result};

include!(concat!(env!("OUT_DIR"), "/emoji_table.rs"));

/// Longest RGI emoji in UTF-8 bytes (a couple with two skin tones, such
/// as U+1F9D1 U+1F3FB ZWJ U+2764 U+FE0F ZWJ U+1F48B ZWJ U+1F9D1 U+1F3FC).
/// Longer input is refused before the table is searched.
pub const MAX_EMOJI_BYTES: usize = 35;

/// One emoji of the allow-list.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Emoji(String);

impl Emoji {
    /// The emoji `text` is, when it is exactly one fully-qualified RGI
    /// emoji.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_EMOJI_BYTES || EMOJI.binary_search(&text).is_err() {
            return Err(CoreError::Invalid);
        }
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Every emoji [`Self::parse`] accepts, sorted by bytes.
    #[must_use]
    pub fn listed() -> &'static [&'static str] {
        EMOJI
    }
}

impl core::fmt::Debug for Emoji {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Emoji({})", self.0)
    }
}

impl Serialize for Emoji {
    fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Emoji {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(|_| serde::de::Error::custom("invalid Emoji"))
    }
}

#[cfg(feature = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const TS_EMOJI: &'static str = r#"
/** One fully-qualified Unicode RGI emoji, as the core accepts it. */
export type Emoji = string & { readonly __brand: "Emoji" };
"#;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_table_is_the_rgi_set() {
        assert_eq!(EMOJI.len(), 3_963);
        assert!(EMOJI.windows(2).all(|w| w[0] < w[1]), "sorted, distinct");
        assert_eq!(EMOJI.iter().map(|e| e.len()).max(), Some(MAX_EMOJI_BYTES));
        for ok in ["\u{1f44d}", "\u{2764}\u{fe0f}", "\u{1f44d}\u{1f3fd}", "\u{1f3f3}\u{fe0f}\u{200d}\u{1f308}", "\u{1f1eb}\u{1f1f7}"] {
            assert_eq!(Emoji::parse(ok).map(|e| e.as_str().to_owned()), Ok(ok.to_owned()), "{ok:?}");
        }
        let longest = "\u{1f9d1}\u{1f3fb}\u{200d}\u{2764}\u{fe0f}\u{200d}\u{1f48b}\u{200d}\u{1f9d1}\u{1f3fc}";
        assert_eq!(longest.len(), MAX_EMOJI_BYTES);
        assert!(Emoji::parse(longest).is_ok());
    }

    #[test]
    fn anything_else_is_refused() {
        let refused = [
            "",
            "a",
            ":+1:",
            // Unqualified heart (no presentation selector), a lone skin
            // tone, two emoji, an emoji with trailing text or space.
            "\u{2764}",
            "\u{1f3fd}",
            "\u{1f44d}\u{1f44d}",
            "\u{1f44d} ",
            "\u{1f44d}x",
            // A ZWJ sequence Unicode does not list, a lone regional
            // indicator, a tag sequence cut short.
            "\u{1f44d}\u{200d}\u{1f308}",
            "\u{1f1eb}",
            "\u{1f3f4}\u{e0067}\u{e0062}",
        ];
        for text in refused {
            assert_eq!(Emoji::parse(text), Err(CoreError::Invalid), "{text:?}");
        }
        let oversized = "\u{1f44d}".repeat(9);
        assert!(oversized.len() > MAX_EMOJI_BYTES);
        assert_eq!(Emoji::parse(&oversized), Err(CoreError::Invalid));
        assert!(serde_json::from_value::<Emoji>(serde_json::json!("hello")).is_err());
        let e: Emoji = serde_json::from_value(serde_json::json!("\u{1f44d}")).unwrap();
        assert_eq!(serde_json::to_value(&e).unwrap(), serde_json::json!("\u{1f44d}"));
    }
}

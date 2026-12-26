//! How a person arranges and colours their badges, sent in the profile's
//! second message to the contacts that get more than the name.
//!
//! ```text
//! 0x01 ‖ colour of the others u8 ‖ n u8 ‖ n × (length u8 ‖ badge ‖ colour u8 ‖ place u8)
//! ```
//!
//! Colours: 0 the badge's own, 1 to 10 the palette (the shades are the
//! apps'), 11 the accent of the profile, any other reads as 0. Places: 1
//! beside the name, any other in the pile only. The order is the one to draw
//! in. Another first byte is a later layout: kept, and read as none.
//!
//! It proves nothing. Only a badge whose proof was checked is ever drawn,
//! and one that protects people keeps its colour whatever stands here.

use serde::{Deserialize, Serialize};

use crate::badge::{valid_badge, worn_colour, LAST_COLOUR};
use crate::{CoreError, Result};

const VERSION: u8 = 1;
/// Longest encoding: it fits beside the longest known blocks.
pub const MAX_BADGE_LOOK_BYTES: usize = 160;
/// Most badges listed, and most of them beside the name.
pub const MAX_LOOK_BADGES: usize = 8;
pub const MAX_BESIDE_NAME: usize = 3;

/// One badge, as arranged or as it is to be drawn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct BadgeStyle {
    pub badge: String,
    /// 0 its own, 1 to 10 the palette, 11 the accent of the profile.
    pub colour: u8,
    /// Beside the name; in the pile otherwise.
    pub beside: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct BadgeLook {
    /// The colour of badges not listed.
    pub colour: u8,
    /// In the order to draw them.
    pub badges: Vec<BadgeStyle>,
}

impl BadgeLook {
    /// Empty for the default look. `Invalid` for a colour without a meaning,
    /// more than [`MAX_BESIDE_NAME`] beside the name, a badge named twice or
    /// what is no name; `TooLarge` past the bounds.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if *self == Self::default() {
            return Ok(Vec::new());
        }
        if self.colour > LAST_COLOUR || self.badges.iter().any(|b| b.colour > LAST_COLOUR) {
            return Err(CoreError::Invalid);
        }
        let mut out = vec![VERSION, self.colour, u8::try_from(self.badges.len()).map_err(|_| CoreError::TooLarge)?];
        for b in &self.badges {
            out.push(u8::try_from(b.badge.len()).map_err(|_| CoreError::Invalid)?);
            out.extend_from_slice(b.badge.as_bytes());
            out.extend_from_slice(&[b.colour, u8::from(b.beside)]);
        }
        Self::decode(&out).map(|_| out)
    }

    /// `None` for no look, and for one of a later layout.
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>> {
        if bytes.len() > MAX_BADGE_LOOK_BYTES {
            return Err(CoreError::TooLarge);
        }
        let (colour, n, mut rest) = match bytes {
            [] => return Ok(None),
            [0, ..] | [VERSION] | [VERSION, _] => return Err(CoreError::Invalid),
            [VERSION, colour, n, rest @ ..] => (*colour, usize::from(*n), rest),
            _ => return Ok(None),
        };
        if n > MAX_LOOK_BADGES {
            return Err(CoreError::TooLarge);
        }
        let known = |c: u8| if c > LAST_COLOUR { 0 } else { c };
        let mut look = Self { colour: known(colour), badges: Vec::new() };
        for _ in 0..n {
            let (len, after) = rest.split_first().ok_or(CoreError::Invalid)?;
            let (name, after) = after.split_at_checked(usize::from(*len)).ok_or(CoreError::Invalid)?;
            let (&[colour, place], after) = after.split_first_chunk::<2>().ok_or(CoreError::Invalid)?;
            let badge = std::str::from_utf8(name).map_err(|_| CoreError::Invalid)?.to_owned();
            if !valid_badge(&badge) || look.badges.iter().any(|b| b.badge == badge) {
                return Err(CoreError::Invalid);
            }
            look.badges.push(BadgeStyle { badge, colour: known(colour), beside: place == 1 });
            rest = after;
        }
        if !rest.is_empty() || look.badges.iter().filter(|b| b.beside).count() > MAX_BESIDE_NAME {
            return Err(CoreError::Invalid);
        }
        Ok(Some(look))
    }
}

/// How to draw `proven`, badges whose proofs were checked: those the look
/// lists in its order, then the others. Without a look the first
/// [`MAX_BESIDE_NAME`] stand beside the name in their own colours.
#[must_use]
pub fn drawn(look: &[u8], proven: &[String]) -> Vec<BadgeStyle> {
    let look = BadgeLook::decode(look).ok().flatten();
    let place = |name: &String| look.as_ref().and_then(|l| l.badges.iter().position(|b| b.badge == *name)).unwrap_or(usize::MAX);
    let mut names: Vec<&String> = proven.iter().collect();
    names.sort_by_key(|n| place(n));
    let style = |(i, name): (usize, &String)| {
        let (colour, beside) = match &look {
            Some(l) => l.badges.get(place(name)).map_or((l.colour, false), |b| (b.colour, b.beside)),
            None => (0, i < MAX_BESIDE_NAME),
        };
        BadgeStyle { badge: name.clone(), colour: worn_colour(name, colour), beside }
    };
    names.into_iter().enumerate().map(style).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::badge::PROTECTED_BADGES;

    fn style(badge: &str, colour: u8, beside: bool) -> BadgeStyle {
        BadgeStyle { badge: badge.into(), colour, beside }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn a_look_has_one_encoding_and_bounds() {
        let look = BadgeLook { colour: 11, badges: vec![style("vip", 3, true), style("early-user", 0, false)] };
        let bytes = look.encode().unwrap();
        assert_eq!(bytes, [&[1, 11, 2, 3][..], b"vip", &[3, 1, 10], b"early-user", &[0, 0]].concat());
        assert_eq!(BadgeLook::decode(&bytes).unwrap(), Some(look));
        assert_eq!(BadgeLook::default().encode().unwrap(), Vec::<u8>::new());
        for cut in 1..bytes.len() {
            assert!(BadgeLook::decode(&bytes[..cut]).is_err(), "{cut}");
        }
        for bad in [[&bytes[..], &[0]].concat(), vec![0], [&[1, 0, 1, 3][..], b"VIP", &[0, 0]].concat(), vec![1, 0, 1, 0, 0, 0]] {
            assert_eq!(BadgeLook::decode(&bad), Err(CoreError::Invalid), "{bad:?}");
        }
        let many = |n: usize, beside: bool| BadgeLook { colour: 0, badges: (0..n).map(|i| style(&format!("b{i}"), 0, beside)).collect() };
        assert!(many(8, false).encode().is_ok() && many(3, true).encode().is_ok());
        assert_eq!(many(9, false).encode(), Err(CoreError::TooLarge));
        assert_eq!(many(300, false).encode(), Err(CoreError::TooLarge));
        assert_eq!(many(4, true).encode(), Err(CoreError::Invalid), "four beside the name");
        let long = BadgeLook { colour: 0, badges: (0..5).map(|i| style(&format!("{i:0>32}"), 0, false)).collect() };
        assert_eq!(long.encode(), Err(CoreError::TooLarge));
        for bad in [vec![style("a", 12, false)], vec![style("a", 0, false); 2], vec![style("a b", 0, false)]] {
            assert_eq!(BadgeLook { colour: 0, badges: bad }.encode(), Err(CoreError::Invalid));
        }
        assert_eq!(BadgeLook { colour: 12, badges: Vec::new() }.encode(), Err(CoreError::Invalid));
    }

    #[test]
    fn an_unknown_colour_place_or_layout_reads_as_the_plain_one() {
        let bytes = [&[1, 200, 1, 3][..], b"vip", &[12, 9]].concat();
        assert_eq!(drawn(&bytes, &names(&["early-user", "vip"])), [style("vip", 0, false), style("early-user", 0, false)]);
        for later in [&[2][..], &[2, 9, 9, 9], &[255; 20]] {
            assert_eq!(BadgeLook::decode(later).unwrap(), None);
            assert_eq!(drawn(later, &names(&["vip"])), [style("vip", 0, true)]);
        }
    }

    #[test]
    fn a_badge_that_protects_people_ignores_a_colour() {
        for name in PROTECTED_BADGES.into_iter().chain(["bot_certified", "server_admin", "golden_bug_hunter"]) {
            let look = BadgeLook { colour: 4, badges: vec![style(name, 7, true)] }.encode().unwrap();
            assert_eq!(drawn(&look, &names(&[name])), [style(name, 0, true)]);
            let all = BadgeLook { colour: 4, badges: Vec::new() }.encode().unwrap();
            assert_eq!(drawn(&all, &names(&[name, "vip"])), [style(name, 0, false), style("vip", 4, false)]);
        }
    }

    #[test]
    fn only_proven_badges_are_drawn() {
        let look = BadgeLook { colour: 0, badges: vec![style("staff", 0, true), style("vip", 1, true), style("alpha", 11, true)] };
        let look = look.encode().unwrap();
        assert_eq!(drawn(&look, &[]), []);
        assert_eq!(drawn(&look, &names(&["alpha", "early-user"])), [style("alpha", 11, true), style("early-user", 0, false)]);
        assert_eq!(drawn(b"", &names(&["a", "b", "c", "d"])).iter().filter(|b| b.beside).count(), 3);
    }
}

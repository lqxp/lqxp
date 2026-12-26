//! Profile of the user and of contacts and the manual status (PRE).
//! A profile goes end to end inside each conversation, never to the
//! server; there is no automatic presence or "last seen": a status says only what the user set by hand.
//! Under the description come the blocks each person picks and orders.

use serde::{Deserialize, Serialize};

/// Longest display name, in characters (the bound contacts apply too).
pub const MAX_DISPLAY_NAME_CHARS: usize = 64;
/// Longest bio, pronouns and status text, in UTF-8 bytes.
pub const MAX_BIO_BYTES: usize = 190;
pub const MAX_PRONOUNS_BYTES: usize = 32;
pub const MAX_STATUS_TEXT_BYTES: usize = 64;
/// Longest status lifetime that can be set; a status without expiry stays
/// until it is changed.
pub const MAX_STATUS_MS: u64 = 30 * 24 * 3_600_000;

/// What the user says about being reachable. Set by hand only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum StatusKind {
    Online,
    Idle,
    DoNotDisturb,
    /// Contacts receive no status at all, so they cannot tell it from a
    /// profile that never had one.
    Invisible,
    Busy,
    /// Told to the contacts, unlike `Invisible`.
    Away,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub kind: StatusKind,
    /// At most 64 UTF-8 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub text: Option<String>,
    /// When the status clears by itself. On a contact's status: the
    /// checkpoint time of the profile message plus the lifetime the
    /// contact gave, never the contact's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub expires_at_ms: Option<u64>,
}

impl Status {
    #[must_use]
    pub fn active_at(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_none_or(|t| now_ms < t)
    }
}

/// A status as a profile message carries it: never `invisible` (that
/// status is sent as no status), with a lifetime counted from the
/// checkpoint that orders the message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct StatusContent {
    pub kind: StatusKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub text: Option<String>,
    /// 1 s to 30 days, in whole seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub lifetime_ms: Option<u64>,
}

/// Seed of the dynamic colour scheme, `0xRRGGBB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(try_from = "u32", into = "u32")]
#[cfg_attr(feature = "wasm", tsify(type = "number"))]
pub struct SeedColor(u32);

impl SeedColor {
    pub const MAX: u32 = 0x00ff_ffff;

    #[must_use]
    pub const fn new(rgb: u32) -> Option<Self> {
        if rgb > Self::MAX {
            return None;
        }
        Some(Self(rgb))
    }

    #[must_use]
    pub const fn rgb(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for SeedColor {
    type Error = &'static str;

    fn try_from(rgb: u32) -> Result<Self, Self::Error> {
        Self::new(rgb).ok_or("colour above 0xffffff")
    }
}

impl From<SeedColor> for u32 {
    fn from(c: SeedColor) -> Self {
        c.0
    }
}

/// Most links a profile carries.
pub const MAX_PROFILE_LINKS: usize = 4;
/// Longest link, in bytes.
pub const MAX_LINK_BYTES: usize = 128;

/// Whether `text` is a well-formed `https` link of at most `max` bytes:
/// printable ASCII, a host of plain labels, an optional numeric port, no
/// user info. The one rule for every link the client shows as a link
/// (profiles, the shared links of a conversation).
#[must_use]
pub fn https_link(text: &str, max: usize) -> bool {
    if text.len() > max || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let Some(rest) = text.strip_prefix("https://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let label_ok = |l: &str| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    !host.is_empty()
        && host.split('.').all(label_ok)
        && !port.is_some_and(|p| p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()))
}

/// A link shown on a profile: `https://` only, printable ASCII only (an
/// internationalized host comes as punycode, so no look-alike letters),
/// and no user info, which would let `https://bank.example@evil.example`
/// read as the bank.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "wasm", tsify(type = "string"))]
pub struct ProfileLink(String);

impl ProfileLink {
    /// `None` for anything but a well-formed `https` link of at most 128
    /// bytes.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        https_link(text, MAX_LINK_BYTES).then(|| Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The host, without the port.
    #[must_use]
    pub fn host(&self) -> &str {
        let rest = self.0.strip_prefix("https://").unwrap_or_default();
        rest.split(['/', '?', '#', ':']).next().unwrap_or_default()
    }
}

impl TryFrom<String> for ProfileLink {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text).ok_or("not an https link")
    }
}

impl From<ProfileLink> for String {
    fn from(link: ProfileLink) -> Self {
        link.0
    }
}

/// Most blocks a profile carries. Each kind stands once, so only kinds this
/// version does not know can come near it.
pub const MAX_PROFILE_BLOCKS: usize = 32;
/// Arrangements of the blocks this version draws, from 0 (the pile). A new
/// one takes the next number; a number never changes meaning.
pub const PROFILE_LAYOUTS: u32 = 1;
/// The shapes of the avatar this version draws are the numbers below this
/// one: 0 the cookie with 9 sides, 1 round, 2 to 5 the cookies with 4, 6, 7
/// and 12 sides.
pub const PICTURE_SHAPES: u32 = 6;
/// Longest name of a link, in UTF-8 bytes.
pub const MAX_LINK_NAME_BYTES: usize = 80;
/// Longest voice hello: at 24 kbit/s it is 45 772 bytes, one object like
/// a profile picture.
pub const VOICE_HELLO_MAX_MS: u32 = 15_000;
/// Wave heights of a voice hello.
pub const VOICE_HELLO_WAVES: usize = 48;
/// Longest time zone name, in bytes (the tz database keeps to 14 a part).
pub const MAX_TIME_ZONE_BYTES: usize = 40;

/// A link and the name its owner gave it. The name proves nothing: a
/// screen shows the host of `url` beside it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct NamedLink {
    pub url: ProfileLink,
    /// At most 80 bytes. On a contact's link, absent too when it read like
    /// another address than `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub name: Option<String>,
}

/// A name of the tz database ("Europe/Paris"). Only its form is checked:
/// the platform may not know the zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "wasm", tsify(type = "string"))]
pub struct TimeZone(String);

impl TimeZone {
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let part_ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b));
        let ok = name.len() <= MAX_TIME_ZONE_BYTES && name.starts_with(|c: char| c.is_ascii_alphabetic()) && name.split('/').all(part_ok);
        ok.then(|| Self(name.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for TimeZone {
    type Error = &'static str;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        Self::parse(&name).ok_or("not a time zone name")
    }
}

impl From<TimeZone> for String {
    fn from(zone: TimeZone) -> Self {
        zone.0
    }
}

/// A recorded hello, as drawn before it is fetched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct VoiceHello {
    pub duration_ms: u32,
    /// 48 heights, 0 to 255.
    pub waveform: Vec<u8>,
    /// The recording's media cache entry, once fetched
    /// (`fetchVoiceHello`); never set on our own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub media: Option<crate::model::MediaId>,
}

/// A block of a profile page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ProfileBlock {
    /// 1 to 4.
    Links { links: Vec<NamedLink> },
    /// Where the recording set with `setVoiceHello` stands. `hello` is
    /// filled when read and ignored when set.
    Voice {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        hello: Option<VoiceHello>,
    },
    TimeZone { zone: TimeZone },
    /// Friends in common: a place on the page, nothing is sent about them.
    Friends,
    /// Kêrs in common, likewise.
    Kers,
    /// The badges shown in the conversation.
    Badges,
    /// A block of a later version: not drawn, kept as it came.
    Unknown { code: u32, data: Vec<u8> },
}

/// The user's own profile, as edited. Badges are not part of it: they
/// come from the Guichet (`badgeList`), and contacts could not check a
/// badge the profile merely claimed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    /// 1 to 64 characters.
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub bio: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub pronouns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub accent: Option<SeedColor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub status: Option<Status>,
    /// In the order of the page, at most 32.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub blocks: Vec<ProfileBlock>,
    /// How the blocks are arranged: 0 the pile. Absent: the pile when read,
    /// no change when set. A number this version does not know, from a
    /// later one, stands for the pile on the screen and is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub layout: Option<u32>,
    /// The shape of the avatar, 0 the cookie with 9 sides (see
    /// [`PICTURE_SHAPES`]); absent and unknown like `layout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub picture_shape: Option<u32>,
}

/// How much of the profile one contact receives. Like the other
/// conversation overrides it only takes away.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum ProfileSharing {
    #[default]
    Full,
    /// The display name only: no bio, pronouns, colour, status, blocks,
    /// avatar or banner.
    NameOnly,
}

/// What a contact shared, as shown. Every field comes from the last
/// profile message in feed order; an absent field was not shared.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ContactProfile {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub bio: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub pronouns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub accent: Option<SeedColor>,
    /// Absent once expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub status: Option<Status>,
    /// The avatar's media cache entry, to open with `openMedia`; absent
    /// when none was shared or it is not fetched yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub avatar: Option<crate::model::MediaId>,
    /// The banner's media cache entry, like `avatar`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub banner: Option<crate::model::MediaId>,
    /// In the order the contact chose, without the unknown ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub blocks: Vec<ProfileBlock>,
    /// The arrangement the contact chose; absent for the pile, and for one
    /// this version does not know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub layout: Option<u32>,
    /// The shape of the avatar; absent for the default, and for one this
    /// version does not know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub picture_shape: Option<u32>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn colours_stay_within_24_bits() {
        assert_eq!(serde_json::to_value(SeedColor::new(0x6750a4).unwrap()).unwrap(), 0x6750a4);
        assert_eq!(serde_json::from_value::<SeedColor>(serde_json::json!(0xffffff)).unwrap().rgb(), 0xffffff);
        assert!(serde_json::from_value::<SeedColor>(serde_json::json!(0x0100_0000)).is_err());
        assert!(serde_json::from_value::<SeedColor>(serde_json::json!(-1)).is_err());
        assert!(SeedColor::new(u32::MAX).is_none());
    }

    #[test]
    fn serialized_names_are_stable() {
        let status = Status { kind: StatusKind::DoNotDisturb, text: Some("in a meeting".into()), expires_at_ms: Some(9) };
        assert_eq!(
            serde_json::to_value(&status).unwrap(),
            serde_json::json!({ "kind": "doNotDisturb", "text": "in a meeting", "expiresAtMs": 9 })
        );
        assert!(status.active_at(8) && !status.active_at(9));
        assert_eq!(serde_json::to_value(ProfileSharing::NameOnly).unwrap(), "nameOnly");
        let profile: Profile = serde_json::from_value(serde_json::json!({ "displayName": "Zoë" })).unwrap();
        assert_eq!(profile, Profile { display_name: "Zoë".into(), ..Profile::default() });
    }

    #[test]
    fn links_are_plain_https() {
        for good in ["https://example.org", "https://xn--bcher-kva.example/path?q=1#top", "https://a.example:8443/"] {
            assert_eq!(ProfileLink::parse(good).map(String::from).as_deref(), Some(good));
        }
        let long = format!("https://example.org/{}", "a".repeat(MAX_LINK_BYTES - 19));
        assert_eq!(long.len(), MAX_LINK_BYTES + 1);
        for bad in [
            "http://example.org",
            "javascript:alert(1)",
            "https://",
            "https://bank.example@evil.example/",
            "https://exa mple.org",
            "https://bücher.example",
            "https://example.org/\u{202e}gro",
            "https://-bad.example",
            "https://a..example",
            "https://example.org:",
            "https://example.org:123456",
            "HTTPS://example.org",
            long.as_str(),
        ] {
            assert!(ProfileLink::parse(bad).is_none(), "{bad}");
        }
        assert!(serde_json::from_value::<ProfileLink>(serde_json::json!("http://x.example")).is_err());
        assert_eq!(ProfileLink::parse("https://a.example:8443/b:c").unwrap().host(), "a.example");
        assert_eq!(ProfileLink::parse("https://a.example?b/c").unwrap().host(), "a.example");
    }

    #[test]
    fn time_zones_are_names_and_nothing_else() {
        for good in ["UTC", "Europe/Paris", "America/Argentina/ComodRivadavia", "America/Port-au-Prince", "Etc/GMT+10", "America/North_Dakota/New_Salem"] {
            assert_eq!(TimeZone::parse(good).map(String::from).as_deref(), Some(good));
        }
        let long = format!("Europe/{}", "a".repeat(MAX_TIME_ZONE_BYTES));
        for bad in ["", "/", "Europe/", "/Paris", "Europe//Paris", "../etc/passwd", "Europe/Paris ", "Europe/Pari\u{202e}s", "Еurope/Paris", "+02:00", long.as_str()] {
            assert!(TimeZone::parse(bad).is_none(), "{bad}");
        }
        assert!(serde_json::from_value::<ProfileBlock>(serde_json::json!({ "kind": "timeZone", "zone": "a b" })).is_err());
    }

    #[test]
    fn blocks_cross_the_interface_as_written_here() {
        let blocks = serde_json::json!([
            { "kind": "voice" },
            { "kind": "links", "links": [{ "url": "https://a.example", "name": "Site" }, { "url": "https://b.example" }] },
            { "kind": "timeZone", "zone": "Europe/Paris" },
            { "kind": "friends" }, { "kind": "kers" }, { "kind": "badges" },
            { "kind": "unknown", "code": 900, "data": [1, 2] },
        ]);
        let read: Vec<ProfileBlock> = serde_json::from_value(blocks.clone()).unwrap();
        assert_eq!(read.len(), 7);
        assert_eq!(serde_json::to_value(&read).unwrap(), blocks);
        let bad = serde_json::json!({ "kind": "links", "links": [{ "url": "http://a.example" }] });
        assert!(serde_json::from_value::<ProfileBlock>(bad).is_err());
    }
}

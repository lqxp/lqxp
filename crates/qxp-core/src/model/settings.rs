//! User settings: the privacy profile and what it sets,
//! settings of this device only, and per-conversation overrides.
//! Persisted as JSON in the state extension; a field added later takes
//! its default when absent.

use serde::{Deserialize, Serialize};

use super::profile::ProfileSharing;

/// Privacy profile. Besides the defaults of [`Settings`] it chooses what
/// has no switch of its own: Poste connection reuse and the send-time
/// shaping delay (0.5-3 s Standard, 2-20 s Maximum).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum PrivacyProfile {
    /// Up to 20 operations or 10 minutes per Poste connection.
    #[default]
    Standard,
    /// One operation per Poste connection, closed right after its answer.
    Maximum,
}

/// Disappearing-message timer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum ExpiryTimer {
    #[default]
    Off,
    Min1,
    Min5,
    Hour1,
    Hour8,
    Day1,
    Week1,
    Week4,
}

impl ExpiryTimer {
    pub const ALL: [Self; 8] =
        [Self::Off, Self::Min1, Self::Min5, Self::Hour1, Self::Hour8, Self::Day1, Self::Week1, Self::Week4];

    /// Number of the timer inside a timer change (frozen).
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Min1 => 1,
            Self::Min5 => 2,
            Self::Hour1 => 3,
            Self::Hour8 => 4,
            Self::Day1 => 5,
            Self::Week1 => 6,
            Self::Week4 => 7,
        }
    }

    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.code() == code)
    }

    /// Lifetime of a message, `None` when messages are kept.
    #[must_use]
    pub const fn duration_ms(self) -> Option<u64> {
        const MIN: u64 = 60_000;
        match self {
            Self::Off => None,
            Self::Min1 => Some(MIN),
            Self::Min5 => Some(5 * MIN),
            Self::Hour1 => Some(60 * MIN),
            Self::Hour8 => Some(8 * 60 * MIN),
            Self::Day1 => Some(24 * 60 * MIN),
            Self::Week1 => Some(7 * 24 * 60 * MIN),
            Self::Week4 => Some(28 * 24 * 60 * MIN),
        }
    }
}

/// When received media are fetched without a tap. A browser that cannot
/// tell Wi-Fi from mobile data counts as Wi-Fi unless `saveData` is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum AutoDownload {
    #[default]
    WifiOnly,
    Always,
    Never,
}

/// Whether messages raise notifications. They say "New message" and
/// nothing else, unless a conversation opts in to more
/// ([`NotifyDetail`]) outside the Maximum profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum NotifyContent {
    #[default]
    NewMessageOnly,
    Off,
}

/// What the notifications of one conversation may show besides "New
/// message": a lock screen, a watch or a screen share shows it too. The
/// Maximum profile ignores it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum NotifyDetail {
    #[default]
    Hidden,
    /// The contact's name.
    Sender,
    /// The contact's name and the start of a text.
    SenderAndText,
}

/// Opus constant bitrate of voice memos.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum VoiceBitrate {
    #[default]
    Kbps16,
    Kbps24,
}

impl VoiceBitrate {
    #[must_use]
    pub const fn bits_per_second(self) -> u32 {
        match self {
            Self::Kbps16 => 16_000,
            Self::Kbps24 => 24_000,
        }
    }

    #[must_use]
    pub const fn from_bits_per_second(bits: u32) -> Option<Self> {
        match bits {
            16_000 => Some(Self::Kbps16),
            24_000 => Some(Self::Kbps24),
            _ => None,
        }
    }
}

/// Settings of the account on this device. A linked device starts from
/// those of the account, then keeps its own.
/// The switches start from the profile's values ([`Settings::of_profile`])
/// and may then be changed one by one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub profile: PrivacyProfile,
    pub typing: bool,
    /// Receipts tell the contact that the user read, and show the user who
    /// read theirs: on in Standard, off in Maximum. An account keeps what
    /// it saved.
    pub read_receipts: bool,
    /// Timer of new conversations.
    pub default_timer: ExpiryTimer,
    pub auto_download: AutoDownload,
    pub notify: NotifyContent,
    pub voice_bitrate: VoiceBitrate,
}

impl Settings {
    /// The values a profile sets.
    #[must_use]
    pub const fn of_profile(profile: PrivacyProfile) -> Self {
        match profile {
            PrivacyProfile::Standard => Self {
                profile,
                typing: true,
                read_receipts: true,
                default_timer: ExpiryTimer::Off,
                auto_download: AutoDownload::WifiOnly,
                notify: NotifyContent::NewMessageOnly,
                voice_bitrate: VoiceBitrate::Kbps16,
            },
            PrivacyProfile::Maximum => Self {
                profile,
                typing: false,
                read_receipts: false,
                default_timer: ExpiryTimer::Day1,
                auto_download: AutoDownload::Never,
                notify: NotifyContent::Off,
                voice_bitrate: VoiceBitrate::Kbps16,
            },
        }
    }
}

impl Settings {
    /// These settings, with what `other` has stricter in the profile,
    /// typing and read receipts; when it is on Maximum, in the timer,
    /// downloads and notifications too.
    #[must_use]
    pub fn tightened_by(self, other: Self) -> Self {
        let mut own = self;
        if other.profile == PrivacyProfile::Maximum {
            let life = |t: ExpiryTimer| t.duration_ms().unwrap_or(u64::MAX);
            if life(other.default_timer) < life(own.default_timer) {
                own.default_timer = other.default_timer;
            }
            if other.auto_download == AutoDownload::Never || own.auto_download == AutoDownload::Always {
                own.auto_download = other.auto_download;
            }
            if other.notify == NotifyContent::Off {
                own.notify = other.notify;
            }
        }
        Self {
            profile: if other.profile == PrivacyProfile::Maximum { other.profile } else { self.profile },
            typing: self.typing && other.typing,
            read_receipts: self.read_receipts && other.read_receipts,
            ..own
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self::of_profile(PrivacyProfile::Standard)
    }
}

/// Smallest and largest media cache a device accepts, in MiB: the
/// smallest holds one file of the largest size (100 MB).
pub const MEDIA_CACHE_MIB: core::ops::RangeInclusive<u32> = 128..=16_384;

/// Settings of this device only, never synced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceSettings {
    /// Off until the user allows notifications (a browser asks on a user
    /// gesture only).
    pub notifications_enabled: bool,
    /// Bound of the decrypted media kept on this device, in
    /// [`MEDIA_CACHE_MIB`].
    pub media_cache_mb: u32,
    /// No notification at all before this time.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub do_not_disturb_until_ms: Option<u64>,
}

impl Default for DeviceSettings {
    fn default() -> Self {
        Self { notifications_enabled: false, media_cache_mb: 500, do_not_disturb_until_ms: None }
    }
}

/// Overrides for one conversation. They only take away: a typing
/// indicator is sent in a conversation when both [`Settings::typing`] and
/// [`ConversationSettings::typing`] are on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(default, rename_all = "camelCase")]
pub struct ConversationSettings {
    pub typing: bool,
    /// No notification for this conversation before this time.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub muted_until_ms: Option<u64>,
    pub notify_detail: NotifyDetail,
    /// How much of our profile this contact receives.
    pub profile: ProfileSharing,
}

impl Default for ConversationSettings {
    fn default() -> Self {
        Self { typing: true, muted_until_ms: None, notify_detail: NotifyDetail::Hidden, profile: ProfileSharing::Full }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn profiles_set_their_defaults() {
        let standard = Settings::default();
        assert_eq!(standard, Settings::of_profile(PrivacyProfile::Standard));
        assert!(standard.typing);
        assert!(standard.read_receipts);
        assert_eq!(standard.default_timer, ExpiryTimer::Off);
        assert_eq!(standard.auto_download, AutoDownload::WifiOnly);
        assert_eq!(standard.notify, NotifyContent::NewMessageOnly);

        let maximum = Settings::of_profile(PrivacyProfile::Maximum);
        assert_eq!(maximum.profile, PrivacyProfile::Maximum);
        assert!(!maximum.typing);
        assert!(!maximum.read_receipts);
        assert_eq!(maximum.default_timer.duration_ms(), Some(86_400_000));
        assert_eq!(maximum.auto_download, AutoDownload::Never);
        assert_eq!(maximum.notify, NotifyContent::Off);
        assert_eq!(maximum.voice_bitrate.bits_per_second(), 16_000);
    }

    #[test]
    fn settings_are_only_ever_tightened_by_others() {
        let standard = Settings::default();
        let maximum = Settings::of_profile(PrivacyProfile::Maximum);
        assert_eq!(maximum.tightened_by(standard), maximum);
        // "Maximum" never stands over the values of Standard.
        assert_eq!(standard.tightened_by(maximum), maximum);
        let own = Settings { default_timer: ExpiryTimer::Hour1, notify: NotifyContent::Off, ..maximum };
        let loose = Settings { default_timer: ExpiryTimer::Off, auto_download: AutoDownload::Always, notify: NotifyContent::NewMessageOnly, ..maximum };
        assert_eq!(own.tightened_by(maximum), own);
        assert_eq!(own.tightened_by(loose), own);
        assert_eq!(loose.tightened_by(own), own);
        // A device on Standard with one stricter switch tells nothing.
        let quiet = Settings { notify: NotifyContent::Off, ..standard };
        assert_eq!(standard.tightened_by(quiet), standard);
    }

    #[test]
    fn missing_fields_take_their_default() {
        let partial: Settings = serde_json::from_str(r#"{"profile":"maximum","readReceipts":true}"#).unwrap();
        assert_eq!(partial.profile, PrivacyProfile::Maximum);
        assert!(partial.read_receipts);
        // Absent switches are Standard's, not the profile's: a stored
        // setting never changes because a field was added.
        assert!(partial.typing);
        assert_eq!(serde_json::from_str::<Settings>("{}").unwrap(), Settings::default());
        assert_eq!(serde_json::from_str::<DeviceSettings>("{}").unwrap().media_cache_mb, 500);
        assert_eq!(serde_json::from_str::<ConversationSettings>("{}").unwrap(), ConversationSettings::default());
        assert!(serde_json::from_str::<Settings>(r#"{"profile":"paranoid"}"#).is_err());
        assert!(serde_json::from_str::<Settings>(r#"{"defaultTimer":"day2"}"#).is_err());
    }

    #[test]
    fn serialized_names_are_stable() {
        let json = serde_json::to_value(Settings::of_profile(PrivacyProfile::Maximum)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "profile": "maximum", "typing": false, "readReceipts": false, "defaultTimer": "day1",
                "autoDownload": "never", "notify": "off", "voiceBitrate": "kbps16",
            })
        );
        let timers = [
            (ExpiryTimer::Off, "off", None),
            (ExpiryTimer::Min1, "min1", Some(60_000)),
            (ExpiryTimer::Min5, "min5", Some(300_000)),
            (ExpiryTimer::Hour1, "hour1", Some(3_600_000)),
            (ExpiryTimer::Hour8, "hour8", Some(28_800_000)),
            (ExpiryTimer::Day1, "day1", Some(86_400_000)),
            (ExpiryTimer::Week1, "week1", Some(604_800_000)),
            (ExpiryTimer::Week4, "week4", Some(2_419_200_000)),
        ];
        for (code, (timer, name, ms)) in (0..).zip(timers) {
            assert_eq!(serde_json::to_value(timer).unwrap(), name);
            assert_eq!(timer.duration_ms(), ms);
            assert_eq!((timer.code(), ExpiryTimer::from_code(code)), (code, Some(timer)));
        }
        assert_eq!(ExpiryTimer::from_code(8), None);
    }
}

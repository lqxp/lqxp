//! Settings of the account, of this device and of each conversation.

use super::Client;
use crate::model::{
    ConversationId, ConversationSettings, DeviceSettings, PrivacyProfile, Settings, MEDIA_CACHE_MIB,
};
use crate::{CoreError, Result};

impl Client {
    #[must_use]
    pub fn settings(&self) -> Settings {
        self.state.ext.settings
    }

    /// Stores the settings as given: a switch changed after choosing a
    /// profile keeps the profile. Answers [`Self::profile_choice_due`]; what
    /// another device sends can then only make them stricter.
    pub fn set_settings(&mut self, settings: Settings) {
        if self.state.ext.profile_chosen != Some(true) {
            self.state.ext.profile_chosen = Some(true);
            self.dirty = true;
        }
        if self.state.ext.settings != settings {
            let told = self.own_accepts(None);
            self.state.ext.settings = settings;
            self.dirty = true;
            if self.own_accepts(None) != told {
                // The contacts learn it from our next message to them: the
                // profile, sent again, if we write nothing before.
                self.schedule_profiles();
            }
        }
        if !settings.read_receipts {
            self.drop_due_receipts();
        }
    }

    /// After a sign-in or a recovery on a device that had no settings of
    /// this account: nothing says what the user had chosen (a backup holds
    /// no settings either), so the device is on the Maximum profile until
    /// the user chooses. Only an account created here starts from
    /// the defaults.
    pub(super) fn strict_until_asked(&mut self) {
        self.set_settings(Settings::of_profile(PrivacyProfile::Maximum));
        self.state.ext.profile_chosen = Some(false);
        self.dirty = true;
    }

    /// Whether the user still has to choose a privacy profile on this
    /// device: asked before any conversation is shown. Kept across
    /// restarts; [`Self::apply_privacy_profile`] answers it.
    #[must_use]
    pub fn profile_choice_due(&self) -> bool {
        self.state.ext.profile_chosen == Some(false)
    }

    /// Whether the first history import is still to come, or there is no
    /// household, so no catch-up either.
    pub(super) fn awaits_transferred_settings(&self) -> bool {
        self.state.ext.history_wanted || self.state.ext.household_seat.is_none()
    }

    /// The settings another device of the user sent with its history. A
    /// device just linked takes them, unless the user already set any on it;
    /// later they are its own, and a catch-up may only make them stricter.
    pub(super) fn take_transferred_settings(&mut self, sent: Settings) {
        let own = self.settings();
        let takes = self.awaits_transferred_settings() && self.state.ext.profile_chosen != Some(true);
        self.set_settings(if takes { sent } else { own.tightened_by(sent) });
    }

    /// Resets every switch to the values of `profile`; returns them.
    pub fn apply_privacy_profile(&mut self, profile: PrivacyProfile) -> Settings {
        self.set_settings(Settings::of_profile(profile));
        self.state.ext.settings
    }

    /// The profile in force: the configuration's or the user's, whichever
    /// is stricter.
    pub(crate) fn privacy_profile(&self) -> PrivacyProfile {
        match (self.config.privacy_profile, self.state.ext.settings.profile) {
            (PrivacyProfile::Standard, PrivacyProfile::Standard) => PrivacyProfile::Standard,
            _ => PrivacyProfile::Maximum,
        }
    }

    #[must_use]
    pub fn device_settings(&self) -> DeviceSettings {
        self.state.ext.device_settings
    }

    /// Rejects `Invalid` when the media cache is outside [`MEDIA_CACHE_MIB`].
    pub fn set_device_settings(&mut self, settings: DeviceSettings) -> Result<()> {
        if !MEDIA_CACHE_MIB.contains(&settings.media_cache_mb) {
            return Err(CoreError::Invalid);
        }
        if self.state.ext.device_settings != settings {
            self.state.ext.device_settings = settings;
            self.dirty = true;
            self.shrink_media_cache();
        }
        Ok(())
    }

    /// A contact's conversation or a held group.
    fn has_conversation(&self, conversation: ConversationId) -> bool {
        self.is_group(conversation) || self.state.contacts.iter().any(|c| Self::conversation_of(&c.id).ok() == Some(conversation))
    }

    pub fn conversation_settings(&self, conversation: ConversationId) -> Result<ConversationSettings> {
        if !self.has_conversation(conversation) {
            return Err(CoreError::NotFound);
        }
        let kept = self.state.ext.conversation_settings.iter().find(|(c, _)| *c == conversation).map(|(_, s)| *s).unwrap_or_default();
        Ok(ConversationSettings { profile: self.chosen_sharing(conversation).unwrap_or(kept.profile), ..kept })
    }

    /// Default settings leave no entry behind. A change of profile
    /// sharing sends the contact what it may now see, at a random time; a
    /// change of the typing switch tells it the same way. A
    /// group is sent no profile.
    pub fn set_conversation_settings(
        &mut self,
        conversation: ConversationId,
        settings: ConversationSettings,
    ) -> Result<()> {
        if !self.has_conversation(conversation) {
            return Err(CoreError::NotFound);
        }
        let before = self.conversation_settings(conversation)?;
        if before == settings {
            return Ok(());
        }
        if before.profile != settings.profile {
            self.date_sharing(conversation, settings.profile)?;
        }
        if (before.profile != settings.profile || before.typing != settings.typing) && !self.is_group(conversation) {
            self.schedule_profile(&conversation.to_text());
        }
        let entries = &mut self.state.ext.conversation_settings;
        entries.retain(|(c, _)| *c != conversation);
        if settings != ConversationSettings::default() {
            entries.push((conversation, settings));
        }
        self.dirty = true;
        Ok(())
    }

    pub(super) fn forget_conversation_settings(&mut self, conversation: ConversationId) {
        self.state.ext.conversation_settings.retain(|(c, _)| *c != conversation);
    }
}

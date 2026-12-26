//! Notifications while the app is open, background tab included; there is
//! no push service. The core decides what a notification may show, so a
//! page that renders it as given cannot show more than the user allowed:
//! "New message" by default, the contact's or group's name or the start of a text
//! only where a conversation opts in, and never more than "New message"
//! in the Maximum profile.

use super::{Client, ClientEvent, QueuedEvent};
use crate::model::{
    Author, ConversationId, MessageRecord, NotificationContent, NotifyContent, NotifyDetail, PrivacyProfile, Seq,
    StoredContent, UnreadCount,
};
use crate::{CoreError, Result};

impl Client {
    /// Messages of the contact after the newest one the user has seen
    /// ([`Client::mark_read`]). `NotFound` for an unknown conversation.
    pub fn unread_count(&self, conversation: ConversationId) -> Result<u32> {
        let contact_id = conversation.to_text();
        if !self.is_group(conversation) && !self.state.contacts.iter().any(|c| c.id == contact_id) {
            return Err(CoreError::NotFound);
        }
        Ok(self.unread(conversation))
    }

    /// The unread count of every conversation, contacts first, then the
    /// held groups.
    #[must_use]
    pub fn unread_counts(&self) -> Vec<UnreadCount> {
        self.state
            .contacts
            .iter()
            .filter_map(|c| Self::conversation_of(&c.id).ok())
            .chain(self.held_groups.iter().map(|g| g.conversation))
            .map(|conversation| UnreadCount { conversation, unread: self.unread(conversation) })
            .collect()
    }

    fn unread(&self, conversation: ConversationId) -> u32 {
        let Some(seen) = self.seen_up_to(conversation) else {
            return 0;
        };
        let n = self
            .messages
            .conversation(conversation)
            .filter(|m| m.author != Author::Me && !matches!(m.content, StoredContent::ExpiryChange { .. }))
            .filter(|m| m.seq.is_some_and(|s| s > seen))
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    fn seen_up_to(&self, conversation: ConversationId) -> Option<Seq> {
        self.state.ext.seen.iter().find(|(c, _)| *c == conversation).map(|(_, s)| *s)
    }

    /// The user has seen the conversation up to `seq`; an older position
    /// changes nothing.
    pub(super) fn note_seen(&mut self, conversation: ConversationId, seq: Seq) {
        let seen = &mut self.state.ext.seen;
        match seen.iter_mut().find(|(c, _)| *c == conversation) {
            Some((_, s)) if *s >= seq => return,
            Some((_, s)) => *s = seq,
            None => seen.push((conversation, seq)),
        }
        self.dirty = true;
    }

    /// A message of the contact arrived at `seq` and was shown: it is the
    /// first unread of a conversation that had no position yet.
    pub(super) fn note_arrival(&mut self, conversation: ConversationId, seq: Seq) {
        if self.seen_up_to(conversation).is_none() {
            self.state.ext.seen.push((conversation, Seq(seq.0.saturating_sub(1))));
            self.dirty = true;
        }
    }

    /// A message of a contact or a group was stored: counts it, schedules its
    /// delivered receipt, and queues a notification when this device, the account and the conversation
    /// allow one now. None for a message another of our devices sent. One
    /// stored late, behind the position seen here, notifies like any other.
    pub(super) fn on_new_message(&mut self, record: &MessageRecord) {
        self.note_delivered(record);
        let conversation = record.conversation;
        if let Some(seq) = record.seq {
            self.note_arrival(conversation, seq);
        }
        self.unarchive_on_message(conversation);
        let group = self.held_groups.iter().find(|g| g.conversation == conversation);
        let ours = match &record.author {
            Author::Me => true,
            // Our other devices are members of a group as we are.
            Author::Peer { contact_key, .. } => group.is_some_and(|g| g.device.own_member().is_ok_and(|me| me.0 == *contact_key)),
        };
        if ours {
            return;
        }
        let now = self.now();
        let device = self.state.ext.device_settings;
        if !device.notifications_enabled
            || self.state.ext.settings.notify == NotifyContent::Off
            || device.do_not_disturb_until_ms.is_some_and(|until| now < until)
        {
            return;
        }
        let Ok(settings) = self.conversation_settings(conversation) else {
            return;
        };
        if settings.muted_until_ms.is_some_and(|until| now < until) {
            return;
        }
        let detail = match self.privacy_profile() {
            PrivacyProfile::Maximum => NotifyDetail::Hidden,
            PrivacyProfile::Standard => settings.notify_detail,
        };
        let contact_id = conversation.to_text();
        let name = match group {
            Some(g) => g.name.as_str(),
            None => self.state.contacts.iter().find(|c| c.id == contact_id).map_or("", |c| c.display_name.as_str()),
        };
        let content = NotificationContent::of(detail, name, record);
        let unread = self.unread(conversation);
        self.events.retain(|q| {
            !matches!(q, QueuedEvent::State { event: ClientEvent::Notify { contact_id: c, .. }, .. } if *c == contact_id)
        });
        let silent = record.extras.flags.silent;
        self.push_event(ClientEvent::Notify { contact_id, message_id: record.id.to_text(), unread, content, silent });
    }

    pub(super) fn forget_seen(&mut self, conversation: ConversationId) {
        self.state.ext.seen.retain(|(c, _)| *c != conversation);
    }
}

//! Delete for me: a message leaves this device only. Nothing is sent, to
//! the other side or to our other devices.

use super::state::MessageStatus;
use super::{Client, ClientEvent, QueuedEvent};
use crate::model::{ConversationId, MessageId, NotSent};
use crate::{CoreError, Result};

impl Client {
    /// Removes messages of a conversation from this device: the stored
    /// copy with its edits and reactions, its search entry, its cached
    /// file and its notification not yet shown. Nothing is sent: the
    /// other side keeps its copy, our other devices keep theirs, and a
    /// file of ours stays on the Poste for its receivers. It cannot be
    /// undone. Returns how many were removed; ids this conversation does
    /// not have (already deleted, expired) are skipped.
    ///
    /// `Invalid` for no id, `NotFound` for an unknown conversation,
    /// `NotEditable` when one of them is ours and has not left yet (it
    /// would still be sent; a file stopped, cancelled or given up will
    /// not): then nothing is removed.
    pub fn delete_local(&mut self, conversation: ConversationId, ids: &[MessageId]) -> Result<u32> {
        if ids.is_empty() {
            return Err(CoreError::Invalid);
        }
        let contact_id = conversation.to_text();
        if !self.is_group(conversation) && !self.state.contacts.iter().any(|c| c.id == contact_id) {
            return Err(CoreError::NotFound);
        }
        let mut here: Vec<MessageId> = Vec::new();
        for id in ids {
            let Some(record) = self.messages.find(conversation, id) else { continue };
            // One a group refused for good stays pending and can go, as one
            // the contact will never have.
            let refused = self.is_group(conversation) && !self.group_message_waits(id);
            let given_up = matches!(self.not_sent(id), Some(NotSent::Message | NotSent::MaybeMessage | NotSent::Unknown));
            if record.from_me() && record.status == MessageStatus::Pending && !self.is_unsent_attachment(*id) && !refused && !given_up {
                return Err(CoreError::NotEditable);
            }
            if !here.contains(id) {
                here.push(*id);
            }
        }
        if here.is_empty() {
            return Ok(0);
        }
        self.messages.remove_messages(conversation, &here);
        self.state.ext.not_sent.retain(|n| !here.contains(&n.message));
        for id in &here {
            self.drop_cached_media(conversation, *id);
        }
        let gone: Vec<String> = here.iter().map(MessageId::to_text).collect();
        self.events.retain(|q| {
            !matches!(q, QueuedEvent::State { event: ClientEvent::Notify { message_id, .. }, .. } if gone.contains(message_id))
        });
        self.dirty = true;
        Ok(u32::try_from(here.len()).unwrap_or(u32::MAX))
    }
}

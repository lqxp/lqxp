//! Edits and reactions: content that changes a message already shown. It
//! names its target by message id and is checked against the target's
//! verified author (sender leaf and contact key) where the target is
//! known; anything refused is counted, never half-applied.

use std::collections::BTreeSet;

use super::message_store::{delete_refusal, edit_refusal, new_emoji_over_limit};
use super::messaging::MAX_TEXT_BYTES;
use super::state::{LateDelete, MAX_MESSAGES_PER_CONTACT};
use super::{Client, ClientEvent};
use crate::content::{self, Rejected};
use crate::model::{
    AppContent, Author, ContentType, ConversationId, Delete, Edit, EditRecord, Emoji, MessageId, MessageVersion, NotSent, Reaction, Seq,
};
use crate::{CoreError, Result};

impl Client {
    /// Sends a new text for one of our text messages, within 24 hours of
    /// it and at most 10 times; `NotEditable` otherwise, `NotFound` when
    /// this conversation does not have `target`. Returns the edit's id.
    pub async fn edit_message(&mut self, conversation: ConversationId, target: MessageId, body: &str) -> Result<MessageId> {
        if body.is_empty() || body.len() > MAX_TEXT_BYTES {
            return Err(CoreError::TooLarge);
        }
        let route = self.change_route(conversation)?;
        let now = self.now();
        let record = self.messages.find(conversation, &target).ok_or(CoreError::NotFound)?;
        if edit_refusal(record, Author::Me, now).is_some() {
            return Err(CoreError::NotEditable);
        }
        let edit = Edit { target, body: body.to_owned() };
        let id = self.send_change(conversation, &route, &AppContent::Edit(edit.clone())).await?;
        let record = EditRecord { id, body: edit.body, sent_at_ms: now, seq: None, committed_at_ms: None };
        self.messages.apply_edit(conversation, Author::Me, &target, record, now).map_err(|_| CoreError::NotEditable)?;
        self.dirty = true;
        self.after_change(&route).await;
        Ok(id)
    }

    /// Deletes up to 16 of our messages for everyone, each within 24 hours
    /// of it: every device erases its content, edits, reactions, search
    /// entries and cached media and shows "Message deleted"; our objects
    /// on the Poste are deleted too. Honest apps only: a modified app can
    /// keep a copy. `Invalid` for no target or a target twice, `TooLarge`
    /// past 16, `NotFound` for a target this conversation does not have,
    /// `NotEditable` for one we may not delete. Returns the delete's id.
    pub async fn delete_for_everyone(&mut self, conversation: ConversationId, targets: &[MessageId]) -> Result<MessageId> {
        if targets.len() > crate::model::MAX_DELETE_TARGETS {
            return Err(CoreError::TooLarge);
        }
        if targets.is_empty() || targets.iter().collect::<std::collections::BTreeSet<_>>().len() != targets.len() {
            return Err(CoreError::Invalid);
        }
        let contact_id = conversation.to_text();
        let route = self.change_route(conversation)?;
        let now = self.now();
        for target in targets {
            let record = self.messages.find(conversation, target).ok_or(CoreError::NotFound)?;
            if record.content != crate::model::StoredContent::Deleted && delete_refusal(record, Author::Me, now).is_some() {
                return Err(CoreError::NotEditable);
            }
        }
        let delete = Delete { targets: targets.to_vec() };
        let id = self.send_change(conversation, &route, &AppContent::Delete(delete)).await?;
        for target in targets {
            let outcome = self.messages.delete(conversation, Author::Me, target, now);
            self.on_deleted(&contact_id, *target, outcome);
        }
        self.after_change(&route).await;
        Ok(id)
    }

    /// A delete for everyone from a contact. A target this device does not
    /// have (never received, already expired) changes nothing, unless it
    /// may be in a page that could not be read.
    pub(super) fn on_delete(&mut self, contact_id: &str, author: Author, delete: &Delete, checkpoint_ms: u64) -> Result<()> {
        let conversation = Self::conversation_of(contact_id)?;
        for target in &delete.targets {
            match self.messages.delete(conversation, author, target, checkpoint_ms) {
                Err(Rejected::UnknownTarget) => self.keep_delete(LateDelete { conversation, target: *target, by: Some(author), at_ms: checkpoint_ms }),
                outcome => self.on_deleted(contact_id, *target, outcome),
            }
        }
        Ok(())
    }

    /// Removes messages a group moderator deleted for everyone.
    pub(super) fn on_moderator_delete(&mut self, conversation: ConversationId, targets: &[MessageId]) {
        for target in targets {
            if self.messages.find(conversation, target).is_none() {
                self.keep_delete(LateDelete { conversation, target: *target, by: None, at_ms: 0 });
            }
        }
        self.moderator_erases(conversation, targets);
    }

    /// Keeps a delete whose target this device cannot see, while a page of
    /// the conversation is unreadable: [`Self::apply_late_deletes`] applies
    /// it if the page opens one day.
    fn keep_delete(&mut self, delete: LateDelete) {
        let waiting = &mut self.state.ext.late_deletes;
        // One author cannot have more messages here than a conversation holds,
        // nor take the room of another.
        let same = waiting.iter().filter(|d| (d.conversation, d.by) == (delete.conversation, delete.by)).count();
        if !self.messages.has_unreadable(delete.conversation) || same >= MAX_MESSAGES_PER_CONTACT || waiting.contains(&delete) {
            return;
        }
        waiting.push(delete);
        self.dirty = true;
    }

    /// Applies the deletes kept for the messages just `loaded`, by the rules
    /// they would have met on arrival. Those of other conversations are not
    /// searched for: a start loads one page at a time.
    pub(super) fn apply_late_deletes(&mut self, loaded: &BTreeSet<ConversationId>) {
        for d in std::mem::take(&mut self.state.ext.late_deletes) {
            if !loaded.contains(&d.conversation) || self.messages.find(d.conversation, &d.target).is_none() {
                self.state.ext.late_deletes.push(d);
                continue;
            }
            self.dirty = true;
            if let Some(author) = d.by {
                let outcome = self.messages.delete(d.conversation, author, &d.target, d.at_ms);
                self.on_deleted(&d.conversation.to_text(), d.target, outcome);
            } else {
                self.moderator_erases(d.conversation, &[d.target]);
            }
        }
    }

    /// Takes messages of this conversation out, with their files.
    fn moderator_erases(&mut self, conversation: ConversationId, targets: &[MessageId]) {
        let here: Vec<MessageId> = targets.iter().copied().filter(|id| self.messages.find(conversation, id).is_some()).collect();
        self.messages.remove_messages(conversation, &here);
        self.erased(conversation, &here);
    }

    fn on_deleted(&mut self, contact_id: &str, target: MessageId, outcome: core::result::Result<bool, Rejected>) {
        if outcome == Ok(true) {
            if let Ok(conversation) = Self::conversation_of(contact_id) {
                self.erased(conversation, &[target]);
            }
        }
        self.on_change(contact_id, target, outcome);
    }

    /// Adds or removes our reaction on a message of the conversation
    /// (`NotFound` otherwise; `TooLarge` for a new emoji on a message that
    /// has 64 distinct ones; `NotEditable` on a deleted one). Returns the reaction's id.
    pub async fn react(&mut self, conversation: ConversationId, reaction: Reaction) -> Result<MessageId> {
        let route = self.change_route(conversation)?;
        let record = self.messages.find(conversation, &reaction.target).ok_or(CoreError::NotFound)?;
        if record.content == crate::model::StoredContent::Deleted {
            return Err(CoreError::NotEditable);
        }
        if reaction.add && new_emoji_over_limit(record, &reaction.emoji) {
            return Err(CoreError::TooLarge);
        }
        let id = self.send_change(conversation, &route, &AppContent::Reaction(reaction.clone())).await?;
        self.messages.apply_reaction(conversation, Author::Me, &reaction).map_err(|_| CoreError::TooLarge)?;
        self.dirty = true;
        self.after_change(&route).await;
        Ok(id)
    }

    /// Removes our reaction `emoji` on `target` when we have it, adds it
    /// otherwise. Returns whether it is ours now.
    pub async fn toggle_reaction(&mut self, conversation: ConversationId, target: MessageId, emoji: Emoji) -> Result<bool> {
        let record = self.messages.find(conversation, &target).ok_or(CoreError::NotFound)?;
        let add = !record.reactions.iter().any(|r| r.author == Author::Me && r.emoji == emoji);
        self.react(conversation, Reaction { target, emoji, add }).await?;
        Ok(add)
    }

    /// The versions of a message, oldest first: the original text, then
    /// each edit (one version for a text never edited, none for other
    /// content). `NotFound` for a message this conversation does not have.
    pub fn edit_history(&self, conversation: ConversationId, id: MessageId) -> Result<Vec<MessageVersion>> {
        let record = self.messages.find(conversation, &id).ok_or(CoreError::NotFound)?;
        let crate::model::StoredContent::Text { body, .. } = &record.content else {
            return Ok(Vec::new());
        };
        let original = MessageVersion { body: body.clone(), sent_at_ms: record.sent_at_ms };
        let edits = record.edits.iter().map(|e| MessageVersion { body: e.body.clone(), sent_at_ms: e.sent_at_ms });
        Ok(std::iter::once(original).chain(edits).collect())
    }

    /// The group of a contact we may write to.
    pub(super) fn group_of(&self, contact_id: &str) -> Result<Vec<u8>> {
        if self.is_blocked(contact_id) {
            return Err(CoreError::Blocked);
        }
        self.state.contacts.iter().find(|c| c.id == contact_id).map(|c| c.group_id.clone()).ok_or(CoreError::NotFound)
    }

    /// An edit from a contact.
    pub(super) fn on_edit(
        &mut self,
        contact_id: &str,
        author: Author,
        target: MessageId,
        edit: EditRecord,
        checkpoint_ms: u64,
    ) -> Result<()> {
        let conversation = Self::conversation_of(contact_id)?;
        let outcome = self.messages.apply_edit(conversation, author, &target, edit, checkpoint_ms);
        self.on_change(contact_id, target, outcome);
        Ok(())
    }

    /// A reaction from a contact.
    pub(super) fn on_reaction(&mut self, contact_id: &str, author: Author, reaction: &Reaction) -> Result<()> {
        let conversation = Self::conversation_of(contact_id)?;
        let outcome = self.messages.apply_reaction(conversation, author, reaction);
        self.on_change(contact_id, reaction.target, outcome);
        Ok(())
    }

    fn on_change(&mut self, contact_id: &str, target: MessageId, outcome: core::result::Result<bool, Rejected>) {
        match outcome {
            Ok(true) => {
                self.dirty = true;
                self.push_event(ClientEvent::MessageChanged {
                    contact_id: contact_id.to_owned(),
                    message_id: target.to_text(),
                });
            }
            // The same edit or reaction under another message id, or a
            // reaction that changes nothing (added twice, removed unseen).
            Ok(false) => self.drops.duplicates += 1,
            Err(why) => self.refused(why),
        }
    }

    /// Counts a refused application message by reason.
    pub(super) fn refused(&mut self, why: Rejected) {
        let counter = match why {
            Rejected::UnknownTarget => &mut self.drops.unknown_target,
            Rejected::NotAuthor | Rejected::NotEditable => &mut self.drops.rejected_not_author,
            Rejected::EditWindowClosed => &mut self.drops.edit_window_closed,
            Rejected::TooManyEdits | Rejected::TooManyReactions => &mut self.drops.over_limit,
            Rejected::NotOwnMessage | Rejected::LargeGroup => &mut self.drops.receipts_refused,
            _ => &mut self.drops.malformed,
        };
        *counter += 1;
        self.last_error = Some(format!("application message refused: {why:?}"));
    }

    /// One of our deposits was seen in the verified feed: a message takes
    /// its checkpoint time, an edit is checked again against the window.
    pub(super) fn own_committed(&mut self, id: &MessageId, seq: u64, checkpoint_ms: u64) {
        if let Some(m) = self.messages.own_mut(id) {
            m.committed_at_ms.get_or_insert(checkpoint_ms);
            self.dirty = true;
            return;
        }
        let Some((conversation, target, outcome)) = self.messages.own_edit_committed(id, Seq(seq), checkpoint_ms) else {
            return;
        };
        self.dirty = true;
        if let Err(why) = outcome {
            self.refused(why);
            self.mark_not_sent(conversation, target, NotSent::Edit);
        } else {
            self.unmark_not_sent(conversation, target, NotSent::Edit);
        }
    }

    /// Our delete for everyone was seen in the verified feed: the contact
    /// refuses it for a target past the window at that time, and keeps the
    /// message. One sent before the hold without an answer may have been in
    /// time after all.
    pub(super) fn own_delete_committed(&mut self, msg_id: [u8; 16], checkpoint_ms: u64) {
        let Some(q) = self.state.ext.queued.iter().find(|q| q.msg_id == msg_id && q.content_type == ContentType::Delete) else {
            return;
        };
        let Ok(conversation) = Self::conversation_of(&q.contact_id) else { return };
        for target in content::delete_targets(&q.body) {
            if self.messages.find(conversation, &target).is_some_and(|r| super::message_store::window_closed(r, checkpoint_ms)) {
                self.mark_not_sent(conversation, target, NotSent::Delete);
            } else {
                self.unmark_not_sent(conversation, target, NotSent::Delete);
            }
        }
    }

    /// Marks what of our message the contact will not have.
    pub(super) fn mark_not_sent(&mut self, conversation: ConversationId, message: MessageId, what: NotSent) {
        let marks = &mut self.state.ext.not_sent;
        marks.retain(|n| (n.conversation, n.message) != (conversation, message));
        marks.push(super::state::NotSentEntry { conversation, message, what: super::state::NotSentWord::Known(what) });
        self.dirty = true;
        self.push_event(ClientEvent::MessageChanged { contact_id: conversation.to_text(), message_id: message.to_text() });
    }

    fn unmark_not_sent(&mut self, conversation: ConversationId, message: MessageId, what: NotSent) {
        let marks = &mut self.state.ext.not_sent;
        let before = marks.len();
        marks.retain(|n| (n.conversation, n.message, n.what.view()) != (conversation, message, what));
        if marks.len() != before {
            self.dirty = true;
            self.push_event(ClientEvent::MessageChanged { contact_id: conversation.to_text(), message_id: message.to_text() });
        }
    }
}

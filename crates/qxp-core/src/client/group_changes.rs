//! Replies, edits, reactions and own deletes in a held group: the same
//! rules as one-to-one (`changes`), with the author named by the sender's
//! leaf and member key that MLS verified.

use super::Client;
use crate::content;
use crate::model::{AppContent, Author, ConversationId, EditRecord, MessageId, Seq};
use crate::{CoreError, Result};

/// Where a change goes: a held group, or a contact (its MLS group id).
pub(super) enum ChangeRoute {
    Group,
    Contact(Vec<u8>),
}

impl Client {
    /// The route of a change in `conversation`; `group_of` for a contact.
    pub(super) fn change_route(&self, conversation: ConversationId) -> Result<ChangeRoute> {
        if self.is_group(conversation) {
            return Ok(ChangeRoute::Group);
        }
        self.group_of(&conversation.to_text()).map(ChangeRoute::Contact)
    }

    /// Sends an edit, delete or reaction by its route; returns its id.
    pub(super) async fn send_change(&mut self, conversation: ConversationId, route: &ChangeRoute, change: &AppContent) -> Result<MessageId> {
        match route {
            ChangeRoute::Group => Box::pin(self.send_to_held_group(conversation, change)).await?.ok_or(CoreError::NotFound),
            ChangeRoute::Contact(_) => {
                let new = self.new_message(conversation)?;
                let (t, schema, body) = content::encode_content(change, new.id).map_err(|_| CoreError::Invalid)?;
                self.send_app_schema(&conversation.to_text(), t, schema, body, None, new).await?;
                Ok(new.id)
            }
        }
    }

    /// The contact's periodic key update, after a change sent to it.
    pub(super) async fn after_change(&mut self, route: &ChangeRoute) {
        if let ChangeRoute::Contact(group_id) = route {
            self.self_update_if_due(group_id).await;
        }
    }

    /// An edit, delete or reaction read in a held group. (A removed
    /// device cannot send one after its removal: MLS refuses an item of
    /// a past epoch ordered after the commit, `OlderEpoch`.)
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_group_change(
        &mut self,
        conversation: ConversationId,
        author: Author,
        msg_id: MessageId,
        sent_at_ms: u64,
        seq: Seq,
        checkpoint_ms: u64,
        change: AppContent,
    ) -> Result<()> {
        let id = conversation.to_text();
        match change {
            AppContent::Edit(edit) => {
                let record = EditRecord { id: msg_id, body: edit.body, sent_at_ms, seq: Some(seq), committed_at_ms: Some(checkpoint_ms) };
                self.on_edit(&id, author, edit.target, record, checkpoint_ms)
            }
            AppContent::Delete(delete) => self.on_delete(&id, author, &delete, checkpoint_ms),
            AppContent::Reaction(reaction) => self.on_reaction(&id, author, &reaction),
            _ => Ok(()),
        }
    }

    /// Sends any content to a held group without the client's own checks,
    /// as a modified client would. Tests only.
    #[cfg(feature = "hostile")]
    pub async fn send_group_raw(&mut self, conversation: ConversationId, content: &AppContent) -> Result<MessageId> {
        self.send_to_held_group(conversation, content).await?.ok_or(CoreError::NotFound)
    }
}

//! Silent send: a text the receiving devices notify without sound
//! or vibration. The mark travels inside the end-to-end payload; the
//! receiver's client honours it (best effort, as any receiver choice).

use super::Client;
use crate::model::{ConversationId, MessageFlags, MessageId, OutgoingContent};
use crate::{CoreError, Result};

impl Client {
    /// As [`Self::send`] for a text, marked silent. `Invalid` for any
    /// other content, before anything is sent.
    pub async fn send_silently(&mut self, conversation: ConversationId, content: OutgoingContent) -> Result<MessageId> {
        if !matches!(content, OutgoingContent::Text { .. }) {
            return Err(CoreError::Invalid);
        }
        let flags = MessageFlags { silent: true, ..MessageFlags::default() };
        self.send_marked(conversation, content, flags).await
    }
}

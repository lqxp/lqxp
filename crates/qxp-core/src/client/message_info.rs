//! Message info (who has one of our messages, who has read it, and when
//! this device learned it) and the first unread message of a
//! conversation, for the "new messages" divider.

use super::state::ReceiptTime;
use super::Client;
use crate::model::{Author, ConversationId, MemberRef, MessageId, MessageInfo, RecipientInfo, Seq, StoredContent};
use crate::{CoreError, Result};

/// Receipt times kept per conversation; the oldest go first.
pub const MAX_RECEIPT_TIMES: usize = 512;

impl Client {
    /// A recipient's delivered or read position moved to `seq` now.
    pub(super) fn note_receipt_time(&mut self, conversation: ConversationId, member: Option<MemberRef>, read: bool, seq: Seq) {
        let at_ms = self.now();
        let Some(entry) = self.state.ext.receipts.iter_mut().find(|r| r.conversation == conversation) else {
            return;
        };
        entry.times.push(ReceiptTime { member, read, seq, at_ms });
        let excess = entry.times.len().saturating_sub(MAX_RECEIPT_TIMES);
        entry.times.drain(..excess);
        self.dirty = true;
    }

    /// Who has received and read one of our messages, in a one-to-one
    /// conversation or a group. `NotFound` for a message this
    /// conversation does not have, `Invalid` for a message of someone
    /// else.
    pub fn message_info(&self, conversation: ConversationId, id: MessageId) -> Result<MessageInfo> {
        let record = self.messages.find(conversation, &id).ok_or(CoreError::NotFound)?;
        if !record.from_me() {
            return Err(CoreError::Invalid);
        }
        let (status, _) = self.receipt_state(record);
        let reads = self.state.ext.settings.read_receipts;
        let entry = self.receipts_of(conversation);
        let members: Vec<Option<MemberRef>> = match self.held(conversation) {
            _ if !self.receipts_allowed(conversation) => Vec::new(),
            Ok(group) => {
                let me = group.device.own_member().ok();
                group.device.members().into_iter().filter(|m| Some(*m) != me).map(Some).collect()
            }
            Err(_) => vec![None],
        };
        let recipients = members
            .into_iter()
            .map(|member| {
                let position = |read: bool| match member {
                    None => entry.and_then(|e| if read { e.peer_read } else { e.peer_delivered }),
                    Some(m) => entry
                        .and_then(|e| e.members.iter().find(|x| x.member == m))
                        .and_then(|x| if read { x.read } else { x.delivered }),
                };
                let reached = |read: bool| position(read).zip(record.seq).is_some_and(|(p, s)| p >= s);
                // The first position at or past the message is when it was
                // reached.
                let time = |read: bool| {
                    let seq = record.seq?;
                    let times = entry?.times.iter().filter(|t| t.member == member && t.read == read && t.seq >= seq);
                    times.min_by_key(|t| t.seq).map(|t| t.at_ms)
                };
                let read = reads && reached(true);
                let delivered = reached(false) || reached(true);
                RecipientInfo {
                    member,
                    delivered,
                    delivered_at_ms: if delivered { time(false) } else { None },
                    read,
                    read_at_ms: if read { time(true) } else { None },
                }
            })
            .collect();
        Ok(MessageInfo { message: id, status, sent_at_ms: record.sent_at_ms, recipients })
    }

    /// The oldest message of someone else the user has not seen
    /// ([`Client::mark_read`]): the "new messages" divider goes above it.
    /// `None` when nothing is unread. `NotFound` for an unknown
    /// conversation.
    pub fn first_unread(&self, conversation: ConversationId) -> Result<Option<MessageId>> {
        let contact_id = conversation.to_text();
        if !self.is_group(conversation) && !self.state.contacts.iter().any(|c| c.id == contact_id) {
            return Err(CoreError::NotFound);
        }
        let Some(seen) = self.state.ext.seen.iter().find(|(c, _)| *c == conversation).map(|(_, s)| *s) else {
            return Ok(None);
        };
        let unread = self
            .messages
            .conversation(conversation)
            .filter(|m| m.author != Author::Me && !matches!(m.content, StoredContent::ExpiryChange { .. }))
            .find(|m| m.seq.is_some_and(|s| s > seen));
        Ok(unread.map(|m| m.id))
    }
}

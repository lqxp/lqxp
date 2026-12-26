//! Star / saved messages. A star is this user's own mark on a
//! message of any conversation, one-to-one or group: nothing is sent, the
//! other members never see it, and no group role is needed. The mark lives
//! in the record (`RecordExtras::saved`), so it is sealed with the message
//! pages and follows the message into a household history transfer; the
//! live sync to the user's other devices is D03, not this feature.
//!
//! The "Saved" view lists every starred message of every conversation,
//! the newest first. A message deleted for everyone, expired or view once
//! leaves the list; a timer line is never starred.

use super::{Client, ClientEvent};
use crate::model::{ConversationId, MessageId, MessageRecord, MessageView, StoredContent};
use crate::{CoreError, Result};

/// Whether a record can be starred: a message still there, not a timer line
/// or view-once content.
fn starable(record: &MessageRecord) -> bool {
    !matches!(
        record.content,
        StoredContent::Deleted | StoredContent::ExpiryChange { .. }
    ) && !record.extras.flags.view_once
}

impl Client {
    /// Stars or unstars a message on this device. Nothing is sent: the other
    /// side and the group never learn it, so no role is needed. The record's
    /// page is rewritten, so the vault keeps the mark; `MessageChanged`
    /// tells the interface to draw the message again.
    ///
    /// # Errors
    /// `NotFound` for a conversation this device is not in, a message the
    /// conversation does not have, a message deleted for everyone, a timer
    /// line or view-once content. A mark that changes nothing is a no-op.
    pub fn set_saved(
        &mut self,
        conversation: ConversationId,
        message: MessageId,
        saved: bool,
    ) -> Result<()> {
        let contact_id = conversation.to_text();
        if !self.is_group(conversation) && !self.state.contacts.iter().any(|c| c.id == contact_id) {
            return Err(CoreError::NotFound);
        }
        let Some(record) = self.messages.find(conversation, &message) else {
            return Err(CoreError::NotFound);
        };
        if !starable(record) {
            return Err(CoreError::NotFound);
        }
        if record.extras.saved == saved {
            return Ok(());
        }
        let Some(record) = self.messages.get_mut(conversation, &message) else {
            return Err(CoreError::NotFound);
        };
        record.extras.saved = saved;
        self.dirty = true;
        self.push_event(ClientEvent::MessageChanged {
            contact_id,
            message_id: message.to_text(),
        });
        Ok(())
    }

    /// The "Saved" view: every starred message of every conversation, the
    /// newest first. One deleted for everyone, view once or expired is not listed.
    #[must_use]
    pub fn saved_messages(&self) -> Vec<MessageView> {
        let now = self.now();
        let mut records: Vec<MessageRecord> = self
            .messages
            .saved()
            .filter(|r| starable(r) && r.expires_at_ms.is_none_or(|at| at > now))
            .cloned()
            .collect();
        records.sort_by(|a, b| {
            b.sent_at_ms
                .cmp(&a.sent_at_ms)
                .then_with(|| a.id.as_bytes().cmp(b.id.as_bytes()))
        });
        self.message_views(&records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::bench::NOW_MS;
    use crate::client::state::{Contact, ContactState, MessageStatus};
    use crate::model::{Author, ContactKeyId, MessageFlags, RecordExtras, Seq, TextFormat};

    fn client() -> Client {
        crate::client::bench::client().unwrap()
    }

    /// A one-to-one conversation the client is in.
    fn contact(client: &mut Client, n: u8) -> ConversationId {
        let conversation = ConversationId::from_bytes([n; 16]);
        client.state.contacts.push(Contact {
            id: conversation.to_text(),
            group_id: vec![n],
            peer_ik: [n; 32],
            display_name: String::new(),
            verified: false,
            state: ContactState::Active,
            created_ms: NOW_MS,
        });
        conversation
    }

    fn id(n: u64) -> MessageId {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        MessageId::from_bytes(bytes)
    }

    fn record(conversation: ConversationId, n: u64, content: StoredContent) -> MessageRecord {
        MessageRecord {
            id: id(n),
            conversation,
            author: Author::Peer {
                leaf: 1,
                contact_key: ContactKeyId::from_bytes([7; 32]),
            },
            content,
            sent_at_ms: n,
            seq: Some(Seq(n)),
            status: MessageStatus::Received,
            committed_at_ms: Some(n),
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: RecordExtras::default(),
        }
    }

    fn text(conversation: ConversationId, n: u64, body: &str) -> MessageRecord {
        record(
            conversation,
            n,
            StoredContent::Text {
                body: body.into(),
                format: TextFormat::Plain,
                reply_to: None,
                thread_root: None,
                mentions: Vec::new(),
                everyone: false,
            },
        )
    }

    fn listed(client: &Client) -> Vec<MessageId> {
        client.saved_messages().into_iter().map(|m| m.id).collect()
    }

    /// Whether the bubble of `message` shows as starred.
    fn shown(client: &Client, conversation: ConversationId, message: MessageId) -> bool {
        let page = client.message_page(conversation, None, 200).unwrap();
        client
            .message_views(&page)
            .into_iter()
            .find(|m| m.id == message)
            .unwrap()
            .saved
    }

    #[test]
    fn starring_and_unstarring_marks_the_view_and_the_list() {
        let mut c = client();
        let conversation = contact(&mut c, 1);
        c.messages
            .push(text(conversation, 1, "the address"))
            .unwrap();
        c.messages
            .push(text(conversation, 2, "the door code"))
            .unwrap();
        assert!(listed(&c).is_empty() && !shown(&c, conversation, id(1)));

        c.set_saved(conversation, id(1), true).unwrap();
        assert_eq!(listed(&c), [id(1)]);
        assert!(shown(&c, conversation, id(1)) && !shown(&c, conversation, id(2)));
        assert!(
            matches!(&c.saved_messages()[0].content, crate::model::AppContent::Text(t) if t.body == "the address")
        );

        c.set_saved(conversation, id(1), false).unwrap();
        assert!(listed(&c).is_empty() && !shown(&c, conversation, id(1)));
    }

    #[test]
    fn the_list_spans_every_conversation_newest_first() {
        let mut c = client();
        let (one, two) = (contact(&mut c, 1), contact(&mut c, 2));
        for n in 1..=3 {
            c.messages.push(text(one, n, "one")).unwrap();
            c.messages.push(text(two, 10 * n, "two")).unwrap();
        }
        // Stars in two conversations, in an order that is not the list's.
        for (conversation, n) in [(one, 2), (two, 10), (one, 3), (two, 30)] {
            c.set_saved(conversation, id(n), true).unwrap();
        }
        assert_eq!(listed(&c), [id(30), id(10), id(3), id(2)]);
        assert_eq!(
            c.saved_messages()
                .iter()
                .map(|m| m.conversation)
                .collect::<Vec<_>>(),
            [two, two, one, one]
        );
        c.set_saved(two, id(10), false).unwrap();
        assert_eq!(listed(&c), [id(30), id(3), id(2)]);
    }

    #[test]
    fn unknown_and_unstarable_messages_are_refused() {
        let mut c = client();
        let conversation = contact(&mut c, 1);
        c.messages.push(text(conversation, 1, "here")).unwrap();
        c.messages
            .push(record(conversation, 2, StoredContent::Deleted))
            .unwrap();
        c.messages
            .push(record(
                conversation,
                3,
                StoredContent::ExpiryChange {
                    timer: Default::default(),
                },
            ))
            .unwrap();
        let stranger = ConversationId::from_bytes([9; 16]);
        for (conversation, message) in [
            (stranger, id(1)),
            (conversation, id(42)),
            (conversation, id(2)),
            (conversation, id(3)),
        ] {
            for saved in [true, false] {
                assert_eq!(
                    c.set_saved(conversation, message, saved),
                    Err(CoreError::NotFound),
                    "{conversation:?} {message:?} {saved}"
                );
            }
        }
        assert!(listed(&c).is_empty());
    }

    #[test]
    fn view_once_messages_are_not_starable_or_listed() {
        let mut c = client();
        let conversation = contact(&mut c, 1);
        let mut once = text(conversation, 1, "the secret");
        once.extras.flags = MessageFlags {
            view_once: true,
            ..MessageFlags::default()
        };
        once.extras.saved = true;
        c.messages.push(once).unwrap();

        assert_eq!(
            c.set_saved(conversation, id(1), true),
            Err(CoreError::NotFound)
        );
        assert_eq!(
            c.set_saved(conversation, id(1), false),
            Err(CoreError::NotFound)
        );
        assert!(
            listed(&c).is_empty(),
            "view-once content must never reach the Saved view"
        );
    }

    #[test]
    fn expired_saved_messages_are_not_listed() {
        let mut c = client();
        let conversation = contact(&mut c, 1);
        let mut expired = text(conversation, 1, "already expired");
        expired.extras.saved = true;
        expired.expires_at_ms = Some(NOW_MS - 1);
        c.messages.push(expired).unwrap();
        let mut alive = text(conversation, 2, "still here");
        alive.extras.saved = true;
        alive.expires_at_ms = Some(NOW_MS + 1);
        c.messages.push(alive).unwrap();

        assert_eq!(listed(&c), [id(2)]);
    }

    #[test]
    fn an_unchanged_mark_rewrites_no_page_and_raises_no_event() {
        let mut c = client();
        let conversation = contact(&mut c, 1);
        c.messages
            .push(text(conversation, 1, "the address"))
            .unwrap();
        let changed = ClientEvent::MessageChanged {
            contact_id: conversation.to_text(),
            message_id: id(1).to_text(),
        };
        let _ = c.export_message_pages().unwrap();
        c.drain_events();

        c.set_saved(conversation, id(1), true).unwrap();
        // The page is rewritten, so the sealed vault keeps the star.
        assert_eq!(c.export_message_pages().unwrap().len(), 1);
        assert_eq!(c.drain_events(), vec![changed.clone()]);

        // Starring again changes nothing: no page, no event.
        c.set_saved(conversation, id(1), true).unwrap();
        assert!(c.export_message_pages().unwrap().is_empty());
        assert!(c.drain_events().is_empty());

        c.set_saved(conversation, id(1), false).unwrap();
        assert_eq!(c.export_message_pages().unwrap().len(), 1);
        assert_eq!(c.drain_events(), vec![changed]);
        c.set_saved(conversation, id(1), false).unwrap();
        assert!(c.export_message_pages().unwrap().is_empty());
        assert!(c.drain_events().is_empty());
    }

    #[test]
    fn stars_survive_an_export_and_a_reload() {
        let mut c = client();
        let conversation = contact(&mut c, 1);
        c.messages
            .push(text(conversation, 1, "the address"))
            .unwrap();
        c.messages
            .push(text(conversation, 2, "the door code"))
            .unwrap();
        c.set_saved(conversation, id(1), true).unwrap();

        let store = c.export_message_store().unwrap();
        let mut again = client();
        contact(&mut again, 1);
        again.import_message_store(&store).unwrap();
        assert_eq!(listed(&again), [id(1)]);
        assert!(shown(&again, conversation, id(1)) && !shown(&again, conversation, id(2)));
        // The mark is only a mark: unstarring after the reload works.
        again.set_saved(conversation, id(1), false).unwrap();
        assert!(listed(&again).is_empty());
    }

    #[test]
    fn a_message_deleted_for_everyone_leaves_the_list() {
        let mut c = client();
        let conversation = contact(&mut c, 1);
        c.messages
            .push(text(conversation, 1, "the address"))
            .unwrap();
        c.messages
            .push(text(conversation, 2, "the door code"))
            .unwrap();
        c.set_saved(conversation, id(1), true).unwrap();
        c.set_saved(conversation, id(2), true).unwrap();

        c.messages.get_mut(conversation, &id(1)).unwrap().content = StoredContent::Deleted;
        assert_eq!(listed(&c), [id(2)]);
        assert!(!shown(&c, conversation, id(1)));
        assert_eq!(
            c.set_saved(conversation, id(1), true),
            Err(CoreError::NotFound)
        );
        // A message removed from this device is gone from the list too.
        c.messages.remove_messages(conversation, &[id(2)]);
        assert!(listed(&c).is_empty());
    }
}

//! What names a message. Its sender draws an id and every member
//! reads it, so that id alone names nothing: a member could give its own
//! message the id of another's. Every device, the sender's included, names
//! the message by a hash of the conversation, its author and the id sent,
//! once, when it sends or reads it. Stored records and every reference on
//! the wire (edit, delete, reaction, reply, pin, vote, receipt) use that
//! name only; the id sent stays in `AppMessage.msg_id`, inside MLS.

use crate::model::{MemberRef, MessageId, SentId};
use crate::translog::KtRole;
use crate::{kdf, Result};

const DOMAIN: &[u8] = b"qxp/message-id/v1";

/// The author of a message, as every device of every member knows it,
/// whatever became of its keys since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageAuthor {
    /// A side of a one-to-one conversation. Not its contact key, which
    /// rotates and is drawn again after a restore.
    Side(KtRole),
    /// A member of a group: its contact key there never changes.
    Member(MemberRef),
}

/// Names the message `author` sent under `sent` in the MLS group
/// `group_id`: the first 16 bytes of `SHA-256("qxp/message-id/v1" ‖ author
/// ‖ sent ‖ group_id)`, `author` being `01` (inviter), `02` (accepter) or
/// `03 ‖ member (32)`. Its first byte fixes its length and the group id
/// comes last, so two inputs never read the same.
#[must_use]
pub fn message_id(group_id: &[u8], author: MessageAuthor, sent: SentId) -> MessageId {
    let (tag, member) = match author {
        MessageAuthor::Side(KtRole::Inviter) => (1u8, None),
        MessageAuthor::Side(KtRole::Accepter) => (2, None),
        MessageAuthor::Member(m) => (3, Some(m)),
    };
    let member = member.as_ref().map_or(&[][..], |m| m.0.as_bytes());
    let digest = kdf::sha256(&[DOMAIN, &[tag], member, sent.as_bytes(), group_id]);
    let mut id = [0; MessageId::LEN];
    id.copy_from_slice(&digest[..MessageId::LEN]);
    MessageId::from_bytes(id)
}

impl SentId {
    /// A fresh random id.
    pub fn draw() -> Result<Self> {
        kdf::random().map(Self::from_bytes)
    }
}

/// A new message of ours: the id it is sent under, and its name.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NewMessage {
    pub sent: SentId,
    pub id: MessageId,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::model::ContactKeyId;

    const GROUP: [u8; 32] = [0x11; 32];
    const SENT: SentId = SentId::from_bytes([0x33; 16]);

    fn member(b: u8) -> MessageAuthor {
        MessageAuthor::Member(MemberRef(ContactKeyId::from_bytes([b; 32])))
    }

    /// Known answers of FORMATS-V1: computed apart, with another SHA-256.
    #[test]
    fn the_names_of_v1() {
        for (author, name) in [
            (MessageAuthor::Side(KtRole::Inviter), "2978cd2826abb0db271c734040df21b3"),
            (MessageAuthor::Side(KtRole::Accepter), "c6ca2bbf3166dc31a38e6f93de36668f"),
            (member(0x22), "cd050d6181cb4b111818c1c64ad9324d"),
        ] {
            let id = message_id(&GROUP, author, SENT);
            assert_eq!(id.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>(), name, "{author:?}");
        }
    }

    #[test]
    fn a_name_belongs_to_one_conversation_one_author_and_one_id_sent() {
        let inviter = MessageAuthor::Side(KtRole::Inviter);
        let names = [
            message_id(&GROUP, inviter, SENT),
            message_id(&GROUP, MessageAuthor::Side(KtRole::Accepter), SENT),
            message_id(&GROUP, member(0x22), SENT),
            message_id(&GROUP, member(0x23), SENT),
            message_id(&[0x12; 32], inviter, SENT),
            message_id(&[0x12; 32], member(0x22), SENT),
            message_id(&GROUP, inviter, SentId::from_bytes([0x34; 16])),
        ];
        assert_eq!(names.iter().collect::<std::collections::HashSet<_>>().len(), names.len());
    }
}

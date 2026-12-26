//! Chat-list flags as the household carries them (pin, archive, marked
//! unread, the local name of a contact). They are the user's own: a
//! household message is the only thing that ever carries them, so the
//! servers and the contacts never see one.
//!
//! ```text
//! chat flags: 0x01 ‖ 0x22 ‖ n u16 ‖ n × update
//! update:     kind u8 ‖ key ‖ bits u8 ‖ changed_ms u64 ‖ len u8 ‖ nickname
//! kind 0:     key = the contact key of the other side [32]
//! kind 1:     key = the group's conversation id [16]
//! bits:       1 pinned, 2 archived, 4 marked unread
//! ```

use serde::{Deserialize, Serialize};

use super::Reader;
use crate::model::ConversationId;
use crate::{CoreError, Result};

/// Longest nickname, in bytes.
pub const MAX_NICKNAME_LEN: usize = 64;
/// Most updates in one household message.
pub const MAX_FLAG_UPDATES: usize = 4_096;

const PINNED: u8 = 1;
const ARCHIVED: u8 = 2;
const MARKED_UNREAD: u8 = 4;
const KIND_PEER: u8 = 0;
const KIND_GROUP: u8 = 1;

/// The flags of one conversation in the chat list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(default, rename_all = "camelCase")]
pub struct ChatFlags {
    pub pinned: bool,
    pub archived: bool,
    /// Shown as unread although every message was seen.
    pub marked_unread: bool,
    /// The name the user gives a contact, shown instead of the contact's
    /// own. Never sent to anyone but the user's devices.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub nickname: Option<String>,
}

impl ChatFlags {
    /// `Invalid` for a nickname that is empty, longer than
    /// [`MAX_NICKNAME_LEN`] bytes, padded with spaces or holding a control
    /// character.
    pub fn check(&self) -> Result<()> {
        match &self.nickname {
            Some(n) if n.is_empty() || n.len() > MAX_NICKNAME_LEN || n.trim() != n || n.chars().any(char::is_control) => {
                Err(CoreError::Invalid)
            }
            _ => Ok(()),
        }
    }

    fn bits(&self) -> u8 {
        (u8::from(self.pinned) * PINNED) | (u8::from(self.archived) * ARCHIVED) | (u8::from(self.marked_unread) * MARKED_UNREAD)
    }

    /// Total order used to settle two changes made in the same
    /// millisecond, so that every device keeps the same one.
    #[must_use]
    pub fn rank(&self) -> (u8, &str) {
        (self.bits(), self.nickname.as_deref().unwrap_or(""))
    }
}

/// What names a conversation on every device of the household (the local
/// conversation ids of a one-to-one differ).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatKey {
    Peer([u8; 32]),
    Group(ConversationId),
}

/// The flags of one conversation and when the user last changed them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlagUpdate {
    pub key: ChatKey,
    pub flags: ChatFlags,
    pub changed_ms: u64,
}

pub(super) fn encode(out: &mut Vec<u8>, updates: &[FlagUpdate]) -> Result<()> {
    if updates.len() > MAX_FLAG_UPDATES {
        return Err(CoreError::Invalid);
    }
    out.extend_from_slice(&u16::try_from(updates.len()).map_err(|_| CoreError::Invalid)?.to_be_bytes());
    for u in updates {
        u.flags.check()?;
        match &u.key {
            ChatKey::Peer(key) => {
                out.push(KIND_PEER);
                out.extend_from_slice(key);
            }
            ChatKey::Group(conversation) => {
                out.push(KIND_GROUP);
                out.extend_from_slice(conversation.as_bytes());
            }
        }
        out.push(u.flags.bits());
        out.extend_from_slice(&u.changed_ms.to_be_bytes());
        let nickname = u.flags.nickname.as_deref().unwrap_or("");
        out.push(u8::try_from(nickname.len()).map_err(|_| CoreError::Invalid)?);
        out.extend_from_slice(nickname.as_bytes());
    }
    Ok(())
}

/// Strict: known kinds and bits, a valid nickname, nothing left over.
pub(super) fn decode(r: &mut Reader<'_>) -> Result<Vec<FlagUpdate>> {
    let n = usize::from(u16::from_be_bytes(r.take(2)?.try_into().map_err(|_| CoreError::Invalid)?));
    if n > MAX_FLAG_UPDATES {
        return Err(CoreError::Invalid);
    }
    let mut updates = Vec::with_capacity(n);
    for _ in 0..n {
        let key = match r.take(1)?[0] {
            KIND_PEER => ChatKey::Peer(r.take(32)?.try_into().map_err(|_| CoreError::Invalid)?),
            KIND_GROUP => ChatKey::Group(ConversationId::from_bytes(r.take(16)?.try_into().map_err(|_| CoreError::Invalid)?)),
            _ => return Err(CoreError::Invalid),
        };
        let bits = r.take(1)?[0];
        if bits & !(PINNED | ARCHIVED | MARKED_UNREAD) != 0 {
            return Err(CoreError::Invalid);
        }
        let changed_ms = u64::from_be_bytes(r.take(8)?.try_into().map_err(|_| CoreError::Invalid)?);
        let len = usize::from(r.take(1)?[0]);
        let nickname = match len {
            0 => None,
            _ => Some(String::from_utf8(r.take(len)?.to_vec()).map_err(|_| CoreError::Invalid)?),
        };
        let flags = ChatFlags { pinned: bits & PINNED != 0, archived: bits & ARCHIVED != 0, marked_unread: bits & MARKED_UNREAD != 0, nickname };
        flags.check()?;
        updates.push(FlagUpdate { key, flags, changed_ms });
    }
    if !r.rest.is_empty() {
        return Err(CoreError::Invalid);
    }
    Ok(updates)
}

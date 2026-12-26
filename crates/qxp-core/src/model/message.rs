//! Messages as the client keeps them (pages of the message store) and the
//! shapes the user interface sends and receives for them.

use serde::{Deserialize, Serialize, Serializer};

use super::content::{AppContent, ContentType, ExpiryChange, Text, TextFormat};
use super::emoji::Emoji;
use super::features::{BadgeGift, GiftCode, GiftItem, MediaMeta, MessageFlags};
use super::files::AttachmentView;
use super::group::{MemberRef, PollCreate};
use super::ids::{ContactKeyId, ConversationId, MessageId, Seq};
use super::settings::ExpiryTimer;
use crate::client::state::MessageStatus;

/// Who wrote a message. For a peer: the sender leaf MLS authenticated and
/// the hash of the contact key of that leaf's credential, kept with the
/// message so that later content (edits, reactions) can be checked against
/// the author of its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Author {
    Me,
    Peer { leaf: u32, contact_key: ContactKeyId },
}

/// Content of a stored message. Postcard layout (no field is ever
/// skipped): a change is a new message store version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoredContent {
    Text {
        body: String,
        format: TextFormat,
        reply_to: Option<MessageId>,
        thread_root: Option<MessageId>,
        /// As received: a mention of someone who is not a member is shown
        /// as plain text.
        mentions: Vec<MemberRef>,
        /// In a group, only when the receiver honoured it (sender allowed to
        /// use it). Mentions mean nothing in a 1:1 conversation.
        everyone: bool,
    },
    /// Content of a type or schema this client cannot read.
    Unsupported { content_type: u16, schema: u16 },
    /// The line "X set messages to disappear after …" (store version 3).
    /// Postcard writes the timer as its variant index: never reorder
    /// [`ExpiryTimer`].
    ExpiryChange { timer: ExpiryTimer },
    /// Added in message store version 4.
    Attachment { full: StoredPart, thumbnail: Option<StoredPart> },
    /// A group poll (store version 5) with the last votes of each member in
    /// feed order (one counts, `client::polls`) and the feed position of its
    /// close; votes ordered after it never count.
    Poll {
        #[serde(with = "every_poll_field")]
        poll: PollCreate,
        votes: Vec<PollBallot>,
        closed_at: Option<Seq>,
    },
    /// "Message deleted": the author deleted it for everyone; nothing of
    /// it is kept (message store version 5).
    Deleted,
    /// Content of a feature type kept as its canonical body, read again
    /// through `content::decode_stored` when shown (store version 7).
    Feature { content_type: u16, schema: u16, body: Vec<u8> },
    /// A badge gift: the badge names, and their codes until they are used,
    /// refused or 14 days old.
    BadgeGift { items: Vec<(String, Option<GiftCode>)> },
}

/// One part of an attachment as kept: its manifest, which holds the file
/// key (pages live only in the encrypted vault), and the replica this
/// device reads; `None` on our own messages, which we never download.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPart {
    pub manifest: Vec<u8>,
    pub replica: Option<u8>,
}

impl StoredPart {
    /// The manifest. Only manifests that decoded on receipt or that this
    /// client made are stored, so a failure means a corrupted page.
    pub fn manifest(&self) -> crate::Result<crate::attachment::Manifest> {
        crate::attachment::Manifest::decode(&self.manifest).map_err(|_| crate::CoreError::StateCorrupted)
    }
}

/// [`PollCreate`] skips an absent close day for the user interface;
/// postcard needs every field written.
mod every_poll_field {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::super::group::PollCreate;
    use super::super::ids::Day;

    pub fn serialize<S: Serializer>(p: &PollCreate, s: S) -> Result<S::Ok, S::Error> {
        (&p.question, &p.options, p.multi, p.closes_at_day).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PollCreate, D::Error> {
        let (question, options, multi, closes_at_day) = <(String, Vec<String>, bool, Option<Day>)>::deserialize(d)?;
        Ok(PollCreate { question, options, multi, closes_at_day })
    }
}

/// A member's current vote in a poll and where the feed ordered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollBallot {
    pub member: MemberRef,
    pub choices: u16,
    pub seq: Seq,
}

impl StoredContent {
    /// The stored form of content that is kept as a message (`None` for
    /// content that only changes state, such as a profile).
    #[must_use]
    pub fn of(content: &AppContent) -> Option<Self> {
        match content {
            AppContent::Text(t) => Some(Self::Text {
                body: t.body.clone(),
                format: t.format,
                reply_to: t.reply_to,
                thread_root: t.thread_root,
                mentions: t.mentions.clone(),
                everyone: t.everyone,
            }),
            AppContent::Unsupported { content_type, schema } => {
                Some(Self::Unsupported { content_type: *content_type, schema: *schema })
            }
            AppContent::ExpiryChange(c) => Some(Self::ExpiryChange { timer: c.timer }),
            // Kept as unsupported until the feature that reads them is
            // registered (`client::features`): shown, never dropped.
            AppContent::Pin(_)
            | AppContent::LinkPreview(_)
            | AppContent::Checklist(_)
            | AppContent::Event(_)
            | AppContent::SharedNote(_)
            | AppContent::Whiteboard(_) => content.content_type().map(|t| Self::Unsupported { content_type: t.code(), schema: 1 }),
            AppContent::BadgeGift(g) => {
                Some(Self::BadgeGift { items: g.items.iter().map(|i| (i.badge.clone(), i.code.clone())).collect() })
            }
            // Attachments are stored from the manifest on receipt, never from a view.
            AppContent::Profile(_)
            | AppContent::ProfileExtra(_)
            | AppContent::Delete(_)
            | AppContent::Deleted
            | AppContent::Edit(_)
            | AppContent::Reaction(_)
            | AppContent::Receipt(_)
            | AppContent::Attachment(_)
            | AppContent::GroupEvent(_)
            | AppContent::PollCreate(_)
            | AppContent::PollVote(_)
            | AppContent::PollClose(_) => None,
        }
    }

    /// The content of record `id`.
    #[must_use]
    pub fn to_app(&self, id: MessageId) -> AppContent {
        match self {
            Self::Text { body, format, reply_to, thread_root, mentions, everyone } => AppContent::Text(Text {
                body: body.clone(),
                format: *format,
                reply_to: *reply_to,
                thread_root: *thread_root,
                mentions: mentions.clone(),
                everyone: *everyone,
                flags: MessageFlags::default(),
            }),
            Self::Unsupported { content_type, schema } => {
                AppContent::Unsupported { content_type: *content_type, schema: *schema }
            }
            Self::ExpiryChange { timer } => AppContent::ExpiryChange(ExpiryChange { timer: *timer }),
            Self::Attachment { full, thumbnail } => match full.manifest() {
                Ok(m) => AppContent::Attachment(AttachmentView {
                    kind: m.kind(),
                    size: m.len(),
                    name: m.name().and_then(|n| n.shown()),
                    expires_ms: u64::from(m.expiry().hours()) * 3_600_000,
                    has_thumbnail: thumbnail.is_some(),
                    duration_ms: m.media().map(|i| i.duration_ms()),
                    waveform: m.media().map(|i| i.waveform().to_vec()).filter(|w| !w.is_empty()),
                    flags: MessageFlags::default(),
                    meta: MediaMeta::default(),
                }),
                Err(_) => AppContent::Unsupported { content_type: ContentType::Attachment.code(), schema: 1 },
            },
            Self::Poll { poll, .. } => AppContent::PollCreate(poll.clone()),
            Self::Deleted => AppContent::Deleted,
            Self::Feature { content_type, schema, body } => crate::content::decode_stored(*content_type, *schema, body, id)
                .unwrap_or(AppContent::Unsupported { content_type: *content_type, schema: *schema }),
            // A view never carries a code: not shown, quoted or forwarded.
            Self::BadgeGift { items } => AppContent::BadgeGift(BadgeGift {
                items: items.iter().map(|(badge, _)| GiftItem { badge: badge.clone(), code: None }).collect(),
                open: items.iter().any(|(_, code)| code.is_some()),
            }),
        }
    }
}

/// One message of a conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: MessageId,
    pub conversation: ConversationId,
    pub author: Author,
    /// As first sent; the text shown is the last edit's.
    pub content: StoredContent,
    /// Sender clock, displayed only.
    pub sent_at_ms: u64,
    pub seq: Option<Seq>,
    pub status: MessageStatus,
    /// Time of the verified checkpoint under which this client saw the
    /// message in the feed (an upper bound of when it was deposited);
    /// absent until then, and for messages stored before it was kept.
    pub committed_at_ms: Option<u64>,
    /// Edits by the author, in feed order.
    pub edits: Vec<EditRecord>,
    /// One entry per (author, emoji), in the order they were added.
    pub reactions: Vec<ReactionRecord>,
    /// When the message disappears from this device: the timer in force
    /// at its feed position, counted from when it was sent (see
    /// `client::expiry`). Absent when the timer was off, and for timer
    /// change lines.
    pub expires_at_ms: Option<u64>,
    /// Added in message store version 7 (absent from the JSON of an
    /// older state's imported history).
    #[serde(default)]
    pub extras: RecordExtras,
}

/// What a record carries besides its content (message store version 7).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordExtras {
    /// Marks the sender set.
    pub flags: MessageFlags,
    /// Description and album of a file.
    pub meta: MediaMeta,
    /// Saved by the user (synced only to the user's own devices).
    pub saved: bool,
    /// Pinned in the conversation.
    pub pinned: bool,
}

/// One edit of a text message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditRecord {
    /// Message id of the edit itself (duplicates are recognized by it).
    pub id: MessageId,
    pub body: String,
    /// Sender clock, displayed only.
    pub sent_at_ms: u64,
    /// Feed position and checkpoint time of a received edit; absent for
    /// our own until they are seen in the verified feed.
    pub seq: Option<Seq>,
    pub committed_at_ms: Option<u64>,
}

/// A reaction of one author.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionRecord {
    pub author: Author,
    pub emoji: Emoji,
}

impl MessageRecord {
    /// Leaves a tombstone: the content goes with everything that says
    /// something about it (edits, reactions, a file's description and
    /// album). The sender's marks stay.
    pub fn erase(&mut self) {
        self.content = StoredContent::Deleted;
        self.edits.clear();
        self.reactions.clear();
        self.extras.meta = MediaMeta::default();
    }

    /// Forgets the codes of a badge gift; the names stay. Whether there
    /// were any.
    pub fn erase_gift_codes(&mut self) -> bool {
        let StoredContent::BadgeGift { items } = &mut self.content else { return false };
        items.iter_mut().fold(false, |had, (_, code)| code.take().is_some() || had)
    }

    #[must_use]
    pub fn from_me(&self) -> bool {
        self.author == Author::Me
    }

    /// The first message of this message's thread: itself when it
    /// answers nothing.
    #[must_use]
    pub fn thread(&self) -> MessageId {
        match &self.content {
            StoredContent::Text { thread_root: Some(root), .. } => *root,
            _ => self.id,
        }
    }

    /// The message answered, for a reply.
    #[must_use]
    pub fn reply_to(&self) -> Option<MessageId> {
        match &self.content {
            StoredContent::Text { reply_to, .. } => *reply_to,
            StoredContent::Unsupported { .. }
            | StoredContent::ExpiryChange { .. }
            | StoredContent::Attachment { .. }
            | StoredContent::Poll { .. }
            | StoredContent::Deleted
            | StoredContent::Feature { .. }
            | StoredContent::BadgeGift { .. } => None,
        }
    }

    /// The text shown, for a text message: the last edit's, or the
    /// original.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match &self.content {
            StoredContent::Text { body, .. } => Some(self.edits.last().map_or(body.as_str(), |e| e.body.as_str())),
            StoredContent::Unsupported { .. }
            | StoredContent::ExpiryChange { .. }
            | StoredContent::Attachment { .. }
            | StoredContent::Poll { .. }
            | StoredContent::Deleted
            | StoredContent::Feature { .. }
            | StoredContent::BadgeGift { .. } => None,
        }
    }

    /// The content shown: the original with the last edit's text and the
    /// record's marks.
    #[must_use]
    pub fn current_content(&self) -> AppContent {
        match (self.content.to_app(self.id), self.edits.last()) {
            (AppContent::Text(text), edit) => AppContent::Text(Text {
                body: edit.map_or(text.body, |e| e.body.clone()),
                flags: self.extras.flags,
                ..text
            }),
            (AppContent::Attachment(view), _) => {
                AppContent::Attachment(AttachmentView { flags: self.extras.flags, meta: self.extras.meta.clone(), ..view })
            }
            (content, _) => content,
        }
    }
}

/// Content the user sends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum OutgoingContent {
    /// 1 to 1 024 UTF-8 bytes; `replyTo` answers a message of the same
    /// conversation. Mentions only in a group: at most 16 members, and
    /// `everyone` only for a member allowed to manage the group policy.
    Text {
        body: String,
        /// `markdown` for a text written in the client's Markdown subset;
        /// plain when absent.
        #[serde(default)]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        format: TextFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        reply_to: Option<MessageId>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        mentions: Vec<MemberRef>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        everyone: bool,
    },
    /// A new text (1 to 1 024 UTF-8 bytes) for one of our own text
    /// messages, within 24 hours of it and at most 10 times.
    Edit { target: MessageId, body: String },
    /// Adds or removes our reaction on a message of the conversation.
    Reaction { target: MessageId, emoji: Emoji, add: bool },
    /// Sets the conversation's disappearing-message timer for the
    /// messages that follow, ours and the contact's.
    ExpiryChange { timer: ExpiryTimer },
    /// Deletes for everyone 1 to 16 of our messages, each within 24 hours
    /// of it.
    Delete { targets: Vec<MessageId> },
}

/// A slice of a conversation, newest last: at most `limit` messages
/// older than `before` (the newest ones when absent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct PageRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub before: Option<MessageId>,
    /// 1 to 200.
    pub limit: u32,
}

/// What opening the account did to messages an earlier version, a crash or
/// the disk had damaged. All zero when nothing was wrong.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct StoreRepairs {
    /// Messages kept once a leftover was taken off them, and second copies
    /// of a message dropped.
    pub repaired: u32,
    /// Messages that could not be kept: unreadable, another message under an
    /// id already taken, or beyond what a conversation holds.
    pub lost_messages: u32,
    /// Pages of up to 200 messages that could not be read; they stay in
    /// the vault as they are.
    pub unreadable_pages: u32,
}

/// A message read from a page alone, for an account whose state cannot be
/// opened: who wrote it is known, not the contact's name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ReadableMessage {
    pub conversation: ConversationId,
    pub from_me: bool,
    pub sent_at_ms: u64,
    pub text: String,
}

/// A page of the message store to write to the vault under the key
/// (`conversation`, `index`), or to delete there when `bytes` is absent.
/// `bytes` is a message store blob holding that one page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MessagePageBlob {
    pub conversation: ConversationId,
    pub index: u32,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "as_byte_buffer")]
    #[cfg_attr(feature = "wasm", tsify(optional, type = "Uint8Array"))]
    pub bytes: Option<Vec<u8>>,
}

/// Bytes as a byte buffer (`Uint8Array` through `serde-wasm-bindgen`), not
/// as a list of numbers.
fn as_byte_buffer<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    match bytes {
        Some(b) => s.serialize_bytes(b),
        None => s.serialize_none(),
    }
}

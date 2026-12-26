//! What the user interface renders: the only shapes of contacts, messages
//! and the feed that leave the core.

use serde::{Deserialize, Serialize};

use super::content::AppContent;
use super::emoji::Emoji;
use super::group::MemberRef;
use super::ids::{ContactKeyId, ConversationId, Day, Epoch, MessageId, Seq};
use super::message::{Author, MessageRecord, StoredContent};
use crate::client::state::{Contact, ContactState as StateContact, MessageStatus};
use crate::feed::FeedState;

/// State of a contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum ContactState {
    /// We accepted their invitation; waiting for their first message.
    AwaitingPeer,
    Active,
}

/// One of the user's devices, for the "my devices" page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct HouseholdDeviceView {
    /// Opaque id of the device (to revoke it).
    pub id: String,
    pub name: String,
    pub added_day: Day,
    pub this_device: bool,
}

/// The messages of a conversation that came from another of the user's
/// devices when this one was linked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ImportedHistoryView {
    /// Name of the device they came from.
    pub source: String,
    /// How many of them are still kept here.
    pub count: u32,
    /// Send time of the newest of them still kept: the boundary between
    /// imported and received messages.
    pub until_ms: u64,
}

/// A contact (one direct conversation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ContactView {
    pub conversation: ConversationId,
    pub display_name: String,
    /// Safety number compared out of band.
    pub verified: bool,
    /// Blocked on this device (CON): its messages are dropped unseen.
    pub blocked: bool,
    /// The contact's key changed and the user has not verified it again.
    pub key_changed: bool,
    /// When this device learned of it, if it was recorded.
    pub key_changed_ms: Option<u64>,
    /// The numbers of the present key were compared and did not match.
    pub check_failed: bool,
    pub state: ContactState,
    pub created_ms: u64,
}

/// What the user compares with a contact, and the key it is of: pass
/// `key` back with the user's answer (`setVerified`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct SafetyView {
    pub key: ContactKeyId,
    /// 60 digits.
    pub digits: String,
    /// The same number as 8 words (4 per side, the same on both devices).
    pub words: Vec<String>,
    /// The same as a QR code to render.
    pub qr: String,
}

impl From<crate::client::contacts::Safety> for SafetyView {
    fn from(s: crate::client::contacts::Safety) -> Self {
        Self { key: s.key, digits: s.digits, words: s.words, qr: s.qr }
    }
}

/// Messages of the contact the user has not seen in one conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct UnreadCount {
    pub conversation: ConversationId,
    pub unread: u32,
}

/// Delivery of a message (`Acked` is a promise, `Included` is under
/// a verified checkpoint).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "state", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum DeliveryStatus {
    /// Encrypted, waiting for a token or the network.
    Queued,
    Acked { seq: Option<Seq> },
    Included { seq: Option<Seq> },
    /// From the contact.
    Received,
}

impl DeliveryStatus {
    #[must_use]
    pub fn from_state(status: &MessageStatus, seq: Option<u64>) -> Self {
        match status {
            MessageStatus::Pending => Self::Queued,
            MessageStatus::Acked => Self::Acked { seq: seq.map(Seq) },
            MessageStatus::Included => Self::Included { seq: seq.map(Seq) },
            MessageStatus::Received => Self::Received,
        }
    }
}

/// What the user sees under a bubble: for ours, sending (not yet
/// accepted by the Poste), sent, delivered (every other device of the
/// conversation, or member of the group, has it) or read (likewise, shown
/// only while our own read receipts are on); for others', received.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum MessageState {
    Sending,
    Sent,
    Delivered,
    Read,
    Received,
}

/// What of one of our messages the contact does not have, or may not: it
/// waited for the user to confirm the contact's new key for so long that
/// the contact no longer takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum NotSent {
    /// The message itself. A file goes again with
    /// [`Client::forward_messages`](crate::client::Client::forward_messages)
    /// to its own conversation.
    Message,
    /// Our last edit: the contact has the text before it.
    Edit,
    /// Our delete for everyone: the contact still has the message.
    Delete,
    /// The message left without an answer and cannot leave again: the
    /// contact may have it.
    MaybeMessage,
    /// Written by a newer version: something about this message did not
    /// reach the contact, this version cannot say what.
    Unknown,
}

/// The members of a group who have read one of our messages, for the
/// members only (it comes from their end-to-end encrypted receipts).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct SeenBy {
    pub count: u32,
    pub members: Vec<MemberRef>,
}

/// A message of a conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MessageView {
    pub id: MessageId,
    pub conversation: ConversationId,
    pub author: Author,
    /// `unsupported` for content of a newer client: show "This message
    /// needs a newer QxChat". A text shows its last edit.
    pub content: AppContent,
    /// Sender clock, display only.
    pub sent_at_ms: u64,
    pub status: MessageState,
    /// Where the Poste and the verified feed are with the message.
    pub delivery: DeliveryStatus,
    /// The author changed the text: show "edited"; the versions come from
    /// `editHistory`.
    pub edited: bool,
    /// Chips under the bubble, in the order each emoji first appeared.
    pub reactions: Vec<ReactionCount>,
    /// One of ours in a group while our read receipts are on: who has
    /// read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub seen_by: Option<SeenBy>,
    /// One of ours the contact will never read, or not as shown here: say
    /// so in place of the tick.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub not_sent: Option<NotSent>,
    /// When the message disappears (show a timer icon); absent when it is
    /// kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub expires_at_ms: Option<u64>,
    /// The message this one answers, for a reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub quote: Option<Quote>,
    /// Pinned in its conversation (`pinnedMessages` lists them).
    pub pinned: bool,
    /// Starred on this device (`savedMessages` lists every conversation's);
    /// the other members never see it.
    pub saved: bool,
    /// Replies in this message's thread, whether or not they are on this page.
    pub thread_replies: u32,
}

/// The reactions of one emoji on a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ReactionCount {
    pub emoji: Emoji,
    pub count: u32,
    /// One of them is ours: tapping the chip removes it.
    pub mine: bool,
}

/// One version of an edited text, oldest first: the original, then each
/// edit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MessageVersion {
    pub body: String,
    /// Sender clock, display only.
    pub sent_at_ms: u64,
}

/// Longest quoted snippet, in characters.
pub const QUOTE_SNIPPET_CHARS: usize = 120;

/// The message a reply answers, as this device has it. Only the
/// message's id travels with the reply: the snippet is read from the
/// local copy of the original, so a reply cannot put words in the other
/// side's mouth, and an original this device never had (or no longer has,
/// or that belongs to another conversation) shows as unavailable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Quote {
    /// The first line of the original, at most [`QUOTE_SNIPPET_CHARS`]
    /// characters; `truncated` when the original is longer.
    Text { id: MessageId, author: Author, snippet: String, truncated: bool },
    /// An original of a content type this version cannot read.
    Unsupported { id: MessageId, author: Author },
    /// "Original message unavailable".
    Unavailable { id: MessageId },
}

impl Quote {
    /// The quote of message `id`, `original` being this conversation's
    /// record of that id if there is one.
    #[must_use]
    pub fn of(id: MessageId, original: Option<&MessageRecord>) -> Self {
        let Some(original) = original else {
            return Self::Unavailable { id };
        };
        match (&original.content, original.text()) {
            (StoredContent::Text { .. }, Some(body)) => {
                let line = body.lines().next().unwrap_or_default();
                let snippet: String = line.chars().take(QUOTE_SNIPPET_CHARS).collect();
                Self::Text { id, author: original.author, truncated: snippet.len() < body.len(), snippet }
            }
            (StoredContent::Deleted, _) => Self::Unavailable { id },
            _ => Self::Unsupported { id, author: original.author },
        }
    }
}

/// The verified feed as the client follows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct FeedHeadView {
    pub initialized: bool,
    pub epoch: Epoch,
    pub first_seq: Seq,
    pub tree_size: u64,
}

impl ContactView {
    /// `None` for a contact whose id is not a conversation id (never
    /// written by this core).
    #[must_use]
    pub fn from_state(c: &Contact, blocked: bool, key_changed: bool, key_changed_ms: Option<u64>, check_failed: bool) -> Option<Self> {
        Some(Self {
            conversation: ConversationId::from_text(&c.id).ok()?,
            display_name: c.display_name.clone(),
            verified: c.verified,
            blocked,
            key_changed,
            key_changed_ms,
            check_failed,
            state: match c.state {
                StateContact::AwaitingPeer => ContactState::AwaitingPeer,
                StateContact::Active => ContactState::Active,
            },
            created_ms: c.created_ms,
        })
    }
}

impl MessageView {
    /// The view of `m`; `original` is the record of the message it answers
    /// when this conversation has it.
    #[must_use]
    pub fn new(m: &MessageRecord, original: Option<&MessageRecord>) -> Self {
        Self {
            id: m.id,
            conversation: m.conversation,
            author: m.author,
            content: m.current_content(),
            sent_at_ms: m.sent_at_ms,
            status: match m.status {
                MessageStatus::Pending => MessageState::Sending,
                MessageStatus::Acked | MessageStatus::Included => MessageState::Sent,
                MessageStatus::Received => MessageState::Received,
            },
            delivery: DeliveryStatus::from_state(&m.status, m.seq.map(|s| s.0)),
            edited: !m.edits.is_empty(),
            reactions: reaction_counts(m),
            seen_by: None,
            not_sent: None,
            expires_at_ms: m.expires_at_ms,
            quote: m.reply_to().map(|id| Quote::of(id, original.filter(|o| o.id == id))),
            pinned: m.extras.pinned && m.content != crate::model::StoredContent::Deleted,
            saved: m.extras.saved && m.content != crate::model::StoredContent::Deleted,
            thread_replies: 0,
        }
    }
}

fn reaction_counts(m: &MessageRecord) -> Vec<ReactionCount> {
    let mut counts: Vec<ReactionCount> = Vec::new();
    for r in &m.reactions {
        let mine = r.author == Author::Me;
        match counts.iter_mut().find(|c| c.emoji == r.emoji) {
            Some(c) => {
                c.count += 1;
                c.mine |= mine;
            }
            None => counts.push(ReactionCount { emoji: r.emoji.clone(), count: 1, mine }),
        }
    }
    counts
}

impl FeedHeadView {
    #[must_use]
    pub fn from_state(s: &FeedState) -> Self {
        Self {
            initialized: s.initialized,
            epoch: Epoch(s.epoch),
            first_seq: Seq(s.first_seq),
            tree_size: s.tree_size(),
        }
    }
}

/// Outcome of `checkRelease`: the served web release against the
/// transparency log and the minimum version of the signed configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum ReleaseStatus {
    /// Logged with this manifest, at or above the minimum version.
    Logged,
    /// Not in the public log: show "this version is not in the public log".
    NotLogged,
    /// Logged but older than the minimum version: refuse to run.
    BelowMinimum,
}

impl From<crate::client::config::ReleaseStatus> for ReleaseStatus {
    fn from(s: crate::client::config::ReleaseStatus) -> Self {
        use crate::client::config::ReleaseStatus as S;
        match s {
            S::Logged => Self::Logged,
            S::NotLogged => Self::NotLogged,
            S::BelowMinimum => Self::BelowMinimum,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ContactKeyId, TextFormat};

    fn record(id: u8, content: StoredContent) -> MessageRecord {
        MessageRecord {
            id: MessageId::from_bytes([id; 16]),
            conversation: ConversationId::from_bytes([1; 16]),
            author: Author::Peer { leaf: 1, contact_key: ContactKeyId::from_bytes([2; 32]) },
            content,
            sent_at_ms: 0,
            seq: None,
            status: MessageStatus::Received,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: crate::model::RecordExtras::default(),
        }
    }

    fn text(id: u8, body: &str, reply_to: Option<u8>) -> MessageRecord {
        let reply_to = reply_to.map(|r| MessageId::from_bytes([r; 16]));
        record(id, StoredContent::Text { body: body.into(), format: TextFormat::Plain, reply_to, thread_root: reply_to, mentions: Vec::new(), everyone: false })
    }

    fn snippet(original: &str) -> (String, bool) {
        match Quote::of(MessageId::from_bytes([3; 16]), Some(&text(3, original, None))) {
            Quote::Text { snippet, truncated, .. } => (snippet, truncated),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn quotes_show_the_first_line_within_the_bound() {
        assert_eq!(snippet("short"), ("short".into(), false));
        assert_eq!(snippet("line one\r\nline two"), ("line one".into(), true));
        assert_eq!(snippet("\nafter an empty line"), (String::new(), true));
        let long = "\u{1f44b}".repeat(QUOTE_SNIPPET_CHARS + 1);
        assert_eq!(snippet(&long), ("\u{1f44b}".repeat(QUOTE_SNIPPET_CHARS), true));
        assert_eq!(snippet(&long[..QUOTE_SNIPPET_CHARS * 4]), ("\u{1f44b}".repeat(QUOTE_SNIPPET_CHARS), false));
    }

    #[test]
    fn a_view_quotes_only_the_record_it_names() {
        let original = text(3, "the original", None);
        let reply = text(4, "the reply", Some(3));
        let view = MessageView::new(&reply, Some(&original));
        assert!(matches!(view.quote, Some(Quote::Text { ref snippet, .. }) if snippet == "the original"));
        // Handed the wrong record, the view does not borrow its text.
        let other = text(5, "someone else", None);
        assert_eq!(MessageView::new(&reply, Some(&other)).quote, Some(Quote::Unavailable { id: original.id }));
        assert_eq!(MessageView::new(&reply, None).quote, Some(Quote::Unavailable { id: original.id }));
        assert_eq!(MessageView::new(&original, None).quote, None);
        let unsupported = record(3, StoredContent::Unsupported { content_type: 99, schema: 1 });
        assert_eq!(
            MessageView::new(&reply, Some(&unsupported)).quote,
            Some(Quote::Unsupported { id: unsupported.id, author: unsupported.author })
        );
        let json = serde_json::to_value(MessageView::new(&reply, None)).unwrap();
        assert_eq!(json["quote"], serde_json::json!({ "type": "unavailable", "id": original.id.to_text() }));
        assert!(serde_json::to_value(MessageView::new(&original, None)).unwrap().get("quote").is_none());
    }

    #[test]
    fn views_show_the_last_edit_and_count_reactions() {
        use crate::model::message::{EditRecord, ReactionRecord};
        let mut original = text(3, "teh original", None);
        let edit = |n: u8, body: &str| EditRecord {
            id: MessageId::from_bytes([n; 16]),
            body: body.into(),
            sent_at_ms: u64::from(n),
            seq: Some(Seq(u64::from(n))),
            committed_at_ms: Some(u64::from(n)),
        };
        original.edits = vec![edit(10, "the original"), edit(11, "the original, fixed\nsecond line")];
        let peer = original.author;
        let emoji = |e: &str| Emoji::parse(e).unwrap();
        original.reactions = vec![
            ReactionRecord { author: peer, emoji: emoji("\u{1f44d}") },
            ReactionRecord { author: peer, emoji: emoji("\u{2764}\u{fe0f}") },
            ReactionRecord { author: Author::Me, emoji: emoji("\u{1f44d}") },
        ];
        let view = MessageView::new(&original, None);
        assert!(view.edited);
        assert!(matches!(&view.content, AppContent::Text(t) if t.body == "the original, fixed\nsecond line"));
        assert_eq!(
            view.reactions,
            [
                ReactionCount { emoji: emoji("\u{1f44d}"), count: 2, mine: true },
                ReactionCount { emoji: emoji("\u{2764}\u{fe0f}"), count: 1, mine: false },
            ]
        );
        // A reply quotes the text as it is now.
        let reply = text(4, "re", Some(3));
        assert!(matches!(
            MessageView::new(&reply, Some(&original)).quote,
            Some(Quote::Text { ref snippet, truncated: true, .. }) if snippet == "the original, fixed"
        ));
        let plain = MessageView::new(&text(5, "never edited", None), None);
        assert!(!plain.edited && plain.reactions.is_empty());
    }
}

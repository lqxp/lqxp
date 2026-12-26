//! Closed registry of application content types and the
//! decoded content. On the wire (inside the MLS ciphertext) a content type
//! travels with its schema version; an unknown type is shown as
//! "unsupported, update" ([`AppContent::Unsupported`]), never dropped.

use serde::{Deserialize, Serialize};

use super::emoji::Emoji;
use super::features::{BadgeGift, BoardOps, ChecklistOp, EventOp, LinkPreview, MessageFlags, NoteOp, Pin};
use super::files::AttachmentView;
use super::group::{GroupEvent, MemberRef, PollClose, PollCreate, PollVote};
use super::ids::MessageId;
use super::settings::ExpiryTimer;
use super::profile::{SeedColor, StatusContent};

/// Content types. Numbers are frozen: never renumber or reuse one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
#[repr(u16)]
pub enum ContentType {
    Text = 1,
    Edit = 2,
    Delete = 3,
    Reaction = 4,
    Attachment = 5,
    PollCreate = 6,
    PollVote = 7,
    ReadReceipt = 8,
    ExpiryChange = 9,
    Profile = 10,
    CallEvent = 11,
    GroupEvent = 12,
    WhiteboardOp = 13,
    HandshakeObject = 14,
    HistoryBundle = 15,
    // 16 is reserved: [`RESERVED_REPORT`].
    PollClose = 17,
    Pin = 18,
    LinkPreview = 19,
    Checklist = 20,
    Event = 21,
    SharedNote = 22,
    /// The profile's banner and links, always sent right after the
    /// profile, empty when there are none.
    ProfileExtra = 23,
    /// Badge codes an admin offers to a contact; 1:1 only.
    BadgeGift = 25,
    ConcordiaChanges = 32,
    ConcordiaHeads = 33,
    ConcordiaRequest = 34,
    ConcordiaTokens = 35,
    ConcordiaHistory = 36,
    ConcordiaSession = 37,
    ConcordiaPromotion = 38,
    ConcordiaWipe = 39,
}

/// Number of a report inside a conversation, a type that never shipped: a
/// report goes to the server's admins. Refused when read; never reuse it.
pub const RESERVED_REPORT: u16 = 16;

impl ContentType {
    pub const ALL: [Self; 31] = [
        Self::Text,
        Self::Edit,
        Self::Delete,
        Self::Reaction,
        Self::Attachment,
        Self::PollCreate,
        Self::PollVote,
        Self::ReadReceipt,
        Self::ExpiryChange,
        Self::Profile,
        Self::CallEvent,
        Self::GroupEvent,
        Self::WhiteboardOp,
        Self::HandshakeObject,
        Self::HistoryBundle,
        Self::PollClose,
        Self::Pin,
        Self::LinkPreview,
        Self::Checklist,
        Self::Event,
        Self::SharedNote,
        Self::ProfileExtra,
        Self::BadgeGift,
        Self::ConcordiaChanges,
        Self::ConcordiaHeads,
        Self::ConcordiaRequest,
        Self::ConcordiaTokens,
        Self::ConcordiaHistory,
        Self::ConcordiaSession,
        Self::ConcordiaPromotion,
        Self::ConcordiaWipe,
    ];

    /// Registry number.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The type of a registry number, `None` when unknown (a newer client).
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.code() == code)
    }
}

/// Text formatting. Kept by its variant index in the message store:
/// never reorder.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum TextFormat {
    #[default]
    Plain,
    /// The client's Markdown subset, rendered escaped: no HTML, no remote
    /// images, links opened only on tap with the whole URL shown.
    Markdown,
}

/// A text message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Text {
    pub body: String,
    #[serde(default)]
    pub format: TextFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub reply_to: Option<MessageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub thread_root: Option<MessageId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub mentions: Vec<MemberRef>,
    /// `@everyone`: a mention of every member, honoured by receivers only
    /// from a member with the right to manage the group policy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub everyone: bool,
    /// Silent and forwarded only.
    #[serde(default, skip_serializing_if = "MessageFlags::is_empty")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub flags: MessageFlags,
}

/// Profile of the sender in a conversation: a whole snapshot, an absent
/// field is one the sender does not share (any more).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ProfileContent {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub bio: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub pronouns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub accent: Option<SeedColor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub status: Option<StatusContent>,
    /// Manifest of the avatar object (it holds the file key: never leaves
    /// the core).
    #[serde(skip)]
    pub avatar: Option<Vec<u8>>,
    /// Badge proofs, checked by the receiver against the conversation and
    /// the sender's contact key.
    #[serde(default)]
    pub badges: Vec<Vec<u8>>,
}

/// The second message of every profile: what does not fit beside the
/// first one in an envelope. Sent to every contact after each profile,
/// empty when there is nothing (or nothing for this contact), so the
/// number and size of the envelopes are the same for every profile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ProfileExtraContent {
    /// Manifest of the banner object, like the avatar's.
    #[serde(skip)]
    pub banner: Option<Vec<u8>>,
    /// In the order of the page. A voice block says only where `voice`
    /// stands; without a recording it is not sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub blocks: Vec<crate::model::ProfileBlock>,
    #[serde(skip)]
    pub voice: Option<SharedVoice>,
    /// How the blocks are arranged ([`crate::model::PROFILE_LAYOUTS`]), as
    /// sent: any number.
    #[serde(default)]
    pub layout: u32,
    /// Places and colours of the badges ([`crate::badge_look`]), as sent.
    #[serde(skip)]
    pub badge_look: Vec<u8>,
    /// The shape of the avatar ([`crate::model::PICTURE_SHAPES`]), as sent:
    /// any number.
    #[serde(default)]
    pub picture_shape: u32,
}

/// A voice hello as its profile message describes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedVoice {
    /// Manifest of the recording's object, like the avatar's.
    pub manifest: Vec<u8>,
    pub duration_ms: u32,
    pub waveform: Vec<u8>,
}

/// A new text for one of the sender's own text messages (`target`, the
/// id of the original message, never of an earlier edit). The reply and
/// thread of the original stay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Edit {
    pub target: MessageId,
    pub body: String,
}

/// Deletes for everyone up to [`crate::model::MAX_DELETE_TARGETS`] of
/// the sender's own messages. Deleting only on this device is never sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Delete {
    pub targets: Vec<MessageId>,
}

/// Adds (`add`) or removes the sender's reaction `emoji` on a message.
/// The flag is explicit, so a repeated or replayed reaction changes
/// nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Reaction {
    pub target: MessageId,
    pub emoji: Emoji,
    pub add: bool,
}

/// What the sender has received (`delivered`) and read (`read`) in the
/// conversation, each named by the newest message it covers in feed
/// order: every message ordered before it is covered too. Never one of
/// the sender's own messages; at least one is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub delivered: Option<MessageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub read: Option<MessageId>,
}

/// The sender set the conversation's disappearing-message timer. The
/// change takes its place in feed order: it applies to the messages the
/// feed orders after it, until the next change from either side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ExpiryChange {
    pub timer: ExpiryTimer,
}

/// Decoded content, one variant per implemented [`ContentType`]; the
/// tracks add theirs through `ContentHandler`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AppContent {
    Text(Text),
    Profile(ProfileContent),
    ProfileExtra(ProfileExtraContent),
    Edit(Edit),
    Delete(Delete),
    /// A message its author deleted for everyone: "Message deleted".
    Deleted,
    Reaction(Reaction),
    Receipt(Receipt),
    ExpiryChange(ExpiryChange),
    /// A file; its viewer state comes from `attachmentState`.
    Attachment(AttachmentView),
    GroupEvent(GroupEvent),
    PollCreate(PollCreate),
    PollVote(PollVote),
    PollClose(PollClose),
    Pin(Pin),
    LinkPreview(LinkPreview),
    Checklist(ChecklistOp),
    Event(EventOp),
    SharedNote(NoteOp),
    Whiteboard(BoardOps),
    BadgeGift(BadgeGift),
    /// A type or schema this client does not know: "update to read".
    Unsupported { content_type: u16, schema: u16 },
}

impl AppContent {
    #[must_use]
    pub fn content_type(&self) -> Option<ContentType> {
        match self {
            Self::Text(_) => Some(ContentType::Text),
            Self::Profile(_) => Some(ContentType::Profile),
            Self::ProfileExtra(_) => Some(ContentType::ProfileExtra),
            Self::Edit(_) => Some(ContentType::Edit),
            Self::Delete(_) | Self::Deleted => Some(ContentType::Delete),
            Self::Reaction(_) => Some(ContentType::Reaction),
            Self::Receipt(_) => Some(ContentType::ReadReceipt),
            Self::ExpiryChange(_) => Some(ContentType::ExpiryChange),
            Self::Attachment(_) => Some(ContentType::Attachment),
            Self::GroupEvent(_) => Some(ContentType::GroupEvent),
            Self::PollCreate(_) => Some(ContentType::PollCreate),
            Self::PollVote(_) => Some(ContentType::PollVote),
            Self::PollClose(_) => Some(ContentType::PollClose),
            Self::Pin(_) => Some(ContentType::Pin),
            Self::LinkPreview(_) => Some(ContentType::LinkPreview),
            Self::Checklist(_) => Some(ContentType::Checklist),
            Self::Event(_) => Some(ContentType::Event),
            Self::SharedNote(_) => Some(ContentType::SharedNote),
            Self::Whiteboard(_) => Some(ContentType::WhiteboardOp),
            Self::BadgeGift(_) => Some(ContentType::BadgeGift),
            Self::Unsupported { content_type, .. } => ContentType::from_code(*content_type),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_numbers_are_unique_and_frozen() {
        let mut codes: Vec<u16> = ContentType::ALL.iter().map(|t| t.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), ContentType::ALL.len());
        assert_eq!(ContentType::from_code(14), Some(ContentType::HandshakeObject));
        assert_eq!(ContentType::from_code(RESERVED_REPORT), None);
        assert_eq!(ContentType::from_code(17), Some(ContentType::PollClose));
        assert_eq!(ContentType::from_code(18), Some(ContentType::Pin));
        assert_eq!(ContentType::from_code(22), Some(ContentType::SharedNote));
        assert_eq!(ContentType::from_code(23), Some(ContentType::ProfileExtra));
        assert_eq!(ContentType::from_code(24), None);
        assert_eq!(ContentType::from_code(25), Some(ContentType::BadgeGift));
        assert_eq!(ContentType::ConcordiaWipe.code(), 39);
    }

    #[test]
    fn content_serializes_tagged() {
        let text = AppContent::Text(Text { body: "hi".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: vec![], everyone: false, flags: MessageFlags::default() });
        let json = serde_json::to_value(&text).unwrap();
        assert_eq!(json["type"], "text");
        assert_eq!(json["body"], "hi");
        assert_eq!(serde_json::from_value::<AppContent>(json).unwrap(), text);
        let unknown = serde_json::json!({ "type": "unsupported", "contentType": 99, "schema": 3 });
        assert_eq!(
            serde_json::from_value::<AppContent>(unknown).unwrap(),
            AppContent::Unsupported { content_type: 99, schema: 3 }
        );
        let target = MessageId::from_bytes([4; 16]);
        let reaction = AppContent::Reaction(Reaction { target, emoji: Emoji::parse("\u{1f44d}").unwrap(), add: true });
        assert_eq!(
            serde_json::to_value(&reaction).unwrap(),
            serde_json::json!({ "type": "reaction", "target": target.to_text(), "emoji": "\u{1f44d}", "add": true })
        );
        let bad = serde_json::json!({ "type": "reaction", "target": target.to_text(), "emoji": "+1", "add": true });
        assert!(serde_json::from_value::<AppContent>(bad).is_err());
        let edit = AppContent::Edit(Edit { target, body: "fixed".into() });
        assert_eq!(serde_json::to_value(&edit).unwrap()["type"], "edit");
        assert_eq!(edit.content_type(), Some(ContentType::Edit));
        let receipt = AppContent::Receipt(Receipt { delivered: None, read: Some(target) });
        assert_eq!(serde_json::to_value(&receipt).unwrap(), serde_json::json!({ "type": "receipt", "read": target.to_text() }));
        assert_eq!(receipt.content_type(), Some(ContentType::ReadReceipt));
        let timer = AppContent::ExpiryChange(ExpiryChange { timer: ExpiryTimer::Min1 });
        assert_eq!(serde_json::to_value(timer).unwrap(), serde_json::json!({ "type": "expiryChange", "timer": "min1" }));
    }
}

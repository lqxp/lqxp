//! Content of the feature catalogue: marks on texts and files, media
//! metadata, pins, link previews, checklists, events, shared notes and
//! whiteboards. Each is checked on decode (`crate::content`) against the
//! bounds below; a newer variant is shown as unsupported.

use serde::{Deserialize, Serialize};

use super::group::MemberRef;
use super::ids::MessageId;

/// Longest description of an image or a video.
pub const MAX_ALT_TEXT_BYTES: usize = 256;
pub const MIN_ALBUM_ITEMS: u8 = 2;
pub const MAX_ALBUM_ITEMS: u8 = 10;
/// Longest link of a preview.
pub const MAX_URL_BYTES: usize = 512;
pub const MAX_PREVIEW_TITLE_BYTES: usize = 200;
pub const MAX_PREVIEW_DESCRIPTION_BYTES: usize = 300;
pub const MAX_CHECKLIST_TITLE_BYTES: usize = 128;
pub const MAX_CHECKLIST_ITEM_BYTES: usize = 100;
/// Items of a new checklist; more come one by one.
pub const MAX_CHECKLIST_NEW_ITEMS: usize = 10;
/// Items a checklist ever numbers (adds included).
pub const MAX_CHECKLIST_ITEMS: u16 = 100;
pub const MAX_EVENT_TITLE_BYTES: usize = 128;
pub const MAX_EVENT_DESCRIPTION_BYTES: usize = 512;
pub const MAX_EVENT_PLACE_BYTES: usize = 128;
pub const MAX_NOTE_TITLE_BYTES: usize = 128;
/// Longest CRDT update in one message.
pub const MAX_NOTE_UPDATE_BYTES: usize = 1_024;
/// Operations in one whiteboard batch.
pub const MAX_BOARD_OPS: usize = 32;
/// Points in one stroke operation (an extension adds more).
pub const MAX_STROKE_POINTS: usize = 240;
pub const MAX_STROKE_WIDTH: u8 = 24;
pub const MIN_BOARD_TEXT_SIZE: u8 = 8;
pub const MAX_BOARD_TEXT_SIZE: u8 = 96;
pub const MAX_BOARD_TEXT_BYTES: usize = 256;

/// Marks the sender sets on a text or a file. The receiver's client
/// honours them; a modified client can ignore them. Also kept by the
/// message store (postcard): no field is ever skipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MessageFlags {
    /// No sound or vibration for the receiver.
    #[serde(default)]
    pub silent: bool,
    /// Show "Forwarded". The original author is never carried.
    #[serde(default)]
    pub forwarded: bool,
    /// Files only (image, video, voice): opened once, then removed.
    #[serde(default)]
    pub view_once: bool,
}

impl MessageFlags {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Place of an image or a video in an album: each item is a message of
/// its own, grouped by the message id of item 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct AlbumRef {
    pub first: MessageId,
    pub index: u8,
    pub count: u8,
}

/// What a file message carries besides the file (a voice memo's length
/// and waveform are in its manifest). Also kept by the message store
/// (postcard): no field is ever skipped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MediaMeta {
    #[serde(default)]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub alt_text: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub album: Option<AlbumRef>,
}

impl MediaMeta {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Pins (`pinned`) or unpins a message of a one-to-one conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Pin {
    pub target: MessageId,
    pub pinned: bool,
}

/// A preview of a link in one of the sender's texts, made by the sender's
/// app over Tor; the receiver never fetches anything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct LinkPreview {
    pub target: MessageId,
    /// `https://`, printable ASCII.
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub description: Option<String>,
    /// Manifest of the preview image (it holds the file key: never leaves
    /// the core).
    #[serde(skip)]
    pub image: Option<Vec<u8>>,
    /// The size range of the Kêr card (1 to 6); only with a Kêr link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub size_bucket: Option<u8>,
    /// The exact number of people, only when the card shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub count: Option<u32>,
}

/// Badges one gift carries at most.
pub const MAX_GIFT_ITEMS: usize = 8;
/// Length of a badge code.
pub const GIFT_CODE_LEN: usize = 16;
/// A gift's codes are erased this long after the day of its message.
pub const GIFT_LIFETIME_MS: u64 = 14 * 86_400_000;

/// A badge code: whoever holds it takes the badge. `Debug` hides it and it
/// is wiped when dropped. Serialized only into the encrypted vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GiftCode(pub [u8; GIFT_CODE_LEN]);

impl std::fmt::Debug for GiftCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GiftCode(..)")
    }
}

impl Drop for GiftCode {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// One badge of a gift.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct GiftItem {
    pub badge: String,
    /// Never leaves the core; `None` once used or erased, and in every
    /// view of a kept message.
    #[serde(skip)]
    pub code: Option<GiftCode>,
}

/// Badges an admin offers to a contact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct BadgeGift {
    /// In the order the admin chose.
    pub items: Vec<GiftItem>,
    /// Whether this device still holds codes to accept.
    #[serde(default)]
    pub open: bool,
}

/// An operation on a checklist. A list is named by the message id of its
/// `Create`, an item by its number: the created items first, then each
/// `Add` in feed order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ChecklistOp {
    Create { title: String, items: Vec<String>, others_add: bool, others_mark: bool },
    Add { list: MessageId, text: String },
    Mark { list: MessageId, item: u16, done: bool },
    Remove { list: MessageId, item: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum RsvpAnswer {
    Yes,
    Maybe,
    No,
}

impl RsvpAnswer {
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Yes => 1,
            Self::Maybe => 2,
            Self::No => 3,
        }
    }

    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Yes),
            2 => Some(Self::Maybe),
            3 => Some(Self::No),
            _ => None,
        }
    }
}

/// A planned event. Times are the sender's, in ms since 1970.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct EventDetails {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub description: Option<String>,
    pub starts_at_ms: u64,
    /// After `startsAtMs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub ends_at_ms: Option<u64>,
    pub all_day: bool,
    /// Free text, never looked up on a map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub place: Option<String>,
}

/// An operation on an event, named by the message id of its `Create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum EventOp {
    Create(EventDetails),
    Rsvp { event: MessageId, answer: RsvpAnswer },
    Cancel { event: MessageId },
}

/// An operation on a shared note, named by the message id of its
/// `Create`. Updates are CRDT updates, checked by the CRDT library.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum NoteOp {
    Create {
        title: String,
    },
    Update {
        note: MessageId,
        update: Vec<u8>,
    },
    /// The whole note as an attachment, whose manifest stays in the core.
    Snapshot {
        note: MessageId,
        #[serde(skip)]
        manifest: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum BoardTool {
    Pen,
    Marker,
    Line,
    Arrow,
    Rect,
    Ellipse,
}

impl BoardTool {
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Pen => 1,
            Self::Marker => 2,
            Self::Line => 3,
            Self::Arrow => 4,
            Self::Rect => 5,
            Self::Ellipse => 6,
        }
    }

    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Pen),
            2 => Some(Self::Marker),
            3 => Some(Self::Line),
            4 => Some(Self::Arrow),
            5 => Some(Self::Rect),
            6 => Some(Self::Ellipse),
            _ => None,
        }
    }
}

/// A point of the board, 0 to 65 535 on each axis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
pub struct BoardPoint(pub u16, pub u16);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Stroke {
    /// The sender's id for it, unique among its items on the board.
    pub id: u32,
    pub tool: BoardTool,
    /// `0xRRGGBB`.
    pub color: u32,
    /// 1 to 24.
    pub width: u8,
    /// 1 to 240.
    pub points: Vec<BoardPoint>,
}

/// An item of the board: its author (absent: the sender) and the
/// author's id for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct BoardItemRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub author: Option<MemberRef>,
    pub id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct BoardText {
    pub id: u32,
    pub color: u32,
    /// 8 to 96.
    pub size: u8,
    pub at: BoardPoint,
    /// 1 to 256 bytes.
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum BoardOp {
    Stroke(Stroke),
    /// More points of one of the sender's strokes.
    Extend { id: u32, points: Vec<BoardPoint> },
    Delete(BoardItemRef),
    Clear,
    Lock { locked: bool },
    Text(BoardText),
    /// The whole board as an attachment, whose manifest stays in the core.
    Snapshot {
        #[serde(skip)]
        manifest: Vec<u8>,
    },
    /// Asks a member to post a snapshot (a late joiner).
    SnapshotRequest,
}

/// A batch of whiteboard operations, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct BoardOps {
    /// Message id of the board's first batch; absent in that batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub board: Option<MessageId>,
    /// 1 to 32.
    pub ops: Vec<BoardOp>,
}

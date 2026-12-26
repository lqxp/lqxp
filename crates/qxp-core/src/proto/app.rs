//! Application messages, inside the MLS ciphertext (content
//! type and schema travel with the content).

use prost::Message;

/// Schema version of the [`AppMessage`] this client writes: it carries
/// the content type's registry number and body schema (`content_code`,
/// `content_schema`). A client that adds a field to this message must
/// raise the schema: receivers refuse unknown fields in the schemas they
/// know.
pub const APP_SCHEMA: u32 = 1;
/// Schema 1 plus `receipt`: written only on a message that carries one,
/// so every other message keeps the bytes of schema 1.
pub const APP_SCHEMA_RECEIPT: u32 = 2;

/// Bits of [`AppMessage::accepts`]. This one says the field is there: it is
/// always set, so the field is always written.
pub const ACCEPTS_WRITTEN: u32 = 1;
/// The sender's device wants to be told what others have read.
pub const ACCEPTS_SEEN: u32 = 1 << 1;
/// The sender's device wants typing signals.
pub const ACCEPTS_TYPING: u32 = 1 << 2;

/// Head of the feed as seen by the sender (gossip).
#[derive(Clone, PartialEq, Message)]
pub struct FeedHead {
    #[prost(uint32, tag = "1")]
    pub feed_id: u32,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(uint64, tag = "3")]
    pub tree_size: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub root: Vec<u8>,
}

/// Plaintext of every MLS application message.
#[derive(Clone, PartialEq, Message)]
pub struct AppMessage {
    #[prost(uint32, tag = "1")]
    pub schema: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
    /// 16 random bytes, never the name of the message: every device
    /// derives that ([`crate::message_id`]); deduplication after MLS
    /// authentication.
    #[prost(bytes = "vec", tag = "4")]
    pub msg_id: Vec<u8>,
    /// Sender clock, displayed only (untrusted).
    #[prost(uint64, tag = "5")]
    pub sent_at_ms: u64,
    #[prost(message, optional, tag = "6")]
    pub feed_head: Option<FeedHead>,
    /// Head of the transparency log as verified by the sender.
    #[prost(message, optional, tag = "7")]
    pub log_head: Option<LogHeadMsg>,
    /// `ContentType` registry number.
    #[prost(uint32, tag = "8")]
    pub content_code: u32,
    /// Version of the body's own layout.
    #[prost(uint32, tag = "9")]
    pub content_schema: u32,
    /// Number of this message among the sender's in the current epoch,
    /// from 0: a skipped one that never comes was withheld.
    #[prost(uint64, tag = "10")]
    pub counter: u64,
    /// A receipt carried by a message of another type (schema 2 only).
    #[prost(message, optional, tag = "11")]
    pub receipt: Option<ReceiptBody>,
    /// What the sending device wants from the others, `ACCEPTS_*`
    /// bits: in both schemas, on every message. A receiver ignores the bits
    /// it does not know.
    #[prost(uint32, tag = "12")]
    pub accepts: u32,
}

/// Size and root of a verified transparency log head (gossip).
#[derive(Clone, PartialEq, Message)]
pub struct LogHeadMsg {
    #[prost(uint64, tag = "1")]
    pub tree_size: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub root: Vec<u8>,
}

/// Profile body, content schema 1: the fields of the display profile a
/// contact may be shown. Absent field: not shared.
#[derive(Clone, PartialEq, Message)]
pub struct ProfileBody {
    #[prost(string, tag = "1")]
    pub display_name: String,
    #[prost(string, tag = "2")]
    pub bio: String,
    #[prost(string, tag = "3")]
    pub pronouns: String,
    /// `0xRRGGBB`; present even when black.
    #[prost(uint32, optional, tag = "4")]
    pub accent: Option<u32>,
    #[prost(message, optional, tag = "5")]
    pub status: Option<StatusMsg>,
    /// Badge proofs shown in this conversation ([`crate::badge`]), at
    /// most [`crate::content::MAX_SHOWN_BADGES`].
    #[prost(bytes = "vec", repeated, tag = "6")]
    pub badges: Vec<Vec<u8>>,
    /// Manifest of the avatar (`attachment::Manifest`, kind avatar, one
    /// object); empty when none is shared.
    #[prost(bytes = "vec", tag = "7")]
    pub avatar: Vec<u8>,
}

/// Body of the profile's second message (`ContentType::ProfileExtra`).
#[derive(Clone, PartialEq, Message)]
pub struct ProfileExtraBody {
    /// Manifest of the banner, like `ProfileBody::avatar`.
    #[prost(bytes = "vec", tag = "1")]
    pub banner: Vec<u8>,
    /// What stands under the description, in order, at most 32.
    #[prost(message, repeated, tag = "2")]
    pub blocks: Vec<ProfileBlockMsg>,
    /// How the blocks are arranged: 0 the pile. Any other number is kept,
    /// and drawn as the pile by a version that does not know it.
    #[prost(uint32, tag = "3")]
    pub layout: u32,
    /// Places and colours of the badges ([`crate::badge_look`]), at most 160
    /// bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub badge_look: Vec<u8>,
    /// The shape of the avatar: 0 the cookie with 9 sides, 1 round, 2 to 5
    /// the cookies with 4, 6, 7 and 12 sides. Any other number is kept, and
    /// drawn as 0 by a version that does not know it.
    #[prost(uint32, tag = "5")]
    pub picture_shape: u32,
}

/// One block of a profile page. A kind's content never changes: another
/// layout takes a new kind, which older versions keep and do not draw.
#[derive(Clone, PartialEq, Message)]
pub struct ProfileBlockMsg {
    /// 1 links ([`LinksBlockMsg`]), 2 voice hello ([`VoiceBlockMsg`]),
    /// 3 time zone (its name in ASCII), 4 friends in common, 5 Kêrs in
    /// common, 6 badges (no content for these three).
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub content: Vec<u8>,
}

/// 1 to 4 links.
#[derive(Clone, PartialEq, Message)]
pub struct LinksBlockMsg {
    #[prost(message, repeated, tag = "1")]
    pub links: Vec<ProfileLinkMsg>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ProfileLinkMsg {
    /// `https`, at most 128 bytes.
    #[prost(string, tag = "1")]
    pub url: String,
    /// At most 80 bytes, empty when the link has no name.
    #[prost(string, tag = "2")]
    pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct VoiceBlockMsg {
    /// Manifest of the recording (`attachment::Manifest`), an object of
    /// the profile kind like the avatar.
    #[prost(bytes = "vec", tag = "1")]
    pub manifest: Vec<u8>,
    /// Whole 20 ms frames, at most 15 000.
    #[prost(uint32, tag = "2")]
    pub duration_ms: u32,
    /// 48 heights.
    #[prost(bytes = "vec", tag = "3")]
    pub waveform: Vec<u8>,
}

/// A manual status inside [`ProfileBody`].
#[derive(Clone, PartialEq, Message)]
pub struct StatusMsg {
    /// 1 online, 2 idle, 3 do not disturb, 4 busy, 5 away. "Invisible" is
    /// never sent; another number reads as no status.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(string, tag = "2")]
    pub text: String,
    /// Seconds until the status clears, counted from the checkpoint that
    /// orders the message; 0: until changed.
    #[prost(uint32, tag = "3")]
    pub lifetime_s: u32,
}

/// Text body, content schema 1. `thread_root` is written only when it
/// differs from `reply_to` (a reply to the root of its thread omits it).
#[derive(Clone, PartialEq, Message)]
pub struct TextBody {
    #[prost(string, tag = "1")]
    pub body: String,
    /// `TextFormat`: 0 plain.
    #[prost(uint32, tag = "2")]
    pub format: u32,
    /// Message id (16 bytes) of the message answered, empty when none.
    #[prost(bytes = "vec", tag = "3")]
    pub reply_to: Vec<u8>,
    /// Message id of the first message of the thread, empty when it is
    /// `reply_to` or when there is no reply.
    #[prost(bytes = "vec", tag = "4")]
    pub thread_root: Vec<u8>,
    /// Contact key hashes of the mentioned members, strictly increasing.
    #[prost(bytes = "vec", repeated, tag = "5")]
    pub mentions: Vec<Vec<u8>>,
    /// `@everyone`; honoured only from a member allowed to manage the
    /// group policy.
    #[prost(bool, tag = "6")]
    pub everyone: bool,
    /// Schema 2 only: [`flag`] bits; a schema 2 text sets a flag or is
    /// Markdown (`format` 1).
    #[prost(uint32, tag = "7")]
    pub flags: u32,
}

/// Bits of `flags` in [`TextBody`] and [`AttachmentMsg`].
pub mod flag {
    /// The receiver's client makes no sound for it.
    pub const SILENT: u32 = 1;
    /// Forwarded from another conversation; who wrote it first is not said.
    pub const FORWARDED: u32 = 2;
    /// Attachments only: opened once, then removed by the receiver's client.
    pub const VIEW_ONCE: u32 = 4;
}

/// Edit body, content schema 1.
#[derive(Clone, PartialEq, Message)]
pub struct EditBody {
    /// Message id (16 bytes) of the original message.
    #[prost(bytes = "vec", tag = "1")]
    pub target: Vec<u8>,
    #[prost(string, tag = "2")]
    pub body: String,
}

/// Delete-for-everyone body, content schema 1.
#[derive(Clone, PartialEq, Message)]
pub struct DeleteBody {
    /// Message ids (16 bytes each) of the sender's messages, 1 to 16,
    /// distinct.
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub targets: Vec<Vec<u8>>,
}

/// Reaction body, content schema 1.
#[derive(Clone, PartialEq, Message)]
pub struct ReactionBody {
    /// Message id (16 bytes) of the message reacted to.
    #[prost(bytes = "vec", tag = "1")]
    pub target: Vec<u8>,
    /// One fully-qualified RGI emoji.
    #[prost(string, tag = "2")]
    pub emoji: String,
    /// True to add the reaction, false to remove it.
    #[prost(bool, tag = "3")]
    pub add: bool,
}

/// Receipt body, content schema 1: what the sender has received and what
/// it has read, each named by the newest message it covers in feed order,
/// never one of the sender's own. Empty means absent; at least one is set.
#[derive(Clone, PartialEq, Message)]
pub struct ReceiptBody {
    #[prost(bytes = "vec", tag = "1")]
    pub delivered_up_to: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub read_up_to: Vec<u8>,
}

/// Disappearing-message timer change, content schema 1.
#[derive(Clone, PartialEq, Message)]
pub struct ExpiryChangeBody {
    /// `ExpiryTimer::code`: 0 off, 1 one minute … 7 four weeks.
    #[prost(uint32, tag = "1")]
    pub timer: u32,
}

/// Attachment body, schema 1: the manifest of the file and, for an image or
/// a video, the manifest of its preview (a small image of its own, with
/// its own replicas). Both in the fixed layout of `attachment::Manifest`.
#[derive(Clone, PartialEq, Message)]
pub struct AttachmentMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub manifest: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub thumbnail: Vec<u8>,
    /// Schema 2 only, like the fields below: [`flag`] bits. A schema 2
    /// body sets at least one of them.
    #[prost(uint32, tag = "3")]
    pub flags: u32,
    /// Description of an image or a video, written by the sender.
    #[prost(string, tag = "4")]
    pub alt_text: String,
    #[prost(message, optional, tag = "5")]
    pub album: Option<AlbumMsg>,
}

/// Place of an image or a video in an album: each item is its own
/// message; `first` is the message id of item 0, empty in item 0 itself.
#[derive(Clone, PartialEq, Message)]
pub struct AlbumMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub first: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub index: u32,
    #[prost(uint32, tag = "3")]
    pub count: u32,
}

/// Pin body, content schema 1: pins or unpins a message of a one-to-one
/// conversation (groups use the group events).
#[derive(Clone, PartialEq, Message)]
pub struct PinBody {
    #[prost(bytes = "vec", tag = "1")]
    pub target: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub pinned: bool,
}

/// Link preview body, content schema 1: made by the sender's app (the
/// receiver never fetches the link) for one of the sender's texts.
#[derive(Clone, PartialEq, Message)]
pub struct LinkPreviewBody {
    #[prost(bytes = "vec", tag = "1")]
    pub target: Vec<u8>,
    #[prost(string, tag = "2")]
    pub url: String,
    #[prost(string, tag = "3")]
    pub title: String,
    #[prost(string, tag = "4")]
    pub description: String,
    /// Manifest of a small image, empty when none.
    #[prost(bytes = "vec", tag = "5")]
    pub image: Vec<u8>,
    /// Kêr links only: the card's size range, 1 to 6.
    #[prost(uint32, tag = "6")]
    pub size_bucket: u32,
    /// Kêr links only, with a range: the exact number.
    #[prost(uint32, tag = "7")]
    pub count: u32,
}

/// Badge gift body, content schema 1. No derived `Debug`: it holds codes.
#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
pub struct BadgeGiftBody {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<BadgeGiftItem>,
}

#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
pub struct BadgeGiftItem {
    #[prost(string, tag = "1")]
    pub badge: String,
    #[prost(bytes = "vec", tag = "2")]
    pub code: Vec<u8>,
}

impl core::fmt::Debug for BadgeGiftBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BadgeGiftBody({} items)", self.items.len())
    }
}

impl core::fmt::Debug for BadgeGiftItem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BadgeGiftItem({})", self.badge)
    }
}

/// Checklist body, content schema 1. Lists and items are named by the
/// message id of the creating message and by item number (creation
/// items first, then each add in feed order).
#[derive(Clone, PartialEq, Message)]
pub struct ChecklistMsg {
    #[prost(oneof = "checklist_msg::Op", tags = "1, 2, 3, 4")]
    pub op: Option<checklist_msg::Op>,
}

pub mod checklist_msg {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Op {
        #[prost(message, tag = "1")]
        Create(super::ChecklistCreateMsg),
        #[prost(message, tag = "2")]
        Add(super::ChecklistAddMsg),
        #[prost(message, tag = "3")]
        Mark(super::ChecklistMarkMsg),
        #[prost(message, tag = "4")]
        Remove(super::ChecklistItemMsg),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct ChecklistCreateMsg {
    #[prost(string, tag = "1")]
    pub title: String,
    #[prost(string, repeated, tag = "2")]
    pub items: Vec<String>,
    /// Other members may add items.
    #[prost(bool, tag = "3")]
    pub others_add: bool,
    /// Other members may tick items.
    #[prost(bool, tag = "4")]
    pub others_mark: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ChecklistAddMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub list: Vec<u8>,
    #[prost(string, tag = "2")]
    pub text: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ChecklistMarkMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub list: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub item: u32,
    #[prost(bool, tag = "3")]
    pub done: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ChecklistItemMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub list: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub item: u32,
}

/// Event body, content schema 1.
#[derive(Clone, PartialEq, Message)]
pub struct EventMsg {
    #[prost(oneof = "event_msg::Op", tags = "1, 2, 3")]
    pub op: Option<event_msg::Op>,
}

pub mod event_msg {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Op {
        #[prost(message, tag = "1")]
        Create(super::EventCreateMsg),
        #[prost(message, tag = "2")]
        Rsvp(super::EventRsvpMsg),
        /// Message id of the event.
        #[prost(bytes = "vec", tag = "3")]
        Cancel(Vec<u8>),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct EventCreateMsg {
    #[prost(string, tag = "1")]
    pub title: String,
    #[prost(string, tag = "2")]
    pub description: String,
    #[prost(uint64, tag = "3")]
    pub starts_at_ms: u64,
    /// 0: no end.
    #[prost(uint64, tag = "4")]
    pub ends_at_ms: u64,
    #[prost(bool, tag = "5")]
    pub all_day: bool,
    /// Free text, never looked up.
    #[prost(string, tag = "6")]
    pub place: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct EventRsvpMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub event: Vec<u8>,
    /// 1 yes, 2 maybe, 3 no.
    #[prost(uint32, tag = "2")]
    pub answer: u32,
}

/// Shared note body, content schema 1. The note's text is a CRDT whose
/// updates travel here as they are; the CRDT library checks them.
#[derive(Clone, PartialEq, Message)]
pub struct SharedNoteMsg {
    #[prost(oneof = "shared_note_msg::Op", tags = "1, 2, 3")]
    pub op: Option<shared_note_msg::Op>,
}

pub mod shared_note_msg {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Op {
        /// Title of a new note.
        #[prost(string, tag = "1")]
        Create(String),
        #[prost(message, tag = "2")]
        Update(super::NoteUpdateMsg),
        #[prost(message, tag = "3")]
        Snapshot(super::NoteSnapshotMsg),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct NoteUpdateMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub note: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub update: Vec<u8>,
}

/// The whole note as an attachment, for members who join later.
#[derive(Clone, PartialEq, Message)]
pub struct NoteSnapshotMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub note: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub manifest: Vec<u8>,
}

/// Whiteboard body, content schema 1: a batch of operations on one board,
/// in order. Also the payload of a whiteboard frame on a call's data path.
#[derive(Clone, PartialEq, Message)]
pub struct WhiteboardMsg {
    /// Message id of the board's first batch; empty in that batch.
    #[prost(bytes = "vec", tag = "1")]
    pub board: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub ops: Vec<WhiteboardOpMsg>,
}

#[derive(Clone, PartialEq, Message)]
pub struct WhiteboardOpMsg {
    #[prost(oneof = "whiteboard_op_msg::Op", tags = "1, 2, 3, 4, 5, 6, 7, 8")]
    pub op: Option<whiteboard_op_msg::Op>,
}

pub mod whiteboard_op_msg {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Op {
        #[prost(message, tag = "1")]
        Stroke(super::StrokeMsg),
        /// More points of one of the sender's strokes (`tool`, `color`,
        /// `width` zero).
        #[prost(message, tag = "2")]
        Extend(super::StrokeMsg),
        #[prost(message, tag = "3")]
        Delete(super::ItemRefMsg),
        /// Always true.
        #[prost(bool, tag = "4")]
        Clear(bool),
        #[prost(bool, tag = "5")]
        Lock(bool),
        #[prost(message, tag = "6")]
        Text(super::BoardTextMsg),
        /// Manifest of the whole board as an attachment, for late joiners.
        #[prost(bytes = "vec", tag = "7")]
        Snapshot(Vec<u8>),
        /// Always true: asks a member to post a snapshot.
        #[prost(bool, tag = "8")]
        SnapshotRequest(bool),
    }
}

/// A freehand stroke or a shape. Points are big-endian `u16` pairs, x
/// then y, 0 to 65 535 across the board.
#[derive(Clone, PartialEq, Message)]
pub struct StrokeMsg {
    /// Chosen by the sender, unique among its items on the board.
    #[prost(uint32, tag = "1")]
    pub id: u32,
    /// 1 pen, 2 marker, 3 line, 4 arrow, 5 rectangle, 6 ellipse.
    #[prost(uint32, tag = "2")]
    pub tool: u32,
    /// `0xRRGGBB`.
    #[prost(uint32, tag = "3")]
    pub color: u32,
    /// 1 to 24.
    #[prost(uint32, tag = "4")]
    pub width: u32,
    #[prost(bytes = "vec", tag = "5")]
    pub points: Vec<u8>,
}

/// An item of the board: its author's contact key hash (empty for the
/// sender) and the author's id for it.
#[derive(Clone, PartialEq, Message)]
pub struct ItemRefMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub author: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub id: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct BoardTextMsg {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(uint32, tag = "2")]
    pub color: u32,
    /// 8 to 96.
    #[prost(uint32, tag = "3")]
    pub size: u32,
    #[prost(uint32, tag = "4")]
    pub x: u32,
    #[prost(uint32, tag = "5")]
    pub y: u32,
    #[prost(string, tag = "6")]
    pub text: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct GroupEventMsg {
    #[prost(oneof = "group_event_msg::Event", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11")]
    pub event: Option<group_event_msg::Event>,
}

pub mod group_event_msg {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Event {
        #[prost(message, tag = "1")]
        Metadata(super::GroupMetadataMsg),
        #[prost(message, tag = "2")]
        Mute(super::MuteMsg),
        #[prost(bytes = "vec", tag = "3")]
        Unmute(Vec<u8>),
        #[prost(message, tag = "4")]
        ModeratorDelete(super::MessageIdsMsg),
        #[prost(bytes = "vec", tag = "5")]
        BanEntry(Vec<u8>),
        #[prost(bytes = "vec", tag = "6")]
        Unban(Vec<u8>),
        #[prost(message, tag = "7")]
        InviteCreated(super::InviteCreatedMsg),
        #[prost(bytes = "vec", tag = "8")]
        InviteRevoked(Vec<u8>),
        #[prost(bytes = "vec", tag = "9")]
        Pin(Vec<u8>),
        #[prost(message, tag = "10")]
        Invitation(super::GroupInvitationMsg),
        #[prost(bytes = "vec", tag = "11")]
        Unpin(Vec<u8>),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct GroupMetadataMsg {
    #[prost(string, tag = "1")]
    pub title: String,
    #[prost(string, tag = "2")]
    pub description: String,
    /// Manifest of the group's image (one avatar object); empty: none.
    #[prost(bytes = "vec", tag = "3")]
    pub icon: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct MuteMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub member: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub until_ms: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct MessageIdsMsg {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub ids: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct InviteCreatedMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub invite_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub secret: Vec<u8>,
    /// 0: unlimited.
    #[prost(uint32, tag = "3")]
    pub uses: u32,
    #[prost(bool, tag = "4")]
    pub approval: bool,
    #[prost(uint32, tag = "5")]
    pub expires_day: u32,
}

/// A direct invitation, sent in a one-to-one conversation.
#[derive(Clone, PartialEq, Message)]
pub struct GroupInvitationMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub link: Vec<u8>,
    #[prost(string, tag = "2")]
    pub title: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PollCreateMsg {
    #[prost(string, tag = "1")]
    pub question: String,
    #[prost(string, repeated, tag = "2")]
    pub options: Vec<String>,
    #[prost(bool, tag = "3")]
    pub multi: bool,
    /// 0: no closing day.
    #[prost(uint32, tag = "4")]
    pub closes_at_day: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PollVoteMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub poll: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub choices: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PollCloseMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub poll: Vec<u8>,
}

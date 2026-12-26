//! Application content inside the MLS ciphertext: the one recognizer of
//! [`proto::AppMessage`] ([`decode`]) and the encoder of what this client
//! sends ([`app_message`]).
//!
//! A message is read whole or refused. Refused ([`Rejected`]): anything
//! that is not the canonical Protobuf encoding of a schema this client
//! knows, or a known body that does not parse. Read but not understood
//! ([`AppContent::Unsupported`]): a content type, body schema or message
//! schema of a newer client; the user sees "update to read" instead of
//! nothing.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use prost::Message as _;

use crate::badge::valid_badge;
use crate::badge_look::BadgeLook;
use crate::CoreError;
use crate::attachment::{FileKind, Manifest, SizeClass, VOICE_FRAME_US};
use crate::bundle::{Manifest as BundleManifest, MANIFEST_LEN};
use crate::call::machine::Answer;
use crate::call::closed::{GRANT_LEN, REQUEST_KEY_LEN};
use crate::call::host::HostControl;
use crate::call::CallNonce;
use crate::client::messaging::msg_to_ref;
use crate::envelope::ObjectRef;
use crate::model::{
    AlbumRef, BoardItemRef, BoardOp, BoardOps, BoardPoint, BoardText, BoardTool, ChecklistOp, EventDetails, EventOp,
    BadgeGift, GiftCode, GiftItem, MAX_GIFT_ITEMS, LinkPreview, MediaMeta, MessageFlags, NoteOp, Pin, RsvpAnswer, Stroke, MAX_ALBUM_ITEMS,
    MAX_ALT_TEXT_BYTES, MAX_BOARD_OPS, MAX_BOARD_TEXT_BYTES, MAX_BOARD_TEXT_SIZE, MAX_CHECKLIST_ITEMS,
    MAX_CHECKLIST_ITEM_BYTES, MAX_CHECKLIST_NEW_ITEMS, MAX_CHECKLIST_TITLE_BYTES, MAX_EVENT_DESCRIPTION_BYTES,
    MAX_EVENT_PLACE_BYTES, MAX_EVENT_TITLE_BYTES, MAX_NOTE_TITLE_BYTES, MAX_NOTE_UPDATE_BYTES,
    MAX_PREVIEW_DESCRIPTION_BYTES, MAX_PREVIEW_TITLE_BYTES, MAX_STROKE_POINTS, MAX_STROKE_WIDTH, MAX_URL_BYTES,
    MIN_ALBUM_ITEMS, MIN_BOARD_TEXT_SIZE,
};
use crate::model::{
    AppContent, CallId, CallMedia, ContactKeyId, ContentType, Day, Delete, Edit, Emoji, ExpiryChange, ExpiryTimer,
    GroupEvent, GroupLinkSecret, InviteId, InviteSecret, MemberRef, MessageId, PollClose, PollCreate, PollVote,
    NamedLink, ProfileBlock, ProfileContent, ProfileExtraContent, ProfileLink, Reaction, Receipt, SeedColor, SentId, SharedVoice, StatusContent, StatusKind, Text, TimeZone,
    TextFormat, MAX_BIO_BYTES, MAX_DELETE_TARGETS, MAX_DESCRIPTION_BYTES, MAX_DISPLAY_NAME_CHARS, MAX_MENTIONS,
    MAX_LINK_NAME_BYTES, MAX_OPTION_BYTES, MAX_POLL_OPTIONS, MAX_PROFILE_BLOCKS, MAX_PROFILE_LINKS, VOICE_HELLO_MAX_MS, VOICE_HELLO_WAVES, MAX_PRONOUNS_BYTES, MAX_QUESTION_BYTES, MAX_STATUS_MS,
    MAX_STATUS_TEXT_BYTES, MAX_TITLE_BYTES, MIN_POLL_OPTIONS, RESERVED_REPORT,
};
use crate::proto;
use crate::proto::group_event_msg::Event;
use crate::proto::{checklist_msg, event_msg, flag, shared_note_msg, whiteboard_op_msg};

/// Longest text (UTF-8 bytes).
pub const MAX_TEXT_BYTES: usize = 1024;
/// Longest body of a known content type: the longest text with its
/// framing and two message ids (3 + 2 × 18 bytes) and some margin (an
/// edit is the same text and one id). Such a
/// body, with the ML-DSA-44 signature of its MLS message, still fits one
/// envelope (`largest_bodies_fit_one_envelope`).
pub const MAX_CONTENT_BYTES: usize = MAX_TEXT_BYTES + 64;
/// Encoding of the largest poll (a 300-byte question, ten 100-byte
/// options, a closing day): longer than a text, it still fits one
/// envelope (`largest_bodies_fit_one_envelope`).
pub const MAX_POLL_BODY_BYTES: usize = 1_331;
/// Badge proofs one profile carries: two fit next to the longest name.
pub const MAX_SHOWN_BADGES: usize = 2;
/// The only type an avatar or banner is shown in (the receiver checks the
/// bytes too); a fixed type also keeps the largest profile in one envelope.
pub const AVATAR_MIME: &str = "image/webp";
/// Encoding of the largest profile (every field at its bound, an avatar
/// manifest and two badge proofs): longer than a text, it still fits one
/// envelope (`largest_bodies_fit_one_envelope`).
pub const MAX_PROFILE_BODY_BYTES: usize = 1_378;
/// Longest second profile message (a banner and the blocks); one envelope
/// too. The kinds known today and the badges reach 1 362 bytes
/// together.
pub const MAX_PROFILE_EXTRA_BODY_BYTES: usize = MAX_PROFILE_BODY_BYTES;
/// Type of a voice hello's object: one `QXVM` memo ([`crate::attachment::pack_voice`]).
pub const VOICE_HELLO_MIME: &str = "audio/opus";
/// Longest body of the feature types (pins, link previews, checklists,
/// events, shared notes, whiteboards) and of an attachment of schema 2:
/// the poll bound, which fits one envelope
/// (`largest_bodies_fit_one_envelope`).
pub const MAX_FEATURE_BODY_BYTES: usize = MAX_POLL_BODY_BYTES;
/// Encoding of the largest call message: a closed call's key request or
/// grant, which carries an X-Wing key (`call::closed`). The poll bound,
/// which fits one envelope (`largest_bodies_fit_one_envelope`).
pub const MAX_CALL_BODY_BYTES: usize = MAX_POLL_BODY_BYTES;
/// Encoding of the largest badge gift: eight items of 54 bytes.
pub const MAX_GIFT_BODY_BYTES: usize = MAX_GIFT_ITEMS * 54;

/// Why an application message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// Not a Protobuf `AppMessage`, or not its canonical encoding (unknown
    /// or repeated field, non-minimal varint, explicit default value).
    Encoding,
    /// `msg_id` is not 16 bytes.
    MessageId,
    /// Header fields that do not match the message schema: an unknown
    /// schema, a zero or out-of-range code.
    Header,
    /// A body of a known type and schema that does not parse.
    Body,
    /// A body of a known type longer than its limit ([`max_body`]), a
    /// text longer than [`MAX_TEXT_BYTES`], a profile field over its bound.
    TooLarge,
    /// A reply whose message ids are not 16 bytes, that answers itself,
    /// names a thread without answering a message, or writes its thread
    /// root when it is the message answered (not canonical); an edit or
    /// reaction whose target is not 16 bytes or is the message itself; a
    /// receipt position likewise.
    Reference,
    /// A reply whose thread differs from the thread of the message it
    /// answers (checked where that message is known).
    ThreadMismatch,
    /// A reaction that is not exactly one fully-qualified RGI emoji.
    Emoji,
    /// An edit or reaction whose target this conversation does not have.
    UnknownTarget,
    /// An edit of a message its sender did not write: the sender leaf or
    /// the contact key differs from the target's author.
    NotAuthor,
    /// An edit of something other than a text.
    NotEditable,
    /// An edit ordered more than [`EDIT_WINDOW_MS`] after its target.
    EditWindowClosed,
    /// An edit beyond [`MAX_EDITS`] for one message.
    TooManyEdits,
    /// A reaction with a new emoji on a message that already has
    /// [`MAX_REACTION_EMOJI`] distinct ones.
    TooManyReactions,
    /// A receipt naming a message of its own sender.
    NotOwnMessage,
    /// A receipt in a conversation of more than `MAX_RECEIPT_DEVICES`
    /// devices.
    LargeGroup,
}

/// An edit is accepted when the checkpoint that orders it is at most this
/// long after the one that ordered its target.
pub const EDIT_WINDOW_MS: u64 = 24 * 3_600_000;
/// Edits kept per message: bounds the history to 10 texts of 1 024 bytes.
pub const MAX_EDITS: usize = 10;
/// Distinct emoji per message, all authors together: a reaction flood
/// costs at most this many chips (and two authors in a one-to-one
/// conversation, 128 reactions).
pub const MAX_REACTION_EMOJI: usize = 64;

/// A recognized application message.
#[derive(Clone, Debug, PartialEq)]
pub struct Incoming<Id = MessageId> {
    /// Its name here and in every reference to it ([`decode_as`]); only
    /// the id sent when it was not named ([`decode_unnamed`]).
    pub msg_id: Id,
    /// Sender clock, displayed only.
    pub sent_at_ms: u64,
    /// Heads gossiped by the sender; absent for a message schema this
    /// client does not know.
    pub feed_head: Option<proto::FeedHead>,
    pub log_head: Option<proto::LogHeadMsg>,
    /// A receipt carried beside the body (message schema 2).
    pub receipt: Option<Receipt>,
    /// What the sending device wants, as the `ACCEPTS_*` bits this client
    /// knows; `None` when the message does not say.
    pub accepts: Option<u32>,
    pub body: Body,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Content(AppContent),
    /// Pointer to the object that carries an MLS commit.
    Handshake(ObjectRef),
    /// A file: manifests that decoded, kept as bytes (they hold the file
    /// keys and never leave the core).
    Attachment(AttachmentBody),
    /// Ringing, answer or hang-up of a call; never shown as a message.
    Call(CallControl),
    /// Manifest of the chunked bundle that carries an MLS commit (handshake
    /// schema 2); each member reads the replica assigned to its leaf.
    HandshakeBundle(BundleManifest),
}

/// Longest ring an invitation may ask for.
pub const MAX_RING_MS: u32 = 120_000;

/// An invitation to a call. The capability is derived from the nonce in
/// the conversation's epoch `epoch`, so only members of that epoch can
/// join and an invitation read in another epoch cannot ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallInvite {
    pub nonce: CallNonce,
    pub epoch: u64,
    pub media: CallMedia,
    pub ring_ms: u32,
    /// Members wait until a host admits them (group calls).
    pub waiting_room: bool,
}

/// A call control message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallControl {
    Invite(CallInvite),
    Answer(Answer, CallId),
    /// A group call's waiting room, mute-all and removal.
    Host(HostControl, CallId),
    /// The capability of a closed group call, asked and granted.
    Key(CallKey, CallId),
}

/// Key messages of a closed call (`call::closed`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallKey {
    /// The sender's request key, for the capability of `rotation`.
    Request { key: Box<[u8; REQUEST_KEY_LEN]>, rotation: u64 },
    /// The capability of `rotation` sealed to the request key named.
    Grant { request: [u8; 32], rotation: u64, sealed: Vec<u8> },
}

impl CallControl {
    /// Body schema 1.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        use proto::call_kind as k;
        let message = match self {
            Self::Invite(invite) => proto::CallMessage {
                kind: k::INVITE,
                nonce: invite.nonce.0.to_vec(),
                call_ref: Vec::new(),
                media: u32::from(invite.media.mask()),
                ring_ms: invite.ring_ms,
                epoch: invite.epoch,
                member: Vec::new(),
                waiting_room: invite.waiting_room,
                ..proto::CallMessage::default()
            },
            Self::Key(CallKey::Request { key, rotation }, id) => proto::CallMessage {
                kind: k::KEY_REQUEST,
                call_ref: id.as_bytes().to_vec(),
                key: key.to_vec(),
                rotation: *rotation,
                ..proto::CallMessage::default()
            },
            Self::Key(CallKey::Grant { request, rotation, sealed }, id) => proto::CallMessage {
                kind: k::KEY_GRANT,
                call_ref: id.as_bytes().to_vec(),
                key: sealed.clone(),
                rotation: *rotation,
                request: request.to_vec(),
                ..proto::CallMessage::default()
            },
            Self::Host(control, id) => {
                let (kind, member) = match control {
                    HostControl::JoinRequest => (k::JOIN_REQUEST, None),
                    HostControl::Admit(m) => (k::ADMIT, Some(m)),
                    HostControl::Deny(m) => (k::DENY, Some(m)),
                    HostControl::MuteAll => (k::MUTE_ALL, None),
                    HostControl::Remove(m) => (k::REMOVE, Some(m)),
                };
                proto::CallMessage {
                    kind,
                    call_ref: id.as_bytes().to_vec(),
                    member: member.map(|m| m.0.as_bytes().to_vec()).unwrap_or_default(),
                    ..proto::CallMessage::default()
                }
            }
            Self::Answer(answer, id) => proto::CallMessage {
                kind: match answer {
                    Answer::Accept => k::ACCEPT,
                    Answer::Decline => k::DECLINE,
                    Answer::Cancel => k::CANCEL,
                    Answer::Leave => k::LEAVE,
                },
                nonce: Vec::new(),
                call_ref: id.as_bytes().to_vec(),
                media: 0,
                ring_ms: 0,
                epoch: 0,
                member: Vec::new(),
                waiting_room: false,
                ..proto::CallMessage::default()
            },
        };
        message.encode_to_vec()
    }

    fn decode(body: &[u8]) -> Option<Self> {
        use proto::call_kind as k;
        let m: proto::CallMessage = canonical(body)?;
        if m.kind == k::INVITE {
            let nonce: [u8; 32] = m.nonce.try_into().ok()?;
            let media = CallMedia::from_mask(u8::try_from(m.media).ok()?)?;
            let keyed = !m.key.is_empty() || m.rotation != 0 || !m.request.is_empty();
            if keyed || !m.call_ref.is_empty() || !m.member.is_empty() || m.ring_ms == 0 || m.ring_ms > MAX_RING_MS {
                return None;
            }
            let invite = CallInvite { nonce: CallNonce(nonce), epoch: m.epoch, media, ring_ms: m.ring_ms, waiting_room: m.waiting_room };
            return Some(Self::Invite(invite));
        }
        if !m.nonce.is_empty() || m.media != 0 || m.ring_ms != 0 || m.epoch != 0 || m.waiting_room {
            return None;
        }
        let id = CallId::from_slice(&m.call_ref).ok()?;
        match m.kind {
            k::KEY_REQUEST if m.member.is_empty() && m.request.is_empty() => {
                let key: Box<[u8; REQUEST_KEY_LEN]> = m.key.into_boxed_slice().try_into().ok()?;
                return Some(Self::Key(CallKey::Request { key, rotation: m.rotation }, id));
            }
            k::KEY_GRANT if m.member.is_empty() && m.key.len() == GRANT_LEN => {
                let request = m.request.try_into().ok()?;
                return Some(Self::Key(CallKey::Grant { request, rotation: m.rotation, sealed: m.key }, id));
            }
            k::KEY_REQUEST | k::KEY_GRANT => return None,
            _ if !m.key.is_empty() || m.rotation != 0 || !m.request.is_empty() => return None,
            _ => {}
        }
        let member = || ContactKeyId::from_slice(&m.member).ok().map(MemberRef);
        let host = match m.kind {
            k::JOIN_REQUEST | k::MUTE_ALL if !m.member.is_empty() => return None,
            k::JOIN_REQUEST => Some(HostControl::JoinRequest),
            k::MUTE_ALL => Some(HostControl::MuteAll),
            k::ADMIT => Some(HostControl::Admit(member()?)),
            k::DENY => Some(HostControl::Deny(member()?)),
            k::REMOVE => Some(HostControl::Remove(member()?)),
            _ => None,
        };
        if let Some(control) = host {
            return Some(Self::Host(control, id));
        }
        if !m.member.is_empty() {
            return None;
        }
        let answer = match m.kind {
            k::ACCEPT => Answer::Accept,
            k::DECLINE => Answer::Decline,
            k::CANCEL => Answer::Cancel,
            k::LEAVE => Answer::Leave,
            _ => return None,
        };
        Some(Self::Answer(answer, id))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentBody {
    pub manifest: Vec<u8>,
    pub thumbnail: Option<Vec<u8>>,
    pub flags: MessageFlags,
    pub meta: MediaMeta,
}

impl core::fmt::Debug for AttachmentBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttachmentBody")
            .field("thumbnail", &self.thumbnail.is_some())
            .field("flags", &self.flags)
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

/// Attachment body, schema 1. Only a file sent as `Avatar` (profiles) is
/// refused here; a preview is a small image, and only images and videos
/// have one.
#[must_use]
pub fn attachment_body(manifest: &Manifest, thumbnail: Option<&Manifest>) -> Vec<u8> {
    attachment_body_with(manifest, thumbnail, MessageFlags::default(), &MediaMeta::default())
}

/// Attachment body with marks and media metadata: schema
/// [`ATTACHMENT_SCHEMA_EXTRAS`] when any is set ([`attachment_schema`]),
/// else the same bytes as [`attachment_body`].
#[must_use]
pub fn attachment_body_with(manifest: &Manifest, thumbnail: Option<&Manifest>, flags: MessageFlags, meta: &MediaMeta) -> Vec<u8> {
    proto::encode(&proto::AttachmentMsg {
        manifest: manifest.encode().to_vec(),
        thumbnail: thumbnail.map(|t| t.encode().to_vec()).unwrap_or_default(),
        flags: flag_bits(flags),
        alt_text: meta.alt_text.clone().unwrap_or_default(),
        album: meta.album.map(|a| proto::AlbumMsg {
            first: if a.index == 0 { Vec::new() } else { a.first.as_bytes().to_vec() },
            index: u32::from(a.index),
            count: u32::from(a.count),
        }),
    })
}

/// Schema of an attachment body with these marks and metadata.
#[must_use]
pub fn attachment_schema(flags: MessageFlags, meta: &MediaMeta) -> u16 {
    if flags.is_empty() && meta.is_empty() {
        1
    } else {
        ATTACHMENT_SCHEMA_EXTRAS
    }
}

fn flag_bits(flags: MessageFlags) -> u32 {
    (if flags.silent { flag::SILENT } else { 0 })
        | (if flags.forwarded { flag::FORWARDED } else { 0 })
        | (if flags.view_once { flag::VIEW_ONCE } else { 0 })
}

/// Flags of a body, `None` for a bit outside `allowed`.
fn flags_of(bits: u32, allowed: u32) -> Option<MessageFlags> {
    (bits & !allowed == 0).then_some(MessageFlags {
        silent: bits & flag::SILENT != 0,
        forwarded: bits & flag::FORWARDED != 0,
        view_once: bits & flag::VIEW_ONCE != 0,
    })
}

/// Bounded optional text: empty is absent.
fn optional_text(field: String, max: usize) -> Result<Option<String>, Rejected> {
    match field.len() {
        0 => Ok(None),
        n if n > max => Err(Rejected::TooLarge),
        _ => Ok(Some(field)),
    }
}

/// Bounded text that must be there.
fn required_text(field: String, max: usize) -> Result<String, Rejected> {
    optional_text(field, max)?.ok_or(Rejected::Body)
}

fn decode_attachment(body: &[u8], schema: u16, msg_id: MessageId) -> Result<AttachmentBody, Rejected> {
    let msg: proto::AttachmentMsg = canonical(body).ok_or(Rejected::Body)?;
    let manifest = Manifest::decode(&msg.manifest).map_err(|_| Rejected::Body)?;
    if manifest.kind() == FileKind::Avatar {
        return Err(Rejected::Body);
    }
    let thumbnail = if msg.thumbnail.is_empty() {
        None
    } else {
        let thumb = Manifest::decode(&msg.thumbnail).map_err(|_| Rejected::Body)?;
        let previewable = matches!(manifest.kind(), FileKind::Image | FileKind::Video);
        if !previewable || thumb.kind() != FileKind::Image || thumb.size_class() != SizeClass::Small {
            return Err(Rejected::Body);
        }
        Some(msg.thumbnail)
    };
    let flags = flags_of(msg.flags, flag::SILENT | flag::FORWARDED | flag::VIEW_ONCE).ok_or(Rejected::Body)?;
    let kind = manifest.kind();
    let visual = matches!(kind, FileKind::Image | FileKind::Video);
    if flags.view_once && !(visual || kind == FileKind::Voice) {
        return Err(Rejected::Body);
    }
    let alt_text = optional_text(msg.alt_text, MAX_ALT_TEXT_BYTES)?;
    if alt_text.is_some() && !visual {
        return Err(Rejected::Body);
    }
    let album = match msg.album {
        None => None,
        Some(a) => {
            let count = u8::try_from(a.count).ok().filter(|c| (MIN_ALBUM_ITEMS..=MAX_ALBUM_ITEMS).contains(c));
            let index = u8::try_from(a.index).ok();
            let (Some(count), Some(index)) = (count, index) else { return Err(Rejected::Body) };
            if !visual || index >= count {
                return Err(Rejected::Body);
            }
            // Item 0 is the album's own id and does not write it.
            let first = match (index, a.first.is_empty()) {
                (0, true) => msg_id,
                (0, false) | (_, true) => return Err(Rejected::Reference),
                (_, false) => target(&a.first, msg_id)?,
            };
            Some(AlbumRef { first, index, count })
        }
    };
    let meta = MediaMeta { alt_text, album };
    // One encoding per content: schema 1 has no extras, schema 2 has some.
    if attachment_schema(flags, &meta) != schema {
        return Err(Rejected::Body);
    }
    Ok(AttachmentBody { manifest: msg.manifest, thumbnail, flags, meta })
}

/// Body schema this client writes for a content type it sends in a 1:1
/// conversation.
#[must_use]
pub const fn body_schema(content_type: ContentType) -> Option<u16> {
    match content_type {
        ContentType::Text
        | ContentType::Profile
        | ContentType::HandshakeObject
        | ContentType::ProfileExtra
        | ContentType::Edit
        | ContentType::Delete
        | ContentType::Reaction
        | ContentType::ExpiryChange
        | ContentType::Attachment
        | ContentType::CallEvent
        | ContentType::GroupEvent
        | ContentType::Pin
        | ContentType::LinkPreview
        | ContentType::Checklist
        | ContentType::Event
        | ContentType::SharedNote
        | ContentType::WhiteboardOp
        | ContentType::BadgeGift => Some(1),
        ContentType::ReadReceipt => Some(RECEIPT_SCHEMA),
        _ => None,
    }
}

/// Receipt schema with delivered and read positions (Protobuf
/// `ReceiptBody`).
pub const RECEIPT_SCHEMA: u16 = 1;
/// Text schema with marks (silent, forwarded) or Markdown; a text with
/// neither is written in schema 1.
pub const TEXT_SCHEMA_FLAGS: u16 = 2;
/// Attachment schema with marks, description or album.
pub const ATTACHMENT_SCHEMA_EXTRAS: u16 = 2;

/// Text schema with reply, thread and mentions (Protobuf `TextBody`).
pub const TEXT_SCHEMA_RICH: u16 = 1;
/// Handshake schema whose body is a bundle manifest (group commits).
pub const HANDSHAKE_SCHEMA_BUNDLE: u16 = 2;

/// Whether this client reads bodies of this type and schema: the one it
/// writes, the schemas with marks and the group types.
#[must_use]
pub fn reads(content_type: ContentType, schema: u16) -> bool {
    body_schema(content_type) == Some(schema)
        || (content_type == ContentType::Text && schema == TEXT_SCHEMA_FLAGS)
        || (content_type == ContentType::Attachment && schema == ATTACHMENT_SCHEMA_EXTRAS)
        || (content_type == ContentType::HandshakeObject && schema == HANDSHAKE_SCHEMA_BUNDLE)
        || (matches!(
            content_type,
            ContentType::GroupEvent | ContentType::PollCreate | ContentType::PollVote | ContentType::PollClose
        ) && schema == 1)
}

/// Longest body accepted for a type.
#[must_use]
pub const fn max_body(content_type: ContentType) -> usize {
    match content_type {
        ContentType::PollCreate => MAX_POLL_BODY_BYTES,
        ContentType::Profile => MAX_PROFILE_BODY_BYTES,
        ContentType::ProfileExtra => MAX_PROFILE_EXTRA_BODY_BYTES,
        ContentType::Attachment
        | ContentType::Pin
        | ContentType::LinkPreview
        | ContentType::Checklist
        | ContentType::Event
        | ContentType::SharedNote
        | ContentType::WhiteboardOp => MAX_FEATURE_BODY_BYTES,
        ContentType::CallEvent => MAX_CALL_BODY_BYTES,
        ContentType::BadgeGift => MAX_GIFT_BODY_BYTES,
        _ => MAX_CONTENT_BYTES,
    }
}

/// The `AppMessage` (current schema) of a body this client sends. `counter`
/// and `accepts` are filled in when it is sealed.
#[must_use]
pub fn app_message(
    content_type: ContentType,
    content_schema: u16,
    body: Vec<u8>,
    msg_id: &MessageId,
    sent_at_ms: u64,
    feed_head: Option<proto::FeedHead>,
    log_head: Option<proto::LogHeadMsg>,
) -> proto::AppMessage {
    proto::AppMessage {
        schema: proto::APP_SCHEMA,
        body,
        msg_id: msg_id.as_bytes().to_vec(),
        sent_at_ms,
        feed_head,
        log_head,
        content_code: u32::from(content_type.code()),
        content_schema: u32::from(content_schema),
        counter: 0,
        receipt: None,
        accepts: 0,
    }
}

/// `app` carrying `receipt` (message schema 2). A receipt never rides on
/// another receipt.
#[must_use]
pub fn with_receipt(mut app: proto::AppMessage, receipt: &Receipt) -> proto::AppMessage {
    let id = |m: Option<MessageId>| m.map(|m| m.as_bytes().to_vec()).unwrap_or_default();
    app.schema = proto::APP_SCHEMA_RECEIPT;
    app.receipt = Some(proto::ReceiptBody { delivered_up_to: id(receipt.delivered), read_up_to: id(receipt.read) });
    app
}

/// Text body of schema [`text_schema`] ([`proto::TextBody`]).
#[must_use]
pub fn text_body(text: &Text) -> Vec<u8> {
    let id = |m: Option<MessageId>| m.map(|m| m.as_bytes().to_vec()).unwrap_or_default();
    proto::encode(&proto::TextBody {
        body: text.body.clone(),
        format: match text.format {
            TextFormat::Plain => 0,
            TextFormat::Markdown => 1,
        },
        flags: flag_bits(text.flags),
        reply_to: id(text.reply_to),
        thread_root: if text.thread_root == text.reply_to { Vec::new() } else { id(text.thread_root) },
        mentions: sorted_mentions(&text.mentions).iter().map(|m| m.0.as_bytes().to_vec()).collect(),
        everyone: text.everyone,
    })
}

/// Schema of a text body: [`TEXT_SCHEMA_FLAGS`] for a marked or
/// Markdown text, else [`TEXT_SCHEMA_RICH`].
#[must_use]
pub fn text_schema(text: &Text) -> u16 {
    if text.flags.is_empty() && text.format == TextFormat::Plain {
        TEXT_SCHEMA_RICH
    } else {
        TEXT_SCHEMA_FLAGS
    }
}

/// Mentions in the one order the wire accepts: strictly increasing.
fn sorted_mentions(mentions: &[MemberRef]) -> Vec<MemberRef> {
    let mut sorted = mentions.to_vec();
    sorted.sort_unstable();
    sorted
}

/// Edit body, schema 1 ([`proto::EditBody`]).
#[must_use]
pub fn edit_body(edit: &Edit) -> Vec<u8> {
    proto::encode(&proto::EditBody { target: edit.target.as_bytes().to_vec(), body: edit.body.clone() })
}

/// The messages a delete body written by [`delete_body`] names.
pub(crate) fn delete_targets(body: &[u8]) -> Vec<MessageId> {
    let targets = proto::decode::<proto::DeleteBody>(body).map(|d| d.targets).unwrap_or_default();
    targets.into_iter().filter_map(|t| t.try_into().ok().map(MessageId::from_bytes)).collect()
}

/// Delete body, schema 1 ([`proto::DeleteBody`]).
#[must_use]
pub fn delete_body(delete: &Delete) -> Vec<u8> {
    proto::encode(&proto::DeleteBody { targets: delete.targets.iter().map(|t| t.as_bytes().to_vec()).collect() })
}

/// Reaction body, schema 1 ([`proto::ReactionBody`]).
#[must_use]
pub fn reaction_body(reaction: &Reaction) -> Vec<u8> {
    proto::encode(&proto::ReactionBody {
        target: reaction.target.as_bytes().to_vec(),
        emoji: reaction.emoji.as_str().to_owned(),
        add: reaction.add,
    })
}

/// Receipt body, schema 1 ([`proto::ReceiptBody`]).
#[must_use]
pub fn receipt_body(receipt: &Receipt) -> Vec<u8> {
    let id = |m: Option<MessageId>| m.map(|m| m.as_bytes().to_vec()).unwrap_or_default();
    proto::encode(&proto::ReceiptBody { delivered_up_to: id(receipt.delivered), read_up_to: id(receipt.read) })
}

/// Timer change body, schema 1 ([`proto::ExpiryChangeBody`]); empty for
/// `Off` (the canonical encoding omits a zero).
#[must_use]
pub fn expiry_change_body(change: &ExpiryChange) -> Vec<u8> {
    proto::encode(&proto::ExpiryChangeBody { timer: change.timer.code() })
}

/// Profile body, schema 1 ([`proto::ProfileBody`]). An invisible status
/// is left out; a lifetime is rounded up to whole seconds.
#[must_use]
pub fn profile_body(profile: &ProfileContent) -> Vec<u8> {
    let status = profile.status.as_ref().and_then(|s| {
        let kind = match s.kind {
            StatusKind::Online => 1,
            StatusKind::Idle => 2,
            StatusKind::DoNotDisturb => 3,
            StatusKind::Busy => 4,
            StatusKind::Away => 5,
            StatusKind::Invisible => return None,
        };
        let lifetime_s = s.lifetime_ms.map_or(0, |ms| u32::try_from(ms.div_ceil(1_000)).unwrap_or(u32::MAX));
        Some(proto::StatusMsg { kind, text: s.text.clone().unwrap_or_default(), lifetime_s })
    });
    proto::encode(&proto::ProfileBody {
        display_name: profile.display_name.clone(),
        bio: profile.bio.clone().unwrap_or_default(),
        pronouns: profile.pronouns.clone().unwrap_or_default(),
        accent: profile.accent.map(SeedColor::rgb),
        status,
        avatar: profile.avatar.clone().unwrap_or_default(),
        badges: profile.badges.clone(),
    })
}

/// Body of the profile's second message.
#[must_use]
pub fn profile_extra_body(extra: &ProfileExtraContent) -> Vec<u8> {
    proto::encode(&proto::ProfileExtraBody {
        banner: extra.banner.clone().unwrap_or_default(),
        blocks: extra.blocks.iter().filter_map(|b| block_msg(b, extra.voice.as_ref())).collect(),
        layout: extra.layout,
        badge_look: extra.badge_look.clone(),
        picture_shape: extra.picture_shape,
    })
}

/// Blocks and arrangement as the account's own devices pass them on: the
/// voice block, empty, only marks its place.
#[must_use]
pub fn page_body(page: &ProfileExtraContent) -> Vec<u8> {
    let msg = |b: &ProfileBlock| match b {
        ProfileBlock::Voice { .. } => Some(proto::ProfileBlockMsg { kind: block_kind::VOICE, content: Vec::new() }),
        other => block_msg(other, None),
    };
    proto::encode(&proto::ProfileExtraBody { banner: Vec::new(), blocks: page.blocks.iter().filter_map(msg).collect(), layout: page.layout, badge_look: Vec::new(), picture_shape: page.picture_shape })
}

/// The page [`page_body`] wrote.
#[must_use]
pub fn profile_page(body: &[u8]) -> Option<ProfileExtraContent> {
    let wire: proto::ProfileExtraBody = canonical(body)?;
    if !wire.banner.is_empty() || !wire.badge_look.is_empty() || wire.blocks.len() > MAX_PROFILE_BLOCKS {
        return None;
    }
    let block = |b: proto::ProfileBlockMsg| match (b.kind, &b.content[..]) {
        (block_kind::VOICE, []) => Some(ProfileBlock::Voice { hello: None }),
        (block_kind::VOICE, _) => None,
        _ => decode_block(b, &mut None).ok(),
    };
    Some(ProfileExtraContent { blocks: wire.blocks.into_iter().map(block).collect::<Option<_>>()?, layout: wire.layout, picture_shape: wire.picture_shape, ..Default::default() })
}

/// What a voice block holds, and back.
#[must_use]
pub(crate) fn voice_body(voice: &SharedVoice) -> Vec<u8> {
    let SharedVoice { manifest, duration_ms, waveform } = voice.clone();
    proto::encode(&proto::VoiceBlockMsg { manifest, duration_ms, waveform })
}

pub(crate) fn decode_voice(body: &[u8]) -> Result<SharedVoice, Rejected> {
    let wire: proto::VoiceBlockMsg = canonical(body).ok_or(Rejected::Body)?;
    let frames_ok = wire.duration_ms > 0 && wire.duration_ms.is_multiple_of(VOICE_FRAME_US / 1_000);
    if !frames_ok || wire.duration_ms > VOICE_HELLO_MAX_MS || wire.waveform.len() != VOICE_HELLO_WAVES {
        return Err(Rejected::Body);
    }
    let manifest = profile_object(wire.manifest, VOICE_HELLO_MIME)?.ok_or(Rejected::Body)?;
    Ok(SharedVoice { manifest, duration_ms: wire.duration_ms, waveform: wire.waveform })
}

mod block_kind {
    pub const LINKS: u32 = 1;
    pub const VOICE: u32 = 2;
    pub const TIME_ZONE: u32 = 3;
    pub const FRIENDS: u32 = 4;
    pub const KERS: u32 = 5;
    pub const BADGES: u32 = 6;
}

/// Whether `code` is a block kind this version does not know.
#[must_use]
pub const fn unknown_block_kind(code: u32) -> bool {
    code > block_kind::BADGES
}

fn block_msg(block: &ProfileBlock, voice: Option<&SharedVoice>) -> Option<proto::ProfileBlockMsg> {
    let (kind, content) = match block {
        ProfileBlock::Links { links } => {
            let link = |l: &NamedLink| proto::ProfileLinkMsg { url: l.url.as_str().to_owned(), name: l.name.clone().unwrap_or_default() };
            (block_kind::LINKS, proto::encode(&proto::LinksBlockMsg { links: links.iter().map(link).collect() }))
        }
        ProfileBlock::Voice { .. } => {
            (block_kind::VOICE, voice_body(voice?))
        }
        ProfileBlock::TimeZone { zone } => (block_kind::TIME_ZONE, zone.as_str().as_bytes().to_vec()),
        ProfileBlock::Friends => (block_kind::FRIENDS, Vec::new()),
        ProfileBlock::Kers => (block_kind::KERS, Vec::new()),
        ProfileBlock::Badges => (block_kind::BADGES, Vec::new()),
        ProfileBlock::Unknown { code, data } => (*code, data.clone()),
    };
    Some(proto::ProfileBlockMsg { kind, content })
}

/// Decodes a Protobuf message that must be in its canonical encoding.
fn canonical<M: prost::Message + Default>(bytes: &[u8]) -> Option<M> {
    let message = M::decode(bytes).ok()?;
    (message.encode_to_vec() == bytes).then_some(message)
}

/// Recognizes the plaintext of an MLS application message without naming
/// it: for tools and tests of the format. A client names the message with
/// [`decode_as`].
pub fn decode_unnamed(bytes: &[u8]) -> Result<Incoming<SentId>, Rejected> {
    let Incoming { msg_id, sent_at_ms, feed_head, log_head, receipt, accepts, body } = decode_as(bytes, |sent| MessageId::from_bytes(*sent.as_bytes()))?;
    Ok(Incoming { msg_id: SentId::from_bytes(*msg_id.as_bytes()), sent_at_ms, feed_head, log_head, receipt, accepts, body })
}

/// Recognizes the plaintext of an MLS application message and names it by
/// what `derive` makes of the id sent. The rule that a message never
/// names itself is checked on that id.
pub fn decode_as(bytes: &[u8], derive: impl FnOnce(SentId) -> MessageId) -> Result<Incoming, Rejected> {
    let app = proto::AppMessage::decode(bytes).map_err(|_| Rejected::Encoding)?;
    let msg_id = derive(SentId::from_slice(&app.msg_id).map_err(|_| Rejected::MessageId)?);
    if app.schema > proto::APP_SCHEMA_RECEIPT {
        // A newer layout: its other fields cannot be trusted to mean what
        // they mean here, only shown as "update to read".
        return Ok(Incoming {
            msg_id,
            sent_at_ms: app.sent_at_ms,
            feed_head: None,
            log_head: None,
            receipt: None,
            accepts: None,
            body: Body::Content(AppContent::Unsupported {
                content_type: u16::try_from(app.content_code).unwrap_or(0),
                schema: u16::try_from(app.content_schema).unwrap_or(0),
            }),
        });
    }
    if app.encode_to_vec() != bytes {
        return Err(Rejected::Encoding);
    }
    let (code, schema, content_type) = match app.schema {
        proto::APP_SCHEMA | proto::APP_SCHEMA_RECEIPT => {
            // Schema 2 is schema 1 with a receipt, never on a receipt.
            let carried = app.schema == proto::APP_SCHEMA_RECEIPT;
            if carried != app.receipt.is_some() || (carried && app.content_code == u32::from(ContentType::ReadReceipt.code())) {
                return Err(Rejected::Header);
            }
            let code = u16::try_from(app.content_code).map_err(|_| Rejected::Header)?;
            let schema = u16::try_from(app.content_schema).map_err(|_| Rejected::Header)?;
            // A report goes to the server's admins, never through a conversation.
            if code == 0 || schema == 0 || code == RESERVED_REPORT {
                return Err(Rejected::Header);
            }
            (code, schema, ContentType::from_code(code))
        }
        _ => return Err(Rejected::Header),
    };
    let known = content_type.filter(|t| reads(*t, schema));
    let body = match known {
        Some(t) => {
            if app.body.len() > max_body(t) {
                return Err(Rejected::TooLarge);
            }
            decode_body(t, schema, &app.body, msg_id)?
        }
        None => Body::Content(AppContent::Unsupported { content_type: code, schema }),
    };
    let receipt = match &app.receipt {
        Some(wire) => Some(receipt_of(wire, msg_id)?),
        None => None,
    };
    Ok(Incoming {
        msg_id,
        sent_at_ms: app.sent_at_ms,
        feed_head: app.feed_head,
        log_head: app.log_head,
        receipt,
        accepts: (app.accepts != 0).then_some(app.accepts & (proto::ACCEPTS_WRITTEN | proto::ACCEPTS_SEEN | proto::ACCEPTS_TYPING)),
        body,
    })
}

/// Body of a type and schema that [`reads`] accepts.
fn decode_body(content_type: ContentType, schema: u16, body: &[u8], msg_id: MessageId) -> Result<Body, Rejected> {
    Ok(match content_type {
        ContentType::Text => Body::Content(AppContent::Text(decode_text(body, schema, msg_id)?)),
        ContentType::Profile => Body::Content(AppContent::Profile(decode_profile(body)?)),
        ContentType::ProfileExtra => Body::Content(AppContent::ProfileExtra(decode_profile_extra(body)?)),
        ContentType::HandshakeObject if schema == HANDSHAKE_SCHEMA_BUNDLE => {
            if body.len() != MANIFEST_LEN {
                return Err(Rejected::Body);
            }
            let manifest = BundleManifest::decode(body).map_err(|_| Rejected::Body)?;
            Body::HandshakeBundle(manifest)
        }
        ContentType::HandshakeObject => {
            let pointer: proto::ObjectRefMsg = canonical(body).ok_or(Rejected::Body)?;
            Body::Handshake(msg_to_ref(&pointer).map_err(|_| Rejected::Body)?)
        }
        ContentType::Edit => {
            let wire: proto::EditBody = canonical(body).ok_or(Rejected::Body)?;
            let target = target(&wire.target, msg_id)?;
            Body::Content(AppContent::Edit(Edit { target, body: plain_text(&wire.body)?.body }))
        }
        ContentType::Delete => {
            let wire: proto::DeleteBody = canonical(body).ok_or(Rejected::Body)?;
            if wire.targets.is_empty() || wire.targets.len() > MAX_DELETE_TARGETS {
                return Err(Rejected::Body);
            }
            let targets = wire.targets.iter().map(|t| target(t, msg_id)).collect::<Result<Vec<_>, _>>()?;
            if targets.iter().collect::<std::collections::BTreeSet<_>>().len() != targets.len() {
                return Err(Rejected::Body);
            }
            Body::Content(AppContent::Delete(Delete { targets }))
        }
        ContentType::Reaction => {
            let wire: proto::ReactionBody = canonical(body).ok_or(Rejected::Body)?;
            let target = target(&wire.target, msg_id)?;
            let emoji = Emoji::parse(&wire.emoji).map_err(|_| Rejected::Emoji)?;
            Body::Content(AppContent::Reaction(Reaction { target, emoji, add: wire.add }))
        }
        ContentType::ReadReceipt => {
            let wire: proto::ReceiptBody = canonical(body).ok_or(Rejected::Body)?;
            Body::Content(AppContent::Receipt(receipt_of(&wire, msg_id)?))
        }
        ContentType::ExpiryChange => {
            let wire: proto::ExpiryChangeBody = canonical(body).ok_or(Rejected::Body)?;
            let timer = ExpiryTimer::from_code(wire.timer).ok_or(Rejected::Body)?;
            Body::Content(AppContent::ExpiryChange(ExpiryChange { timer }))
        }
        ContentType::Attachment => Body::Attachment(decode_attachment(body, schema, msg_id)?),
        ContentType::CallEvent => Body::Call(CallControl::decode(body).ok_or(Rejected::Body)?),
        ContentType::GroupEvent => {
            let msg = proto::GroupEventMsg::decode(body).map_err(|_| Rejected::Body)?;
            let Some(event) = msg.event.filter(|_| !body.is_empty()) else {
                if body.is_empty() {
                    return Err(Rejected::Body);
                }
                // A variant added by a newer client: read, not understood.
                return Ok(Body::Content(AppContent::Unsupported { content_type: content_type.code(), schema }));
            };
            if proto::encode(&proto::GroupEventMsg { event: Some(event.clone()) }) != body {
                return Err(Rejected::Body);
            }
            Body::Content(AppContent::GroupEvent(group_event(event)?))
        }
        ContentType::PollCreate => Body::Content(AppContent::PollCreate(poll_create(canonical(body).ok_or(Rejected::Body)?)?)),
        ContentType::PollVote => {
            let vote: proto::PollVoteMsg = canonical(body).ok_or(Rejected::Body)?;
            let choices = u16::try_from(vote.choices).map_err(|_| Rejected::Body)?;
            if choices == 0 || u32::from(choices) >> MAX_POLL_OPTIONS != 0 {
                return Err(Rejected::Body);
            }
            Body::Content(AppContent::PollVote(PollVote { poll: message_id(&vote.poll)?, choices }))
        }
        ContentType::PollClose => {
            let close: proto::PollCloseMsg = canonical(body).ok_or(Rejected::Body)?;
            Body::Content(AppContent::PollClose(PollClose { poll: message_id(&close.poll)? }))
        }
        ContentType::Pin => {
            let wire: proto::PinBody = canonical(body).ok_or(Rejected::Body)?;
            Body::Content(AppContent::Pin(Pin { target: target(&wire.target, msg_id)?, pinned: wire.pinned }))
        }
        ContentType::LinkPreview => Body::Content(AppContent::LinkPreview(link_preview(body, msg_id)?)),
        ContentType::BadgeGift => Body::Content(AppContent::BadgeGift(badge_gift(body)?)),
        ContentType::Checklist => {
            let msg = proto::ChecklistMsg::decode(body).map_err(|_| Rejected::Body)?;
            let Some(op) = known_variant(msg.op, body)? else {
                return Ok(Body::Content(AppContent::Unsupported { content_type: content_type.code(), schema }));
            };
            if proto::encode(&proto::ChecklistMsg { op: Some(op.clone()) }) != body {
                return Err(Rejected::Body);
            }
            Body::Content(AppContent::Checklist(checklist(op, msg_id)?))
        }
        ContentType::Event => {
            let msg = proto::EventMsg::decode(body).map_err(|_| Rejected::Body)?;
            let Some(op) = known_variant(msg.op, body)? else {
                return Ok(Body::Content(AppContent::Unsupported { content_type: content_type.code(), schema }));
            };
            if proto::encode(&proto::EventMsg { op: Some(op.clone()) }) != body {
                return Err(Rejected::Body);
            }
            Body::Content(AppContent::Event(event(op, msg_id)?))
        }
        ContentType::SharedNote => {
            let msg = proto::SharedNoteMsg::decode(body).map_err(|_| Rejected::Body)?;
            let Some(op) = known_variant(msg.op, body)? else {
                return Ok(Body::Content(AppContent::Unsupported { content_type: content_type.code(), schema }));
            };
            if proto::encode(&proto::SharedNoteMsg { op: Some(op.clone()) }) != body {
                return Err(Rejected::Body);
            }
            Body::Content(AppContent::SharedNote(note(op, msg_id)?))
        }
        ContentType::WhiteboardOp => match board_ops(body, msg_id)? {
            Some(ops) => Body::Content(AppContent::Whiteboard(ops)),
            None => Body::Content(AppContent::Unsupported { content_type: content_type.code(), schema }),
        },
        _ => return Err(Rejected::Header),
    })
}

/// The decoded oneof of a body; `None` for a variant a newer client
/// added (non-empty body, nothing this client knows).
fn known_variant<T>(op: Option<T>, body: &[u8]) -> Result<Option<T>, Rejected> {
    match op {
        Some(op) => Ok(Some(op)),
        None if body.is_empty() => Err(Rejected::Body),
        None => Ok(None),
    }
}

/// Content of a feature type kept by the message store as its canonical
/// body (`StoredContent::Feature`), read again for record `msg_id`.
/// `None` when it no longer decodes (never for a body this client stored).
#[must_use]
pub fn decode_stored(code: u16, schema: u16, body: &[u8], msg_id: MessageId) -> Option<AppContent> {
    let t = ContentType::from_code(code).filter(|t| reads(*t, schema))?;
    if body.len() > max_body(t) {
        return None;
    }
    match decode_body(t, schema, body, msg_id).ok()? {
        Body::Content(content) => Some(content),
        _ => None,
    }
}

fn link_preview(body: &[u8], msg_id: MessageId) -> Result<LinkPreview, Rejected> {
    let wire: proto::LinkPreviewBody = canonical(body).ok_or(Rejected::Body)?;
    let url_ok = wire.url.len() <= MAX_URL_BYTES
        && wire.url.bytes().all(|b| b.is_ascii_graphic())
        && wire.url.strip_prefix("https://").is_some_and(|rest| !rest.is_empty());
    if !url_ok {
        return Err(Rejected::Body);
    }
    let image = if wire.image.is_empty() {
        None
    } else {
        let m = Manifest::decode(&wire.image).map_err(|_| Rejected::Body)?;
        if m.kind() != FileKind::Image || m.size_class() != SizeClass::Small {
            return Err(Rejected::Body);
        }
        Some(wire.image)
    };
    let sized = wire.size_bucket != 0 || wire.count != 0;
    if wire.size_bucket > 6 || (wire.count != 0 && wire.size_bucket == 0) || (sized && !is_ker_link(&wire.url)) {
        return Err(Rejected::Body);
    }
    Ok(LinkPreview {
        size_bucket: u8::try_from(wire.size_bucket).ok().filter(|b| *b != 0),
        count: (wire.count != 0).then_some(wire.count),
        target: target(&wire.target, msg_id)?,
        url: wire.url,
        title: optional_text(wire.title, MAX_PREVIEW_TITLE_BYTES)?,
        description: optional_text(wire.description, MAX_PREVIEW_DESCRIPTION_BYTES)?,
        image,
    })
}

/// Whether `url` is exactly `https://<server>/k/#ker=<43 characters>`, the
/// 32 bytes of a Kêr link in unpadded base64url.
fn is_ker_link(url: &str) -> bool {
    url.strip_prefix("https://").and_then(|rest| rest.split_once("/k/#ker=")).is_some_and(|(server, link)| {
        !server.is_empty()
            && server.len() <= 253
            && server.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
            && link.len() == 43
            && URL_SAFE_NO_PAD.decode(link).is_ok()
    })
}

fn badge_gift(body: &[u8]) -> Result<BadgeGift, Rejected> {
    let wire: proto::BadgeGiftBody = canonical(body).ok_or(Rejected::Body)?;
    if wire.items.is_empty() || wire.items.len() > MAX_GIFT_ITEMS {
        return Err(Rejected::Body);
    }
    let mut items: Vec<GiftItem> = Vec::with_capacity(wire.items.len());
    for item in wire.items {
        let code = Some(GiftCode(item.code.as_slice().try_into().map_err(|_| Rejected::Body)?));
        if !valid_badge(&item.badge) || items.iter().any(|i| i.badge == item.badge || i.code == code) {
            return Err(Rejected::Body);
        }
        items.push(GiftItem { badge: item.badge, code });
    }
    Ok(BadgeGift { items, open: true })
}

fn item_number(item: u32) -> Result<u16, Rejected> {
    u16::try_from(item).ok().filter(|i| *i < MAX_CHECKLIST_ITEMS).ok_or(Rejected::Body)
}

fn checklist(op: checklist_msg::Op, msg_id: MessageId) -> Result<ChecklistOp, Rejected> {
    use checklist_msg::Op;
    let item_text = |t: String| required_text(t, MAX_CHECKLIST_ITEM_BYTES);
    Ok(match op {
        Op::Create(c) => {
            if c.items.is_empty() || c.items.len() > MAX_CHECKLIST_NEW_ITEMS {
                return Err(Rejected::Body);
            }
            ChecklistOp::Create {
                title: required_text(c.title, MAX_CHECKLIST_TITLE_BYTES)?,
                items: c.items.into_iter().map(item_text).collect::<Result<_, _>>()?,
                others_add: c.others_add,
                others_mark: c.others_mark,
            }
        }
        Op::Add(a) => ChecklistOp::Add { list: target(&a.list, msg_id)?, text: item_text(a.text)? },
        Op::Mark(m) => ChecklistOp::Mark { list: target(&m.list, msg_id)?, item: item_number(m.item)?, done: m.done },
        Op::Remove(r) => ChecklistOp::Remove { list: target(&r.list, msg_id)?, item: item_number(r.item)? },
    })
}

fn event(op: event_msg::Op, msg_id: MessageId) -> Result<EventOp, Rejected> {
    use event_msg::Op;
    Ok(match op {
        Op::Create(c) => {
            if c.starts_at_ms == 0 || (c.ends_at_ms != 0 && c.ends_at_ms <= c.starts_at_ms) {
                return Err(Rejected::Body);
            }
            EventOp::Create(EventDetails {
                title: required_text(c.title, MAX_EVENT_TITLE_BYTES)?,
                description: optional_text(c.description, MAX_EVENT_DESCRIPTION_BYTES)?,
                starts_at_ms: c.starts_at_ms,
                ends_at_ms: (c.ends_at_ms != 0).then_some(c.ends_at_ms),
                all_day: c.all_day,
                place: optional_text(c.place, MAX_EVENT_PLACE_BYTES)?,
            })
        }
        Op::Rsvp(r) => EventOp::Rsvp {
            event: target(&r.event, msg_id)?,
            answer: RsvpAnswer::from_code(r.answer).ok_or(Rejected::Body)?,
        },
        Op::Cancel(e) => EventOp::Cancel { event: target(&e, msg_id)? },
    })
}

fn note(op: shared_note_msg::Op, msg_id: MessageId) -> Result<NoteOp, Rejected> {
    use shared_note_msg::Op;
    Ok(match op {
        Op::Create(title) => NoteOp::Create { title: required_text(title, MAX_NOTE_TITLE_BYTES)? },
        Op::Update(u) => {
            if u.update.is_empty() || u.update.len() > MAX_NOTE_UPDATE_BYTES {
                return Err(Rejected::Body);
            }
            NoteOp::Update { note: target(&u.note, msg_id)?, update: u.update }
        }
        Op::Snapshot(s) => {
            Manifest::decode(&s.manifest).map_err(|_| Rejected::Body)?;
            NoteOp::Snapshot { note: target(&s.note, msg_id)?, manifest: s.manifest }
        }
    })
}

fn board_points(bytes: &[u8]) -> Result<Vec<BoardPoint>, Rejected> {
    let (pairs, rest) = bytes.as_chunks::<4>();
    if !rest.is_empty() || pairs.is_empty() || pairs.len() > MAX_STROKE_POINTS {
        return Err(Rejected::Body);
    }
    Ok(pairs.iter().map(|p| BoardPoint(u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]]))).collect())
}

fn point_bytes(points: &[BoardPoint]) -> Vec<u8> {
    points.iter().flat_map(|p| [p.0.to_be_bytes(), p.1.to_be_bytes()].concat()).collect()
}

fn rgb(color: u32) -> Result<u32, Rejected> {
    if color > 0x00ff_ffff {
        return Err(Rejected::Body);
    }
    Ok(color)
}

/// A whiteboard batch; `None` when one of its operations is of a newer
/// client (the whole batch is then unsupported: operations apply in
/// order).
fn board_ops(body: &[u8], msg_id: MessageId) -> Result<Option<BoardOps>, Rejected> {
    use whiteboard_op_msg::Op;
    let msg = proto::WhiteboardMsg::decode(body).map_err(|_| Rejected::Body)?;
    if msg.ops.is_empty() || msg.ops.len() > MAX_BOARD_OPS {
        return Err(Rejected::Body);
    }
    if msg.ops.iter().any(|o| o.op.is_none()) {
        return Ok(None);
    }
    if proto::encode(&msg) != body {
        return Err(Rejected::Body);
    }
    let board = if msg.board.is_empty() { None } else { Some(target(&msg.board, msg_id)?) };
    let mut ops = Vec::with_capacity(msg.ops.len());
    for op in msg.ops.into_iter().filter_map(|o| o.op) {
        ops.push(match op {
            Op::Stroke(s) => {
                let width = u8::try_from(s.width).ok().filter(|w| (1..=MAX_STROKE_WIDTH).contains(w)).ok_or(Rejected::Body)?;
                BoardOp::Stroke(Stroke {
                    id: s.id,
                    tool: BoardTool::from_code(s.tool).ok_or(Rejected::Body)?,
                    color: rgb(s.color)?,
                    width,
                    points: board_points(&s.points)?,
                })
            }
            Op::Extend(s) => {
                if s.tool != 0 || s.color != 0 || s.width != 0 {
                    return Err(Rejected::Body);
                }
                BoardOp::Extend { id: s.id, points: board_points(&s.points)? }
            }
            Op::Delete(r) => BoardOp::Delete(BoardItemRef {
                author: if r.author.is_empty() { None } else { Some(member(&r.author)?) },
                id: r.id,
            }),
            Op::Clear(true) => BoardOp::Clear,
            Op::Lock(locked) => BoardOp::Lock { locked },
            Op::Text(t) => {
                let size = u8::try_from(t.size)
                    .ok()
                    .filter(|s| (MIN_BOARD_TEXT_SIZE..=MAX_BOARD_TEXT_SIZE).contains(s))
                    .ok_or(Rejected::Body)?;
                let x = u16::try_from(t.x).map_err(|_| Rejected::Body)?;
                let y = u16::try_from(t.y).map_err(|_| Rejected::Body)?;
                BoardOp::Text(BoardText {
                    id: t.id,
                    color: rgb(t.color)?,
                    size,
                    at: BoardPoint(x, y),
                    text: required_text(t.text, MAX_BOARD_TEXT_BYTES)?,
                })
            }
            Op::Snapshot(manifest) => {
                Manifest::decode(&manifest).map_err(|_| Rejected::Body)?;
                BoardOp::Snapshot { manifest }
            }
            Op::SnapshotRequest(true) => BoardOp::SnapshotRequest,
            Op::Clear(false) | Op::SnapshotRequest(false) => return Err(Rejected::Body),
        });
    }
    Ok(Some(BoardOps { board, ops }))
}

/// A profile of schema 1: a display name of 1 to 64 characters, each
/// other field within its bound and a status lifetime of at most 30 days.
/// A status kind of a later version is no status.
fn decode_profile(body: &[u8]) -> Result<ProfileContent, Rejected> {
    let wire: proto::ProfileBody = canonical(body).ok_or(Rejected::Body)?;
    let chars = wire.display_name.chars().count();
    if chars > MAX_DISPLAY_NAME_CHARS {
        return Err(Rejected::TooLarge);
    }
    if chars == 0 {
        return Err(Rejected::Body);
    }
    let optional = |field: String, max: usize| match field.len() {
        0 => Ok(None),
        n if n > max => Err(Rejected::TooLarge),
        _ => Ok(Some(field)),
    };
    let accent = wire.accent.map(|rgb| SeedColor::new(rgb).ok_or(Rejected::Body)).transpose()?;
    let status = match wire.status {
        None | Some(proto::StatusMsg { kind: 6.., .. }) => None,
        Some(s) => {
            let kind = match s.kind {
                1 => StatusKind::Online,
                2 => StatusKind::Idle,
                3 => StatusKind::DoNotDisturb,
                4 => StatusKind::Busy,
                5 => StatusKind::Away,
                _ => return Err(Rejected::Body),
            };
            let lifetime_ms = u64::from(s.lifetime_s) * 1_000;
            if lifetime_ms > MAX_STATUS_MS {
                return Err(Rejected::Body);
            }
            Some(StatusContent {
                kind,
                text: optional(s.text, MAX_STATUS_TEXT_BYTES)?,
                lifetime_ms: (lifetime_ms > 0).then_some(lifetime_ms),
            })
        }
    };
    if wire.badges.len() > MAX_SHOWN_BADGES || wire.badges.iter().any(|b| b.len() != crate::badge::PROOF_LEN) {
        return Err(Rejected::Body);
    }
    Ok(ProfileContent {
        avatar: profile_image(wire.avatar)?,
        display_name: wire.display_name,
        bio: optional(wire.bio, MAX_BIO_BYTES)?,
        pronouns: optional(wire.pronouns, MAX_PRONOUNS_BYTES)?,
        accent,
        status,
        badges: wire.badges,
    })
}

/// The profile's second message: a banner like the avatar, at most
/// [`MAX_PROFILE_BLOCKS`] blocks, each known kind once.
fn decode_profile_extra(body: &[u8]) -> Result<ProfileExtraContent, Rejected> {
    let wire: proto::ProfileExtraBody = canonical(body).ok_or(Rejected::Body)?;
    if wire.blocks.len() > MAX_PROFILE_BLOCKS {
        return Err(Rejected::TooLarge);
    }
    if let Err(e) = BadgeLook::decode(&wire.badge_look) {
        return Err(if e == CoreError::TooLarge { Rejected::TooLarge } else { Rejected::Body });
    }
    let mut voice = None;
    let mut kinds: Vec<u32> = wire.blocks.iter().map(|b| b.kind).filter(|k| !unknown_block_kind(*k)).collect();
    kinds.sort_unstable();
    if kinds.windows(2).any(|k| k[0] == k[1]) {
        return Err(Rejected::Body);
    }
    let blocks = wire.blocks.into_iter().map(|b| decode_block(b, &mut voice)).collect::<Result<_, _>>()?;
    Ok(ProfileExtraContent { banner: profile_image(wire.banner)?, blocks, voice, layout: wire.layout, badge_look: wire.badge_look, picture_shape: wire.picture_shape })
}

/// A block of a kind this version knows must be exactly what that kind
/// holds; any other is kept as it is. A voice hello goes to `voice`.
fn decode_block(block: proto::ProfileBlockMsg, voice: &mut Option<SharedVoice>) -> Result<ProfileBlock, Rejected> {
    let empty = block.content.is_empty();
    Ok(match block.kind {
        block_kind::LINKS => {
            let wire: proto::LinksBlockMsg = canonical(&block.content).ok_or(Rejected::Body)?;
            if wire.links.len() > MAX_PROFILE_LINKS {
                return Err(Rejected::TooLarge);
            }
            if wire.links.is_empty() {
                return Err(Rejected::Body);
            }
            let link = |l: proto::ProfileLinkMsg| {
                Ok(NamedLink { url: ProfileLink::parse(&l.url).ok_or(Rejected::Body)?, name: optional_text(l.name, MAX_LINK_NAME_BYTES)? })
            };
            ProfileBlock::Links { links: wire.links.into_iter().map(link).collect::<Result<_, _>>()? }
        }
        block_kind::VOICE => {
            *voice = Some(decode_voice(&block.content)?);
            ProfileBlock::Voice { hello: None }
        }
        block_kind::TIME_ZONE => {
            let zone = std::str::from_utf8(&block.content).ok().and_then(TimeZone::parse).ok_or(Rejected::Body)?;
            ProfileBlock::TimeZone { zone }
        }
        block_kind::FRIENDS if empty => ProfileBlock::Friends,
        block_kind::KERS if empty => ProfileBlock::Kers,
        block_kind::BADGES if empty => ProfileBlock::Badges,
        code if unknown_block_kind(code) => ProfileBlock::Unknown { code, data: block.content },
        _ => return Err(Rejected::Body),
    })
}

/// Avatar and banner: one WebP object of the profile kind.
pub(crate) fn profile_image(manifest: Vec<u8>) -> Result<Option<Vec<u8>>, Rejected> {
    profile_object(manifest, AVATAR_MIME)
}

/// The manifest of one object of the profile kind and of type `mime`,
/// never an attachment a contact could make us fetch under another type.
fn profile_object(manifest: Vec<u8>, mime: &str) -> Result<Option<Vec<u8>>, Rejected> {
    if manifest.is_empty() {
        return Ok(None);
    }
    let m = Manifest::decode(&manifest).map_err(|_| Rejected::Body)?;
    if m.kind() != FileKind::Avatar || m.replicas().get() != 1 || m.chunks.get() != 1 || m.claimed_mime().as_str() != mime {
        return Err(Rejected::Body);
    }
    Ok(Some(manifest))
}

/// A receipt that says something, naming messages other than `msg_id`.
fn receipt_of(wire: &proto::ReceiptBody, msg_id: MessageId) -> Result<Receipt, Rejected> {
    let part = |bytes: &[u8]| if bytes.is_empty() { Ok(None) } else { target(bytes, msg_id).map(Some) };
    let receipt = Receipt { delivered: part(&wire.delivered_up_to)?, read: part(&wire.read_up_to)? };
    if receipt.delivered.is_none() && receipt.read.is_none() {
        return Err(Rejected::Body);
    }
    Ok(receipt)
}

/// The message an edit, reaction or receipt names: 16 bytes, not itself.
fn target(bytes: &[u8], msg_id: MessageId) -> Result<MessageId, Rejected> {
    let target = MessageId::from_slice(bytes).map_err(|_| Rejected::Reference)?;
    if target == msg_id {
        return Err(Rejected::Reference);
    }
    Ok(target)
}

fn plain_text(text: &str) -> Result<Text, Rejected> {
    if text.is_empty() {
        return Err(Rejected::Body);
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err(Rejected::TooLarge);
    }
    Ok(Text {
        body: text.to_owned(),
        format: TextFormat::Plain,
        reply_to: None,
        thread_root: None,
        mentions: Vec::new(),
        everyone: false,
        flags: MessageFlags::default(),
    })
}

/// A text of schema 1. The thread root comes out explicit: the root of a
/// reply that omits it is the message answered.
fn decode_text(body: &[u8], schema: u16, msg_id: MessageId) -> Result<Text, Rejected> {
    let wire: proto::TextBody = canonical(body).ok_or(Rejected::Body)?;
    let format = match wire.format {
        0 => TextFormat::Plain,
        1 if schema == TEXT_SCHEMA_FLAGS => TextFormat::Markdown,
        _ => return Err(Rejected::Body),
    };
    let flags = flags_of(wire.flags, flag::SILENT | flag::FORWARDED).ok_or(Rejected::Body)?;
    let id = |bytes: &[u8]| match bytes.len() {
        0 => Ok(None),
        _ => MessageId::from_slice(bytes).map(Some).map_err(|_| Rejected::Reference),
    };
    let reply_to = id(&wire.reply_to)?;
    let thread_root = id(&wire.thread_root)?;
    let thread_root = match (reply_to, thread_root) {
        (None, Some(_)) => return Err(Rejected::Reference),
        (Some(r), Some(t)) if r == t => return Err(Rejected::Reference),
        (Some(r), None) => Some(r),
        (_, t) => t,
    };
    if reply_to == Some(msg_id) || thread_root == Some(msg_id) {
        return Err(Rejected::Reference);
    }
    let text = Text { reply_to, thread_root, mentions: mentions(&wire.mentions)?, everyone: wire.everyone, format, flags, ..plain_text(&wire.body)? };
    // One encoding per content: marks and Markdown only in schema 2.
    if text_schema(&text) != schema {
        return Err(Rejected::Body);
    }
    Ok(text)
}

fn message_id(bytes: &[u8]) -> Result<MessageId, Rejected> {
    MessageId::from_slice(bytes).map_err(|_| Rejected::Body)
}

fn member(bytes: &[u8]) -> Result<MemberRef, Rejected> {
    ContactKeyId::from_slice(bytes).map(MemberRef).map_err(|_| Rejected::Body)
}

/// Mentions in strictly increasing order: one encoding per set.
fn mentions(list: &[Vec<u8>]) -> Result<Vec<MemberRef>, Rejected> {
    if list.len() > MAX_MENTIONS {
        return Err(Rejected::Body);
    }
    let out = list.iter().map(|m| member(m)).collect::<Result<Vec<_>, _>>()?;
    if out.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Rejected::Body);
    }
    Ok(out)
}

fn group_event(event: Event) -> Result<GroupEvent, Rejected> {
    Ok(match event {
        Event::Metadata(m) => {
            if m.title.len() > MAX_TITLE_BYTES || m.description.len() > MAX_DESCRIPTION_BYTES {
                return Err(Rejected::Body);
            }
            GroupEvent::Metadata { title: m.title, description: m.description, icon: profile_image(m.icon)? }
        }
        Event::Mute(m) => GroupEvent::Mute { member: member(&m.member)?, until_ms: m.until_ms },
        Event::Unmute(m) => GroupEvent::Unmute { member: member(&m)? },
        Event::ModeratorDelete(ids) => {
            if ids.ids.is_empty() || ids.ids.len() > MAX_DELETE_TARGETS {
                return Err(Rejected::Body);
            }
            GroupEvent::ModeratorDelete { targets: ids.ids.iter().map(|i| message_id(i)).collect::<Result<_, _>>()? }
        }
        Event::BanEntry(m) => GroupEvent::BanEntry { member: member(&m)? },
        Event::Unban(m) => GroupEvent::Unban { member: member(&m)? },
        Event::InviteCreated(i) => GroupEvent::InviteCreated {
            invite_id: InviteId::from_slice(&i.invite_id).map_err(|_| Rejected::Body)?,
            secret: InviteSecret::from_slice(&i.secret).map_err(|_| Rejected::Body)?,
            uses: u16::try_from(i.uses).map_err(|_| Rejected::Body)?,
            approval: i.approval,
            expires_day: Day(i.expires_day),
        },
        Event::InviteRevoked(i) => {
            GroupEvent::InviteRevoked { invite_id: InviteId::from_slice(&i).map_err(|_| Rejected::Body)? }
        }
        Event::Pin(t) => GroupEvent::Pin { target: message_id(&t)? },
        Event::Invitation(i) => {
            if i.title.is_empty() || i.title.len() > MAX_TITLE_BYTES {
                return Err(Rejected::Body);
            }
            GroupEvent::Invitation { link: GroupLinkSecret::from_slice(&i.link).map_err(|_| Rejected::Body)?, title: i.title }
        }
        Event::Unpin(t) => GroupEvent::Unpin { target: message_id(&t)? },
    })
}

fn poll_create(msg: proto::PollCreateMsg) -> Result<PollCreate, Rejected> {
    let options_ok = (MIN_POLL_OPTIONS..=MAX_POLL_OPTIONS).contains(&msg.options.len())
        && msg.options.iter().all(|o| !o.is_empty() && o.len() <= MAX_OPTION_BYTES);
    if msg.question.is_empty() || msg.question.len() > MAX_QUESTION_BYTES || !options_ok {
        return Err(Rejected::Body);
    }
    Ok(PollCreate {
        question: msg.question,
        options: msg.options,
        multi: msg.multi,
        closes_at_day: (msg.closes_at_day != 0).then_some(Day(msg.closes_at_day)),
    })
}

/// Type, body schema and body of content this client sends in a group.
/// The body is checked by [`decode`]'s rules first (as message `msg_id`):
/// what a receiver would refuse is never sent.
pub fn encode_content(content: &AppContent, msg_id: MessageId) -> Result<(ContentType, u16, Vec<u8>), Rejected> {
    let (t, schema, body) = match content {
        AppContent::Text(t) => (ContentType::Text, text_schema(t), text_body(t)),
        AppContent::Profile(p) => (ContentType::Profile, 1, profile_body(p)),
        AppContent::ProfileExtra(p) => (ContentType::ProfileExtra, 1, profile_extra_body(p)),
        AppContent::GroupEvent(e) => (ContentType::GroupEvent, 1, proto::encode(&group_event_msg(e))),
        AppContent::PollCreate(p) => {
            let msg = proto::PollCreateMsg {
                question: p.question.clone(),
                options: p.options.clone(),
                multi: p.multi,
                closes_at_day: p.closes_at_day.map_or(0, |d| d.0),
            };
            (ContentType::PollCreate, 1, proto::encode(&msg))
        }
        AppContent::PollVote(v) => {
            let msg = proto::PollVoteMsg { poll: v.poll.as_bytes().to_vec(), choices: u32::from(v.choices) };
            (ContentType::PollVote, 1, proto::encode(&msg))
        }
        AppContent::PollClose(c) => {
            (ContentType::PollClose, 1, proto::encode(&proto::PollCloseMsg { poll: c.poll.as_bytes().to_vec() }))
        }
        AppContent::Receipt(r) => (ContentType::ReadReceipt, RECEIPT_SCHEMA, receipt_body(r)),
        AppContent::Pin(p) => {
            (ContentType::Pin, 1, proto::encode(&proto::PinBody { target: p.target.as_bytes().to_vec(), pinned: p.pinned }))
        }
        AppContent::LinkPreview(l) => {
            let msg = proto::LinkPreviewBody {
                target: l.target.as_bytes().to_vec(),
                url: l.url.clone(),
                title: l.title.clone().unwrap_or_default(),
                description: l.description.clone().unwrap_or_default(),
                image: l.image.clone().unwrap_or_default(),
                size_bucket: l.size_bucket.map_or(0, u32::from),
                count: l.count.unwrap_or(0),
            };
            (ContentType::LinkPreview, 1, proto::encode(&msg))
        }
        AppContent::Checklist(op) => (ContentType::Checklist, 1, proto::encode(&checklist_msg(op))),
        AppContent::Event(op) => (ContentType::Event, 1, proto::encode(&event_msg(op))),
        AppContent::SharedNote(op) => (ContentType::SharedNote, 1, proto::encode(&note_msg(op))),
        AppContent::Whiteboard(ops) => (ContentType::WhiteboardOp, 1, proto::encode(&board_msg(ops))),
        AppContent::BadgeGift(g) => {
            let items = g.items.iter().map(|i| proto::BadgeGiftItem {
                badge: i.badge.clone(),
                code: i.code.as_ref().map_or_else(Vec::new, |c| c.0.to_vec()),
            });
            (ContentType::BadgeGift, 1, proto::encode(&proto::BadgeGiftBody { items: items.collect() }))
        }
        AppContent::Edit(e) => (ContentType::Edit, 1, edit_body(e)),
        AppContent::Delete(d) => (ContentType::Delete, 1, delete_body(d)),
        AppContent::Reaction(r) => (ContentType::Reaction, 1, reaction_body(r)),
        AppContent::Deleted
        | AppContent::ExpiryChange(_)
        | AppContent::Attachment(_)
        | AppContent::Unsupported { .. } => return Err(Rejected::Header),
    };
    if body.len() > max_body(t) {
        return Err(Rejected::TooLarge);
    }
    match decode_body(t, schema, &body, msg_id)? {
        Body::Content(c) if c == normalized(content) => Ok((t, schema, body)),
        _ => Err(Rejected::Body),
    }
}

/// `content` as the receiver reads it back (mentions sorted).
fn normalized(content: &AppContent) -> AppContent {
    let mut c = content.clone();
    if let AppContent::Text(t) = &mut c {
        t.mentions = sorted_mentions(&t.mentions);
        if t.thread_root.is_none() {
            t.thread_root = t.reply_to;
        }
    }
    c
}

fn checklist_msg(op: &ChecklistOp) -> proto::ChecklistMsg {
    use checklist_msg::Op;
    let id = |m: &MessageId| m.as_bytes().to_vec();
    let op = match op {
        ChecklistOp::Create { title, items, others_add, others_mark } => Op::Create(proto::ChecklistCreateMsg {
            title: title.clone(),
            items: items.clone(),
            others_add: *others_add,
            others_mark: *others_mark,
        }),
        ChecklistOp::Add { list, text } => Op::Add(proto::ChecklistAddMsg { list: id(list), text: text.clone() }),
        ChecklistOp::Mark { list, item, done } => {
            Op::Mark(proto::ChecklistMarkMsg { list: id(list), item: u32::from(*item), done: *done })
        }
        ChecklistOp::Remove { list, item } => Op::Remove(proto::ChecklistItemMsg { list: id(list), item: u32::from(*item) }),
    };
    proto::ChecklistMsg { op: Some(op) }
}

fn event_msg(op: &EventOp) -> proto::EventMsg {
    use event_msg::Op;
    let op = match op {
        EventOp::Create(e) => Op::Create(proto::EventCreateMsg {
            title: e.title.clone(),
            description: e.description.clone().unwrap_or_default(),
            starts_at_ms: e.starts_at_ms,
            ends_at_ms: e.ends_at_ms.unwrap_or(0),
            all_day: e.all_day,
            place: e.place.clone().unwrap_or_default(),
        }),
        EventOp::Rsvp { event, answer } => {
            Op::Rsvp(proto::EventRsvpMsg { event: event.as_bytes().to_vec(), answer: answer.code() })
        }
        EventOp::Cancel { event } => Op::Cancel(event.as_bytes().to_vec()),
    };
    proto::EventMsg { op: Some(op) }
}

fn note_msg(op: &NoteOp) -> proto::SharedNoteMsg {
    use shared_note_msg::Op;
    let op = match op {
        NoteOp::Create { title } => Op::Create(title.clone()),
        NoteOp::Update { note, update } => {
            Op::Update(proto::NoteUpdateMsg { note: note.as_bytes().to_vec(), update: update.clone() })
        }
        NoteOp::Snapshot { note, manifest } => {
            Op::Snapshot(proto::NoteSnapshotMsg { note: note.as_bytes().to_vec(), manifest: manifest.clone() })
        }
    };
    proto::SharedNoteMsg { op: Some(op) }
}

fn board_msg(batch: &BoardOps) -> proto::WhiteboardMsg {
    use whiteboard_op_msg::Op;
    let ops = batch
        .ops
        .iter()
        .map(|op| {
            let op = match op {
                BoardOp::Stroke(s) => Op::Stroke(proto::StrokeMsg {
                    id: s.id,
                    tool: s.tool.code(),
                    color: s.color,
                    width: u32::from(s.width),
                    points: point_bytes(&s.points),
                }),
                BoardOp::Extend { id, points } => {
                    Op::Extend(proto::StrokeMsg { id: *id, tool: 0, color: 0, width: 0, points: point_bytes(points) })
                }
                BoardOp::Delete(r) => Op::Delete(proto::ItemRefMsg {
                    author: r.author.map(|a| a.0.as_bytes().to_vec()).unwrap_or_default(),
                    id: r.id,
                }),
                BoardOp::Clear => Op::Clear(true),
                BoardOp::Lock { locked } => Op::Lock(*locked),
                BoardOp::Text(t) => Op::Text(proto::BoardTextMsg {
                    id: t.id,
                    color: t.color,
                    size: u32::from(t.size),
                    x: u32::from(t.at.0),
                    y: u32::from(t.at.1),
                    text: t.text.clone(),
                }),
                BoardOp::Snapshot { manifest } => Op::Snapshot(manifest.clone()),
                BoardOp::SnapshotRequest => Op::SnapshotRequest(true),
            };
            proto::WhiteboardOpMsg { op: Some(op) }
        })
        .collect();
    proto::WhiteboardMsg { board: batch.board.map(|b| b.as_bytes().to_vec()).unwrap_or_default(), ops }
}

fn group_event_msg(event: &GroupEvent) -> proto::GroupEventMsg {
    let id = |m: &MemberRef| m.0.as_bytes().to_vec();
    let event = match event {
        GroupEvent::Metadata { title, description, icon } => Event::Metadata(proto::GroupMetadataMsg {
            title: title.clone(),
            description: description.clone(),
            icon: icon.clone().unwrap_or_default(),
        }),
        GroupEvent::Mute { member, until_ms } => Event::Mute(proto::MuteMsg { member: id(member), until_ms: *until_ms }),
        GroupEvent::Unmute { member } => Event::Unmute(id(member)),
        GroupEvent::ModeratorDelete { targets } => {
            Event::ModeratorDelete(proto::MessageIdsMsg { ids: targets.iter().map(|t| t.as_bytes().to_vec()).collect() })
        }
        GroupEvent::BanEntry { member } => Event::BanEntry(id(member)),
        GroupEvent::Unban { member } => Event::Unban(id(member)),
        GroupEvent::InviteCreated { invite_id, secret, uses, approval, expires_day } => {
            Event::InviteCreated(proto::InviteCreatedMsg {
                invite_id: invite_id.as_bytes().to_vec(),
                secret: secret.as_bytes().to_vec(),
                uses: u32::from(*uses),
                approval: *approval,
                expires_day: expires_day.0,
            })
        }
        GroupEvent::InviteRevoked { invite_id } => Event::InviteRevoked(invite_id.as_bytes().to_vec()),
        GroupEvent::Pin { target } => Event::Pin(target.as_bytes().to_vec()),
        GroupEvent::Invitation { link, title } => {
            Event::Invitation(proto::GroupInvitationMsg { link: link.as_bytes().to_vec(), title: title.clone() })
        }
        GroupEvent::Unpin { target } => Event::Unpin(target.as_bytes().to_vec()),
    };
    proto::GroupEventMsg { event: Some(event) }
}

#[cfg(test)]
mod feature_tests;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use super::decode_unnamed as decode;
    use proptest::prelude::*;

    const ID: [u8; 16] = [9; 16];

    fn app(code: u16, schema: u16, body: Vec<u8>) -> proto::AppMessage {
        proto::AppMessage {
            schema: proto::APP_SCHEMA,
            body,
            msg_id: ID.to_vec(),
            sent_at_ms: 7,
            feed_head: None,
            log_head: None,
            content_code: u32::from(code),
            content_schema: u32::from(schema),
            counter: 0,
            receipt: None,
            accepts: 0,
        }
    }

    fn pointer() -> Vec<u8> {
        proto::encode(&proto::ObjectRefMsg {
            id: vec![1; 32],
            read_cap: vec![2; 32],
            key: vec![3; 32],
            class: 0,
            digest: vec![4; 32],
        })
    }

    fn thumbs_up(add: bool) -> Reaction {
        Reaction { target: MessageId::from_bytes([5; 16]), emoji: Emoji::parse("\u{1f44d}").unwrap(), add }
    }

    fn content(bytes: &[u8]) -> AppContent {
        match decode(bytes).unwrap().body {
            Body::Content(c) => c,
            other => panic!("{other:?}"),
        }
    }

    /// A manifest with the longest claimed MIME type, spread over as many
    /// replicas as the object budget allows (up to 16).
    pub(super) fn manifest(len: usize, kind: FileKind, name: Option<&str>) -> Manifest {
        manifest_media(len, kind, name, None)
    }

    pub(super) fn manifest_media(len: usize, kind: FileKind, name: Option<&str>, media: Option<(u32, usize)>) -> Manifest {
        use crate::attachment::{AttachmentTtl, ClaimedMime, ExpiryHour, FileInfo, FileName, MediaInfo, ReplicaCount, Upload};
        let mime = ClaimedMime::parse(&format!("{}/{}", "a".repeat(63), "x".repeat(63))).unwrap();
        let name = name.map(|n| FileName::parse(n).unwrap());
        let media = media.map(|(ms, wave)| MediaInfo::new(kind, ms, vec![0xff; wave]).unwrap());
        let leaves: Vec<u32> = (1..=16).collect();
        let expiry = ExpiryHour::after(1_761_264_000_000, AttachmentTtl::DEFAULT).unwrap();
        let info = FileInfo { kind, mime, name, media };
        let upload = Upload::prepare_file(&vec![7; len], info, &leaves, ReplicaCount::new(16).unwrap(), expiry).unwrap();
        Manifest::decode(&upload.manifest().encode()).unwrap()
    }

    fn attachment() -> Vec<u8> {
        attachment_body(&manifest(100_000, FileKind::Image, None), Some(&manifest(15_000, FileKind::Image, None)))
    }

    /// Type 16 once carried reports inside the conversation, where every
    /// member's app would read them. Nothing sends it, and a received one
    /// is refused, not shown as a message of a newer app.
    #[test]
    fn a_report_inside_a_conversation_is_refused() {
        // target 16 bytes, reason 1, digest 32 bytes
        let body = [&[0x0a, 16][..], &[5; 16], &[0x10, 1, 0x1a, 32], &[6; 32]].concat();
        for schema in [1, 9] {
            assert_eq!(decode(&proto::encode(&app(16, schema, body.clone()))).unwrap_err(), Rejected::Header, "schema {schema}");
        }
    }

    /// A valid schema-1 body of each type this client reads.
    fn schema_one_body(t: ContentType) -> Option<Vec<u8>> {
        let id = vec![5; 16];
        Some(match t {
            ContentType::Text => proto::encode(&proto::TextBody { body: "salut".into(), ..Default::default() }),
            ContentType::Profile => proto::encode(&proto::ProfileBody { display_name: "Zoë".into(), ..Default::default() }),
            ContentType::ReadReceipt => proto::encode(&proto::ReceiptBody { delivered_up_to: Vec::new(), read_up_to: id.clone() }),
            ContentType::HandshakeObject => pointer(),
            ContentType::GroupEvent => proto::encode(&proto::GroupEventMsg { event: Some(Event::Pin(id)) }),
            ContentType::PollCreate => proto::encode(&proto::PollCreateMsg {
                question: "Lunch?".into(),
                options: vec!["yes".into(), "no".into()],
                multi: false,
                closes_at_day: 0,
            }),
            ContentType::PollVote => proto::encode(&proto::PollVoteMsg { poll: id, choices: 1 }),
            ContentType::PollClose => proto::encode(&proto::PollCloseMsg { poll: id }),
            ContentType::CallEvent => CallControl::Answer(Answer::Leave, CallId::from_bytes([6; 32])).encode(),
            ContentType::Pin => proto::encode(&proto::PinBody { target: id, pinned: true }),
            ContentType::LinkPreview => {
                proto::encode(&proto::LinkPreviewBody { target: id, url: "https://a.example".into(), ..Default::default() })
            }
            ContentType::BadgeGift => proto::encode(&proto::BadgeGiftBody {
                items: vec![proto::BadgeGiftItem { badge: "bug-hunter".into(), code: id }],
            }),
            ContentType::Checklist => proto::encode(&proto::ChecklistMsg {
                op: Some(checklist_msg::Op::Add(proto::ChecklistAddMsg { list: id, text: "lait".into() })),
            }),
            ContentType::Event => proto::encode(&proto::EventMsg { op: Some(event_msg::Op::Cancel(id)) }),
            ContentType::SharedNote => proto::encode(&proto::SharedNoteMsg { op: Some(shared_note_msg::Op::Create("n".into())) }),
            ContentType::WhiteboardOp => proto::encode(&proto::WhiteboardMsg {
                board: id,
                ops: vec![proto::WhiteboardOpMsg { op: Some(whiteboard_op_msg::Op::Lock(true)) }],
            }),
            _ => return None,
        })
    }

    #[test]
    fn every_type_with_known_and_unknown_schema() {
        for t in ContentType::ALL {
            let unknown_schema = proto::encode(&app(t.code(), 9, vec![1, 2, 3]));
            assert_eq!(
                content(&unknown_schema),
                AppContent::Unsupported { content_type: t.code(), schema: 9 },
                "{t:?} schema 9"
            );
            let body = match t {
                ContentType::ProfileExtra => profile_extra_body(&ProfileExtraContent { blocks: vec![ProfileBlock::Badges], ..ProfileExtraContent::default() }),
                ContentType::HandshakeObject => pointer(),
                ContentType::Edit => edit_body(&Edit { target: MessageId::from_bytes([5; 16]), body: "fixed".into() }),
                ContentType::Reaction => reaction_body(&thumbs_up(true)),
                ContentType::Delete => delete_body(&Delete { targets: vec![MessageId::from_bytes([5; 16])] }),
                ContentType::ExpiryChange => expiry_change_body(&ExpiryChange { timer: ExpiryTimer::Hour8 }),
                ContentType::Attachment => attachment(),
                ContentType::CallEvent => CallControl::Answer(Answer::Leave, CallId::from_bytes([6; 32])).encode(),
                _ => schema_one_body(t).unwrap_or_else(|| vec![0xff; 8]),
            };
            let decoded = decode(&proto::encode(&app(t.code(), 1, body))).unwrap();
            assert_eq!(decoded.msg_id, SentId::from_bytes(ID));
            match (t, decoded.body) {
                (ContentType::ProfileExtra, Body::Content(AppContent::ProfileExtra(p))) => assert_eq!(p.blocks, [ProfileBlock::Badges]),
                (ContentType::HandshakeObject, Body::Handshake(r)) => assert_eq!((r.id, r.digest), ([1; 32], [4; 32])),
                (ContentType::Edit, Body::Content(AppContent::Edit(e))) => assert_eq!(e.body, "fixed"),
                (ContentType::Reaction, Body::Content(AppContent::Reaction(r))) => assert_eq!(r, thumbs_up(true)),
                (ContentType::Text, Body::Content(AppContent::Text(text))) => assert_eq!(text.body, "salut"),
                (ContentType::Profile, Body::Content(AppContent::Profile(p))) => assert_eq!(p.display_name, "Zoë"),
                (ContentType::ReadReceipt, Body::Content(AppContent::Receipt(r))) => assert_eq!(r.read, Some(MessageId::from_bytes([5; 16]))),
                (ContentType::Delete, Body::Content(AppContent::Delete(d))) => assert_eq!(d.targets, [MessageId::from_bytes([5; 16])]),
                (ContentType::ExpiryChange, Body::Content(AppContent::ExpiryChange(c))) => assert_eq!(c.timer, ExpiryTimer::Hour8),
                (ContentType::Attachment, Body::Attachment(a)) => {
                    assert_eq!(Manifest::decode(&a.manifest).unwrap().len(), 100_000);
                    assert_eq!(Manifest::decode(&a.thumbnail.unwrap()).unwrap().len(), 15_000);
                }
                (ContentType::CallEvent, Body::Call(c)) => assert_eq!(c, CallControl::Answer(Answer::Leave, CallId::from_bytes([6; 32]))),
                (ContentType::GroupEvent, Body::Content(AppContent::GroupEvent(GroupEvent::Pin { target }))) => {
                    assert_eq!(target, MessageId::from_bytes([5; 16]));
                }
                (ContentType::PollCreate, Body::Content(AppContent::PollCreate(p))) => assert_eq!(p.options.len(), 2),
                (ContentType::PollVote, Body::Content(AppContent::PollVote(v))) => assert_eq!(v.choices, 1),
                (ContentType::PollClose, Body::Content(AppContent::PollClose(c))) => {
                    assert_eq!(c.poll, MessageId::from_bytes([5; 16]));
                }
                (
                    ContentType::Pin
                    | ContentType::LinkPreview
                    | ContentType::Checklist
                    | ContentType::Event
                    | ContentType::SharedNote
                    | ContentType::WhiteboardOp
                    | ContentType::BadgeGift,
                    Body::Content(c),
                ) => assert_eq!(c.content_type(), Some(t)),
                (other, Body::Content(AppContent::Unsupported { content_type, schema })) => {
                    assert!(!reads(other, 1), "{other:?}");
                    assert_eq!((content_type, schema), (other.code(), 1));
                }
                (other, body) => panic!("{other:?} decoded as {body:?}"),
            }
        }
        // A number outside the registry: shown, never dropped.
        let future = proto::encode(&app(99, 1, vec![7; 40]));
        assert_eq!(content(&future), AppContent::Unsupported { content_type: 99, schema: 1 });
    }

    #[test]
    fn call_controls_round_trip_and_hostile_ones_are_refused() {
        let id = CallId::from_bytes([1; 32]);
        let invite = CallControl::Invite(CallInvite {
            nonce: CallNonce([3; 32]),
            epoch: 9,
            media: CallMedia { audio: true, ..CallMedia::default() },
            ring_ms: 60_000,
            waiting_room: false,
        });
        let CallControl::Invite(i) = &invite else { unreachable!() };
        let waiting = CallControl::Invite(CallInvite { waiting_room: true, ..i.clone() });
        let answers = [Answer::Accept, Answer::Decline, Answer::Cancel, Answer::Leave].map(|a| CallControl::Answer(a, id));
        let m = MemberRef(ContactKeyId::from_bytes([4; 32]));
        let host = [
            HostControl::JoinRequest,
            HostControl::Admit(m),
            HostControl::Deny(m),
            HostControl::MuteAll,
            HostControl::Remove(m),
        ]
        .map(|h| CallControl::Host(h, id));
        let keys = [
            CallKey::Request { key: Box::new([5; REQUEST_KEY_LEN]), rotation: 0 },
            CallKey::Request { key: Box::new([5; REQUEST_KEY_LEN]), rotation: 77 },
            CallKey::Grant { request: [6; 32], rotation: 77, sealed: vec![7; GRANT_LEN] },
        ]
        .map(|k| CallControl::Key(k, id));
        for c in [invite, waiting].into_iter().chain(answers).chain(host).chain(keys) {
            assert_eq!(CallControl::decode(&c.encode()), Some(c));
        }
        let msg = |kind, nonce: Vec<u8>, call_ref: Vec<u8>, media, ring_ms, epoch| {
            proto::encode(&proto::CallMessage { kind, nonce, call_ref, media, ring_ms, epoch, ..proto::CallMessage::default() })
        };
        let control = |kind, call_ref: Vec<u8>, member: Vec<u8>, waiting_room| {
            proto::encode(&proto::CallMessage { kind, call_ref, member, waiting_room, ..proto::CallMessage::default() })
        };
        let key = |kind, key: Vec<u8>, request: Vec<u8>, member: Vec<u8>| {
            proto::encode(&proto::CallMessage { kind, call_ref: vec![1; 32], key, request, member, rotation: 3, ..proto::CallMessage::default() })
        };
        let refused = [
            // Key messages: a short key, a request naming a request or a
            // member, a grant of another length or without its request;
            // a key or a rotation on any other kind.
            key(11, vec![5; REQUEST_KEY_LEN - 1], vec![], vec![]),
            key(11, vec![5; REQUEST_KEY_LEN], vec![6; 32], vec![]),
            key(11, vec![5; REQUEST_KEY_LEN], vec![], vec![4; 32]),
            key(12, vec![7; GRANT_LEN + 1], vec![6; 32], vec![]),
            key(12, vec![7; GRANT_LEN], vec![6; 31], vec![]),
            key(12, vec![7; GRANT_LEN], vec![6; 32], vec![4; 32]),
            key(7, vec![7; GRANT_LEN], vec![], vec![4; 32]),
            key(9, vec![], vec![], vec![]),
            proto::encode(&proto::CallMessage { kind: 1, nonce: vec![3; 32], media: 1, ring_ms: 1_000, rotation: 1, ..proto::CallMessage::default() }),
            // Invitation without a 32-byte nonce, with a reference,
            // unknown media bits, no ring or too long a ring.
            msg(1, vec![3; 31], vec![], 1, 1_000, 1),
            msg(1, vec![3; 32], vec![1; 32], 1, 1_000, 1),
            msg(1, vec![3; 32], vec![], 8, 1_000, 1),
            msg(1, vec![3; 32], vec![], 1, 0, 1),
            msg(1, vec![3; 32], vec![], 1, MAX_RING_MS + 1, 1),
            // Answers carrying a nonce, media, a ring or an epoch; a short
            // reference; an unknown kind.
            msg(2, vec![3; 32], vec![1; 32], 0, 0, 0),
            msg(3, vec![], vec![1; 32], 1, 0, 0),
            msg(4, vec![], vec![1; 32], 0, 5, 0),
            msg(2, vec![], vec![1; 32], 0, 0, 4),
            msg(5, vec![], vec![1; 31], 0, 0, 0),
            msg(11, vec![], vec![1; 32], 0, 0, 0),
            msg(0, vec![], vec![1; 32], 0, 0, 0),
            // Host controls: a member where none belongs or a short one,
            // none where one is needed, a waiting-room flag, a member on
            // an invitation or an answer, a ring on a control.
            control(6, vec![1; 32], vec![4; 32], false),
            control(9, vec![1; 32], vec![4; 32], false),
            control(7, vec![1; 32], vec![], false),
            control(8, vec![1; 32], vec![4; 31], false),
            control(10, vec![1; 31], vec![4; 32], false),
            control(9, vec![1; 32], vec![], true),
            control(5, vec![1; 32], vec![4; 32], false),
            control(2, vec![1; 32], vec![], true),
            proto::encode(&proto::CallMessage { kind: 1, nonce: vec![3; 32], media: 1, ring_ms: 1_000, member: vec![4; 32], ..proto::CallMessage::default() }),
            proto::encode(&proto::CallMessage { kind: 7, call_ref: vec![1; 32], member: vec![4; 32], ring_ms: 5, ..proto::CallMessage::default() }),
        ];
        for body in refused {
            assert_eq!(CallControl::decode(&body), None);
            assert_eq!(decode(&proto::encode(&app(ContentType::CallEvent.code(), 1, body))), Err(Rejected::Body));
        }
        // Not canonical: an explicit default field.
        let mut padded = CallControl::Answer(Answer::Leave, id).encode();
        padded.extend_from_slice(&[0x20, 0x00]);
        assert_eq!(CallControl::decode(&padded), None);
    }

    #[test]
    fn a_newer_message_schema_is_unsupported() {
        let mut app = app(1, 1, b"hi".to_vec());
        app.schema = proto::APP_SCHEMA_RECEIPT + 1;
        app.feed_head = Some(proto::FeedHead { feed_id: 1, epoch: 2, tree_size: 3, root: vec![4; 32] });
        let mut bytes = proto::encode(&app);
        bytes.extend_from_slice(&[0x98, 0x06, 0x01]);
        let incoming = decode(&bytes).unwrap();
        assert_eq!(incoming.body, Body::Content(AppContent::Unsupported { content_type: 1, schema: 1 }));
        assert!(incoming.feed_head.is_none(), "heads of an unknown layout are not gossiped");
    }

    /// Both schemas carry `accepts`; bits of a later version change nothing.
    #[test]
    fn accepts_is_read_in_both_schemas_and_unknown_bits_change_nothing() {
        let hi = Text { body: "hi".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() };
        let plain = app(1, TEXT_SCHEMA_RICH, text_body(&hi));
        let carried = with_receipt(plain.clone(), &Receipt { delivered: None, read: Some(MessageId::from_bytes([5; 16])) });
        for message in [plain, carried] {
            let read = |accepts: u32| decode(&proto::encode(&proto::AppMessage { accepts, ..message.clone() })).unwrap();
            let known = proto::ACCEPTS_WRITTEN | proto::ACCEPTS_SEEN | proto::ACCEPTS_TYPING;
            for accepts in [1, 3, 5, known] {
                assert_eq!(read(accepts).accepts, Some(accepts));
                assert_eq!(read(accepts | !known), read(accepts), "unknown bits");
            }
            assert_eq!(read(known).body, Body::Content(AppContent::Text(hi.clone())));
            assert_eq!(read(0).accepts, None, "a message that does not say");
            // Zero written out is not the canonical encoding.
            let bytes = [proto::encode(&message), vec![0x60, 0x00]].concat();
            assert_eq!(decode(&bytes).map(|i| i.body), Err(Rejected::Encoding));
        }
    }

    #[test]
    fn hostile_headers_are_refused() {
        let hi = Text { body: "hi".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() };
        let ok = app(1, TEXT_SCHEMA_RICH, text_body(&hi));
        assert!(decode(&proto::encode(&ok)).is_ok());
        let cases: Vec<(proto::AppMessage, Rejected)> = vec![
            (proto::AppMessage { schema: 0, ..ok.clone() }, Rejected::Header),
            (proto::AppMessage { content_code: 0, ..ok.clone() }, Rejected::Header),
            (proto::AppMessage { content_schema: 0, ..ok.clone() }, Rejected::Header),
            (proto::AppMessage { content_code: 65_537, ..ok.clone() }, Rejected::Header),
            (proto::AppMessage { content_schema: 1 << 16, ..ok.clone() }, Rejected::Header),
            (proto::AppMessage { msg_id: vec![9; 15], ..ok.clone() }, Rejected::MessageId),
            (proto::AppMessage { msg_id: vec![9; 17], ..ok.clone() }, Rejected::MessageId),
            (proto::AppMessage { msg_id: Vec::new(), ..ok.clone() }, Rejected::MessageId),
            (proto::AppMessage { body: Vec::new(), ..ok.clone() }, Rejected::Body),
            (proto::AppMessage { body: vec![b'a'; MAX_CONTENT_BYTES + 1], ..ok.clone() }, Rejected::TooLarge),
            (app(ContentType::Profile.code(), 1, vec![0xff, 0xff]), Rejected::Body),
            (app(ContentType::PollCreate.code(), 1, vec![b'a'; MAX_POLL_BODY_BYTES + 1]), Rejected::TooLarge),
            (app(ContentType::GroupEvent.code(), 1, vec![b'a'; MAX_CONTENT_BYTES + 1]), Rejected::TooLarge),
            (app(14, 1, proto::encode(&proto::ObjectRefMsg { id: vec![1; 31], ..Default::default() })), Rejected::Body),
        ];
        for (app, why) in cases {
            assert_eq!(decode(&proto::encode(&app)), Err(why), "{app:?}");
        }
    }

    fn reply(body: &str, reply_to: &[u8], thread_root: &[u8]) -> Vec<u8> {
        proto::encode(&app(
            1,
            1,
            proto::encode(&proto::TextBody {
                body: body.into(),
                format: 0,
                reply_to: reply_to.to_vec(),
                thread_root: thread_root.to_vec(),
                mentions: Vec::new(),
                everyone: false,
                flags: 0,
            }),
        ))
    }

    #[test]
    fn replies_name_their_target_and_thread() {
        let text = |bytes: &[u8]| match content(bytes) {
            AppContent::Text(t) => t,
            other => panic!("{other:?}"),
        };
        let plain = text(&reply("salut", &[], &[]));
        assert_eq!((plain.body.as_str(), plain.reply_to, plain.thread_root), ("salut", None, None));
        // A reply to the first message of its thread omits the root.
        let first = text(&reply("oui", &[1; 16], &[]));
        assert_eq!(first.reply_to, Some(MessageId::from_bytes([1; 16])));
        assert_eq!(first.thread_root, Some(MessageId::from_bytes([1; 16])));
        let deeper = text(&reply("et après ?", &[2; 16], &[1; 16]));
        assert_eq!(deeper.reply_to, Some(MessageId::from_bytes([2; 16])));
        assert_eq!(deeper.thread_root, Some(MessageId::from_bytes([1; 16])));
        // The encoder gives the same bytes back.
        for t in [plain, first, deeper] {
            let bytes = proto::encode(&app(1, 1, text_body(&t)));
            assert_eq!(text(&bytes), t);
        }
    }

    #[test]
    fn hostile_replies_are_refused() {
        let huge = vec![1; 1 << 20];
        let cases: Vec<(Vec<u8>, Rejected)> = vec![
            (reply("a", &[1; 15], &[]), Rejected::Reference),
            (reply("a", &[1; 17], &[]), Rejected::Reference),
            (reply("a", &[1; 16], &[2; 15]), Rejected::Reference),
            (reply("a", &[], &[1; 16]), Rejected::Reference),
            (reply("a", &[1; 16], &[1; 16]), Rejected::Reference),
            (reply("a", &ID, &[]), Rejected::Reference),
            (reply("a", &[1; 16], &ID), Rejected::Reference),
            // An oversized quote or reference never reaches the parser.
            (reply("a", &huge, &[]), Rejected::TooLarge),
            (reply(&"q".repeat(MAX_TEXT_BYTES + 1), &[1; 16], &[]), Rejected::TooLarge),
            (reply("", &[1; 16], &[]), Rejected::Body),
            (proto::encode(&app(1, 1, proto::encode(&proto::TextBody { body: "a".into(), format: 1, ..Default::default() }))), Rejected::Body),
            (proto::encode(&app(1, 1, b"bare text".to_vec())), Rejected::Body),
            (proto::encode(&app(1, 1, [proto::encode(&proto::TextBody { body: "a".into(), ..Default::default() }), vec![0x28, 0x01]].concat())), Rejected::Body),
        ];
        for (bytes, why) in cases {
            assert_eq!(decode(&bytes).map(|i| i.body), Err(why));
        }
        assert!(decode(&reply(&"q".repeat(MAX_TEXT_BYTES), &[1; 16], &[2; 16])).is_ok());
    }

    #[test]
    fn non_canonical_encodings_are_refused() {
        let hi = Text { body: "hi".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() };
        let bytes = proto::encode(&app(1, TEXT_SCHEMA_RICH, text_body(&hi)));
        assert!(decode(&bytes).is_ok());
        let mut unknown_field = bytes.clone();
        unknown_field.extend_from_slice(&[0x98, 0x06, 0x01]);
        // The schema field written twice (the last one wins in Protobuf).
        let mut repeated = bytes.clone();
        repeated.extend_from_slice(&[0x08, 0x02]);
        // The schema as a two-byte varint.
        let mut long_varint = vec![0x08, 0x82, 0x00];
        long_varint.extend_from_slice(&bytes[2..]);
        // An explicit default (sent_at_ms = 0 is omitted in canonical form).
        let mut zero = proto::encode(&proto::AppMessage { sent_at_ms: 0, ..app(1, TEXT_SCHEMA_RICH, text_body(&hi)) });
        zero.extend_from_slice(&[0x28, 0x00]);
        for bad in [unknown_field, repeated, long_varint, zero, vec![0xff, 0xff, 0xff], Vec::new()] {
            assert!(decode(&bad).is_err(), "{bad:02x?}");
        }
    }

    /// An avatar's manifest: one object, one replica.
    fn avatar_manifest(len: usize) -> Vec<u8> {
        profile_manifest(len, AVATAR_MIME)
    }

    fn profile_manifest(len: usize, mime: &str) -> Vec<u8> {
        use crate::attachment::{ClaimedMime, ExpiryHour, ReplicaCount, Upload};
        let mime = ClaimedMime::parse(mime).unwrap();
        let expiry = ExpiryHour::from_hours(489_240 + 168);
        let readers: Vec<u32> = (0..32).collect();
        let upload = Upload::prepare(&vec![7; len], FileKind::Avatar, mime, None, &readers, ReplicaCount::ONE, expiry).unwrap();
        upload.manifest().encode().to_vec()
    }

    #[test]
    fn deletes_name_one_to_sixteen_distinct_other_messages() {
        let raw = |targets: Vec<Vec<u8>>| proto::encode(&app(3, 1, proto::encode(&proto::DeleteBody { targets })));
        let ids: Vec<Vec<u8>> = (0..16u8).map(|n| vec![0x40 + n; 16]).collect();
        let AppContent::Delete(d) = content(&raw(ids.clone())) else { panic!() };
        assert_eq!(d.targets.len(), 16);
        for bad in [Vec::new(), [ids.clone(), vec![vec![99; 16]]].concat(), vec![ids[1].clone(), ids[1].clone()], vec![ID.to_vec()], vec![vec![1; 15]]] {
            assert!(decode(&raw(bad.clone())).is_err(), "{bad:?}");
        }
    }

    /// The image of a group's info is an avatar object as a profile's is;
    /// anything else is refused.
    #[test]
    fn a_group_image_is_one_object_of_kind_avatar() {
        let meta = |description: &str, icon: Vec<u8>| {
            proto::encode(&proto::GroupEventMsg { event: Some(Event::Metadata(proto::GroupMetadataMsg { title: String::new(), description: description.into(), icon })) })
        };
        let ok = avatar_manifest(59_000);
        let expected = GroupEvent::Metadata { title: String::new(), description: "Saturday climbs.".into(), icon: Some(ok.clone()) };
        assert_eq!(group_body(ContentType::GroupEvent, meta("Saturday climbs.", ok)), Ok(AppContent::GroupEvent(expected.clone())));
        let (t, _, body) = encode_content(&AppContent::GroupEvent(expected.clone()), MessageId::from_bytes([1; 16])).unwrap();
        assert_eq!(group_body(t, body), Ok(AppContent::GroupEvent(expected)));
        let without = GroupEvent::Metadata { title: String::new(), description: String::new(), icon: None };
        assert_eq!(group_body(ContentType::GroupEvent, meta("", Vec::new())), Ok(AppContent::GroupEvent(without)));
        let file = manifest(1_000, FileKind::Image, None).encode().to_vec();
        for icon in [file, avatar_manifest(60_000), vec![1, 2, 3]] {
            assert_eq!(group_body(ContentType::GroupEvent, meta("", icon)), Err(Rejected::Body));
        }
        assert_eq!(group_body(ContentType::GroupEvent, meta(&"d".repeat(MAX_DESCRIPTION_BYTES + 1), Vec::new())), Err(Rejected::Body));
    }

    #[test]
    fn a_profile_avatar_is_one_object_of_kind_avatar() {
        let ok = avatar_manifest(59_000);
        let p = ProfileContent { display_name: "Ana".into(), avatar: Some(ok.clone()), ..ProfileContent::default() };
        let AppContent::Profile(back) = content(&profile(&proto::ProfileBody { avatar: ok, ..named("Ana") })) else { panic!() };
        assert_eq!(back, p);
        // A file, an avatar of two objects or of another type is refused.
        let file = manifest(1_000, FileKind::Image, None).encode().to_vec();
        let big = avatar_manifest(60_000);
        let png = {
            use crate::attachment::{ClaimedMime, ExpiryHour, ReplicaCount, Upload};
            let mime = ClaimedMime::parse("image/png").unwrap();
            let upload = Upload::prepare(&[7; 1_000], FileKind::Avatar, mime, None, &[0], ReplicaCount::ONE, ExpiryHour::from_hours(489_240 + 168)).unwrap();
            upload.manifest().encode().to_vec()
        };
        for avatar in [file, big, png, vec![1, 2, 3]] {
            assert_eq!(decode(&profile(&proto::ProfileBody { avatar, ..named("Ana") })), Err(Rejected::Body));
        }
    }

    fn longest_profile() -> ProfileContent {
        ProfileContent {
            avatar: Some(avatar_manifest(59_000)),
            display_name: "\u{10ffff}".repeat(MAX_DISPLAY_NAME_CHARS),
            bio: Some("\u{10ffff}".repeat(MAX_BIO_BYTES / 4) + "ab"),
            pronouns: Some("\u{10ffff}".repeat(MAX_PRONOUNS_BYTES / 4)),
            accent: SeedColor::new(SeedColor::MAX),
            status: Some(StatusContent {
                kind: StatusKind::DoNotDisturb,
                text: Some("\u{10ffff}".repeat(MAX_STATUS_TEXT_BYTES / 4)),
                lifetime_ms: Some(MAX_STATUS_MS),
            }),
            badges: vec![vec![0xff; crate::badge::PROOF_LEN]; MAX_SHOWN_BADGES],
        }
    }

    fn longest_known_extra() -> ProfileExtraContent {
        ProfileExtraContent {
            banner: Some(avatar_manifest(59_344)),
            voice: Some(SharedVoice {
                manifest: profile_manifest(45_772, VOICE_HELLO_MIME),
                duration_ms: VOICE_HELLO_MAX_MS,
                waveform: vec![255; VOICE_HELLO_WAVES],
            }),
            blocks: vec![
                ProfileBlock::Voice { hello: None },
                ProfileBlock::Links { links: longest_links() },
                ProfileBlock::TimeZone { zone: TimeZone::parse(&"z".repeat(crate::model::MAX_TIME_ZONE_BYTES)).unwrap() },
                ProfileBlock::Badges,
                ProfileBlock::Kers,
                ProfileBlock::Friends,
            ],
            layout: u32::MAX,
            badge_look: [&[2][..], &[7; crate::badge_look::MAX_BADGE_LOOK_BYTES - 1]].concat(),
            picture_shape: u32::MAX,
        }
    }

    /// The known kinds at their bounds and a later one that fills the rest.
    fn longest_profile_extra() -> ProfileExtraContent {
        let mut extra = longest_known_extra();
        let left = MAX_PROFILE_EXTRA_BODY_BYTES - profile_extra_body(&extra).len();
        // Tag and length of the block, its kind on five bytes, tag and
        // length of its content.
        extra.blocks.push(ProfileBlock::Unknown { code: u32::MAX, data: vec![7; left - 10] });
        extra
    }

    fn longest_links() -> Vec<NamedLink> {
        (0..MAX_PROFILE_LINKS)
            .map(|i| NamedLink {
                url: ProfileLink::parse(&format!("https://{i}.example/{}", "x".repeat(crate::model::MAX_LINK_BYTES - 18))).unwrap(),
                name: Some("é".repeat(MAX_LINK_NAME_BYTES / 2)),
            })
            .collect()
    }

    fn extra(body: &proto::ProfileExtraBody) -> Vec<u8> {
        proto::encode(&app(23, 1, proto::encode(body)))
    }

    #[test]
    fn second_profile_messages_carry_the_banner_and_the_blocks_in_order() {
        assert_eq!(profile_extra_body(&longest_known_extra()).len(), 1_362, "documented at the bound");
        let longest = longest_profile_extra();
        assert_eq!(content(&proto::encode(&app(23, 1, profile_extra_body(&longest)))), AppContent::ProfileExtra(longest));
        // The empty one every contact gets when there is nothing to show.
        let empty = ProfileExtraContent::default();
        assert_eq!(profile_extra_body(&empty), Vec::<u8>::new());
        assert_eq!(content(&proto::encode(&app(23, 1, Vec::new()))), AppContent::ProfileExtra(empty));
        let cases: Vec<(Vec<u8>, Rejected)> = vec![
            // Links: five, none, not https, user info, a name over 80
            // bytes; a banner that is not one WebP object.
            (blocks(&[links(&[("https://a.example", ""); 5])]), Rejected::TooLarge),
            (blocks(&[links(&[])]), Rejected::Body),
            (blocks(&[links(&[("http://a.example", "")])]), Rejected::Body),
            (blocks(&[links(&[("javascript:alert(1)", "Site")])]), Rejected::Body),
            (blocks(&[links(&[("https://a.example@b.example", "")])]), Rejected::Body),
            (blocks(&[links(&[("https://a.example", &"n".repeat(MAX_LINK_NAME_BYTES + 1))])]), Rejected::TooLarge),
            // 33 blocks, even unknown ones; a known kind twice; kind zero.
            (blocks(&vec![(99, Vec::new()); MAX_PROFILE_BLOCKS + 1]), Rejected::TooLarge),
            (blocks(&[(6, Vec::new()), (4, Vec::new()), (6, Vec::new())]), Rejected::Body),
            (blocks(&[(0, Vec::new())]), Rejected::Body),
            // Content in a kind that has none, a zone that is no name.
            (blocks(&[(4, b"alice, bob".to_vec())]), Rejected::Body),
            (blocks(&[(5, vec![0])]), Rejected::Body),
            (blocks(&[(6, b"admin".to_vec())]), Rejected::Body),
            (blocks(&[(3, Vec::new())]), Rejected::Body),
            (blocks(&[(3, "Europe/Paris\u{202e}".into())]), Rejected::Body),
            (blocks(&[(3, vec![b'a'; crate::model::MAX_TIME_ZONE_BYTES + 1])]), Rejected::Body),
            // Voice: no recording, too long, not whole frames, a waveform
            // of another length, a picture or a plain file as the object.
            (blocks(&[voice(|v| v.manifest.clear())]), Rejected::Body),
            (blocks(&[voice(|v| v.duration_ms = VOICE_HELLO_MAX_MS + 20)]), Rejected::Body),
            (blocks(&[voice(|v| v.duration_ms = 0)]), Rejected::Body),
            (blocks(&[voice(|v| v.duration_ms = 30)]), Rejected::Body),
            (blocks(&[voice(|v| v.waveform.truncate(47))]), Rejected::Body),
            (blocks(&[voice(|v| v.manifest = avatar_manifest(10))]), Rejected::Body),
            (blocks(&[voice(|v| v.manifest = manifest(10, FileKind::File, None).encode().to_vec())]), Rejected::Body),
            (extra(&proto::ProfileExtraBody { banner: profile_manifest(10, VOICE_HELLO_MIME), ..Default::default() }), Rejected::Body),
            // Places of badges: over the bound, cut short, a layout zero.
            (extra(&proto::ProfileExtraBody { badge_look: vec![2; 161], ..Default::default() }), Rejected::TooLarge),
            (extra(&proto::ProfileExtraBody { badge_look: vec![1, 0], ..Default::default() }), Rejected::Body),
            (extra(&proto::ProfileExtraBody { badge_look: vec![0], ..Default::default() }), Rejected::Body),
            // Past the size of the message.
            (blocks(&[(99, vec![0; MAX_PROFILE_EXTRA_BODY_BYTES])]), Rejected::TooLarge),
            (extra(&proto::ProfileExtraBody { banner: manifest(10, FileKind::Avatar, None).encode().to_vec(), ..Default::default() }), Rejected::Body),
            (extra(&proto::ProfileExtraBody { banner: manifest(10, FileKind::Image, None).encode().to_vec(), ..Default::default() }), Rejected::Body),
            (extra(&proto::ProfileExtraBody { banner: vec![1, 2, 3], ..Default::default() }), Rejected::Body),
            // A field it does not have (as a first profile message carries).
            (proto::encode(&app(23, 1, vec![0x32, 0x01, b'a'])), Rejected::Body),
        ];
        for (bytes, why) in cases {
            assert_eq!(decode(&bytes).map(|i| i.body), Err(why));
        }
    }

    fn blocks(list: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let blocks = list.iter().map(|(kind, content)| proto::ProfileBlockMsg { kind: *kind, content: content.clone() }).collect();
        extra(&proto::ProfileExtraBody { blocks, ..Default::default() })
    }

    fn links(list: &[(&str, &str)]) -> (u32, Vec<u8>) {
        let links = list.iter().map(|(url, name)| proto::ProfileLinkMsg { url: (*url).into(), name: (*name).into() }).collect();
        (1, proto::encode(&proto::LinksBlockMsg { links }))
    }

    fn voice(change: impl Fn(&mut proto::VoiceBlockMsg)) -> (u32, Vec<u8>) {
        let mut v = proto::VoiceBlockMsg { manifest: profile_manifest(3_072, VOICE_HELLO_MIME), duration_ms: 1_000, waveform: vec![9; VOICE_HELLO_WAVES] };
        change(&mut v);
        (2, proto::encode(&v))
    }

    /// A later version must never make a whole profile unreadable.
    #[test]
    fn a_status_of_a_later_version_is_no_status() {
        for kind in [6, 77, u32::MAX] {
            let text = "t".repeat(MAX_STATUS_TEXT_BYTES + 9);
            let body = proto::ProfileBody { bio: "bio".into(), status: Some(proto::StatusMsg { kind, text, lifetime_s: u32::MAX }), ..named("Eve") };
            let AppContent::Profile(p) = content(&profile(&body)) else { panic!("{kind}") };
            assert_eq!((p.display_name.as_str(), p.bio.as_deref(), p.status), ("Eve", Some("bio"), None));
        }
    }

    /// The pile is written as nothing; an arrangement of a later version
    /// comes through as its number.
    #[test]
    fn any_arrangement_is_carried() {
        for layout in [0, 1, 77, u32::MAX] {
            let p = ProfileExtraContent { blocks: vec![ProfileBlock::Badges], layout, ..Default::default() };
            let body = profile_extra_body(&p);
            assert_eq!(body.len() > 4, layout != 0, "{layout}");
            assert_eq!(content(&proto::encode(&app(23, 1, body))), AppContent::ProfileExtra(p));
        }
        // Written out, the default is a second encoding of the same page.
        assert_eq!(decode(&proto::encode(&app(23, 1, vec![0x18, 0]))).map(|i| i.body), Err(Rejected::Body));
    }

    /// The shape of the picture never costs the profile, whatever number a
    /// later version gives it.
    #[test]
    fn any_picture_shape_is_carried() {
        for picture_shape in [0, 1, 5, 6, u32::MAX] {
            let p = ProfileExtraContent { picture_shape, ..Default::default() };
            let body = profile_extra_body(&p);
            assert_eq!(body.is_empty(), picture_shape == 0);
            assert_eq!(profile_page(&page_body(&p)), Some(p.clone()));
            assert_eq!(content(&proto::encode(&app(23, 1, body))), AppContent::ProfileExtra(p));
        }
        assert_eq!(decode(&proto::encode(&app(23, 1, vec![0x28, 0]))).map(|i| i.body), Err(Rejected::Body), "a second encoding");
    }

    /// A block of a later version stays where it stood, byte for byte, in
    /// a message and in a backup; it may stand twice.
    #[test]
    fn unknown_blocks_are_kept() {
        let later = |n: u8| ProfileBlock::Unknown { code: 7, data: vec![n; 3] };
        let wire = blocks(&[(7, vec![1; 3]), (4, Vec::new()), (7, vec![2; 3]), voice(|_| ())]);
        let AppContent::ProfileExtra(p) = content(&wire) else { panic!() };
        assert_eq!(p.blocks, [later(1), ProfileBlock::Friends, later(2), ProfileBlock::Voice { hello: None }]);
        assert_eq!(p.voice.as_ref().map(|v| v.duration_ms), Some(1_000));
        assert_eq!(proto::encode(&app(23, 1, profile_extra_body(&p))), wire);
        // As the account's own devices pass it on.
        assert_eq!(profile_page(&page_body(&p)).unwrap().blocks, p.blocks);
        assert_eq!(profile_page(b"https://a.example"), None);
        assert_eq!(profile_page(&profile_extra_body(&p)), None, "a recording has its own entry");
    }

    fn profile(body: &proto::ProfileBody) -> Vec<u8> {
        proto::encode(&app(10, 1, proto::encode(body)))
    }

    fn named(name: &str) -> proto::ProfileBody {
        proto::ProfileBody { display_name: name.into(), ..Default::default() }
    }

    #[test]
    fn profiles_of_schema_two_carry_every_shared_field() {
        let longest = longest_profile();
        let bytes = proto::encode(&app(10, 1, profile_body(&longest)));
        assert_eq!(content(&bytes), AppContent::Profile(longest));
        // Black is a colour, not an absent one.
        let black = ProfileContent { display_name: "Noir".into(), accent: SeedColor::new(0), ..ProfileContent::default() };
        assert_eq!(content(&proto::encode(&app(10, 1, profile_body(&black)))), AppContent::Profile(black));
        // An invisible status is sent as no status; a lifetime of half a
        // second still expires.
        let mut hidden = ProfileContent { display_name: "Ana".into(), ..ProfileContent::default() };
        hidden.status = Some(StatusContent { kind: StatusKind::Invisible, text: Some("away".into()), lifetime_ms: None });
        assert_eq!(profile_body(&hidden), profile_body(&ProfileContent { status: None, ..hidden.clone() }));
        hidden.status = Some(StatusContent { kind: StatusKind::Idle, text: None, lifetime_ms: Some(500) });
        let AppContent::Profile(p) = content(&proto::encode(&app(10, 1, profile_body(&hidden)))) else { panic!() };
        assert_eq!(p.status.unwrap().lifetime_ms, Some(1_000));
    }

    #[test]
    fn hostile_profiles_are_refused() {
        let status = |kind: u32, text: &str, lifetime_s: u32| proto::ProfileBody {
            status: Some(proto::StatusMsg { kind, text: text.into(), lifetime_s }),
            ..named("Eve")
        };
        let cases: Vec<(Vec<u8>, Rejected)> = vec![
            (profile(&named("")), Rejected::Body),
            (profile(&named(&"e".repeat(MAX_DISPLAY_NAME_CHARS + 1))), Rejected::TooLarge),
            (profile(&proto::ProfileBody { bio: "b".repeat(MAX_BIO_BYTES + 1), ..named("Eve") }), Rejected::TooLarge),
            (profile(&proto::ProfileBody { pronouns: "p".repeat(MAX_PRONOUNS_BYTES + 1), ..named("Eve") }), Rejected::TooLarge),
            (profile(&proto::ProfileBody { accent: Some(SeedColor::MAX + 1), ..named("Eve") }), Rejected::Body),
            (profile(&status(0, "", 0)), Rejected::Body),
            // "Invisible" is never sent; a fourth kind is not known.
            (profile(&status(1, &"s".repeat(MAX_STATUS_TEXT_BYTES + 1), 0)), Rejected::TooLarge),
            (profile(&status(1, "", u32::try_from(MAX_STATUS_MS / 1_000).unwrap() + 1)), Rejected::Body),
            // A badge name instead of a proof, or any field this schema does
            // not have: refused, so a contact can never be shown a badge its
            // profile claims.
            (proto::encode(&app(10, 1, [proto::encode(&named("Eve")), vec![0x32, 0x05], b"admin".to_vec()].concat())), Rejected::Body),
            (proto::encode(&app(10, 1, [proto::encode(&named("Eve")), vec![0x10, 0x01]].concat())), Rejected::Body),
            // More proofs than are shown, or one of the wrong length.
            (profile(&proto::ProfileBody { badges: vec![vec![1; crate::badge::PROOF_LEN]; MAX_SHOWN_BADGES + 1], ..named("Eve") }), Rejected::Body),
            (profile(&proto::ProfileBody { badges: vec![vec![1; crate::badge::PROOF_LEN - 1]], ..named("Eve") }), Rejected::Body),
            // A whole envelope of bio never reaches the parser.
            (profile(&proto::ProfileBody { bio: "b".repeat(4_000), ..named("Eve") }), Rejected::TooLarge),
        ];
        for (bytes, why) in cases {
            assert_eq!(decode(&bytes).map(|i| i.body), Err(why));
        }
        let at_bounds = proto::ProfileBody {
            bio: "b".repeat(MAX_BIO_BYTES),
            pronouns: "p".repeat(MAX_PRONOUNS_BYTES),
            ..status(3, &"s".repeat(MAX_STATUS_TEXT_BYTES), u32::try_from(MAX_STATUS_MS / 1_000).unwrap())
        };
        assert!(decode(&profile(&at_bounds)).is_ok());
    }

    fn edit(target: &[u8], body: &str) -> Vec<u8> {
        proto::encode(&app(2, 1, proto::encode(&proto::EditBody { target: target.to_vec(), body: body.into() })))
    }

    fn reaction(target: &[u8], emoji: &str, add: bool) -> Vec<u8> {
        proto::encode(&app(4, 1, proto::encode(&proto::ReactionBody { target: target.to_vec(), emoji: emoji.into(), add })))
    }

    #[test]
    fn edits_and_reactions_name_their_target() {
        let fixed = content(&edit(&[5; 16], "fixed typo"));
        assert_eq!(fixed, AppContent::Edit(Edit { target: MessageId::from_bytes([5; 16]), body: "fixed typo".into() }));
        assert_eq!(content(&reaction(&[5; 16], "\u{1f44d}", true)), AppContent::Reaction(thumbs_up(true)));
        assert_eq!(content(&reaction(&[5; 16], "\u{1f44d}", false)), AppContent::Reaction(thumbs_up(false)));
        // The encoders give the same bytes back.
        let AppContent::Edit(e) = fixed else { panic!() };
        assert_eq!(proto::encode(&app(2, 1, edit_body(&e))), edit(&[5; 16], "fixed typo"));
        for add in [true, false] {
            assert_eq!(proto::encode(&app(4, 1, reaction_body(&thumbs_up(add)))), reaction(&[5; 16], "\u{1f44d}", add));
        }
    }

    #[test]
    fn hostile_edits_and_reactions_are_refused() {
        let cases: Vec<(Vec<u8>, Rejected)> = vec![
            (edit(&[5; 15], "a"), Rejected::Reference),
            (edit(&[5; 17], "a"), Rejected::Reference),
            (edit(&[], "a"), Rejected::Reference),
            (edit(&ID, "an edit of itself"), Rejected::Reference),
            (edit(&[5; 16], ""), Rejected::Body),
            (edit(&[5; 16], &"q".repeat(MAX_TEXT_BYTES + 1)), Rejected::TooLarge),
            (edit(&[5; 16], &"q".repeat(MAX_CONTENT_BYTES)), Rejected::TooLarge),
            (proto::encode(&app(2, 1, b"bare text".to_vec())), Rejected::Body),
            (proto::encode(&app(2, 1, [edit_body(&Edit { target: MessageId::from_bytes([5; 16]), body: "a".into() }), vec![0x18, 0x01]].concat())), Rejected::Body),
            (reaction(&[5; 15], "\u{1f44d}", true), Rejected::Reference),
            (reaction(&ID, "\u{1f44d}", true), Rejected::Reference),
            (reaction(&[5; 16], "", true), Rejected::Emoji),
            (reaction(&[5; 16], "+1", true), Rejected::Emoji),
            (reaction(&[5; 16], "\u{2764}", true), Rejected::Emoji),
            (reaction(&[5; 16], "\u{1f44d}\u{1f44d}", true), Rejected::Emoji),
            (reaction(&[5; 16], &"\u{1f44d}".repeat(200), true), Rejected::Emoji),
            (reaction(&[5; 16], &"\u{1f44d}".repeat(400), true), Rejected::TooLarge),
            // `add = false` written out is not the canonical encoding.
            (proto::encode(&app(4, 1, [reaction_body(&thumbs_up(false)), vec![0x18, 0x00]].concat())), Rejected::Body),
        ];
        for (bytes, why) in cases {
            assert_eq!(decode(&bytes).map(|i| i.body), Err(why));
        }
        assert!(decode(&edit(&[5; 16], &"q".repeat(MAX_TEXT_BYTES))).is_ok());
    }

    #[test]
    fn receipts_ride_on_other_messages_in_schema_3() {
        let (d, r) = (MessageId::from_bytes([6; 16]), MessageId::from_bytes([5; 16]));
        let receipt = Receipt { delivered: Some(d), read: Some(r) };
        let text = Text { body: "salut".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() };
        let plain = app(1, TEXT_SCHEMA_RICH, text_body(&text));
        let carried = with_receipt(plain.clone(), &receipt);
        assert_eq!(carried.schema, proto::APP_SCHEMA_RECEIPT);
        let incoming = decode(&proto::encode(&carried)).unwrap();
        assert_eq!((incoming.receipt, incoming.body), (Some(receipt), Body::Content(AppContent::Text(text))));
        assert_eq!(decode(&proto::encode(&plain)).unwrap().receipt, None);
        let wire = |delivered: &[u8], read: &[u8]| proto::ReceiptBody { delivered_up_to: delivered.to_vec(), read_up_to: read.to_vec() };
        let cases: Vec<(proto::AppMessage, Rejected)> = vec![
            // A receipt in schema 1, or schema 2 without one.
            (proto::AppMessage { receipt: carried.receipt.clone(), ..plain.clone() }, Rejected::Header),
            (proto::AppMessage { receipt: None, ..carried.clone() }, Rejected::Header),
            // Never on a receipt, never in an unknown schema.
            (with_receipt(app(8, RECEIPT_SCHEMA, receipt_body(&receipt)), &receipt), Rejected::Header),
            (proto::AppMessage { schema: 0, content_code: 0, content_schema: 0, body: b"hi".to_vec(), ..carried.clone() }, Rejected::Header),
            // The carried receipt follows the rules of the body.
            (proto::AppMessage { receipt: Some(wire(&[], &[])), ..carried.clone() }, Rejected::Body),
            (proto::AppMessage { receipt: Some(wire(&ID, &[])), ..carried.clone() }, Rejected::Reference),
            (proto::AppMessage { receipt: Some(wire(&[6; 15], &[])), ..carried.clone() }, Rejected::Reference),
        ];
        for (app, why) in cases {
            assert_eq!(decode(&proto::encode(&app)).map(|i| i.body), Err(why), "{app:?}");
        }
        // A newer schema is not read at all.
        let newer = proto::AppMessage { schema: proto::APP_SCHEMA_RECEIPT + 1, ..carried };
        let incoming = decode(&proto::encode(&newer)).unwrap();
        assert!(incoming.receipt.is_none() && matches!(incoming.body, Body::Content(AppContent::Unsupported { .. })));
    }

    fn receipt_wire(delivered: &[u8], read: &[u8]) -> Vec<u8> {
        let body = proto::ReceiptBody { delivered_up_to: delivered.to_vec(), read_up_to: read.to_vec() };
        proto::encode(&app(8, RECEIPT_SCHEMA, proto::encode(&body)))
    }

    #[test]
    fn receipts_carry_delivered_and_read_positions() {
        let (d, r) = (MessageId::from_bytes([6; 16]), MessageId::from_bytes([5; 16]));
        for (delivered, read) in [(Some(d), None), (None, Some(r)), (Some(d), Some(r))] {
            let receipt = Receipt { delivered, read };
            let wire = proto::encode(&app(8, RECEIPT_SCHEMA, receipt_body(&receipt)));
            assert_eq!(content(&wire), AppContent::Receipt(receipt));
            assert_eq!(encode_content(&AppContent::Receipt(receipt), MessageId::from_bytes(ID)).unwrap().1, RECEIPT_SCHEMA);
        }
        assert_eq!(body_schema(ContentType::ReadReceipt), Some(RECEIPT_SCHEMA));
        let cases: Vec<(Vec<u8>, Rejected)> = vec![
            // Neither part: says nothing.
            (receipt_wire(&[], &[]), Rejected::Body),
            (receipt_wire(&[6; 15], &[]), Rejected::Reference),
            (receipt_wire(&[], &[5; 17]), Rejected::Reference),
            (receipt_wire(&ID, &[5; 16]), Rejected::Reference),
            (receipt_wire(&[6; 16], &ID), Rejected::Reference),
            // Fields out of order, repeated, or unknown: not canonical.
            (proto::encode(&app(8, RECEIPT_SCHEMA, [vec![0x12, 0x10], vec![5; 16], vec![0x0a, 0x10], vec![6; 16]].concat())), Rejected::Body),
            (proto::encode(&app(8, RECEIPT_SCHEMA, [vec![0x0a, 0x10], vec![6; 16], vec![0x0a, 0x10], vec![6; 16]].concat())), Rejected::Body),
            (proto::encode(&app(8, RECEIPT_SCHEMA, [vec![0x0a, 0x10], vec![6; 16], vec![0x18, 0x01]].concat())), Rejected::Body),
        ];
        for (bytes, why) in cases {
            assert_eq!(decode(&bytes).map(|i| i.body), Err(why), "{bytes:02x?}");
        }
        assert_eq!(encode_content(&AppContent::Receipt(Receipt { delivered: None, read: None }), MessageId::from_bytes(ID)), Err(Rejected::Body));
    }

    fn timer(code: u32) -> Vec<u8> {
        proto::encode(&app(9, 1, proto::encode(&proto::ExpiryChangeBody { timer: code })))
    }

    #[test]
    fn timer_changes_carry_one_known_timer() {
        for t in ExpiryTimer::ALL {
            let change = ExpiryChange { timer: t };
            assert_eq!(content(&timer(t.code())), AppContent::ExpiryChange(change));
            assert_eq!(proto::encode(&app(9, 1, expiry_change_body(&change))), timer(t.code()));
        }
        assert!(expiry_change_body(&ExpiryChange { timer: ExpiryTimer::Off }).is_empty());
        let cases: Vec<(Vec<u8>, Rejected)> = vec![
            (timer(8), Rejected::Body),
            (timer(u32::MAX), Rejected::Body),
            // Off written out, a timer twice, a field of another layout.
            (proto::encode(&app(9, 1, vec![0x08, 0x00])), Rejected::Body),
            (proto::encode(&app(9, 1, vec![0x08, 0x01, 0x08, 0x02])), Rejected::Body),
            (proto::encode(&app(9, 1, vec![0x08, 0x81, 0x00])), Rejected::Body),
            (proto::encode(&app(9, 1, vec![0x12, 0x01, 0x01])), Rejected::Body),
            (proto::encode(&app(9, 1, vec![0x08])), Rejected::Body),
            (proto::encode(&app(9, 1, vec![0x01; MAX_CONTENT_BYTES + 1])), Rejected::TooLarge),
        ];
        for (bytes, why) in cases {
            assert_eq!(decode(&bytes).map(|i| i.body), Err(why), "{bytes:02x?}");
        }
    }

    /// The largest legal body of every type this client sends fits one
    /// envelope once signed and encrypted by MLS.
    #[test]
    fn largest_bodies_fit_one_envelope() {
        use crate::mls::{validate_key_package, Device, Group, Provider};
        let pa = Provider::default();
        let a = Device::create(&pa, 20_000).unwrap();
        let pb = Provider::default();
        let b = Device::create(&pb, 20_000).unwrap();
        let (kp, _) = validate_key_package(&pa, &b.key_package(&pb).unwrap()).unwrap();
        let mut group = Group::create(&pa, &a).unwrap();
        group.add(&pa, &a, kp).unwrap();
        group.merge_pending(&pa).unwrap();
        let heads = (
            Some(proto::FeedHead { feed_id: u32::MAX, epoch: u64::MAX, tree_size: u64::MAX, root: vec![0xff; 32] }),
            Some(proto::LogHeadMsg { tree_size: u64::MAX, root: vec![0xff; 32] }),
        );
        let longest_reply = Text {
            body: "\u{10ffff}".repeat(MAX_TEXT_BYTES / 4),
            format: TextFormat::Plain,
            reply_to: Some(MessageId::from_bytes([0xff; 16])),
            thread_root: Some(MessageId::from_bytes([0xfe; 16])),
            mentions: Vec::new(),
            everyone: false,
            flags: Default::default(),
        };
        let longest_edit = Edit { target: MessageId::from_bytes([0xff; 16]), body: "\u{10ffff}".repeat(MAX_TEXT_BYTES / 4) };
        let longest_emoji = "\u{1f9d1}\u{1f3fb}\u{200d}\u{2764}\u{fe0f}\u{200d}\u{1f48b}\u{200d}\u{1f9d1}\u{1f3fc}";
        let longest_reaction =
            Reaction { target: MessageId::from_bytes([0xff; 16]), emoji: Emoji::parse(longest_emoji).unwrap(), add: true };
        for (t, body) in [
            (ContentType::Text, text_body(&longest_reply)),
            (ContentType::Edit, edit_body(&longest_edit)),
            (ContentType::Reaction, reaction_body(&longest_reaction)),
            (
                ContentType::ReadReceipt,
                receipt_body(&Receipt { delivered: Some(MessageId::from_bytes([0xff; 16])), read: Some(MessageId::from_bytes([0xfe; 16])) }),
            ),
            (ContentType::ExpiryChange, expiry_change_body(&ExpiryChange { timer: ExpiryTimer::Week4 })),
            (ContentType::Profile, profile_body(&longest_profile())),
            (ContentType::ProfileExtra, profile_extra_body(&longest_profile_extra())),
            (ContentType::HandshakeObject, pointer()),
            (
                ContentType::Attachment,
                attachment_body(&manifest(100_000_000, FileKind::File, Some(&"n".repeat(128))), None),
            ),
            (
                ContentType::Attachment,
                attachment_body(
                    &manifest_media(100_000_000, FileKind::Video, None, Some((86_400_000, 0))),
                    Some(&manifest(15_312, FileKind::Image, None)),
                ),
            ),
            (
                ContentType::Attachment,
                attachment_body(&manifest_media(2_745_022, FileKind::Voice, None, Some((900_000, 64))), None),
            ),
            // A closed call's key request and grant carry an X-Wing key.
            (
                ContentType::CallEvent,
                CallControl::Key(CallKey::Request { key: Box::new([0xff; REQUEST_KEY_LEN]), rotation: u64::MAX }, CallId::from_bytes([0xff; 32]))
                    .encode(),
            ),
            (
                ContentType::CallEvent,
                CallControl::Key(
                    CallKey::Grant { request: [0xff; 32], rotation: u64::MAX, sealed: vec![0xff; GRANT_LEN] },
                    CallId::from_bytes([0xff; 32]),
                )
                .encode(),
            ),
        ] {
            assert!(body.len() <= max_body(t), "{t:?}");
            if t == ContentType::Profile {
                assert_eq!(body.len(), MAX_PROFILE_BODY_BYTES, "the largest profile sets the limit");
            }
            if t == ContentType::ProfileExtra {
                assert_eq!(body.len(), MAX_PROFILE_EXTRA_BODY_BYTES, "the largest second profile message sets the limit");
            }
            let schema = body_schema(t).unwrap();
            let mut app = app_message(t, schema, body, &MessageId::from_bytes(ID), u64::MAX, heads.0.clone(), heads.1.clone());
            app.accepts = proto::ACCEPTS_WRITTEN | proto::ACCEPTS_SEEN | proto::ACCEPTS_TYPING;
            let plaintext = proto::encode(&app);
            assert_eq!(decode(&plaintext).err(), None, "{t:?}");
            let mls = group.encrypt(&pa, &a, &plaintext).unwrap();
            assert!(mls.len() <= crate::envelope::ENVELOPE_PAYLOAD_MAX, "{t:?}: {} bytes", mls.len());
        }
        let mut group_bodies = vec![(ContentType::HandshakeObject, HANDSHAKE_SCHEMA_BUNDLE, valid_manifest().to_vec())];
        for content in largest_group_contents() {
            let (t, schema, body) = encode_content(&content, MessageId::from_bytes(ID)).unwrap();
            assert!(body.len() <= max_body(t), "{t:?} over its limit");
            if t == ContentType::PollCreate {
                assert_eq!(body.len(), MAX_POLL_BODY_BYTES, "the largest poll sets the limit");
            }
            group_bodies.push((t, schema, body));
        }
        for (t, schema, body) in group_bodies {
            let mut app = app_message(t, schema, body, &MessageId::from_bytes(ID), u64::MAX, heads.0.clone(), heads.1.clone());
            app.accepts = proto::ACCEPTS_WRITTEN | proto::ACCEPTS_SEEN | proto::ACCEPTS_TYPING;
            let plaintext = proto::encode(&app);
            assert_eq!(decode(&plaintext).err(), None, "{t:?}");
            let mls = group.encrypt(&pa, &a, &plaintext).unwrap();
            assert!(mls.len() <= crate::envelope::ENVELOPE_PAYLOAD_MAX, "{t:?}: {} bytes", mls.len());
        }
    }

    /// Manifests a sender can write but no honest client sends: each
    /// refuses the whole message.
    #[test]
    fn hostile_attachments_are_refused() {
        let image = manifest(100_000, FileKind::Image, None);
        let thumb = manifest(15_000, FileKind::Image, None);
        let msg = |manifest: Vec<u8>, thumbnail: Vec<u8>| {
            proto::encode(&app(5, 1, proto::encode(&proto::AttachmentMsg { manifest, thumbnail, ..Default::default() })))
        };
        let full = image.encode().to_vec();
        let mut oversize = full.clone();
        oversize[68..76].copy_from_slice(&100_000_001u64.to_be_bytes());
        let mut wrong_count = full.clone();
        wrong_count[79] ^= 1;
        let mut seventeen_replicas = full.clone();
        seventeen_replicas[3] = 17;
        let edit = |bytes: &[u8], at: usize, with: &[u8]| {
            let mut out = bytes.to_vec();
            out[at..at + with.len()].copy_from_slice(with);
            out
        };
        // Fixed part 86 bytes, MIME 127, no name: the media block of a
        // voice memo starts at 213.
        let voice = manifest_media(2_745_022, FileKind::Voice, None, Some((5_000, 64))).encode().to_vec();
        assert_eq!((voice.len(), &voice[213..218]), (282, &[0, 0, 0x13, 0x88, 64][..]));
        assert!(decode(&msg(voice.clone(), Vec::new())).is_ok());
        let voice_v1 = [&edit(&voice, 0, &[1])[..213]].concat();
        let video = manifest_media(100_000, FileKind::Video, None, Some((1_000, 0))).encode().to_vec();
        assert!(decode(&msg(video.clone(), Vec::new())).is_ok());
        let cases = [
            ("no manifest", msg(Vec::new(), Vec::new())),
            ("truncated", msg(full[..full.len() - 1].to_vec(), Vec::new())),
            ("trailing byte", msg([full.as_slice(), &[0]].concat(), Vec::new())),
            ("over 100 MB", msg(oversize, Vec::new())),
            ("count of another size", msg(wrong_count, Vec::new())),
            ("17 replicas", msg(seventeen_replicas, Vec::new())),
            ("avatar", msg(manifest(10, FileKind::Avatar, None).encode().to_vec(), Vec::new())),
            ("preview of a file", msg(manifest(10, FileKind::File, None).encode().to_vec(), thumb.encode().to_vec())),
            ("large preview", msg(full.clone(), image.encode().to_vec())),
            ("preview not an image", msg(full.clone(), manifest(10, FileKind::Video, None).encode().to_vec())),
            ("truncated preview", msg(full.clone(), thumb.encode()[..90].to_vec())),
            ("voice memo without duration", msg(voice_v1, Vec::new())),
            ("voice memo over 15 min", msg(edit(&voice, 213, &900_020u32.to_be_bytes()), Vec::new())),
            ("voice memo of zero length", msg(edit(&voice, 213, &[0; 4]), Vec::new())),
            ("waveform longer than said", msg(edit(&voice, 217, &[63]), Vec::new())),
            ("waveform shorter than said", msg(edit(&voice, 217, &[65]), Vec::new())),
            ("voice memo without waveform", msg([&edit(&voice, 217, &[0])[..218]].concat(), Vec::new())),
            ("voice memo larger than 15 min", msg(edit(&voice, 68, &2_745_023u64.to_be_bytes()), Vec::new())),
            ("version 2 without media", msg(edit(&full, 0, &[2]), Vec::new())),
            ("media on an image", msg([&edit(&full, 0, &[2])[..], &[0, 0, 0, 1, 0]].concat(), Vec::new())),
            ("waveform on a video", msg([&video[..video.len() - 1], &[1, 9]].concat(), Vec::new())),
            ("video of zero length", msg(edit(&video, video.len() - 5, &[0; 4]), Vec::new())),
            ("video longer than a day", msg(edit(&video, video.len() - 5, &86_400_001u32.to_be_bytes()), Vec::new())),
        ];
        for (what, bytes) in cases {
            assert_eq!(decode(&bytes), Err(Rejected::Body), "{what}");
        }
        // A field outside the schema.
        let mut extra = proto::encode(&proto::AttachmentMsg { manifest: full.clone(), thumbnail: Vec::new(), ..Default::default() });
        extra.extend_from_slice(&[0x18, 0x01]);
        assert_eq!(decode(&proto::encode(&app(5, 1, extra))), Err(Rejected::Body));
        assert!(matches!(decode(&msg(full, Vec::new())).unwrap().body, Body::Attachment(AttachmentBody { thumbnail: None, .. })));
    }

    fn member_ref(i: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([i; 32]))
    }

    /// The largest value of each group content type the decoder accepts.
    fn largest_group_contents() -> Vec<AppContent> {
        let max_id = MessageId::from_bytes([0xff; 16]);
        let mentions: Vec<MemberRef> = (1..=16).map(member_ref).collect();
        // Body: text (3-byte length prefix) + reply and thread (18 each) +
        // 16 mentions of 34 bytes + `everyone` (2) = MAX_CONTENT_BYTES.
        let text_len = MAX_CONTENT_BYTES - 3 - 2 * 18 - 16 * 34 - 2;
        let option = "\u{10ffff}".repeat(MAX_OPTION_BYTES / 4);
        let longest_event = GroupEvent::Metadata {
            title: "\u{10ffff}".repeat(MAX_TITLE_BYTES / 4),
            description: "\u{10ffff}".repeat(MAX_DESCRIPTION_BYTES / 4),
            icon: Some(avatar_manifest(59_000)),
        };
        vec![
            AppContent::Text(Text {
                body: "a".repeat(text_len),
                format: TextFormat::Plain,
                reply_to: Some(max_id),
                thread_root: Some(max_id),
                mentions,
                everyone: true,
                flags: Default::default(),
            }),
            AppContent::GroupEvent(longest_event),
            AppContent::PollCreate(PollCreate {
                question: "\u{10ffff}".repeat(MAX_QUESTION_BYTES / 4),
                options: vec![option; MAX_POLL_OPTIONS],
                multi: true,
                closes_at_day: Some(Day(u32::MAX)),
            }),
        ]
    }

    fn group_body(t: ContentType, body: Vec<u8>) -> Result<AppContent, Rejected> {
        match decode(&proto::encode(&app(t.code(), 1, body)))?.body {
            Body::Content(c) => Ok(c),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hostile_group_bodies_are_refused() {
        let id = vec![5; 16];
        let event = |e: Event| proto::encode(&proto::GroupEventMsg { event: Some(e) });
        let poll = |question: &str, options: Vec<String>| {
            proto::encode(&proto::PollCreateMsg { question: question.into(), options, multi: false, closes_at_day: 0 })
        };
        let text = |mentions: Vec<Vec<u8>>| proto::encode(&proto::TextBody { body: "hi".into(), mentions, ..Default::default() });
        let two = vec!["a".to_string(), "b".to_string()];
        let cases: Vec<(ContentType, Vec<u8>)> = vec![
            (ContentType::GroupEvent, Vec::new()),
            (ContentType::GroupEvent, event(Event::Unmute(vec![1; 31]))),
            (ContentType::GroupEvent, event(Event::Pin(Vec::new()))),
            (ContentType::GroupEvent, event(Event::Invitation(proto::GroupInvitationMsg { link: vec![1; 31], title: "t".into() }))),
            (ContentType::GroupEvent, event(Event::Invitation(proto::GroupInvitationMsg { link: vec![1; 32], title: String::new() }))),
            (ContentType::GroupEvent, event(Event::ModeratorDelete(proto::MessageIdsMsg { ids: Vec::new() }))),
            (ContentType::GroupEvent, event(Event::ModeratorDelete(proto::MessageIdsMsg { ids: vec![id.clone(); 17] }))),
            (
                ContentType::GroupEvent,
                event(Event::Metadata(proto::GroupMetadataMsg { title: "t".repeat(MAX_TITLE_BYTES + 1), description: String::new(), icon: Vec::new() })),
            ),
            (
                ContentType::GroupEvent,
                event(Event::InviteCreated(proto::InviteCreatedMsg {
                    invite_id: vec![1; 16],
                    secret: vec![2; 32],
                    uses: 65_536,
                    ..Default::default()
                })),
            ),
            (ContentType::PollCreate, poll("", two.clone())),
            (ContentType::PollCreate, poll("q", vec!["a".into()])),
            (ContentType::PollCreate, poll("q", vec!["a".into(); MAX_POLL_OPTIONS + 1])),
            (ContentType::PollCreate, poll("q", vec!["a".into(), String::new()])),
            (ContentType::PollCreate, poll("q", vec!["a".into(), "b".repeat(MAX_OPTION_BYTES + 1)])),
            (ContentType::PollCreate, poll(&"q".repeat(MAX_QUESTION_BYTES + 1), two)),
            (ContentType::PollVote, proto::encode(&proto::PollVoteMsg { poll: id.clone(), choices: 0 })),
            (ContentType::PollVote, proto::encode(&proto::PollVoteMsg { poll: id.clone(), choices: 1 << MAX_POLL_OPTIONS })),
            (ContentType::PollVote, proto::encode(&proto::PollVoteMsg { poll: vec![5; 15], choices: 1 })),
            (ContentType::PollClose, proto::encode(&proto::PollCloseMsg { poll: Vec::new() })),
        ];
        for (t, body) in cases {
            assert_eq!(group_body(t, body.clone()), Err(Rejected::Body), "{t:?} {body:02x?}");
        }
        // Rich text: mentions sorted and unique, at most 16, plain format.
        let rich = |body: Vec<u8>| decode(&proto::encode(&app(1, TEXT_SCHEMA_RICH, body)));
        assert!(rich(text(vec![vec![1; 32], vec![2; 32]])).is_ok());
        for bad in [
            text(vec![vec![2; 32], vec![1; 32]]),
            text(vec![vec![1; 32], vec![1; 32]]),
            text((0..=16u8).map(|i| vec![i; 32]).collect()),
            text(vec![vec![1; 33]]),
            proto::encode(&proto::TextBody { body: String::new(), ..Default::default() }),
            proto::encode(&proto::TextBody { body: "hi".into(), format: 1, ..Default::default() }),
            // `everyone: false` written out: not the canonical encoding.
            [proto::encode(&proto::TextBody { body: "hi".into(), ..Default::default() }), vec![0x30, 0x00]].concat(),
        ] {
            assert_eq!(rich(bad.clone()).map(|_| ()), Err(Rejected::Body), "{bad:02x?}");
        }
        let short_reply = proto::encode(&proto::TextBody { body: "hi".into(), reply_to: vec![1; 15], ..Default::default() });
        assert_eq!(rich(short_reply).map(|_| ()), Err(Rejected::Reference));
        // Bundle pointers: the 77-byte manifest and nothing else.
        let manifest = crate::bundle::Manifest::decode(&valid_manifest()).unwrap();
        let bundle = |body: Vec<u8>| decode(&proto::encode(&app(14, HANDSHAKE_SCHEMA_BUNDLE, body))).map(|i| i.body);
        assert_eq!(bundle(valid_manifest().to_vec()), Ok(Body::HandshakeBundle(manifest)));
        let mut long = valid_manifest().to_vec();
        long.push(0);
        let mut kind = valid_manifest();
        kind[1] = 9;
        for bad in [long, valid_manifest()[..76].to_vec(), kind.to_vec()] {
            assert_eq!(bundle(bad), Err(Rejected::Body));
        }
    }

    /// One-chunk commit manifest, as `bundle::seal` writes it.
    fn valid_manifest() -> [u8; MANIFEST_LEN] {
        let mut m = [0u8; MANIFEST_LEN];
        m[..13].copy_from_slice(&[1, 1, 1, 0, 1, 0, 0, 0x80, 0, 0, 7, 0x99, 0x29]);
        m[13..].fill(3);
        m
    }

    #[test]
    fn an_unknown_group_event_is_shown_as_unsupported() {
        // Field 15 of GroupEventMsg, a variant this client does not know.
        let newer = vec![0x7a, 0x02, 0x08, 0x01];
        assert_eq!(group_body(ContentType::GroupEvent, newer), Ok(AppContent::Unsupported { content_type: 12, schema: 1 }));
        // A known variant next to an unknown field is not canonical.
        let mut mixed = proto::encode(&proto::GroupEventMsg { event: Some(Event::Pin(vec![5; 16])) });
        mixed.extend_from_slice(&[0x7a, 0x00]);
        assert_eq!(group_body(ContentType::GroupEvent, mixed), Err(Rejected::Body));
    }

    #[test]
    fn content_that_would_be_refused_is_never_encoded() {
        let poll = PollCreate { question: "q".into(), options: vec!["only".into()], multi: false, closes_at_day: None };
        assert_eq!(encode_content(&AppContent::PollCreate(poll), MessageId::from_bytes([0x42; 16])), Err(Rejected::Body));
        let vote = PollVote { poll: MessageId::from_bytes(ID), choices: 0 };
        assert_eq!(encode_content(&AppContent::PollVote(vote), MessageId::from_bytes([0x42; 16])), Err(Rejected::Body));
        let long = Text {
            body: "a".repeat(MAX_TEXT_BYTES + 1),
            format: TextFormat::Plain,
            reply_to: Some(MessageId::from_bytes(ID)),
            thread_root: None,
            mentions: Vec::new(),
            everyone: false,
            flags: Default::default(),
        };
        assert_eq!(encode_content(&AppContent::Text(long), MessageId::from_bytes([0x42; 16])), Err(Rejected::TooLarge));
        let unknown = AppContent::Unsupported { content_type: 99, schema: 1 };
        assert_eq!(encode_content(&unknown, MessageId::from_bytes([0x42; 16])), Err(Rejected::Header));
        let dup = Text { body: "x".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: vec![member_ref(1); 2], everyone: false, flags: Default::default() };
        assert_eq!(encode_content(&AppContent::Text(dup), MessageId::from_bytes([0x42; 16])), Err(Rejected::Body));
        // `@everyone` alone is a field of the text body.
        let everyone = AppContent::Text(Text { body: "all".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: true, flags: Default::default() });
        let (t, schema, body) = encode_content(&everyone, MessageId::from_bytes([0x42; 16])).unwrap();
        assert_eq!((t, schema), (ContentType::Text, TEXT_SCHEMA_RICH));
        assert!(proto::TextBody::decode(body.as_slice()).unwrap().everyone);
    }

    fn any_id() -> impl Strategy<Value = MessageId> {
        any::<[u8; 16]>().prop_map(MessageId::from_bytes)
    }

    fn any_member() -> impl Strategy<Value = MemberRef> {
        any::<[u8; 32]>().prop_map(|b| MemberRef(ContactKeyId::from_bytes(b)))
    }

    fn any_group_content() -> impl Strategy<Value = AppContent> {
        let event = prop_oneof![
            ("\\PC{0,16}", "\\PC{0,128}").prop_map(|(title, description)| GroupEvent::Metadata { title, description, icon: None }),
            (any_member(), any::<u64>()).prop_map(|(member, until_ms)| GroupEvent::Mute { member, until_ms }),
            any_member().prop_map(|member| GroupEvent::Unmute { member }),
            proptest::collection::vec(any_id(), 1..=MAX_DELETE_TARGETS).prop_map(|targets| GroupEvent::ModeratorDelete { targets }),
            any_member().prop_map(|member| GroupEvent::BanEntry { member }),
            any_member().prop_map(|member| GroupEvent::Unban { member }),
            (any::<[u8; 16]>(), any::<[u8; 32]>(), any::<u16>(), any::<bool>(), any::<u32>()).prop_map(
                |(i, s, uses, approval, day)| GroupEvent::InviteCreated {
                    invite_id: InviteId::from_bytes(i),
                    secret: InviteSecret::from_bytes(s),
                    uses,
                    approval,
                    expires_day: Day(day),
                }
            ),
            any::<[u8; 16]>().prop_map(|i| GroupEvent::InviteRevoked { invite_id: InviteId::from_bytes(i) }),
            any_id().prop_map(|target| GroupEvent::Pin { target }),
            (any::<[u8; 32]>(), "\\PC{1,16}").prop_map(|(l, title)| GroupEvent::Invitation { link: GroupLinkSecret::from_bytes(l), title }),
        ];
        prop_oneof![
            event.prop_map(AppContent::GroupEvent),
            (
                "\\PC{1,64}",
                proptest::collection::vec("\\PC{1,24}", MIN_POLL_OPTIONS..=MAX_POLL_OPTIONS),
                any::<bool>(),
                proptest::option::of(1u32..)
            )
                .prop_map(|(question, options, multi, day)| AppContent::PollCreate(PollCreate {
                    question,
                    options,
                    multi,
                    closes_at_day: day.map(Day),
                })),
            (any_id(), 1u16..(1 << MAX_POLL_OPTIONS)).prop_map(|(poll, choices)| AppContent::PollVote(PollVote { poll, choices })),
            any_id().prop_map(|poll| AppContent::PollClose(PollClose { poll })),
            (
                "\\PC{1,200}",
                proptest::option::of(any_id()),
                proptest::option::of(any_id()),
                proptest::collection::btree_set(any_member(), 0..=MAX_MENTIONS),
                any::<bool>()
            )
                .prop_map(|(body, reply_to, thread_root, mentions, everyone)| AppContent::Text(Text {
                    body,
                    format: TextFormat::Plain,
                    reply_to,
                    // A thread is named only along a reply.
                    thread_root: reply_to.and(thread_root),
                    mentions: mentions.into_iter().rev().collect(),
                    everyone,
                    flags: Default::default(),
                })),
        ]
    }

    proptest! {
        #[test]
        fn text_round_trips(
            body in "\\PC{1,256}",
            reply_to in proptest::option::of(any::<[u8; 16]>()),
            deeper in proptest::option::of(any::<[u8; 16]>()),
        ) {
            prop_assume!(body.len() <= MAX_TEXT_BYTES);
            let reply_to = reply_to.map(MessageId::from_bytes).filter(|r| r.as_bytes() != &ID);
            let thread_root = reply_to.map(|r| deeper.map_or(r, MessageId::from_bytes)).filter(|t| t.as_bytes() != &ID);
            let text = Text { body, format: TextFormat::Plain, reply_to: thread_root.and(reply_to), thread_root, mentions: Vec::new(), everyone: false, flags: Default::default() };
            let app = app_message(ContentType::Text, 1, text_body(&text), &MessageId::from_bytes(ID), 5, None, None);
            let incoming = decode(&proto::encode(&app)).unwrap();
            prop_assert_eq!(incoming.body, Body::Content(AppContent::Text(text)));
        }

        #[test]
        fn profile_body_round_trips(
            name in "\\PC{1,64}",
            bio in proptest::option::of("\\PC{1,40}"),
            pronouns in proptest::option::of("[a-z/]{1,32}"),
            accent in proptest::option::of(0u32..=SeedColor::MAX),
            status in proptest::option::of((0usize..5, proptest::option::of("\\PC{1,16}"), proptest::option::of(1u64..=MAX_STATUS_MS / 1_000))),
        ) {
            let status = status.map(|(k, text, s)| StatusContent {
                kind: [StatusKind::Online, StatusKind::Idle, StatusKind::DoNotDisturb, StatusKind::Busy, StatusKind::Away][k],
                text,
                lifetime_ms: s.map(|s| s * 1_000),
            });
            let profile = ProfileContent { display_name: name, bio, pronouns, accent: accent.and_then(SeedColor::new), status, avatar: None, badges: Vec::new() };
            let app = app_message(ContentType::Profile, 1, profile_body(&profile), &MessageId::from_bytes(ID), 5, None, None);
            prop_assert_eq!(decode(&proto::encode(&app)).unwrap().body, Body::Content(AppContent::Profile(profile)));
        }

        #[test]
        fn edit_round_trips(body in "\\PC{1,256}", target in any::<[u8; 16]>()) {
            prop_assume!(body.len() <= MAX_TEXT_BYTES && target != ID);
            let edit = Edit { target: MessageId::from_bytes(target), body };
            let app = app_message(ContentType::Edit, 1, edit_body(&edit), &MessageId::from_bytes(ID), 5, None, None);
            prop_assert_eq!(decode(&proto::encode(&app)).unwrap().body, Body::Content(AppContent::Edit(edit)));
        }

        #[test]
        fn reaction_round_trips(index in 0usize..3_963, target in any::<[u8; 16]>(), add in any::<bool>()) {
            prop_assume!(target != ID);
            let emoji = Emoji::parse(Emoji::listed()[index]).unwrap();
            let reaction = Reaction { target: MessageId::from_bytes(target), emoji, add };
            let app = app_message(ContentType::Reaction, 1, reaction_body(&reaction), &MessageId::from_bytes(ID), 5, None, None);
            prop_assert_eq!(decode(&proto::encode(&app)).unwrap().body, Body::Content(AppContent::Reaction(reaction)));
        }

        #[test]
        fn receipt_round_trips(delivered in any::<Option<[u8; 16]>>(), read in any::<Option<[u8; 16]>>()) {
            prop_assume!(delivered.is_some() || read.is_some());
            prop_assume!(delivered != Some(ID) && read != Some(ID));
            let receipt = Receipt { delivered: delivered.map(MessageId::from_bytes), read: read.map(MessageId::from_bytes) };
            let app = app_message(ContentType::ReadReceipt, RECEIPT_SCHEMA, receipt_body(&receipt), &MessageId::from_bytes(ID), 5, None, None);
            prop_assert_eq!(decode(&proto::encode(&app)).unwrap().body, Body::Content(AppContent::Receipt(receipt)));
        }

        #[test]
        fn timer_change_bodies_are_refused_or_canonical(body in proptest::collection::vec(any::<u8>(), 0..16)) {
            let app = app_message(ContentType::ExpiryChange, 1, body.clone(), &MessageId::from_bytes(ID), 5, None, None);
            match decode(&proto::encode(&app)).map(|i| i.body) {
                Ok(Body::Content(AppContent::ExpiryChange(change))) => prop_assert_eq!(expiry_change_body(&change), body),
                Ok(other) => prop_assert!(false, "{:?}", other),
                Err(e) => prop_assert_eq!(e, Rejected::Body),
            }
        }

        #[test]
        fn arbitrary_emoji_text_is_refused_or_listed(emoji in "\\PC{0,12}") {
            let bytes = reaction(&[5; 16], &emoji, true);
            match decode(&bytes).map(|i| i.body) {
                Ok(Body::Content(AppContent::Reaction(r))) => prop_assert_eq!(r.emoji.as_str(), emoji.as_str()),
                Ok(other) => prop_assert!(false, "{:?}", other),
                Err(e) => prop_assert_eq!(e, Rejected::Emoji),
            }
        }

        #[test]
        fn any_code_and_schema_is_shown_or_read(code in 1u16.., schema in 1u16.., body in proptest::collection::vec(any::<u8>(), 0..64)) {
            match decode(&proto::encode(&app(code, schema, body))) {
                Ok(Incoming { body: Body::Content(AppContent::Unsupported { content_type, schema: s }), .. }) => {
                    prop_assert_eq!((content_type, s), (code, schema));
                }
                Ok(_) => prop_assert!(ContentType::from_code(code).is_some_and(|t| reads(t, schema))),
                Err(e) => {
                    prop_assert!(ContentType::from_code(code).is_some_and(|t| reads(t, schema)), "{:?}", e);
                }
            }
        }

        #[test]
        fn group_content_round_trips(content in any_group_content()) {
            let (t, schema, body) = encode_content(&content, MessageId::from_bytes([0x42; 16])).unwrap();
            let app = app_message(t, schema, body, &MessageId::from_bytes(ID), 5, None, None);
            prop_assert_eq!(decode(&proto::encode(&app)).unwrap().body, Body::Content(normalized(&content)));
        }

        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(incoming) = decode(&bytes) {
                prop_assert_eq!(incoming.msg_id.as_bytes().len(), 16);
            }
        }
    }
}

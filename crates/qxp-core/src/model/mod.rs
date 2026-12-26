//! Typed domain model v0: the only types that cross a
//! boundary (Rust ↔ WebAssembly ↔ TypeScript, client ↔ plane). Opaque
//! newtypes for identifiers, closed enums for kinds, content types, events,
//! alarms and errors. With the `wasm` feature every type derives
//! `tsify::Tsify`, so the TypeScript declarations are generated
//! (`crates/qxp-core-wasm/pkg/qxp_core_wasm.d.ts`), never hand-written.
//!
//! Extending: add a variant or a field with `#[serde(default)]`; never
//! renumber a [`ContentType`] or rename a serialized name (the generated TS
//! and stored data depend on them).

mod account;
mod channel;
mod call;
mod content;
mod diagnostics;
mod emoji;
mod features;
mod error;
mod events;
mod files;
mod group;
mod ids;
mod info;
mod kinds;
mod message;
mod profile;
mod qr;
mod search;
mod shared_media;
mod settings;
mod views;

pub use account::{BackupFreshness, InviteCode, RecoveryChallenge, RecoveryChange, RecoveryConfirmed, RestoredBackupView, RestoredContact};
pub use call::{
    CallDirection, CallEnd, CallHostEvent, CallHostView, CallMedia, CallPeerView, CallReaction, CallRefusal, CallState, CallTransport, CallView, FrameCounts, MediaFlags,
    NativeMediaToken, PeerChange, RelayMessage, SignalPayload, StreamChange, StreamKind, StreamLayer,
};
pub use channel::{ChannelHealth, ChannelModeratorView, ChannelPage, ChannelPostView, ChannelRemoval, ChannelStatusView};
pub use content::{
    AppContent, ContentType, Delete, Edit, ExpiryChange, ProfileContent, ProfileExtraContent, Reaction, Receipt, SharedVoice, Text,
    TextFormat, RESERVED_REPORT,
};
pub use diagnostics::{BackupLogCounts, CallCounts, ChannelCounts, Diagnostics, DropCounts, FeedCounts, KtCounts, PeerDevices};
pub use emoji::{Emoji, MAX_EMOJI_BYTES};
pub use features::{
    AlbumRef, BadgeGift, BoardItemRef, GiftCode, GiftItem, GIFT_CODE_LEN, GIFT_LIFETIME_MS, MAX_GIFT_ITEMS, BoardOp, BoardOps, BoardPoint, BoardText, BoardTool, ChecklistOp, EventDetails, EventOp,
    LinkPreview, MediaMeta, MessageFlags, NoteOp, Pin, RsvpAnswer, Stroke, MAX_ALBUM_ITEMS,
    MAX_ALT_TEXT_BYTES, MAX_BOARD_OPS, MAX_BOARD_TEXT_BYTES, MAX_BOARD_TEXT_SIZE, MAX_CHECKLIST_ITEMS,
    MAX_CHECKLIST_ITEM_BYTES, MAX_CHECKLIST_NEW_ITEMS, MAX_CHECKLIST_TITLE_BYTES, MAX_EVENT_DESCRIPTION_BYTES,
    MAX_EVENT_PLACE_BYTES, MAX_EVENT_TITLE_BYTES, MAX_NOTE_TITLE_BYTES, MAX_NOTE_UPDATE_BYTES,
    MAX_PREVIEW_DESCRIPTION_BYTES, MAX_PREVIEW_TITLE_BYTES, MAX_STROKE_POINTS, MAX_STROKE_WIDTH, MAX_URL_BYTES,
    MIN_ALBUM_ITEMS, MIN_BOARD_TEXT_SIZE,
};
pub use error::{ErrorCode, QxpError};
pub use events::{Alarm, ClientEvent, NotificationContent, NOTIFICATION_TEXT_CHARS};
pub use files::{
    AttachmentState, AttachmentView, CachedCopy, DetectedType, FileKind, MediaBlob, MediaFailure, MediaPart, MediaState, MediaStream, NetworkInfo, NetworkKind, OutgoingAttachment, RenderDecision, RenderPolicy, StalledUpload, VoiceFrames,
};
pub use group::{
    AdminAction, AdminLogEntry, GroupEvent, GroupInfoView, GroupMemberView, GroupPolicyChange, GroupPolicyView, MemberListFingerprint, InviteLinkView, JoinRequestView, JoinRule, GroupRole, GroupView, GroupLinkPreview, MemberRef, Permissions, PollClose, PollCreate, PollOptionView, PollView, PollVote, MAX_DELETE_TARGETS,
    MAX_DESCRIPTION_BYTES, MAX_MENTIONS, MAX_OPTION_BYTES, MAX_POLL_OPTIONS, MAX_QUESTION_BYTES, MAX_TITLE_BYTES,
    MIN_POLL_OPTIONS,
};
pub use ids::{
    CallId, CallPeer, ContactKeyId, ConversationId, Day, DeleteCap, DeviceId, Epoch, Generation,
    GroupLinkSecret, IdentityKeyId, InviteId, InviteSecret, KerId, Label, MediaId, MessageId, ObjectId, ReadCap, SentId, Seq, Slot,
    KER_ID_DOMAIN,
};
pub use info::{MessageInfo, RecipientInfo};
pub use kinds::{ConversationKind, GroupKind};
pub use message::{
    Author, EditRecord, MessagePageBlob, MessageRecord, OutgoingContent, PageRequest, PollBallot, ReactionRecord, ReadableMessage,
    RecordExtras, StoreRepairs, StoredContent, StoredPart,
};
pub use crate::badge_look::{BadgeLook, BadgeStyle};
pub use profile::{
    https_link, ContactProfile, NamedLink, Profile, ProfileBlock, ProfileLink, ProfileSharing, SeedColor, Status, StatusContent, StatusKind,
    TimeZone, VoiceHello, MAX_BIO_BYTES, MAX_DISPLAY_NAME_CHARS, MAX_LINK_BYTES, MAX_LINK_NAME_BYTES, MAX_PROFILE_BLOCKS, MAX_PROFILE_LINKS,
    MAX_PRONOUNS_BYTES, MAX_STATUS_MS, MAX_STATUS_TEXT_BYTES, MAX_TIME_ZONE_BYTES, PICTURE_SHAPES, PROFILE_LAYOUTS, VOICE_HELLO_MAX_MS, VOICE_HELLO_WAVES,
};
pub use qr::{QrContent, QrVerification};
pub use search::{SearchQuery, SearchResults};
pub use shared_media::{SharedMediaItem, SharedMediaKind, SharedMediaPage, SharedMediaQuery};
pub use settings::{
    AutoDownload, ConversationSettings, DeviceSettings, ExpiryTimer, NotifyContent, NotifyDetail, PrivacyProfile, Settings,
    VoiceBitrate, MEDIA_CACHE_MIB,
};
pub use views::{
    ContactState, ContactView, DeliveryStatus, FeedHeadView, HouseholdDeviceView, ImportedHistoryView, MessageState, MessageVersion, MessageView, NotSent, Quote,
    ReactionCount, ReleaseStatus, SafetyView, SeenBy, UnreadCount, QUOTE_SNIPPET_CHARS,
};

/// Names of every boundary type, as they appear in the generated
/// TypeScript (checked by `scripts/build-qxp-core-wasm.sh`).
pub const BOUNDARY_TYPES: &[&str] = &[
    "ConversationId",
    "MessageId",
    "DeviceId",
    "ContactKeyId",
    "IdentityKeyId",
    "Label",
    "ObjectId",
    "ReadCap",
    "DeleteCap",
    "InviteId",
    "InviteSecret",
    "GroupLinkSecret",
    "Seq",
    "Slot",
    "Epoch",
    "Generation",
    "Day",
    "ConversationKind",
    "GroupKind",
    "ContentType",
    "AppContent",
    "Text",
    "TextFormat",
    "ProfileContent",
    "Edit",
    "BadgeGift",
    "GiftItem",
    "Reaction",
    "Receipt",
    "ExpiryChange",
    "Emoji",
    "MemberRef",
    "GroupRole",
    "Permissions",
    "GroupView",
    "ExpiryTimer",
    "GroupMemberView",
    "GroupInfoView",
    "JoinRule",
    "GroupPolicyView",
    "GroupPolicyChange",
    "JoinRequestView",
    "InviteLinkView",
    "GroupLinkPreview",
    "MemberListFingerprint",
    "AdminAction",
    "AdminLogEntry",
    "GroupEvent",
    "PollCreate",
    "PollVote",
    "PollClose",
    "PollView",
    "PollOptionView",
    "ClientEvent",
    "NotificationContent",
    "Alarm",
    "ErrorCode",
    "QxpError",
    "ContactState",
    "ContactView",
    "SafetyView",
    "DeliveryStatus",
    "MessageState",
    "NotSent",
    "SeenBy",
    "MessageView",
    "MessageInfo",
    "RecipientInfo",
    "Quote",
    "ReactionCount",
    "MessageVersion",
    "UnreadCount",
    "Author",
    "OutgoingContent",
    "PageRequest",
    "MessagePageBlob",
    "StoreRepairs",
    "ReadableMessage",
    "FileKind",
    "DetectedType",
    "RenderPolicy",
    "RenderDecision",
    "MediaId",
    "MediaPart",
    "NetworkKind",
    "NetworkInfo",
    "MediaFailure",
    "CachedCopy",
    "StalledUpload",
    "MediaState",
    "AttachmentState",
    "AttachmentView",
    "OutgoingAttachment",
    "MediaBlob",
    "MediaStream",
    "VoiceFrames",
    "FeedHeadView",
    "RecoveryChallenge",
    "RecoveryChange",
    "RecoveryConfirmed",
    "InviteCode",
    "BackupFreshness",
    "RestoredContact",
    "RestoredBackupView",
    "QrContent",
    "QrVerification",
    "ConfigFault",
    "ReleaseStatus",
    "Diagnostics",
    "DropCounts",
    "FeedCounts",
    "PrivacyProfile",
    "ExpiryTimer",
    "AutoDownload",
    "NotifyContent",
    "NotifyDetail",
    "VoiceBitrate",
    "Settings",
    "DeviceSettings",
    "CallSelfView",
    "SelfViewCorner",
    "ConversationSettings",
    "ChannelCounts",
    "BackupLogCounts",
    "KtCounts",
    "ChannelRemoval",
    "ChannelPostView",
    "ChannelPage",
    "ChannelHealth",
    "ChannelStatusView",
    "ChannelModeratorView",
    "StatusKind",
    "Status",
    "StatusContent",
    "SeedColor",
    "ProfileLink",
    "NamedLink",
    "TimeZone",
    "VoiceHello",
    "ProfileBlock",
    "Profile",
    "ProfileSharing",
    "BadgeLook",
    "BadgeStyle",
    "ContactProfile",
    "SearchQuery",
    "SearchResults",
    "SharedMediaKind",
    "SharedMediaQuery",
    "SharedMediaItem",
    "SharedMediaPage",
    "CallCounts",
    "CallId",
    "CallPeer",
    "CallMedia",
    "CallDirection",
    "CallRefusal",
    "CallEnd",
    "CallHostEvent",
    "CallHostView",
    "CallState",
    "MediaFlags",
    "PeerChange",
    "CallPeerView",
    "CallView",
    "SignalPayload",
    "RelayMessage",
    "StreamChange",
    "FrameCounts",
    "CallTransport",
    "NativeMediaToken",
    // Defined in `client::forward`.
    "ForwardInfo",
    "ForwardedMessage",
    // Defined in `client::call_log`.
    "CallLogEntry",
];

//! What a received file is and how the client may show it. The type comes
//! from the bytes (`attachment::classify`), never from the MIME type or
//! name the sender claimed.

use serde::{Deserialize, Serialize, Serializer};

use super::features::{MediaMeta, MessageFlags};
use super::ids::{MediaId, MessageId};
use super::settings::VoiceBitrate;

/// What the file is, as the sender's UI saw it. Picks how the recipient
/// offers it, never how it is parsed: the type is re-detected from the
/// bytes. The numbers are the manifest encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum FileKind {
    File,
    Image,
    Video,
    Audio,
    Voice,
    Avatar,
}

impl FileKind {
    pub const ALL: [Self; 6] = [Self::File, Self::Image, Self::Video, Self::Audio, Self::Voice, Self::Avatar];

    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::File => 1,
            Self::Image => 2,
            Self::Video => 3,
            Self::Audio => 4,
            Self::Voice => 5,
            Self::Avatar => 6,
        }
    }

    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::File,
            2 => Self::Image,
            3 => Self::Video,
            4 => Self::Audio,
            5 => Self::Voice,
            6 => Self::Avatar,
            _ => return None,
        })
    }
}

/// Format recognised from the leading bytes. Formats nobody renders or
/// strips are `other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum DetectedType {
    Jpeg,
    Png,
    Webp,
    Gif,
    Svg,
    Heif,
    Avif,
    Mp4,
    QuickTime,
    Webm,
    Ogg,
    M4a,
    Pdf,
    Html,
    Xml,
    Zip,
    /// A voice memo container (`QXVM`).
    VoiceMemo,
    Other,
}

/// How the client shows a received file.
///
/// - `inlineImage`: only as `<img src="blob:...">` of a `Blob` typed
///   `blobType`. For SVG that is the SVG 2 secure mode (no script, no
///   external reference); never inline markup, `v-html`, `<object>`,
///   `<embed>`, `<iframe>` or a top-level navigation to the blob.
/// - `inlineVideo` / `inlineAudio`: a `<video>` / `<audio>` element on the
///   blob.
/// - `downloadOnly`: a file card; saving writes the bytes with type
///   `application/octet-stream`, nothing is rendered or opened.
/// - `voiceMemo`: a voice memo; play the frames of `voiceFrames` with
///   WebCodecs `AudioDecoder` (Opus, mono, 48 kHz).
/// - `refused`: the bytes are not what the kind announced (another format,
///   a polyglot, trailing data, metadata an honest sender strips, active
///   SVG): a "file refused" card, no preview, no save. Counted in
///   `diagnostics().drops.attachmentsRefused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum RenderPolicy {
    InlineImage,
    InlineVideo,
    InlineAudio,
    VoiceMemo,
    DownloadOnly,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct RenderDecision {
    pub detected: DetectedType,
    pub policy: RenderPolicy,
    /// Type of the `Blob` handed to the element or the download:
    /// the detected type for inline policies, `application/octet-stream`
    /// otherwise.
    pub blob_type: String,
}

/// The two parts of an attachment: the file, and the small preview image
/// a sender may add for an image or a video.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum MediaPart {
    Full,
    Thumbnail,
}

impl MediaPart {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Full => 1,
            Self::Thumbnail => 2,
        }
    }
}

/// Network type as the platform sees it: the app from the system
/// (Android `isActiveNetworkMetered`), a browser from
/// `navigator.connection.type` where it exists (`wifi` and `ethernet`
/// unmetered, `cellular` metered).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum NetworkKind {
    Unmetered,
    Metered,
    #[default]
    Unknown,
}

/// What the platform reports with `setNetwork`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct NetworkInfo {
    pub kind: NetworkKind,
    /// `navigator.connection.saveData`, or the system data saver.
    #[serde(default)]
    pub save_data: bool,
}

/// A received voice memo split for the decoder: `frames` concatenated,
/// `lengths[i]` the size of frame `i`, 20 ms each.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct VoiceFrames {
    pub bitrate: VoiceBitrate,
    pub sample_rate: u32,
    pub frame_us: u32,
    pub duration_ms: u32,
    #[serde(serialize_with = "as_bytes")]
    #[cfg_attr(feature = "wasm", tsify(type = "Uint8Array"))]
    pub lengths: Vec<u8>,
    #[serde(serialize_with = "as_bytes")]
    #[cfg_attr(feature = "wasm", tsify(type = "Uint8Array"))]
    pub frames: Vec<u8>,
}

/// Why a part of an attachment cannot be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum MediaFailure {
    /// The Poste served bytes that do not authenticate, or the file does
    /// not match its hash (alarm `attachment-corrupt`).
    Corrupt,
    /// The Poste no longer has a chunk (read limit reached or deleted), or
    /// our own copy left the cache after it was sent.
    Missing,
    /// Not what its kind announced (`RenderPolicy::Refused`).
    Refused,
    /// Cancelled by the user.
    Cancelled,
    /// The Poste refused a put or a read for another reason; nothing more
    /// is tried until the user asks again.
    ServerRefused,
    /// Ours, stopped: the group is locked or we are muted there. What went
    /// up is kept until the user asks again or cancels.
    GroupRefused,
    /// Ours, stopped: the app closed soon after it had begun to go on with
    /// it, so it does not start again by itself. Kept until the user asks
    /// again or cancels.
    Interrupted,
    /// Ours, given up: refused for good (by the server, or we left the
    /// group), kept past its life, or the group outgrew the copies made
    /// for it. The file must be sent again.
    NotSent,
}

/// Our cached copy of a file being sent: its vault blobs are pieces
/// 0 to `pieces - 1` of `media`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct CachedCopy {
    pub media: MediaId,
    pub pieces: u32,
}

/// One of our uploads whose bytes this session needs:
/// [`crate::client::Client::next_stalled_upload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct StalledUpload {
    pub message: MessageId,
    pub full: CachedCopy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<CachedCopy>,
}

/// Where one part of an attachment stands, for its viewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "state", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum MediaState {
    /// Our file going to the Poste, in chunks (of every replica); `media`:
    /// our own copy in the cache, to show meanwhile.
    Uploading {
        done: u32,
        total: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        media: Option<MediaId>,
    },
    /// Not fetched: offer "Download".
    Remote,
    /// Will be fetched without a tap shortly.
    Scheduled,
    /// Chunks of `total` fetched. Every file streams to the cache as it
    /// comes; for a video, an audio file or a file `stream` says what may
    /// be played already.
    Downloading {
        done: u32,
        total: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        stream: Option<MediaStream>,
    },
    /// Every chunk of an image or a voice memo is in the cache, as
    /// `pieces` vault blobs, but nothing is shown before the core checked
    /// the whole: read the blobs and hand them, concatenated in order, to
    /// `checkMedia`. The part becomes `ready` or `failed`.
    Checking { media: MediaId, pieces: u32 },
    /// In the media cache, as `pieces` vault blobs: read each and open it
    /// with `openMediaPiece`; show the file as `render` says.
    Ready { media: MediaId, pieces: u32, render: RenderDecision },
    /// The Poste erased it (7 days, or the expiry the sender chose).
    Expired,
    Failed { failure: MediaFailure },
}

/// The part of a download already in the cache: pieces `0..readable`
/// (each `pieceLen` bytes of plaintext, the last one shorter) open with
/// `openMediaPiece` in any order, so a player can start, and seek, within
/// them while the rest arrives. Show it only as `render` says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MediaStream {
    pub media: MediaId,
    pub readable: u32,
    pub pieces: u32,
    pub piece_len: u32,
    pub render: RenderDecision,
}

/// The viewer state of an attachment message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct AttachmentState {
    pub full: MediaState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub thumbnail: Option<MediaState>,
}

/// An attachment as the conversation shows it. The file key and
/// everything derived from it stay in the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct AttachmentView {
    pub kind: FileKind,
    /// Plaintext length in bytes.
    pub size: u64,
    /// Untrusted text from the sender (kind `file` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub name: Option<String>,
    /// When the Poste erases the chunks (ms since 1970, a whole hour).
    pub expires_ms: u64,
    pub has_thumbnail: bool,
    /// Video, audio and voice memos, from the sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub duration_ms: Option<u32>,
    /// Voice memos: up to 64 amplitudes (0-255) to draw before the memo is
    /// fetched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub waveform: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "MessageFlags::is_empty")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub flags: MessageFlags,
    #[serde(default, skip_serializing_if = "MediaMeta::is_empty")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub meta: MediaMeta,
}

/// What the composer sends with the file bytes (and, for an image or a
/// video, the bytes of a preview of at most 15 344 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct OutgoingAttachment {
    pub kind: FileKind,
    /// Lowercase `type/subtype`; advisory for the recipient.
    pub mime: String,
    /// Kind `file` only: the name without directories, at most 128 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub name: Option<String>,
    /// Kind `voice` only (required there): 1 to 64 amplitudes, 0-255,
    /// computed by the composer from the recording.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub waveform: Option<Vec<u8>>,
}

/// A change to the vault's media blobs: write piece `piece` of entry
/// `media`, or, when `bytes` is absent, delete every piece of `media`
/// (`piece` is then 0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MediaBlob {
    pub media: MediaId,
    pub piece: u32,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "as_byte_buffer")]
    #[cfg_attr(feature = "wasm", tsify(optional, type = "Uint8Array"))]
    pub bytes: Option<Vec<u8>>,
}

fn as_bytes<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_bytes(bytes)
}

fn as_byte_buffer<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    match bytes {
        Some(b) => s.serialize_bytes(b),
        None => s.serialize_none(),
    }
}

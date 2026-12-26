//! Attachments in conversations: the composer's send path, what a viewer
//! shows for each part of a file, automatic downloads and the media cache.
//!
//! Sending is local first: [`Client::send_attachment`] prepares the
//! manifests, keeps our own copy in the cache and returns the message id;
//! [`Client::transfer_step`] (called by the platform in a loop while it
//! returns `true`, and by `maintenance`) then puts the chunks one at a
//! time and deposits the attachment message after the last
//! acknowledgement. Received attachments are fetched the same way, one
//! chunk per step, either because the user tapped or because the
//! automatic download policy scheduled them.
//!
//! Every file streams into the cache, one sealed piece per chunk, so a
//! download holds one chunk in memory whatever its size. Each chunk is
//! checked against the link the chunk before it carried (the manifest's
//! for chunk 0) before it is written, and the download record is stored
//! with the state after each chunk: a reload goes on at the next chunk
//! instead of reading the file a second time (a 1:1 chunk can be read
//! twice in all). A video, an audio file or a plain file can be played,
//! and sought within, as it arrives. An image or a voice memo is shown only
//! once its bytes are checked whole (`classify`): when complete, its part
//! is `checking` until the platform hands its pieces to
//! [`Client::check_media`]. Files of a manifest older than version 3 have
//! no links: they are shown only once complete and checked against the
//! manifest's SHA-256, and a reload starts them again.
//!
//! The cache index lives in the client state; the sealed blobs live in the
//! platform's vault, written and deleted through
//! [`Client::export_media_blobs`] like message pages.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::state::{DepositKind, MessageStatus};
use super::{Client, ClientEvent, PrivacyProfile};
use crate::attachment::{
    auto_delay_ms, auto_fetch, classify, detect, parse_voice, showable_preview, without_direction_marks, AttachmentError, AttachmentTtl, ChunkIndex, ClaimedMime,
    Download, ExpiryHour, FileInfo, FileName, Links, Manifest, ManifestVersion, MediaCache, MediaInfo, NewEntry,
    ReplicaCount, ReplicaIndex, SizeClass, Upload, AUTO_MAX_LEN, TAG_LEN,
};
use crate::content::{attachment_body_with, attachment_schema, AttachmentBody};
use crate::group::policy::PolicyRule;
use crate::group::GroupError;
use crate::household::group::{PolicyFault, Refusal};
use crate::mls::Group;
use crate::message_id::NewMessage;
use crate::model::{
    AttachmentState, Author, CachedCopy, ContentType, ConversationId, FileKind, MediaBlob, MediaFailure, MediaId, MediaPart,
    MediaState, MediaStream, MessageId, MessageRecord, NetworkInfo, OutgoingAttachment, RenderDecision,
    RecordExtras, RenderPolicy, SentId,
    Seq, StalledUpload, StoredContent, StoredPart,
};
use crate::{CoreError, Result};

/// Downloads waiting to start (automatic or tapped).
pub const MAX_MEDIA_JOBS: usize = 64;
/// Downloads in progress at once, and complete ones waiting for
/// [`Client::check_media`].
pub const MAX_ACTIVE_DOWNLOADS: usize = 4;
/// Uploads in progress, those stopped excluded.
pub const MAX_UPLOADS: usize = 16;
/// Uploads stopped, waiting for the user; past it the oldest is given up.
pub const MAX_STOPPED_UPLOADS: usize = 64;
/// Bytes of our uploads held in memory at once, unless a single file is
/// larger: the others are loaded from the cache when their turn comes.
pub const MAX_SOURCE_BYTES: u64 = 32 << 20;
/// An upload taken up again after a restart is trusted once it ran this
/// long: a crash before stops it ([`MediaFailure::Interrupted`]).
const RESUME_TRUST_MS: u64 = 60_000;
/// Objects fetched without a tap, remembered so that none is fetched so
/// twice.
pub const MAX_AUTO_FETCHED: usize = 1_024;
/// Failures remembered for the viewers.
pub const MAX_FAILURES: usize = 256;
/// Chunks moved by one `maintenance` call.
pub const MAINTENANCE_CHUNKS: usize = 16;
/// Largest preview image: one small chunk.
pub const MAX_THUMBNAIL_LEN: usize = SizeClass::Small.payload_len(ManifestVersion::V1);
/// Header of a cache blob, before the sealed piece.
const BLOB_HEADER_LEN: usize = 5;
/// Our sent attachments whose objects we can still delete (delete for
/// everyone, expiry), and uploads waiting to be deleted from the Poste.
/// Past either bound the oldest go: their objects expire on their own.
pub const MAX_SENT_UPLOADS: usize = 1024;
/// After the server refused a chunk (`Quota`: its storage budget, or our
/// tokens), before putting another.
const PUT_RETRY_MS: u64 = 30_000;
/// Before trying again to seal a file the group cannot take yet: a change
/// waits for its commit, or the slow mode runs.
const GROUP_CHANGE_WAIT_MS: u64 = 2_000;
// a fixed pace whatever the delay left (up to hours); ask the
// device for the remaining time if the wake-ups cost battery.
const SLOW_MODE_WAIT_MS: u64 = 30_000;
/// A progress event every this many chunks.
const PROGRESS_EVERY: u32 = 8;

/// Everything persisted about media (in the state extension).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MediaBook {
    pub cache: MediaCache,
    pub jobs: Vec<MediaJob>,
    pub failures: Vec<PartFailure>,
    pub uploads: Vec<OutgoingUpload>,
    /// Vault blobs to delete, not exported yet.
    pub deletes: Vec<MediaId>,
    /// Streamed downloads, to go on after a reload, and complete ones
    /// waiting for their check.
    pub downloads: Vec<SavedDownload>,
    /// Our attachments sent and not expired: the upload records keep the
    /// delete capabilities of their objects.
    pub sent: Vec<SentUpload>,
    /// Upload records whose objects are to be deleted from the Poste;
    /// kept across failures (offline) until done or expired.
    pub object_deletes: Vec<Vec<u8>>,
    /// Chunks of the first of them already done.
    #[serde(skip_serializing_if = "is_zero")]
    pub deleted_chunks: usize,
    /// First bytes of the ids of the objects last fetched without a tap.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub auto_fetched: Vec<[u8; 8]>,
}

/// A step that failed for now: the file goes on later, once the network is
/// back or the contact's new key is confirmed.
fn keeps_upload(e: &CoreError) -> bool {
    super::messaging::is_transient(e) || matches!(e, CoreError::KeyUnconfirmed { .. })
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl MediaBook {
    /// Queues the objects of an upload record for deletion.
    pub(super) fn delete_objects(&mut self, record: Vec<u8>) {
        if self.object_deletes.len() == MAX_SENT_UPLOADS {
            self.deleted_chunks = 0;
        }
        bounded_push(&mut self.object_deletes, record);
    }
}

/// A download streaming to the cache, stored after each chunk so that a
/// reload goes on at the next one: every chunk read again would spend one
/// of its reads (two for a 1:1 chunk).
#[derive(Clone, Serialize, Deserialize)]
pub struct SavedDownload {
    pub message: MessageId,
    pub conversation: ConversationId,
    pub part: MediaPart,
    pub kind: FileKind,
    /// The cache entry, from the first chunk.
    pub media: Option<MediaId>,
    /// `Download::encode` (holds the file key).
    pub record: Vec<u8>,
}

impl core::fmt::Debug for SavedDownload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SavedDownload").field("message", &self.message).field("part", &self.part).finish_non_exhaustive()
    }
}

/// One of our attachments on the Poste: its upload records (preview
/// included) until the objects expire.
#[derive(Clone, Serialize, Deserialize)]
pub struct SentUpload {
    pub message: MessageId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<ConversationId>,
    pub expires_ms: u64,
    pub records: Vec<Vec<u8>>,
}

impl core::fmt::Debug for SentUpload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SentUpload").field("message", &self.message).finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaJob {
    pub message: MessageId,
    pub part: MediaPart,
    pub due_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartFailure {
    pub message: MessageId,
    pub part: MediaPart,
    pub failure: MediaFailure,
}

/// One of our attachments on its way to the Poste: the upload records
/// (`Upload::encode`, secrets inside), thumbnail first.
#[derive(Clone, Serialize, Deserialize)]
pub struct OutgoingUpload {
    pub message: MessageId,
    /// The id the message will be sent under; `None` in an upload saved
    /// before this change (its own id then).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent: Option<SentId>,
    pub conversation: ConversationId,
    pub full: Vec<u8>,
    pub thumbnail: Option<Vec<u8>>,
    /// Why it waits for the user, if it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<MediaFailure>,
    /// Taken up again after a restart, not trusted yet
    /// ([`RESUME_TRUST_MS`]).
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub resuming: bool,
}

impl OutgoingUpload {
    /// Every chunk is on the Poste: sending the message needs no bytes.
    fn is_stored(&self) -> bool {
        std::iter::once(&self.full).chain(self.thumbnail.as_ref()).all(|r| Upload::decode(r).is_ok_and(|u| u.is_complete()))
    }
}

impl core::fmt::Debug for OutgoingUpload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OutgoingUpload").field("message", &self.message).finish_non_exhaustive()
    }
}

/// The bytes of one of our uploads and their links (memory only: after a
/// reload the platform hands the bytes again, see `next_stalled_upload`).
struct UploadSource {
    since_ms: u64,
    full: Zeroizing<Vec<u8>>,
    full_links: Links,
    thumbnail: Option<(Zeroizing<Vec<u8>>, Links)>,
}

impl UploadSource {
    fn len(&self) -> u64 {
        (self.full.len() + self.thumbnail.as_ref().map_or(0, |(t, _)| t.len())) as u64
    }
}

/// An upload whose bytes come back from the vault, piece by piece.
struct Loading {
    message: MessageId,
    full: Zeroizing<Vec<u8>>,
    thumbnail: Zeroizing<Vec<u8>>,
    next: u32,
}

/// Whether a file on its way to a group may go on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadGate {
    Open,
    /// The chunks may go up; the message waits this long.
    Wait(u64),
    /// The members would hide it: locked, or we are muted.
    Closed,
    /// We are out of the group.
    Gone,
}

struct ActiveDownload {
    message: MessageId,
    conversation: ConversationId,
    part: MediaPart,
    kind: FileKind,
    download: Download,
    sink: Sink,
}

/// Where a download's plaintext goes.
enum Sink {
    /// Held whole until checked: previews, one small chunk.
    Memory(Zeroizing<Vec<u8>>),
    /// Written to the cache piece by piece; `media` from the first chunk.
    Stream { media: Option<MediaId> },
}

impl Sink {
    fn for_part(part: MediaPart) -> Self {
        match part {
            MediaPart::Full => Self::Stream { media: None },
            MediaPart::Thumbnail => Self::Memory(Zeroizing::new(Vec::new())),
        }
    }

    fn media(&self) -> Option<MediaId> {
        match self {
            Self::Stream { media } => *media,
            Self::Memory(_) => None,
        }
    }

    /// Whether the download can go on after a reload.
    fn resumable(&self) -> bool {
        matches!(self, Self::Stream { .. })
    }
}

/// Kinds shown only once their bytes are checked whole by the core.
fn checked_whole(kind: FileKind) -> bool {
    matches!(kind, FileKind::Image | FileKind::Avatar | FileKind::Voice)
}

/// Whether the pieces of a download open as they arrive: each chunk is
/// the sender's (linked), so only a kind checked whole waits.
fn progressive(kind: FileKind) -> bool {
    !checked_whole(kind)
}

/// Media work of this session (memory only).
#[derive(Default)]
pub(crate) struct MediaRuntime {
    network: NetworkInfo,
    downloads: Vec<ActiveDownload>,
    sources: HashMap<MessageId, UploadSource>,
    loading: Option<Loading>,
    /// Finished uploads whose group cannot take the message before this
    /// time.
    waits: HashMap<MessageId, u64>,
    /// Vault blobs to write, not exported yet.
    writes: Vec<MediaBlob>,
    /// Entries none of whose blobs was exported yet: deleting one needs
    /// nothing from the vault.
    unexported: Vec<MediaId>,
    /// No chunk is put before then.
    put_after_ms: u64,
}

fn decode_upload(bytes: &[u8]) -> Result<Upload> {
    Upload::decode(bytes).map_err(|_| CoreError::StateCorrupted)
}

/// A received attachment's part, as stored.
fn part_of(record: &MessageRecord, part: MediaPart) -> Result<&StoredPart> {
    match (&record.content, part) {
        (StoredContent::Attachment { full, .. }, MediaPart::Full) => Ok(full),
        (StoredContent::Attachment { thumbnail: Some(t), .. }, MediaPart::Thumbnail) => Ok(t),
        _ => Err(CoreError::Invalid),
    }
}

impl Client {
    pub(super) fn media(&self) -> &MediaBook {
        &self.state.ext.media
    }

    pub(super) fn media_mut(&mut self) -> &mut MediaBook {
        self.dirty = true;
        &mut self.state.ext.media
    }

    fn attachment_event(&mut self, message: MessageId) {
        self.push_event(ClientEvent::Attachment { message_id: message.to_text() });
    }

    fn record(&self, message: &MessageId) -> Result<&MessageRecord> {
        self.messages.find_any(message).ok_or(CoreError::NotFound)
    }

    fn fail_part(&mut self, message: MessageId, part: MediaPart, failure: MediaFailure) {
        let failures = &mut self.media_mut().failures;
        failures.retain(|f| !(f.message == message && f.part == part));
        failures.push(PartFailure { message, part, failure });
        if failures.len() > MAX_FAILURES {
            failures.remove(0);
        }
        self.attachment_event(message);
    }

    pub(super) fn cache_part(&mut self, conversation: ConversationId, message: MessageId, part: MediaPart, kind: FileKind, data: &[u8]) -> Result<()> {
        let render = classify(kind, data);
        let cap = self.media_cache_bytes();
        let now = self.now();
        let added = self
            .media_mut()
            .cache
            .insert(NewEntry { conversation, message, part, render }, data, cap, now)?;
        self.queue_deletes(added.evicted);
        self.transfers.unexported.push(added.media);
        for (piece, blob) in (0u32..).zip(added.pieces) {
            self.transfers.writes.push(MediaBlob { media: added.media, piece, bytes: Some(blob) });
        }
        Ok(())
    }

    pub(super) fn queue_deletes(&mut self, gone: Vec<MediaId>) {
        if gone.is_empty() {
            return;
        }
        self.transfers.writes.retain(|w| !gone.contains(&w.media));
        let unexported = &mut self.transfers.unexported;
        let (fresh, stored): (Vec<MediaId>, Vec<MediaId>) = gone.into_iter().partition(|m| unexported.contains(m));
        unexported.retain(|m| !fresh.contains(m));
        if !stored.is_empty() {
            self.media_mut().deletes.extend(stored);
        }
    }

    /// Sends a file to a conversation: checks it, prepares its manifest
    /// (and its preview's), keeps our copy in the media cache and shows the
    /// message at once. Nothing goes over the network here:
    /// [`Client::transfer_step`] uploads, then deposits the message.
    ///
    /// Images must already be free of metadata (re-encoded, or
    /// `stripMetadata`): a media kind whose bytes a recipient would refuse
    /// is refused here. A preview is an image of at most 15 312 bytes, for
    /// an image or a video only. A voice memo is a `packVoice` container
    /// with a waveform; its duration comes from its frames.
    ///
    /// # Errors
    /// `NotFound`, `Blocked`, `Conflict` (the group is locked, we are muted
    /// there, its slow mode runs), `TooLarge` (over 100 MB, a bigger preview,
    /// too many uploads in progress), `Invalid` (kind `avatar`, a name on
    /// another kind than `file`, bytes or preview not of their kind, a bad
    /// MIME type, a voice memo without a waveform or with a bad one, a
    /// waveform on another kind).
    pub fn send_attachment(
        &mut self,
        conversation: ConversationId,
        attachment: OutgoingAttachment,
        data: Vec<u8>,
        thumbnail: Option<Vec<u8>>,
    ) -> Result<MessageId> {
        self.send_attachment_marked(conversation, attachment, data, thumbnail, RecordExtras::default())
    }

    /// [`Client::send_attachment`] with the marks and the description the
    /// message carries (`extras.flags`, `extras.meta`).
    pub(super) fn send_attachment_marked(
        &mut self,
        conversation: ConversationId,
        attachment: OutgoingAttachment,
        data: Vec<u8>,
        thumbnail: Option<Vec<u8>>,
        extras: RecordExtras,
    ) -> Result<MessageId> {
        let contact_id = conversation.to_text();
        let group_id = match self.state.contacts.iter().find(|c| c.id == contact_id) {
            Some(contact) => contact.group_id.clone(),
            None => {
                self.check_group_posts(conversation, 1)?;
                self.group_id(conversation)?
            }
        };
        if self.is_blocked(&contact_id) {
            return Err(CoreError::Blocked);
        }
        self.may_write_to(&contact_id)?;
        if self.running_uploads() >= MAX_UPLOADS {
            return Err(CoreError::TooLarge);
        }
        let OutgoingAttachment { kind, mime, name, waveform } = attachment;
        if kind == FileKind::Avatar || (kind != FileKind::File && classify(kind, &data).policy == RenderPolicy::Refused) {
            return Err(CoreError::Invalid);
        }
        let media = match (kind, waveform) {
            (FileKind::Voice, Some(waveform)) => Some(MediaInfo::new(kind, parse_voice(&data)?.duration_ms(), waveform)?),
            (_, None) if kind != FileKind::Voice => None,
            _ => return Err(CoreError::Invalid),
        };
        if let Some(t) = &thumbnail {
            if t.len() > MAX_THUMBNAIL_LEN {
                return Err(CoreError::TooLarge);
            }
            let previewable = matches!(kind, FileKind::Image | FileKind::Video);
            if !previewable || !showable_preview(t) {
                return Err(CoreError::Invalid);
            }
        }
        let mime = ClaimedMime::parse(&mime)?;
        // Emptied by the filter, there is no name.
        let name = name.map(|n| if n.is_empty() { n } else { without_direction_marks(&n) });
        let name = name.filter(|n| !n.is_empty()).map(|n| FileName::parse(&n)).transpose()?;
        let group = Group::load(&self.provider, &group_id)?;
        let own = group.own_leaf();
        let leaves: Vec<u32> = group.leaves().into_iter().filter(|&l| l != own).collect();
        let cap = match self.config.privacy_profile {
            PrivacyProfile::Standard => ReplicaCount::new(4),
            PrivacyProfile::Maximum => ReplicaCount::new(ReplicaCount::MAX),
        }?;
        let now = self.now();
        let expiry = ExpiryHour::after(now, AttachmentTtl::DEFAULT)?;
        let mut full = Upload::prepare_file(&data, FileInfo { kind, mime, name, media }, &leaves, cap, expiry)?;
        let full_links = full.take_links().ok_or(CoreError::Invalid)?;
        let mut thumb = match &thumbnail {
            Some(t) => {
                let mime = ClaimedMime::parse(&classify(FileKind::Image, t).blob_type)?;
                Some(Upload::prepare(t, FileKind::Image, mime, None, &leaves, cap, expiry)?)
            }
            None => None,
        };
        let thumb_links = thumb.as_mut().map(|t| t.take_links().ok_or(CoreError::Invalid)).transpose()?;
        let NewMessage { sent, id: message } = self.new_message(conversation)?;
        let stored = |u: &Upload| StoredPart { manifest: u.manifest().encode().to_vec(), replica: None };
        self.store_message(MessageRecord {
            id: message,
            conversation,
            author: Author::Me,
            content: StoredContent::Attachment { full: stored(&full), thumbnail: thumb.as_ref().map(stored) },
            sent_at_ms: now,
            seq: None,
            status: MessageStatus::Pending,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: self.sending_expiry(conversation, now),
            extras,
        })?;
        self.cache_part(conversation, message, MediaPart::Full, kind, &data)?;
        if let Some(t) = &thumbnail {
            self.cache_part(conversation, message, MediaPart::Thumbnail, FileKind::Image, t)?;
        }
        self.media_mut().uploads.push(OutgoingUpload {
            message,
            sent: Some(sent),
            conversation,
            full: full.encode().to_vec(),
            thumbnail: thumb.map(|t| t.encode().to_vec()),
            stopped: None,
            resuming: false,
        });
        self.media_mut().cache.pin(&message, true);
        let thumbnail = thumbnail.map(Zeroizing::new).zip(thumb_links);
        let source = UploadSource { since_ms: now, full: Zeroizing::new(data), full_links, thumbnail };
        if self.source_fits(source.len()) {
            self.transfers.sources.insert(message, source);
        }
        Ok(message)
    }

    /// Uploads not stopped.
    fn running_uploads(&self) -> usize {
        self.media().uploads.iter().filter(|u| u.stopped.is_none()).count()
    }

    /// Whether the bytes of one more upload may be held in memory.
    fn source_fits(&self, len: u64) -> bool {
        let held: u64 = self.transfers.sources.values().map(UploadSource::len).sum();
        held == 0 || held.saturating_add(len) <= MAX_SOURCE_BYTES
    }

    /// Our uploads to go on with whose bytes this session does not have
    /// (after a reload, or while others were loaded).
    #[must_use]
    pub fn stalled_uploads(&self) -> Vec<MessageId> {
        self.stalled().map(|u| u.message).collect()
    }

    fn stalled(&self) -> impl Iterator<Item = &OutgoingUpload> + '_ {
        let bytes_wanted = |u: &&OutgoingUpload| u.stopped.is_none() && !self.transfers.sources.contains_key(&u.message) && !u.is_stored();
        self.media().uploads.iter().filter(bytes_wanted)
    }

    /// The next of our uploads whose bytes this session must read again,
    /// if there is room for them: the one about to run, alone when it is
    /// large. The platform calls it before its transfers, **stores the
    /// state**, then hands every blob of `full`, and of `thumbnail`, to
    /// [`Client::load_upload_piece`] in order. Stored first, the state says
    /// that this upload was being taken up: if the app does not live long
    /// enough to go on with it, the next start leaves it stopped
    /// ([`MediaFailure::Interrupted`]) instead of trying again for ever.
    ///
    /// An upload whose copy is no longer in the cache is given up here.
    pub fn next_stalled_upload(&mut self) -> Option<StalledUpload> {
        // The bytes of a file held back by an unconfirmed key leave the
        // memory: they would keep out the files of the other chats.
        let held: Vec<MessageId> =
            self.media().uploads.iter().filter(|u| self.may_write_to(&u.conversation.to_text()).is_err()).map(|u| u.message).collect();
        self.transfers.sources.retain(|m, _| !held.contains(m));
        loop {
            let message = self.stalled().find(|u| !held.contains(&u.message))?.message;
            let upload = self.media().uploads.iter().find(|u| u.message == message)?;
            let copy = |part| self.media().cache.find(&message, part).map(|e| (CachedCopy { media: e.media, pieces: e.pieces }, e.len));
            let (full, thumbnail) = (copy(MediaPart::Full), copy(MediaPart::Thumbnail));
            let Some((full, len)) = full.filter(|_| upload.thumbnail.is_some() == thumbnail.is_some()) else {
                self.give_up(message);
                continue;
            };
            if !self.source_fits(len) {
                return None;
            }
            self.media_mut().uploads.iter_mut().filter(|u| u.message == message).for_each(|u| u.resuming = true);
            self.transfers.loading =
                Some(Loading { message, full: Zeroizing::new(Vec::new()), thumbnail: Zeroizing::new(Vec::new()), next: 0 });
            return Some(StalledUpload { message, full, thumbnail: thumbnail.map(|(t, _)| t) });
        }
    }

    /// Takes the next vault blob of the upload [`Client::next_stalled_upload`]
    /// named; after the last one it goes on from the last acknowledged
    /// chunk. A platform that no longer has the blob passes `None`: the
    /// upload is given up, as for a blob that does not open.
    ///
    /// # Errors
    /// `NotFound` for another upload than the one being loaded (cancelled
    /// meanwhile), or a blob out of order.
    pub fn load_upload_piece(&mut self, message: MessageId, media: MediaId, piece: u32, blob: Option<&[u8]>) -> Result<()> {
        let mut loading = self.transfers.loading.take().filter(|l| l.message == message).ok_or(CoreError::NotFound)?;
        let upload = self.media().uploads.iter().find(|u| u.message == message && u.stopped.is_none()).ok_or(CoreError::NotFound)?;
        let has_thumbnail = upload.thumbnail.is_some();
        let entry = self.media().cache.entry(&media).filter(|e| e.message == message && e.partial.is_none()).ok_or(CoreError::NotFound)?;
        let (part, pieces, len) = (entry.part, entry.pieces, usize::try_from(entry.len).map_err(|_| CoreError::TooLarge)?);
        if piece != loading.next || (part == MediaPart::Thumbnail && loading.full.is_empty()) {
            return Err(CoreError::NotFound);
        }
        let now = self.now();
        let Some(Ok(plain)) = blob.map(|b| self.media_mut().cache.open_piece(&media, piece, b, now)) else {
            self.give_up(message);
            return Ok(());
        };
        let into = if part == MediaPart::Full { &mut loading.full } else { &mut loading.thumbnail };
        if piece == 0 {
            // At once: growing would leave copies behind and need twice the
            // room.
            into.reserve_exact(len);
        }
        into.extend_from_slice(&plain);
        loading.next += 1;
        if loading.next < pieces {
            self.transfers.loading = Some(loading);
        } else if part == MediaPart::Full && has_thumbnail {
            loading.next = 0;
            self.transfers.loading = Some(loading);
        } else {
            let Loading { full, thumbnail, .. } = loading;
            if self.take_source(message, full, has_thumbnail.then_some(thumbnail)).is_err() {
                self.give_up(message);
            }
        }
        Ok(())
    }

    /// Files on their way to `conversation`, those stopped excluded.
    pub(super) fn uploads_to(&self, conversation: ConversationId) -> usize {
        self.media().uploads.iter().filter(|u| u.conversation == conversation && u.stopped.is_none()).count()
    }

    /// When each upload that can go on does: its bytes are here (or no
    /// longer needed), nothing stopped it, no new key of its contact waits
    /// to be confirmed.
    fn ready_uploads(&self) -> impl Iterator<Item = (MessageId, u64)> + '_ {
        let ready = |u: &&OutgoingUpload| u.stopped.is_none() && self.may_write_to(&u.conversation.to_text()).is_ok() && (self.transfers.sources.contains_key(&u.message) || u.is_stored());
        // After a refused put nothing goes up for a moment: it must not hold
        // back the downloads.
        let at = |m: MessageId| (m, self.transfers.waits.get(&m).copied().unwrap_or(0).max(self.transfers.put_after_ms));
        self.media().uploads.iter().filter(ready).map(move |u| at(u.message))
    }

    /// Gives back the bytes of an upload interrupted by a reload, whole; it
    /// goes on from the last acknowledged chunk.
    ///
    /// # Errors
    /// `NotFound` for no such upload, `AuthFailed` for other bytes than
    /// the ones sent first.
    pub fn resume_upload(&mut self, message: MessageId, data: Vec<u8>, thumbnail: Option<Vec<u8>>) -> Result<()> {
        self.take_source(message, Zeroizing::new(data), thumbnail.map(Zeroizing::new))
    }

    fn take_source(&mut self, message: MessageId, full: Zeroizing<Vec<u8>>, thumbnail: Option<Zeroizing<Vec<u8>>>) -> Result<()> {
        let upload = self.media().uploads.iter().find(|u| u.message == message).ok_or(CoreError::NotFound)?;
        let full_links = decode_upload(&upload.full)?.links(&full)?;
        let thumb_links = match (&upload.thumbnail, &thumbnail) {
            (Some(record), Some(t)) => Some(decode_upload(record)?.links(t)?),
            (None, None) => None,
            _ => return Err(CoreError::AuthFailed),
        };
        let source = UploadSource { since_ms: self.now(), full, full_links, thumbnail: thumbnail.zip(thumb_links) };
        self.transfers.sources.insert(message, source);
        Ok(())
    }

    /// Uploads taken up at the last start and not trusted yet: that session
    /// ended too soon, maybe because of them. They wait for the user.
    pub(super) fn stop_interrupted_uploads(&mut self) {
        for upload in &mut self.state.ext.media.uploads {
            if std::mem::take(&mut upload.resuming) && upload.stopped.is_none() {
                upload.stopped = Some(MediaFailure::Interrupted);
                self.dirty = true;
            }
        }
    }

    /// An upload that waits for the user: its message says why, its bytes
    /// leave the memory, the others go on.
    fn stop_upload(&mut self, message: MessageId, why: MediaFailure) {
        self.transfers.sources.remove(&message);
        self.transfers.waits.remove(&message);
        let uploads = &mut self.media_mut().uploads;
        uploads.iter_mut().filter(|u| u.message == message).for_each(|u| (u.stopped, u.resuming) = (Some(why), false));
        let mut stopped = uploads.iter().filter(|u| u.stopped.is_some()).map(|u| u.message);
        let oldest = stopped.next().filter(|_| stopped.count() >= MAX_STOPPED_UPLOADS);
        if let Some(oldest) = oldest {
            self.give_up(oldest);
        }
        self.attachment_event(message);
    }

    /// Fetches a part of a received attachment now (a tap), or again after
    /// a failure. For one of ours whose upload stopped, goes on with it:
    /// chunks already acknowledged are not put again.
    ///
    /// # Errors
    /// `NotFound`, `Invalid` (not a received attachment, or no such part),
    /// `TooLarge` when too many downloads wait.
    pub fn fetch_attachment(&mut self, message: MessageId, part: MediaPart) -> Result<()> {
        if let Some(at) = self.media().uploads.iter().position(|u| u.message == message) {
            if self.media().uploads[at].stopped.is_some() && self.running_uploads() >= MAX_UPLOADS {
                return Err(CoreError::TooLarge);
            }
            self.media_mut().uploads[at].stopped = None;
            self.transfers.waits.remove(&message);
            self.attachment_event(message);
            return Ok(());
        }
        let record = self.record(&message)?;
        if part_of(record, part)?.replica.is_none() {
            return Err(CoreError::Invalid);
        }
        let now = self.now();
        let active = self.transfers.downloads.iter().any(|d| d.message == message && d.part == part)
            || self.media().downloads.iter().any(|d| d.message == message && d.part == part);
        let media = self.media_mut();
        media.failures.retain(|f| !(f.message == message && f.part == part));
        if let Some(job) = media.jobs.iter_mut().find(|j| j.message == message && j.part == part) {
            job.due_ms = now;
        } else if !active {
            if media.jobs.len() >= MAX_MEDIA_JOBS {
                return Err(CoreError::TooLarge);
            }
            media.jobs.push(MediaJob { message, part, due_ms: now });
        }
        self.attachment_event(message);
        Ok(())
    }

    /// Stops the transfers of an attachment: a download is dropped; an
    /// upload is dropped, and `maintenance` deletes its chunks from the
    /// Poste (the message was never sent), after a restart too.
    ///
    /// # Errors
    /// `NotFound`.
    pub fn cancel_attachment(&mut self, message: MessageId) -> Result<()> {
        self.record(&message)?;
        self.transfers.downloads.retain(|d| d.message != message);
        for part in [MediaPart::Full, MediaPart::Thumbnail] {
            if let Some(saved) = self.unsave_download(message, part) {
                self.drop_stream(saved.media);
            }
        }
        self.media_mut().jobs.retain(|j| j.message != message);
        if !self.media().uploads.iter().any(|u| u.message == message) {
            for part in [MediaPart::Full, MediaPart::Thumbnail] {
                self.fail_part(message, part, MediaFailure::Cancelled);
            }
            return Ok(());
        }
        self.drop_upload(message);
        self.fail_part(message, MediaPart::Full, MediaFailure::Cancelled);
        Ok(())
    }

    /// Moves one chunk of the next transfer: our uploads first (oldest
    /// first, preview before file), then downloads, round robin. Returns
    /// whether more work is ready now; the platform calls it in a loop
    /// while it returns `true`, draining events between calls.
    ///
    /// # Errors
    /// Network, token and Poste errors: the transfer stays where it was
    /// and the next call tries again.
    pub async fn transfer_step(&mut self) -> Result<bool> {
        if self.state.session.is_none() {
            return Ok(false);
        }
        let now = self.now();
        let ready = self.ready_uploads().find(|(_, at)| *at <= now).map(|(m, _)| m);
        if let Some(message) = ready {
            self.upload_step(message).await?;
        } else {
            self.start_due_downloads()?;
            if self.transfers.downloads.is_empty() {
                return Ok(false);
            }
            let active = self.transfers.downloads.remove(0);
            self.download_step(active).await?;
        }
        Ok(self.transfer_ready())
    }

    /// When [`Self::media_due`] and [`Self::object_deletes_due`] have work.
    pub(super) fn media_due_at(&self, due: &mut impl FnMut(u64)) {
        let now = self.now();
        let media = self.media();
        let mut active: Vec<MediaId> = self.transfers.downloads.iter().filter_map(|d| d.sink.media()).collect();
        active.extend(media.downloads.iter().filter_map(|d| d.media));
        let stale = media.cache.entries().iter().any(|e| e.partial.is_some() && !active.contains(&e.media));
        if stale
            || !media.object_deletes.is_empty()
            || !media.downloads.is_empty()
            || !self.transfers.downloads.is_empty()
        {
            due(now);
        }
        self.ready_uploads().for_each(|(_, at)| due(at.max(now)));
        media.jobs.iter().for_each(|j| due(j.due_ms));
        media.sent.iter().for_each(|s| due(s.expires_ms));
    }

    fn transfer_ready(&self) -> bool {
        let now = self.now();
        let media = self.media();
        self.ready_uploads().any(|(_, at)| at <= now)
            || !self.transfers.downloads.is_empty()
            || media.jobs.iter().any(|j| j.due_ms <= now)
    }

    async fn upload_step(&mut self, message: MessageId) -> Result<()> {
        let at = self.media().uploads.iter().position(|u| u.message == message).ok_or(CoreError::NotFound)?;
        let record = self.media().uploads[at].clone();
        let gate = self.upload_gate(record.conversation);
        if !self.attachment_queued(message) {
            match gate {
                UploadGate::Gone => {
                    self.give_up(message);
                    return Ok(());
                }
                UploadGate::Closed => {
                    self.stop_upload(message, MediaFailure::GroupRefused);
                    return Ok(());
                }
                UploadGate::Open | UploadGate::Wait(_) => {}
            }
        }
        let source = self.transfers.sources.remove(&message);
        let trusted = source.as_ref().is_some_and(|s| self.now() >= s.since_ms.saturating_add(RESUME_TRUST_MS));
        let mut thumb = record.thumbnail.as_deref().map(decode_upload).transpose()?;
        let mut full = decode_upload(&record.full)?;
        let step = match (&mut thumb, &source) {
            (Some(t), Some(UploadSource { thumbnail: Some((bytes, links)), .. })) if !t.is_complete() => {
                self.put_next_chunk(t, bytes, links).await
            }
            (_, Some(source)) if !full.is_complete() => self.put_next_chunk(&mut full, &source.full, &source.full_links).await,
            _ => Ok(false),
        };
        let complete = full.is_complete() && thumb.as_ref().is_none_or(Upload::is_complete);
        // Every chunk is stored: the message alone is left, however long the
        // group makes it wait.
        if let Some(source) = source.filter(|_| !complete) {
            self.transfers.sources.insert(message, source);
        }
        // Progress is kept even when the step failed: acknowledged chunks
        // stay acknowledged.
        if let Some(entry) = self.media_mut().uploads.get_mut(at) {
            entry.full = full.encode().to_vec();
            entry.thumbnail = thumb.as_ref().map(|t| t.encode().to_vec());
            entry.resuming &= !(trusted || complete);
        }
        match step {
            Ok(_) => {}
            Err(e) if keeps_upload(&e) => {
                if matches!(e, CoreError::Remote(code) if code == qxp_wire::body::ErrorCode::Quota as u16) {
                    self.transfers.put_after_ms = self.now().saturating_add(PUT_RETRY_MS);
                }
                return Err(e);
            }
            Err(_) => {
                self.give_up(message);
                return Ok(());
            }
        }
        if complete {
            // The record goes only once the message is queued: after a
            // failure the next step finds every chunk acknowledged and
            // sends again.
            // An earlier attempt may have sealed the message and queued its
            // deposit before failing (the deposit failed, the record
            // stayed): the queue sends it, sealing again would send it
            // twice under a second counter.
            if !self.attachment_queued(message) {
                if let UploadGate::Wait(ms) = gate {
                    self.transfers.waits.insert(message, self.now().saturating_add(ms));
                    self.attachment_event(message);
                    return Ok(());
                }
                // Kept too long (a slow mode, a retry the day after): the
                // Poste is about to erase the objects, nobody could read.
                let expired = full.ttl_hours(self.now()).is_err();
                if expired || !std::iter::once(&full).chain(thumb.as_ref()).all(|u| self.readers_fit(record.conversation, u)) {
                    self.give_up(message);
                    return Ok(());
                }
                // The marks of our record travel with the file; without
                // any, the body and its schema are the plain ones.
                let RecordExtras { flags, meta, .. } = self.record(&message).map(|r| r.extras.clone()).unwrap_or_default();
                let body = attachment_body_with(full.manifest(), thumb.as_ref().map(Upload::manifest), flags, &meta);
                let schema = attachment_schema(flags, &meta);
                // An upload saved before this change goes under its own id.
                let new = NewMessage { sent: record.sent.unwrap_or(SentId::from_bytes(*message.as_bytes())), id: message };
                let sent = if self.is_group(record.conversation) {
                    self.send_group_attachment(record.conversation, schema, body, new).await
                } else {
                    self.send_app_schema(&record.conversation.to_text(), ContentType::Attachment, schema, body, None, new).await
                };
                if let Err(e) = sent {
                    if !self.attachment_queued(message) {
                        // Refused for good: kept, it would be picked first
                        // again and hold back every other transfer.
                        if !keeps_upload(&e) {
                            self.give_up(message);
                            return Ok(());
                        }
                        return Err(e);
                    }
                }
            }
            self.media_mut().uploads.remove(at);
            self.media_mut().cache.pin(&message, false);
            self.transfers.waits.remove(&message);
            let records = std::iter::once(&full).chain(thumb.as_ref()).map(|u| u.encode().to_vec()).collect();
            let expires_ms = u64::from(full.manifest().expiry().hours()) * 3_600_000;
            bounded_push(&mut self.media_mut().sent, SentUpload { message, conversation: Some(record.conversation), expires_ms, records });
            let acked = self
                .state
                .pending
                .iter()
                .find(|p| {
                    p.kind == DepositKind::Message { msg_id: *message.as_bytes() }
                        || p.kind == DepositKind::GroupMessage { msg_id: *message.as_bytes() }
                })
                .and_then(|p| p.acked_seq);
            if let Some(seq) = acked {
                self.set_message_status(&message, MessageStatus::Acked, Some(seq));
            }
        }
        let done = thumb.as_ref().map_or(0, |t| t.done().count()) + full.done().count();
        if full.is_complete() || done.is_multiple_of(PROGRESS_EVERY) {
            self.attachment_event(message);
        }
        Ok(())
    }

    /// An upload that can never be sent: it goes, with its objects, and its
    /// message says so.
    fn give_up(&mut self, message: MessageId) {
        self.drop_upload(message);
        self.fail_part(message, MediaPart::Full, MediaFailure::NotSent);
    }

    /// Drops an upload never sent; its objects are deleted from the Poste
    /// by [`Client::object_deletes_due`].
    fn drop_upload(&mut self, message: MessageId) {
        self.transfers.sources.remove(&message);
        self.transfers.waits.remove(&message);
        self.transfers.loading.take_if(|l| l.message == message);
        let media = self.media_mut();
        media.cache.pin(&message, false);
        if let Some(at) = media.uploads.iter().position(|u| u.message == message) {
            let upload = media.uploads.remove(at);
            for record in std::iter::once(upload.full).chain(upload.thumbnail) {
                media.delete_objects(record);
            }
        }
    }

    /// Whether `message` is a file of ours that will not leave unless the
    /// user acts: stopped, cancelled or given up.
    pub(super) fn is_unsent_attachment(&self, message: MessageId) -> bool {
        self.record(&message).is_ok_and(|r| r.from_me() && matches!(r.content, StoredContent::Attachment { .. }))
            && !self.attachment_queued(message)
            && self.media().uploads.iter().all(|u| u.message != message || u.stopped.is_some())
    }

    /// What the rules of the group say to a file on its way there; a
    /// one-to-one conversation is always open.
    fn upload_gate(&self, conversation: ConversationId) -> UploadGate {
        let contact = conversation.to_text();
        if self.state.contacts.iter().any(|c| c.id == contact) {
            return UploadGate::Open;
        }
        let Ok(group) = self.held(conversation) else {
            return UploadGate::Gone;
        };
        match group.device.may_post(self.now()) {
            Ok(()) if group.device.change_pending() => UploadGate::Wait(GROUP_CHANGE_WAIT_MS),
            Ok(()) => UploadGate::Open,
            Err(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::SlowMode)))) => UploadGate::Wait(SLOW_MODE_WAIT_MS),
            Err(GroupError::Refused(_)) => UploadGate::Closed,
            Err(_) => UploadGate::Gone,
        }
    }

    /// Whether every reader the group has now is within the read limits
    /// the copies were stored with (twice the readers at the start).
    fn readers_fit(&self, conversation: ConversationId, upload: &Upload) -> bool {
        let Ok(group) = self.held(conversation) else {
            return true;
        };
        let own = group.device.own_leaf();
        let leaves: Vec<u32> = group.device.member_leaves().into_values().flatten().filter(|l| *l != own).collect();
        upload.fits(&leaves)
    }

    /// Whether the message of an attachment is sealed and waiting in the
    /// deposit queue, or held for a self update.
    fn attachment_queued(&self, message: MessageId) -> bool {
        let id = *message.as_bytes();
        self.state.pending.iter().any(|p| {
            p.kind == DepositKind::Message { msg_id: id } || p.kind == DepositKind::GroupMessage { msg_id: id }
        }) || self.state.ext.held.iter().any(|h| h.msg_id == id)
    }

    /// Starts the downloads whose time has come, up to
    /// [`MAX_ACTIVE_DOWNLOADS`].
    fn start_due_downloads(&mut self) -> Result<()> {
        let now = self.now();
        self.restore_downloads();
        self.drop_stale_streams();
        while self.transfers.downloads.len() < MAX_ACTIVE_DOWNLOADS && self.waiting_checks() < MAX_ACTIVE_DOWNLOADS {
            let Some(at) = self.media().jobs.iter().position(|j| j.due_ms <= now) else {
                return Ok(());
            };
            let job = self.media_mut().jobs.remove(at);
            let Ok(record) = self.record(&job.message) else {
                continue;
            };
            let conversation = record.conversation;
            let stored = part_of(record, job.part)?;
            let Some(replica) = stored.replica else {
                continue;
            };
            let manifest = stored.manifest()?;
            let started = self.media().downloads.iter().any(|d| d.message == job.message && d.part == job.part)
                || self.transfers.downloads.iter().any(|d| d.message == job.message && d.part == job.part);
            if started || self.media().cache.find(&job.message, job.part).is_some() || manifest.expired(now) {
                continue;
            }
            let kind = match job.part {
                MediaPart::Full => manifest.kind(),
                MediaPart::Thumbnail => FileKind::Image,
            };
            let download = Download::new(manifest, ReplicaIndex::new(replica))?;
            let sink = Sink::for_part(job.part);
            self.transfers.downloads.push(ActiveDownload { message: job.message, conversation, part: job.part, kind, download, sink });
        }
        Ok(())
    }

    /// Complete downloads waiting for [`Client::check_media`].
    fn waiting_checks(&self) -> usize {
        self.media().downloads.iter().filter(|d| Download::decode(&d.record).is_ok_and(|r| r.is_complete())).count()
    }

    /// Takes up the stored downloads this session is not running (after a
    /// reload) at their next chunk. One whose cache entry does not hold
    /// exactly the chunks it says it has is dropped; its part can be
    /// fetched again.
    fn restore_downloads(&mut self) {
        let running: Vec<(MessageId, MediaPart)> = self.transfers.downloads.iter().map(|d| (d.message, d.part)).collect();
        let stored: Vec<SavedDownload> =
            self.media().downloads.iter().filter(|d| !running.contains(&(d.message, d.part))).cloned().collect();
        for saved in stored {
            let Ok(download) = Download::decode(&saved.record) else {
                self.drops.attachment_resumes_dropped += 1;
                self.unsave_download(saved.message, saved.part);
                self.drop_stream(saved.media);
                continue;
            };
            if download.is_complete() {
                continue;
            }
            let written = saved.media.and_then(|m| self.media().cache.entry(&m)).and_then(|e| Some((e.partial?, e.pieces)));
            let consistent = match written {
                Some((partial, pieces)) => partial == download.done().count().min(pieces),
                None => saved.media.is_none() && download.done().count() == 0,
            };
            if !consistent || self.transfers.downloads.len() >= MAX_ACTIVE_DOWNLOADS {
                if !consistent {
                    self.drops.attachment_resumes_dropped += 1;
                    self.unsave_download(saved.message, saved.part);
                    self.drop_stream(saved.media);
                }
                continue;
            }
            self.transfers.downloads.push(ActiveDownload {
                message: saved.message,
                conversation: saved.conversation,
                part: saved.part,
                kind: saved.kind,
                download,
                sink: Sink::Stream { media: saved.media },
            });
        }
    }

    /// Stores a streamed download as it stands now (after a chunk).
    fn save_download(&mut self, active: &ActiveDownload) {
        if !active.sink.resumable() && !active.download.is_complete() {
            return;
        }
        let saved = SavedDownload {
            message: active.message,
            conversation: active.conversation,
            part: active.part,
            kind: active.kind,
            media: active.sink.media(),
            record: active.download.encode().to_vec(),
        };
        let downloads = &mut self.media_mut().downloads;
        match downloads.iter_mut().find(|d| d.message == saved.message && d.part == saved.part) {
            Some(slot) => *slot = saved,
            None => downloads.push(saved),
        }
    }

    fn unsave_download(&mut self, message: MessageId, part: MediaPart) -> Option<SavedDownload> {
        let at = self.media().downloads.iter().position(|d| d.message == message && d.part == part)?;
        Some(self.media_mut().downloads.remove(at))
    }

    /// Partial cache entries whose download is gone (a crash before its
    /// record was stored, a download that cannot go on): deleted, the part
    /// is fetched again from the start.
    fn drop_stale_streams(&mut self) {
        let mut active: Vec<MediaId> = self.transfers.downloads.iter().filter_map(|d| d.sink.media()).collect();
        active.extend(self.media().downloads.iter().filter_map(|d| d.media));
        let stale = self.media().cache.entries().iter().any(|e| e.partial.is_some() && !active.contains(&e.media));
        if stale {
            let gone = self.media_mut().cache.drop_partial(&active);
            self.queue_deletes(gone);
        }
    }

    /// Forgets one cache entry, as the partial one of a download that failed.
    pub(super) fn drop_stream(&mut self, media: Option<MediaId>) {
        if let Some(media) = media {
            self.media_mut().cache.forget(&media);
            self.queue_deletes(vec![media]);
        }
    }

    /// Takes a received chunk: kept in memory, or sealed into the cache as
    /// the next piece. The entry starts with the first chunk, once its bytes
    /// say what may be shown (for a kind checked whole, at the check).
    /// Returns `false` when the part was refused.
    fn take_chunk(&mut self, active: &mut ActiveDownload, index: u32, plain: &[u8]) -> Result<bool> {
        match &mut active.sink {
            Sink::Memory(data) => {
                data.extend_from_slice(plain);
                return Ok(true);
            }
            Sink::Stream { media: Some(media) } => {
                let media = *media;
                if index < self.media().cache.entry(&media).map_or(0, |e| e.pieces) {
                    let blob = self.media_mut().cache.append(&media, index, plain)?;
                    self.transfers.writes.push(MediaBlob { media, piece: index, bytes: Some(blob) });
                }
                return Ok(true);
            }
            Sink::Stream { media: None } => {}
        }
        let render = if checked_whole(active.kind) {
            // Not shown before the check, which replaces it.
            RenderDecision { detected: detect(plain), policy: RenderPolicy::Refused, blob_type: "application/octet-stream".into() }
        } else {
            let render = self.render_decision(active.kind, plain);
            if render.policy == RenderPolicy::Refused {
                return Ok(false);
            }
            render
        };
        let progressive = progressive(active.kind);
        let entry = NewEntry { conversation: active.conversation, message: active.message, part: active.part, render };
        let manifest = active.download.manifest();
        let step = manifest.size_class().payload_len(manifest.version());
        let (cap, now, len) = (self.media_cache_bytes(), self.now(), manifest.len());
        let (media, evicted) = self.media_mut().cache.begin(entry, len, step, !progressive, cap, now)?;
        self.queue_deletes(evicted);
        self.transfers.unexported.push(media);
        if let Sink::Stream { media: slot, .. } = &mut active.sink {
            *slot = Some(media);
        }
        let blob = self.media_mut().cache.append(&media, index, plain)?;
        self.transfers.writes.push(MediaBlob { media, piece: index, bytes: Some(blob) });
        Ok(true)
    }

    async fn download_step(&mut self, mut active: ActiveDownload) -> Result<()> {
        let (message, part) = (active.message, active.part);
        if active.download.manifest().expired(self.now()) {
            self.unsave_download(message, part);
            self.drop_stream(active.sink.media());
            self.attachment_event(message);
            return Ok(());
        }
        match self.download_chunk(&mut active.download).await {
            Ok(Some((index, plain))) => {
                let taken = self.take_chunk(&mut active, index.get(), &plain);
                let refused = taken.as_ref().is_ok_and(|t| !t);
                if refused || taken.is_err() {
                    self.unsave_download(message, part);
                    self.drop_stream(active.sink.media());
                }
                if !taken? {
                    self.fail_part(message, part, MediaFailure::Refused);
                    return Ok(());
                }
                if !active.download.is_complete() {
                    self.save_download(&active);
                    if active.download.done().count().is_multiple_of(PROGRESS_EVERY) {
                        self.attachment_event(message);
                    }
                    self.transfers.downloads.push(active);
                    return Ok(());
                }
                self.finish_part(active)
            }
            Ok(None) => self.finish_part(active),
            Err(e) if super::messaging::is_transient(&e) => {
                self.transfers.downloads.insert(0, active);
                Err(e)
            }
            Err(e) => {
                self.unsave_download(message, part);
                self.drop_stream(active.sink.media());
                let failure = match &e {
                    CoreError::AuthFailed => MediaFailure::Corrupt,
                    CoreError::Remote(code) if *code == qxp_wire::body::ErrorCode::NotFound as u16 => MediaFailure::Missing,
                    _ => MediaFailure::ServerRefused,
                };
                self.fail_part(message, part, failure);
                if failure == MediaFailure::ServerRefused {
                    return Err(e);
                }
                Ok(())
            }
        }
    }

    /// A complete download, shown only if its bytes are what its kind
    /// announced.
    ///
    /// A streamed part is already in the cache: each chunk was checked
    /// against its link as it came (or, before manifest version 3, the
    /// whole is checked against the manifest's SHA-256 now). An image or a
    /// voice memo then waits for [`Client::check_media`].
    fn finish_part(&mut self, active: ActiveDownload) -> Result<()> {
        let streamed = matches!(active.sink, Sink::Stream { .. });
        if streamed && checked_whole(active.kind) {
            self.save_download(&active);
        }
        let ActiveDownload { message, conversation, part, kind, download, sink } = active;
        let data = match sink {
            Sink::Stream { media } => {
                if self.finish_streamed_download(&download).is_err() {
                    self.unsave_download(message, part);
                    self.drop_stream(media);
                    self.fail_part(message, part, MediaFailure::Corrupt);
                } else if let (Some(media), false) = (media, checked_whole(kind)) {
                    self.unsave_download(message, part);
                    self.media_mut().cache.complete(&media)?;
                }
                self.attachment_event(message);
                return Ok(());
            }
            Sink::Memory(data) => data,
        };
        if self.finish_download(&download, &data).is_err() {
            self.fail_part(message, part, MediaFailure::Corrupt);
            return Ok(());
        }
        let shown = self.render_decision(kind, &data).policy != RenderPolicy::Refused;
        if !shown || !voice_matches(&download, kind, &data) || (part == MediaPart::Thumbnail && !showable_preview(&data)) {
            self.fail_part(message, part, MediaFailure::Refused);
            return Ok(());
        }
        self.cache_part(conversation, message, part, kind, &data)?;
        self.attachment_event(message);
        Ok(())
    }

    /// Runs transfer steps for `maintenance`, at most
    /// [`MAINTENANCE_CHUNKS`] chunks.
    pub(super) async fn media_due(&mut self) -> Result<()> {
        for _ in 0..MAINTENANCE_CHUNKS {
            match self.transfer_step().await {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(e) if super::messaging::is_transient(&e) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// A received attachment: the replica this device reads is fixed now,
    /// from the conversation's devices at the message's epoch (every
    /// device but the sender's), then the parts the policy allows are
    /// scheduled.
    pub(super) fn on_attachment(
        &mut self,
        group_id: &[u8],
        (sender_leaf, author): (u32, Author),
        contact_id: &str,
        incoming: (MessageId, u64, u64, u64),
        body: AttachmentBody,
    ) -> Result<Option<MessageRecord>> {
        let (message, sent_at_ms, seq, checkpoint_ms) = incoming;
        let group = Group::load(&self.provider, group_id)?;
        let own = group.own_leaf();
        let leaves: Vec<u32> = group.leaves().into_iter().filter(|&l| l != sender_leaf).collect();
        let replica_of = |bytes: &[u8]| -> std::result::Result<u8, AttachmentError> {
            Ok(Download::replica_of(&Manifest::decode(bytes)?, own, &leaves)?.get())
        };
        let assigned = replica_of(&body.manifest)
            .and_then(|r| Ok((r, body.thumbnail.as_deref().map(replica_of).transpose()?)));
        let Ok((replica, thumb_replica)) = assigned else {
            self.drops.attachments_unassigned += 1;
            return Ok(None);
        };
        let expired = Manifest::decode(&body.manifest).map_err(|_| CoreError::Invalid)?.expired(self.now());
        let has_thumbnail = body.thumbnail.is_some();
        let thumbnail = body.thumbnail.map(|manifest| StoredPart { manifest, replica: thumb_replica });
        let conversation = Self::conversation_of(contact_id)?;
        let expires_at_ms = if self.is_group(conversation) {
            let i = self.held_index(conversation)?;
            self.group_expiry(i, sent_at_ms, self.now())
        } else {
            self.received_expiry(conversation, Seq(seq), sent_at_ms, checkpoint_ms)
        };
        if expires_at_ms.is_some_and(|t| t <= self.now()) {
            self.drops.expired_on_arrival += 1;
            return Ok(None);
        }
        let record = MessageRecord {
            id: message,
            conversation,
            author,
            content: StoredContent::Attachment {
                full: StoredPart { manifest: body.manifest, replica: Some(replica) },
                thumbnail,
            },
            sent_at_ms,
            seq: Some(Seq(seq)),
            status: MessageStatus::Received,
            committed_at_ms: Some(checkpoint_ms),
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms,
            extras: crate::model::RecordExtras { flags: body.flags, meta: body.meta, ..crate::model::RecordExtras::default() },
        };
        self.store_message(record.clone())?;
        if !expired {
            self.schedule_auto(message, has_thumbnail)?;
        }
        Ok(Some(record))
    }

    fn schedule_auto(&mut self, message: MessageId, has_thumbnail: bool) -> Result<()> {
        let maximum = self.privacy_profile() == PrivacyProfile::Maximum;
        let (policy, network) = (self.state.ext.settings.auto_download, self.transfers.network);
        let now = self.now();
        let mut jobs = Vec::new();
        if has_thumbnail && auto_fetch(policy, maximum, network, MediaPart::Thumbnail) {
            jobs.push(MediaJob { message, part: MediaPart::Thumbnail, due_ms: now + auto_delay_ms()? });
        }
        if auto_fetch(policy, maximum, network, MediaPart::Full) {
            jobs.push(MediaJob { message, part: MediaPart::Full, due_ms: now + auto_delay_ms()? });
        }
        for job in jobs {
            if !self.may_fetch_alone(&job)? {
                continue;
            }
            if self.media().jobs.len() >= MAX_MEDIA_JOBS {
                self.drops.media_jobs_dropped += 1;
            } else {
                self.media_mut().jobs.push(job);
            }
        }
        Ok(())
    }

    /// Whether a part may be fetched without a tap: small enough, and an
    /// object never fetched so before. A member who sends the same file
    /// again and again would else use up its reads, and count who is there.
    fn may_fetch_alone(&mut self, job: &MediaJob) -> Result<bool> {
        let stored = part_of(self.record(&job.message)?, job.part)?;
        let (manifest, Some(replica)) = (stored.manifest()?, stored.replica) else {
            return Ok(false);
        };
        let id = manifest.locator(ReplicaIndex::new(replica), ChunkIndex::new(0))?.object_id;
        let mut object = [0; 8];
        object.copy_from_slice(&id.as_bytes()[..8]);
        if manifest.len() > AUTO_MAX_LEN || self.media().auto_fetched.contains(&object) {
            return Ok(false);
        }
        let seen = &mut self.media_mut().auto_fetched;
        seen.push(object);
        if seen.len() > MAX_AUTO_FETCHED {
            seen.remove(0);
        }
        Ok(true)
    }

    /// What the viewers of an attachment message show.
    ///
    /// # Errors
    /// `NotFound`, `Invalid` for a message that is not an attachment.
    pub fn attachment_state(&self, message: MessageId) -> Result<AttachmentState> {
        let record = self.record(&message)?;
        let StoredContent::Attachment { full, thumbnail } = &record.content else {
            return Err(CoreError::Invalid);
        };
        Ok(AttachmentState {
            full: self.part_state(message, MediaPart::Full, full)?,
            thumbnail: thumbnail.as_ref().map(|t| self.part_state(message, MediaPart::Thumbnail, t)).transpose()?,
        })
    }

    fn part_state(&self, message: MessageId, part: MediaPart, stored: &StoredPart) -> Result<MediaState> {
        let media = self.media();
        let cached = media.cache.find(&message, part);
        let stopped = media.uploads.iter().find(|u| u.message == message).and_then(|u| u.stopped);
        if let (None, Some(failure)) = (stored.replica, stopped) {
            return Ok(MediaState::Failed { failure });
        }
        // Ours that did not go: our copy in the cache must not hide it.
        if let (None, Some(f)) = (stored.replica, media.failures.iter().find(|f| f.message == message && f.part == part)) {
            return Ok(MediaState::Failed { failure: f.failure });
        }
        if let Some(upload) = media.uploads.iter().find(|u| u.message == message) {
            let record = match part {
                MediaPart::Full => Some(&upload.full),
                MediaPart::Thumbnail => upload.thumbnail.as_ref(),
            };
            if let Some(u) = record.map(|r| decode_upload(r)).transpose()?.filter(|u| !u.is_complete()) {
                return Ok(MediaState::Uploading { done: u.done().count(), total: u.done().len(), media: cached.map(|e| e.media) });
            }
        }
        if let Some(entry) = cached {
            return Ok(MediaState::Ready { media: entry.media, pieces: entry.readable(), render: entry.render.clone() });
        }
        let running = self.transfers.downloads.iter().find(|d| d.message == message && d.part == part);
        let progress = match running {
            Some(d) => Some((d.download.done().count(), d.download.done().len(), d.sink.media())),
            None => media
                .downloads
                .iter()
                .find(|d| d.message == message && d.part == part)
                .and_then(|d| Some((Download::decode(&d.record).ok()?, d.media)))
                .map(|(r, m)| (r.done().count(), r.done().len(), m)),
        };
        if let Some((done, total, entry)) = progress {
            let entry = entry.and_then(|m| media.cache.entry(&m));
            if let Some(e) = entry.filter(|e| done == total && e.checked_whole) {
                return Ok(MediaState::Checking { media: e.media, pieces: e.pieces });
            }
            let stream = entry.filter(|e| !e.checked_whole).map(|e| MediaStream {
                media: e.media,
                readable: e.readable(),
                pieces: e.pieces,
                // A segment length, under 2^16.
                piece_len: e.piece_len() as u32,
                render: e.render.clone(),
            });
            return Ok(MediaState::Downloading { done, total, stream });
        }
        if let Some(f) = media.failures.iter().find(|f| f.message == message && f.part == part) {
            return Ok(MediaState::Failed { failure: f.failure });
        }
        if stored.replica.is_none() {
            // Ours, sent and since evicted: we hold no replica to read.
            return Ok(MediaState::Failed { failure: MediaFailure::Missing });
        }
        if stored.manifest()?.expired(self.now()) {
            return Ok(MediaState::Expired);
        }
        if media.jobs.iter().any(|j| j.message == message && j.part == part) {
            return Ok(MediaState::Scheduled);
        }
        Ok(MediaState::Remote)
    }

    /// Opens vault blob `piece` of cache entry `media` (complete, or still
    /// streaming in: then only the pieces `MediaStream.readable` counts).
    /// Pieces open in any order, so a player can seek. A platform that no
    /// longer has the blob passes `None`: the entry is forgotten and the
    /// part can be fetched again while the Poste keeps it.
    ///
    /// # Errors
    /// `NotFound` for an entry not in the cache, a piece not there yet or a
    /// missing blob, `Invalid` or `AuthFailed` for a blob that is not this
    /// piece of this entry.
    pub fn open_media_piece(&mut self, media: MediaId, piece: u32, blob: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
        let now = self.now();
        let Some(blob) = blob else {
            let streaming = self.transfers.downloads.iter().any(|d| d.sink.media() == Some(media))
                || self.media().downloads.iter().any(|d| d.media == Some(media));
            if !streaming {
                let gone = self.media_mut().cache.forget(&media);
                if gone {
                    self.queue_deletes(vec![media]);
                }
            }
            return Err(CoreError::NotFound);
        };
        self.media_mut().cache.open_piece(&media, piece, blob, now).map_err(|e| match e {
            AttachmentError::BadIndex => CoreError::NotFound,
            other => other.into(),
        })
    }

    /// Checks an image or a voice memo whose part is `checking`: `blobs`
    /// are its vault blobs, concatenated in piece order. The whole is
    /// opened once, in memory, then shown (`ready`) if its bytes are what
    /// its kind announced, or dropped (`failed`, refused).
    ///
    /// # Errors
    /// `NotFound` for no such part waiting for a check, `Invalid` for blobs
    /// of the wrong count or size, `AuthFailed` or `Invalid` for a blob that
    /// is not that piece of that entry (nothing changes then).
    pub fn check_media(&mut self, media: MediaId, blobs: &[u8]) -> Result<()> {
        let saved = self.media().downloads.iter().find(|d| d.media == Some(media)).cloned().ok_or(CoreError::NotFound)?;
        let download = Download::decode(&saved.record).map_err(|_| CoreError::StateCorrupted)?;
        let entry = self.media().cache.entry(&media).ok_or(CoreError::NotFound)?;
        if !download.is_complete() || !entry.checked_whole || entry.partial != Some(entry.pieces) {
            return Err(CoreError::NotFound);
        }
        let blob_len = BLOB_HEADER_LEN + entry.piece_len() + TAG_LEN;
        if blobs.len() != blob_len * entry.pieces as usize {
            return Err(CoreError::Invalid);
        }
        let len = usize::try_from(entry.len).map_err(|_| CoreError::TooLarge)?;
        let now = self.now();
        let mut data = Zeroizing::new(Vec::with_capacity(len));
        for (piece, blob) in (0u32..).zip(blobs.chunks(blob_len)) {
            data.extend_from_slice(&self.media_mut().cache.open_unchecked(&media, piece, blob, now)?);
        }
        let (message, part, kind) = (saved.message, saved.part, saved.kind);
        self.unsave_download(message, part);
        let render = self.render_decision(kind, &data);
        if download.finish(&data).is_err() || render.policy == RenderPolicy::Refused || !voice_matches(&download, kind, &data) {
            self.drop_stream(Some(media));
            self.fail_part(message, part, MediaFailure::Refused);
            return Ok(());
        }
        self.media_mut().cache.checked(&media, render)?;
        self.attachment_event(message);
        Ok(())
    }

    /// Cache blobs to write to the vault, and ids to delete there, since
    /// the last call. Call it with `export_state`.
    pub fn export_media_blobs(&mut self) -> Vec<MediaBlob> {
        let mut out: Vec<MediaBlob> = std::mem::take(&mut self.state.ext.media.deletes)
            .into_iter()
            .map(|media| MediaBlob { media, piece: 0, bytes: None })
            .collect();
        if !out.is_empty() {
            self.dirty = true;
        }
        out.append(&mut self.transfers.writes);
        self.transfers.unexported.clear();
        out
    }

    /// Bytes this session holds for media: previews kept whole until
    /// checked, and cache blobs not exported yet. A streamed download adds
    /// one piece at a time.
    #[must_use]
    pub fn media_memory_bytes(&self) -> usize {
        let held: usize = self
            .transfers
            .downloads
            .iter()
            .map(|d| match &d.sink {
                Sink::Memory(data) => data.len(),
                Sink::Stream { .. } => 0,
            })
            .sum();
        held + self.transfers.writes.iter().map(|w| w.bytes.as_ref().map_or(0, Vec::len)).sum::<usize>()
    }

    /// The network as the platform sees it; decides automatic downloads
    /// of the files received from now on.
    pub fn set_network(&mut self, network: NetworkInfo) {
        self.transfers.network = network;
    }

    fn media_cache_bytes(&self) -> u64 {
        u64::from(self.state.ext.device_settings.media_cache_mb) << 20
    }

    /// Evicts what a smaller cache bound no longer holds.
    pub(crate) fn shrink_media_cache(&mut self) {
        let cap = self.media_cache_bytes();
        let gone = self.media_mut().cache.shrink(cap);
        self.queue_deletes(gone);
    }

    /// Empties the media cache and replaces its key: blobs left in the
    /// vault can no longer be opened by anyone.
    pub fn wipe_media_cache(&mut self) {
        let gone = self.media_mut().cache.wipe();
        self.transfers.writes.clear();
        // Their entries are gone with the key.
        self.transfers.loading = None;
        self.transfers.downloads.retain(|d| d.sink.media().is_none());
        self.media_mut().downloads.retain(|d| d.media.is_none());
        self.queue_deletes(gone);
    }

    /// A message of `conversation` gone from this device: its cached parts
    /// and its transfers go. Of the Poste, only an upload never sent is
    /// deleted. Files of a message of another conversation stay, even one
    /// of the same id.
    pub(super) fn drop_cached_media(&mut self, conversation: ConversationId, message: MessageId) {
        let gone = self.media_mut().cache.remove_message(conversation, &message);
        self.queue_deletes(gone);
        let its = |d: &(ConversationId, MessageId)| *d == (conversation, message);
        self.transfers.downloads.retain(|d| !its(&(d.conversation, d.message)));
        self.media_mut().downloads.retain(|d| !its(&(d.conversation, d.message)));
        if self.media().uploads.iter().any(|u| its(&(u.conversation, u.message))) {
            self.drop_upload(message);
        }
        if self.messages.find_any(&message).is_none_or(|r| r.conversation == conversation) {
            let media = self.media_mut();
            media.jobs.retain(|j| j.message != message);
            media.failures.retain(|f| f.message != message);
        }
    }

    /// A message erased (expired or deleted for everyone): its cached
    /// parts and transfers go; when it is ours, its objects are deleted
    /// from the Poste by [`Client::object_deletes_due`].
    pub(super) fn drop_message_media(&mut self, conversation: ConversationId, message: MessageId) {
        self.drop_cached_media(conversation, message);
        let media = self.media_mut();
        if let Some(at) = media.sent.iter().position(|s| s.message == message && s.conversation == Some(conversation)) {
            for record in media.sent.remove(at).records {
                media.delete_objects(record);
            }
        }
    }

    /// Deletes from the Poste the objects of our erased attachments, a few
    /// per call: a 100 MB file has thousands, and the messages do not wait
    /// for them. What is done is kept with the state; a network failure
    /// leaves the rest for the next call, and objects already expired need
    /// nothing. Chunks not acknowledged are asked for too: the Poste may
    /// have one whose answer was lost.
    pub(super) async fn object_deletes_due(&mut self) -> Result<()> {
        let now = self.now();
        if self.media().sent.iter().any(|s| s.expires_ms <= now) {
            self.media_mut().sent.retain(|s| s.expires_ms > now);
        }
        let mut left = MAINTENANCE_CHUNKS;
        while let Some(record) = self.media().object_deletes.first() {
            let caps = match Upload::decode(record) {
                Ok(upload) if !upload.manifest().expired(now) => upload.delete_caps()?,
                _ => Vec::new(),
            };
            let done = self.media().deleted_chunks.min(caps.len());
            for (id, cap) in &caps[done..] {
                if left == 0 {
                    return Ok(());
                }
                left -= 1;
                let outcome = self.object_delete(id.as_bytes(), cap.as_bytes()).await;
                if outcome.as_ref().is_err_and(super::messaging::is_transient) {
                    return Ok(());
                }
                self.media_mut().deleted_chunks += 1;
                // Never stored, read out or expired.
                if !matches!(outcome, Err(CoreError::Remote(c)) if c == qxp_wire::body::ErrorCode::NotFound as u16) {
                    outcome?;
                }
            }
            let media = self.media_mut();
            media.object_deletes.remove(0);
            media.deleted_chunks = 0;
        }
        Ok(())
    }

    /// Cached media of a conversation being removed, and its uploads never
    /// sent.
    pub(super) fn drop_conversation_media(&mut self, conversation: ConversationId) {
        let gone = self.media_mut().cache.remove_conversation(conversation);
        self.queue_deletes(gone);
        let messages: Vec<MessageId> = self.messages.conversation(conversation).map(|r| r.id).collect();
        let uploads: Vec<MessageId> =
            self.media().uploads.iter().filter(|u| u.conversation == conversation).map(|u| u.message).collect();
        uploads.into_iter().for_each(|m| self.drop_upload(m));
        let media = self.media_mut();
        media.jobs.retain(|j| !messages.contains(&j.message));
        media.downloads.retain(|d| d.conversation != conversation);
        self.transfers.downloads.retain(|d| d.conversation != conversation);
    }
}

/// A voice memo is as long as its manifest said (the waveform and the
/// duration were shown before the fetch).
fn voice_matches(download: &Download, kind: FileKind, data: &[u8]) -> bool {
    if kind != FileKind::Voice {
        return true;
    }
    // The manifest's waveform has at most one sample per announced frame.
    let announced = download.manifest().media().map(MediaInfo::duration_ms);
    parse_voice(data).is_ok_and(|memo| Some(memo.duration_ms()) == announced)
}

/// Appends, dropping the oldest past [`MAX_SENT_UPLOADS`].
pub(super) fn bounded_push<T>(list: &mut Vec<T>, item: T) {
    list.push(item);
    if list.len() > MAX_SENT_UPLOADS {
        list.remove(0);
    }
}

#[cfg(test)]
mod tests;

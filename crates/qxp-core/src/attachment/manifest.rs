//! Manifest v1, fixed layout, integers big-endian:
//!
//! ```text
//! 0       u8   version, 1
//! 1       u8   size class (object class: 1 small, 2 large)
//! 2       u8   file kind
//! 3       u8   replica count, 1..=16
//! 4..36        file key
//! 36..68       hash of the first segment
//! 68..76  u64  plaintext length
//! 76..80  u32  chunk count
//! 80..84  u32  expiry, hours since 1970-01-01 UTC
//! 84      u8   claimed MIME length, 3..=127
//! 85      u8   file name length, 0..=128 (non-zero only for kind File)
//! 86..         claimed MIME, then file name
//! ```
//!
//! followed by a media block, present only when there are media details
//! (a voice memo must have it, and its length is bounded by 15 minutes of
//! memo):
//!
//! ```text
//!         u32  duration in ms
//!         u8   waveform length, 0..=64 (non-zero only for kind Voice)
//!              waveform
//! ```
//!
//! Bytes 36..68 hold the hash of the first segment: each segment ends with
//! the hash of the next, so the payload of a segment is 32 bytes shorter
//! than the segment and the class and chunk count follow from that (see
//! the module documentation of `attachment`).
//!
//! At most 410 bytes for any file size: chunk ids and read capabilities are
//! derived from the file key, not listed. The decoder checks the whole
//! input before building anything: exact length, known version, the class
//! and padded count the length implies, the replica budget, MIME and name
//! grammar.

use zeroize::Zeroizing;

use super::keys::{chunk_locator, ChunkLocator};
use super::types::{
    ChunkCount, ChunkIndex, ClaimedMime, ContentHash, ExpiryHour, FileKey, FileKind, FileName, ManifestVersion,
    MediaInfo, ReplicaCount, ReplicaIndex, SizeClass, AVATAR_TTL_HOURS, MAX_CHUNKS, MAX_FILE_LEN, MAX_TTL_HOURS,
};
use super::voice::{VOICE_MAX_LEN, WAVEFORM_MAX_LEN};
use super::AttachmentError;

pub const MANIFEST_FIXED_LEN: usize = 86;
const MEDIA_FIXED_LEN: usize = 5;
pub const MANIFEST_MAX_LEN: usize =
    MANIFEST_FIXED_LEN + ClaimedMime::MAX_LEN + FileName::MAX_LEN + MEDIA_FIXED_LEN + WAVEFORM_MAX_LEN;

/// Everything a recipient needs to fetch, decrypt and check a file. It
/// travels only inside an MLS application message, which authenticates it.
#[derive(Debug)]
pub struct Manifest {
    pub(crate) version: ManifestVersion,
    pub(crate) class: SizeClass,
    pub(crate) kind: FileKind,
    pub(crate) replicas: ReplicaCount,
    pub(crate) key: FileKey,
    pub(crate) hash: ContentHash,
    pub(crate) len: u64,
    pub(crate) chunks: ChunkCount,
    pub(crate) expiry: ExpiryHour,
    pub(crate) mime: ClaimedMime,
    pub(crate) name: Option<FileName>,
    pub(crate) media: Option<MediaInfo>,
}

impl Manifest {
    #[must_use]
    pub fn version(&self) -> ManifestVersion {
        self.version
    }

    #[must_use]
    pub fn size_class(&self) -> SizeClass {
        self.class
    }

    #[must_use]
    pub fn kind(&self) -> FileKind {
        self.kind
    }

    /// The file key, for `assign_replicas`.
    #[must_use]
    pub fn file_key(&self) -> &FileKey {
        &self.key
    }

    #[must_use]
    pub fn replicas(&self) -> ReplicaCount {
        self.replicas
    }

    /// Hash of the first segment, which chunk 0 must match.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        self.hash
    }

    /// Plaintext length in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn chunk_count(&self) -> ChunkCount {
        self.chunks
    }

    #[must_use]
    pub fn expiry(&self) -> ExpiryHour {
        self.expiry
    }

    /// Whether the chunks are past their date, so gone from the Poste. A
    /// date further than this version gives (a newer client, a sender
    /// whose clock is fast) says nothing: the Poste, which bounds every
    /// lifetime itself, answers when the file is asked for.
    #[must_use]
    pub fn expired(&self, now_ms: u64) -> bool {
        self.expiry.check(now_ms) == Err(AttachmentError::Expired)
    }

    /// For the images fetched and renewed without the user (avatars,
    /// banners, group images), tried again on their own. Refuses an
    /// expired manifest, and one that claims a longer lifetime
    /// than its kind may have: [`MAX_TTL_HOURS`] for a file, [`AVATAR_TTL_HOURS`]
    /// for an avatar.
    pub fn live(&self, now_ms: u64) -> Result<(), AttachmentError> {
        let max = if self.kind == FileKind::Avatar { AVATAR_TTL_HOURS } else { u32::from(MAX_TTL_HOURS) };
        self.expiry.check_within(now_ms, max)
    }

    /// The sender's claim. Never use it to pick a renderer.
    #[must_use]
    pub fn claimed_mime(&self) -> &ClaimedMime {
        &self.mime
    }

    #[must_use]
    pub fn name(&self) -> Option<&FileName> {
        self.name.as_ref()
    }

    /// Duration and waveform, for video, audio and voice memos.
    #[must_use]
    pub fn media(&self) -> Option<&MediaInfo> {
        self.media.as_ref()
    }

    /// Locator of chunk `index` of `replica`.
    ///
    /// # Errors
    /// `BadReplica` or `BadIndex` when out of range.
    pub fn locator(&self, replica: ReplicaIndex, index: ChunkIndex) -> Result<ChunkLocator, AttachmentError> {
        self.check_position(replica, index)?;
        chunk_locator(&self.key, replica, index)
    }

    /// Locators of every chunk of `replica`, in order.
    pub fn locators(&self, replica: ReplicaIndex) -> Result<Vec<ChunkLocator>, AttachmentError> {
        self.chunks.indices().map(|i| self.locator(replica, i)).collect()
    }

    pub(crate) fn check_position(&self, replica: ReplicaIndex, index: ChunkIndex) -> Result<(), AttachmentError> {
        if replica.get() >= self.replicas.get() {
            return Err(AttachmentError::BadReplica);
        }
        if index.get() >= self.chunks.get() {
            return Err(AttachmentError::BadIndex);
        }
        Ok(())
    }

    /// The bytes; they hold the file key, so they are zeroized on drop.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mime = self.mime.as_str().as_bytes();
        let name = self.name.as_ref().map_or(&b""[..], |n| n.as_str().as_bytes());
        let mut out = Zeroizing::new(Vec::with_capacity(MANIFEST_FIXED_LEN + mime.len() + name.len()));
        out.push(self.version.to_u8());
        out.push(self.class.object_class());
        out.push(self.kind.to_u8());
        out.push(self.replicas.get());
        out.extend_from_slice(self.key.as_bytes());
        out.extend_from_slice(self.hash.as_bytes());
        out.extend_from_slice(&self.len.to_be_bytes());
        out.extend_from_slice(&self.chunks.get().to_be_bytes());
        out.extend_from_slice(&self.expiry.hours().to_be_bytes());
        // Both lengths are bounded by their types (127 and 128).
        out.push(mime.len() as u8);
        out.push(name.len() as u8);
        out.extend_from_slice(mime);
        out.extend_from_slice(name);
        if let Some(media) = &self.media {
            out.extend_from_slice(&media.duration_ms().to_be_bytes());
            // At most 64 samples.
            out.push(media.waveform().len() as u8);
            out.extend_from_slice(media.waveform());
        }
        out
    }

    /// Parses exactly one manifest.
    ///
    /// # Errors
    /// `UnsupportedVersion` for another version, `TooLarge` past 100 MB,
    /// `BadReplica` past 16 replicas or 2 048 objects, `BadMime`/`BadName`
    /// for the strings, `BadMedia` for a media block that does not fit the
    /// kind (or a voice memo without one, or longer than 15 minutes of
    /// memo), `Malformed` for anything else.
    pub fn decode(bytes: &[u8]) -> Result<Self, AttachmentError> {
        let version = ManifestVersion::from_u8(*bytes.first().ok_or(AttachmentError::Malformed)?)?;
        if bytes.len() < MANIFEST_FIXED_LEN || bytes.len() > MANIFEST_MAX_LEN {
            return Err(AttachmentError::Malformed);
        }
        let (fixed, strings) = bytes.split_at(MANIFEST_FIXED_LEN);
        let mime_len = usize::from(fixed[84]);
        let name_len = usize::from(fixed[85]);
        if mime_len < ClaimedMime::MIN_LEN || strings.len() < mime_len + name_len {
            return Err(AttachmentError::Malformed);
        }
        let (strings, media_block) = strings.split_at(mime_len + name_len);
        let class = SizeClass::from_object_class(fixed[1])?;
        let kind = FileKind::from_u8(fixed[2]).ok_or(AttachmentError::Malformed)?;
        let len = u64::from_be_bytes(array(&fixed[68..76])?);
        if len > MAX_FILE_LEN {
            return Err(AttachmentError::TooLarge);
        }
        if class != SizeClass::for_len(len, version) {
            return Err(AttachmentError::Malformed);
        }
        let chunks = class.chunk_count(len, version)?;
        if chunks.get() != u32::from_be_bytes(array(&fixed[76..80])?) {
            return Err(AttachmentError::Malformed);
        }
        let replicas = ReplicaCount::new(fixed[3])?;
        if u32::from(replicas.get()) * chunks.get() > MAX_CHUNKS {
            return Err(AttachmentError::BadReplica);
        }
        let media = match version {
            ManifestVersion::V1 if media_block.is_empty() => None,
            ManifestVersion::V1 => Some(decode_media(media_block, kind)?),
        };
        if kind == FileKind::Voice && (media.is_none() || len > VOICE_MAX_LEN) {
            return Err(AttachmentError::BadMedia);
        }
        let (mime, name) = strings.split_at(mime_len);
        let mime = ClaimedMime::from_bytes(mime)?;
        let name = match (kind, name.is_empty()) {
            (_, true) => None,
            (FileKind::File, false) => Some(FileName::from_bytes(name)?),
            (_, false) => return Err(AttachmentError::BadName),
        };
        Ok(Self {
            version,
            class,
            kind,
            replicas,
            key: FileKey::from_bytes(array(&fixed[4..36])?),
            hash: ContentHash::from_bytes(array(&fixed[36..68])?),
            len,
            chunks,
            expiry: ExpiryHour::from_hours(u32::from_be_bytes(array(&fixed[80..84])?)),
            mime,
            name,
            media,
        })
    }
}

fn decode_media(block: &[u8], kind: FileKind) -> Result<MediaInfo, AttachmentError> {
    if block.len() < MEDIA_FIXED_LEN || block.len() != MEDIA_FIXED_LEN + usize::from(block[4]) {
        return Err(AttachmentError::Malformed);
    }
    let duration_ms = u32::from_be_bytes(array(&block[..4])?);
    MediaInfo::new(kind, duration_ms, block[MEDIA_FIXED_LEN..].to_vec())
}

fn array<const N: usize>(slice: &[u8]) -> Result<[u8; N], AttachmentError> {
    slice.try_into().map_err(|_| AttachmentError::Malformed)
}

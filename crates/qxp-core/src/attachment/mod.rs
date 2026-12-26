//! File attachments: chunking, encryption and the manifest. No I/O.
//!
//! A file is encrypted with STREAM (Hoang, Reyhanitabar, Rogaway, Vizár,
//! "Online Authenticated-Encryption and its Nonce-Reuse
//! Misuse-Resistance", <https://eprint.iacr.org/2015/189.pdf>) over
//! ChaCha20-Poly1305, from RustCrypto `aead` 0.5.2 `stream` (enabled by the
//! `stream` feature of `chacha20poly1305` 0.10.1). Its nonce is a 7-byte
//! prefix, a 32-bit big-endian counter and a last-segment flag byte.
//! Checked:
//! <https://docs.rs/aead/0.5.2/aead/stream/struct.StreamBE32.html>,
//! <https://github.com/RustCrypto/traits/blob/aead-v0.5.2/aead/src/stream.rs>,
//! <https://docs.rs/crate/chacha20poly1305/0.10.1/features>.
//!
//! The file is stored as R replicas, each encrypted under its own key, so
//! the Poste cannot tell that recipients of different replicas got the same
//! file. Segment `i` of a replica becomes chunk `i`,
//! one write-once Poste object of a fixed class. The counter binds the
//! position (no reordering or swapping), the authenticated last flag stops
//! truncation and extension, and the AAD binds replica, chunk count and
//! index. The plaintext is zero-padded to the Padmé-rounded count of
//! segments, inside the stream, so recipients fetch and authenticate the
//! padding chunks too.
//!
//! Every recipient holds the stream key, so the tag alone does not show
//! that a chunk is the sender's: a recipient who gave the key to the Poste
//! would let it serve other recipients chunks of its choosing. Each
//! segment therefore ends with the SHA-256 of the next one and the manifest (authenticated by MLS) holds the hash of the
//! first, so each chunk is checked against the sender's commitment as it
//! arrives, before a player gets it. The hashes travel inside the chunks
//! because a list of them would not fit a manifest (1 728 chunks × 32
//! bytes); the cost is 32 bytes a chunk and an in-order download.

mod cache;
mod keys;
mod manifest;
mod policy;
mod sniff;
mod strip;
mod svg;
mod transfer;
mod types;
mod voice;

use chacha20poly1305::aead::stream::{NewStream, StreamBE32, StreamPrimitive};
use chacha20poly1305::aead::{KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::Zeroizing;

pub use cache::{piece_count, piece_len, CacheEntry, Inserted, MediaCache, NewEntry, MAX_CACHE_ENTRIES};
pub use keys::{assign_replicas, chunk_locator, delete_cap, ChunkLocator};
pub use manifest::{Manifest, MANIFEST_FIXED_LEN, MANIFEST_MAX_LEN};
pub use policy::{auto_delay_ms, auto_fetch, unmetered, AUTO_DELAY_CAP_MS, AUTO_DELAY_MEAN_MS, AUTO_MAX_LEN};
pub use sniff::{classify, detect, image_pixels, showable_preview, webp_size, MAX_IMAGE_PIXELS, MAX_PREVIEW_PIXELS};
pub use strip::{strip_metadata, StripError};
pub use svg::SVG_MAX_LEN;
pub use transfer::{ChunkSet, Download, FileInfo, TransferId, Upload, MAX_CHUNK_READS, TRANSFER_MAX_LEN};
pub(crate) use types::{is_direction_mark, without_direction_marks};
pub use types::{
    padme, reads_per_chunk, AttachmentTtl, AVATAR_TTL_HOURS, ChunkCount, ChunkIndex, ClaimedMime, ContentHash, DeleteSeed,
    ExpiryHour, FileKey, FileKind, FileName, ManifestVersion, MediaInfo, ReplicaCount, ReplicaIndex, SizeClass,
    LINK_LEN, MAX_CHUNKS, MAX_FILE_LEN, MAX_MEDIA_DURATION_MS, MAX_TTL_HOURS, TAG_LEN,
};
pub use voice::{
    frame_len, looks_like_voice, pack_voice, parse_voice, voice_len, VoiceMemo, VOICE_FRAME_US, VOICE_HEADER_LEN,
    VOICE_MAX_DURATION_MS, VOICE_MAX_FRAMES, VOICE_MAX_LEN, VOICE_SAMPLE_RATE, WAVEFORM_MAX_LEN,
};

use crate::envelope::cap_hash;
use crate::model::ObjectId;
use crate::CoreError;

/// Why an attachment was refused; one variant per cause so that callers
/// can count each in their diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttachmentError {
    #[error("manifest malformed")]
    Malformed,
    #[error("manifest version unsupported")]
    UnsupportedVersion,
    #[error("claimed MIME type malformed")]
    BadMime,
    #[error("file name malformed")]
    BadName,
    #[error("file too large")]
    TooLarge,
    #[error("expiry out of range")]
    BadExpiry,
    #[error("attachment expired")]
    Expired,
    #[error("replica count or index out of range")]
    BadReplica,
    #[error("chunk index out of range")]
    BadIndex,
    #[error("chunk length is not its class length")]
    BadChunkLength,
    #[error("wrong number of chunks")]
    ChunkCountMismatch,
    #[error("chunk authentication failed")]
    ChunkAuth,
    #[error("chunk is not the one the sender committed to")]
    BadLink,
    #[error("chunk padding not zero")]
    BadPadding,
    #[error("content hash mismatch")]
    HashMismatch,
    #[error("voice memo malformed")]
    BadVoice,
    #[error("media details malformed")]
    BadMedia,
    #[error("random generator failed")]
    Random,
}

impl From<AttachmentError> for CoreError {
    fn from(e: AttachmentError) -> Self {
        match e {
            AttachmentError::UnsupportedVersion => Self::Unsupported,
            AttachmentError::TooLarge => Self::TooLarge,
            AttachmentError::ChunkAuth | AttachmentError::BadLink | AttachmentError::HashMismatch => Self::AuthFailed,
            AttachmentError::Random => Self::Random,
            _ => Self::Invalid,
        }
    }
}

/// One sealed chunk, ready for `OBJECT_PUT` (only capability hashes reach
/// the Poste).
pub struct SealedChunk {
    pub replica: ReplicaIndex,
    pub index: ChunkIndex,
    pub object_id: ObjectId,
    pub class: SizeClass,
    pub read_cap_hash: [u8; 32],
    pub delete_cap_hash: [u8; 32],
    /// Exactly `class.chunk_len()` bytes.
    pub content: Vec<u8>,
}

/// A sealed file: the manifest for the recipients, the sender-only delete
/// seed and the chunks to upload, replica by replica.
pub struct SealedFile {
    pub manifest: Manifest,
    pub delete_seed: DeleteSeed,
    pub links: Links,
    pub chunks: Vec<SealedChunk>,
}

const CHUNK_AAD_LABEL: &[u8; 14] = b"qxp/sarcina/v3";
const LINK_LABEL: &[u8] = b"qxp/sarcina/v3/link";

/// `label ‖ r ‖ c ‖ i`, the label naming the segment layout (manifests 1
/// and 2 share one). The object id is left out: it is a function of the
/// file key, replica and index, all bound already.
fn chunk_aad(version: ManifestVersion, replica: ReplicaIndex, chunks: ChunkCount, index: ChunkIndex) -> [u8; 23] {
    let mut aad = [0u8; 23];
    aad[..14].copy_from_slice(match version {
        ManifestVersion::V1 => CHUNK_AAD_LABEL,
    });
    aad[14] = replica.get();
    aad[15..19].copy_from_slice(&chunks.get().to_be_bytes());
    aad[19..].copy_from_slice(&index.get().to_be_bytes());
    aad
}

fn replica_stream(key: &FileKey, replica: ReplicaIndex) -> Result<StreamBE32<ChaCha20Poly1305>, AttachmentError> {
    let k = keys::replica_key(key, replica)?;
    let nonce = keys::replica_nonce(key, replica)?;
    Ok(StreamBE32::from_aead(ChaCha20Poly1305::new(k.as_ref().into()), &nonce.into()))
}

/// How a file is cut into segments.
#[derive(Clone, Copy)]
struct Layout {
    version: ManifestVersion,
    class: SizeClass,
    len: u64,
    chunks: ChunkCount,
}

impl Layout {
    fn of(manifest: &Manifest) -> Self {
        Self { version: manifest.version, class: manifest.class, len: manifest.len, chunks: manifest.chunks }
    }

    fn payload(self) -> usize {
        self.class.payload_len(self.version)
    }

    /// File bytes in segment `index` (fewer in the last one, none in the
    /// padding segments).
    fn used(self, index: ChunkIndex) -> usize {
        let payload = self.payload() as u64;
        // At most one segment, so it fits usize.
        self.len.saturating_sub(u64::from(index.get()) * payload).min(payload) as usize
    }

    /// Segment `index` of `data`: its slice of the file, zero-padded, then
    /// the link to the next segment (zeros in the last).
    fn fill(self, data: &[u8], index: ChunkIndex, next: Option<&ContentHash>, plain: &mut [u8]) {
        let payload = self.payload();
        let start = (index.get() as usize).saturating_mul(payload).min(data.len());
        let part = &data[start..data.len().min(start + payload)];
        plain.fill(0);
        plain[..part.len()].copy_from_slice(part);
        if let Some(next) = next {
            plain[payload..].copy_from_slice(next.as_bytes());
        }
    }

    /// Hash of a segment, link included, bound to the file
    /// length, the chunk count and the position.
    fn link(self, index: ChunkIndex, segment: &[u8]) -> ContentHash {
        ContentHash::from_bytes(crate::kdf::sha256(&[
            LINK_LABEL,
            &self.len.to_be_bytes(),
            &self.chunks.get().to_be_bytes(),
            &index.get().to_be_bytes(),
            segment,
        ]))
    }
}

/// The hash of every segment of a file. Each segment carries the hash of the next one and the
/// manifest the first, so a recipient checks every chunk against what the
/// sender committed to as it arrives: the stream key alone, which every
/// recipient holds, is not enough to forge one. The sender computes them
/// once per source, from the last segment back, to seal any chunk.
pub struct Links(Vec<ContentHash>);

impl Links {
    fn compute(layout: Layout, data: &[u8]) -> Self {
        let mut links = Vec::with_capacity(layout.chunks.get() as usize);
        let mut plain = Zeroizing::new(vec![0u8; layout.class.segment_len()]);
        for index in layout.chunks.indices().rev() {
            layout.fill(data, index, links.last(), &mut plain);
            links.push(layout.link(index, &plain));
        }
        links.reverse();
        Self(links)
    }

    /// Hash of segment `index`: what the chunk before it carries, or the
    /// manifest for chunk 0.
    #[must_use]
    pub fn get(&self, index: ChunkIndex) -> Option<&ContentHash> {
        self.0.get(index.get() as usize)
    }

    fn root(&self) -> Option<ContentHash> {
        self.0.first().copied()
    }
}

/// Encrypts `data` into `replicas` replicas under a fresh file key and
/// delete seed.
///
/// # Errors
/// `TooLarge` past 100 MB, `BadReplica` when replicas × chunks exceeds
/// `MAX_CHUNKS`, `BadName` for a name on a kind other than `File`, `Random`
/// if the OS generator fails.
pub fn seal_file(
    data: &[u8],
    kind: FileKind,
    mime: ClaimedMime,
    name: Option<FileName>,
    replicas: ReplicaCount,
    now_ms: u64,
    ttl: AttachmentTtl,
) -> Result<SealedFile, AttachmentError> {
    let fresh = Fresh {
        key: FileKey::generate()?,
        delete_seed: DeleteSeed::generate()?,
    };
    let header = Header { kind, mime, name, replicas, expiry: ExpiryHour::after(now_ms, ttl)?, media: None };
    seal_with(fresh, header, data)
}

/// The random inputs of `seal_file`, fixed only by the known-answer test.
struct Fresh {
    key: FileKey,
    delete_seed: DeleteSeed,
}

struct Header {
    kind: FileKind,
    mime: ClaimedMime,
    name: Option<FileName>,
    replicas: ReplicaCount,
    expiry: ExpiryHour,
    media: Option<MediaInfo>,
}

/// A manifest for `data`, and the links of its segments.
fn new_manifest(key: FileKey, header: Header, data: &[u8]) -> Result<(Manifest, Links), AttachmentError> {
    if header.name.is_some() && header.kind != FileKind::File {
        return Err(AttachmentError::BadName);
    }
    let version = ManifestVersion::V1;
    let len = u64::try_from(data.len()).map_err(|_| AttachmentError::TooLarge)?;
    let class = SizeClass::for_len(len, version);
    let chunks = class.chunk_count(len, version)?;
    if u32::from(header.replicas.get()) * chunks.get() > MAX_CHUNKS {
        return Err(AttachmentError::BadReplica);
    }
    if let Some(media) = &header.media {
        media.check(header.kind)?;
    }
    if header.kind == FileKind::Voice && (header.media.is_none() || len > VOICE_MAX_LEN) {
        return Err(AttachmentError::BadMedia);
    }
    let links = Links::compute(Layout { version, class, len, chunks }, data);
    let root = links.root().ok_or(AttachmentError::ChunkCountMismatch)?;
    let manifest = Manifest {
        version,
        class,
        kind: header.kind,
        replicas: header.replicas,
        key,
        hash: root,
        len,
        chunks,
        expiry: header.expiry,
        mime: header.mime,
        name: header.name,
        media: header.media,
    };
    Ok((manifest, links))
}

fn seal_with(fresh: Fresh, header: Header, data: &[u8]) -> Result<SealedFile, AttachmentError> {
    let Fresh { key, delete_seed } = fresh;
    let (manifest, links) = new_manifest(key, header, data)?;
    let layout = Layout::of(&manifest);
    let (chunks, replicas) = (manifest.chunks, manifest.replicas);
    let total = usize::from(replicas.get()) * chunks.get() as usize;
    let mut sealed = Vec::with_capacity(total);
    let mut plain = Zeroizing::new(vec![0u8; manifest.class.segment_len()]);
    let last = chunks.last();
    for replica in replicas.indices() {
        let mut encryptor = replica_stream(&manifest.key, replica)?.encryptor();
        for index in chunks.indices().take_while(|&i| i != last) {
            layout.fill(data, index, links.get(ChunkIndex::new(index.get() + 1)), &mut plain);
            let aad = chunk_aad(layout.version, replica, chunks, index);
            let content = encryptor
                .encrypt_next(Payload { msg: &plain, aad: &aad })
                .map_err(|_| AttachmentError::ChunkAuth)?;
            sealed.push(sealed_chunk(&manifest, &delete_seed, replica, index, content)?);
        }
        // `encrypt_last` consumes the encryptor: nothing can follow.
        layout.fill(data, last, None, &mut plain);
        let aad = chunk_aad(layout.version, replica, chunks, last);
        let content = encryptor
            .encrypt_last(Payload { msg: &plain, aad: &aad })
            .map_err(|_| AttachmentError::ChunkAuth)?;
        sealed.push(sealed_chunk(&manifest, &delete_seed, replica, last, content)?);
    }
    Ok(SealedFile { manifest, delete_seed, links, chunks: sealed })
}

fn sealed_chunk(
    manifest: &Manifest,
    delete_seed: &DeleteSeed,
    replica: ReplicaIndex,
    index: ChunkIndex,
    content: Vec<u8>,
) -> Result<SealedChunk, AttachmentError> {
    let locator = manifest.locator(replica, index)?;
    Ok(SealedChunk {
        replica,
        index,
        object_id: locator.object_id,
        class: manifest.class,
        read_cap_hash: cap_hash(locator.read_cap.as_bytes()),
        delete_cap_hash: cap_hash(delete_cap(delete_seed, replica, index)?.as_bytes()),
        content,
    })
}

/// The links of `data` if it is the file of `manifest` (same length, same
/// first link).
///
/// # Errors
/// `HashMismatch` for any other file.
pub fn links_of(manifest: &Manifest, data: &[u8]) -> Result<Links, AttachmentError> {
    if u64::try_from(data.len()).ok() != Some(manifest.len) {
        return Err(AttachmentError::HashMismatch);
    }
    let links = Links::compute(Layout::of(manifest), data);
    let hash = links.root().unwrap_or_else(|| ContentHash::of(data));
    if hash != manifest.hash {
        return Err(AttachmentError::HashMismatch);
    }
    Ok(links)
}

/// Encrypts chunk `index` of `replica` alone, as `seal_file` did: STREAM
/// is deterministic for one key and position, so an interrupted upload
/// resumes from the plaintext without keeping any ciphertext. `data` and
/// `links` must come from `links_of` on this manifest.
///
/// # Errors
/// `BadReplica`, `BadIndex`, `ChunkCountMismatch` when `data` has another
/// length or `links` belong to another file.
pub fn seal_chunk(
    manifest: &Manifest,
    delete_seed: &DeleteSeed,
    data: &[u8],
    links: &Links,
    replica: ReplicaIndex,
    index: ChunkIndex,
) -> Result<SealedChunk, AttachmentError> {
    manifest.check_position(replica, index)?;
    let layout = Layout::of(manifest);
    let linked = links.0.len() == manifest.chunks.get() as usize;
    if u64::try_from(data.len()).ok() != Some(manifest.len) || !linked {
        return Err(AttachmentError::ChunkCountMismatch);
    }
    let mut plain = Zeroizing::new(vec![0u8; manifest.class.segment_len()]);
    layout.fill(data, index, links.get(ChunkIndex::new(index.get() + 1)), &mut plain);
    let aad = chunk_aad(layout.version, replica, manifest.chunks, index);
    let content = replica_stream(&manifest.key, replica)?
        .encrypt(index.get(), index == manifest.chunks.last(), Payload { msg: &plain, aad: &aad })
        .map_err(|_| AttachmentError::ChunkAuth)?;
    sealed_chunk(manifest, delete_seed, replica, index, content)
}

/// A decrypted chunk: its file bytes, and the link the next chunk must
/// match (zeros after the last chunk).
pub struct OpenedChunk {
    pub plain: Zeroizing<Vec<u8>>,
    pub next: ContentHash,
}

/// Decrypts chunk `index` as fetched with `OBJECT_GET`. `link` is the
/// hash the chunk must have: the manifest's first link for chunk 0, the
/// `next` of the chunk before otherwise. The tag is checked before any
/// byte is used, then the link, then the padding.
///
/// # Errors
/// `BadReplica`, `BadIndex`, `BadChunkLength`, `ChunkAuth` (wrong key, wrong position,
/// last flag mismatch, altered bytes), `BadLink` (a chunk sealed under the
/// right key that is not the one the sender committed to), `BadPadding`.
pub fn open_chunk(
    manifest: &Manifest,
    replica: ReplicaIndex,
    index: ChunkIndex,
    content: &[u8],
    link: &ContentHash,
) -> Result<OpenedChunk, AttachmentError> {
    manifest.check_position(replica, index)?;
    let layout = Layout::of(manifest);
    if content.len() != layout.class.chunk_len() {
        return Err(AttachmentError::BadChunkLength);
    }
    let stream = replica_stream(&manifest.key, replica)?;
    let aad = chunk_aad(layout.version, replica, manifest.chunks, index);
    let is_last = index == manifest.chunks.last();
    let mut plain = Zeroizing::new(
        stream
            .decrypt(index.get(), is_last, Payload { msg: content, aad: &aad })
            .map_err(|_| AttachmentError::ChunkAuth)?,
    );
    if layout.link(index, &plain) != *link {
        return Err(AttachmentError::BadLink);
    }
    let tail = plain.split_off(layout.payload());
    let next = ContentHash::from_bytes(tail.as_slice().try_into().map_err(|_| AttachmentError::BadLink)?);
    if is_last && tail.iter().any(|&b| b != 0) {
        return Err(AttachmentError::BadPadding);
    }
    let used = layout.used(index);
    if plain[used..].iter().fold(0u8, |acc, &b| acc | b) != 0 {
        return Err(AttachmentError::BadPadding);
    }
    plain.truncate(used);
    Ok(OpenedChunk { plain, next })
}

/// Decrypts a whole file from the chunks of one replica in index order and
/// checks every link; nothing is
/// returned unless every check passed.
pub fn open_file(
    manifest: &Manifest,
    replica: ReplicaIndex,
    chunks: &[&[u8]],
) -> Result<Zeroizing<Vec<u8>>, AttachmentError> {
    if u32::try_from(chunks.len()).ok() != Some(manifest.chunks.get()) {
        return Err(AttachmentError::ChunkCountMismatch);
    }
    let len = usize::try_from(manifest.len).map_err(|_| AttachmentError::TooLarge)?;
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    let mut link = manifest.hash;
    for (index, content) in manifest.chunks.indices().zip(chunks) {
        let opened = open_chunk(manifest, replica, index, content, &link)?;
        out.extend_from_slice(&opened.plain);
        link = opened.next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests;

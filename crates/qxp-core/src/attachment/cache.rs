//! The media cache: decrypted attachments kept on this device, sealed
//! under a key of the client state, with a size cap and least-recently-used
//! eviction. No I/O: the platform stores the sealed blobs in its vault
//! under their [`MediaId`] and hands them back to [`MediaCache::open`].
//!
//! The vault already encrypts what it stores; the cache seals again under
//! its own key so that a blob is unreadable once the state that holds the
//! key is gone: wiping the vault wipes the cache, even if a platform left
//! blobs behind (crypto-shredding), and a blob cannot be read as the entry
//! of another message.
//!
//! An entry is stored as pieces, one vault blob each, so that a download
//! can be written and played piece by piece without holding the file in
//! memory, and any piece read alone (seeking). Piece `i` of `n` is
//! `"QXMC" ‖ u8 format 1 ‖ STREAM segment i` (ChaCha20-Poly1305,
//! `StreamBE32`, the last one flagged); every piece of an entry carries the
//! same plaintext length, the last one zero-padded, so a blob shows only
//! which class and roughly where in the file it is: the file bytes of one
//! received chunk (59 344 or 15 312 bytes), or for an entry sealed whole
//! the segment length of its class (59 376 or 15 344). Each entry has its own key
//! and nonce prefix, derived from the cache key and the random media id
//! under distinct labels; the AAD binds the media id, the message, the
//! part, the piece count and the length.

use chacha20poly1305::aead::stream::{NewStream, StreamBE32, StreamPrimitive};
use chacha20poly1305::aead::{KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::types::{ManifestVersion, SizeClass, TAG_LEN};
use super::AttachmentError;
use crate::kdf;
use crate::model::{ConversationId, MediaId, MediaPart, MessageId, RenderDecision};

const MAGIC: &[u8; 4] = b"QXMC";
const FORMAT: u8 = 1;
const HEADER_LEN: usize = 5;
const LABEL_KEY: &[u8] = b"qxp/media-cache/v2/key";
const LABEL_NONCE: &[u8] = b"qxp/media-cache/v2/nonce";
const AAD_LABEL: &[u8] = b"qxp/media-cache/v2";
/// Entries kept at most, whatever their size.
pub const MAX_CACHE_ENTRIES: usize = 4_096;

/// Key of the media cache. Replaced by a wipe, which makes every blob
/// sealed before unreadable.
#[derive(Clone)]
struct CacheKey(Zeroizing<[u8; 32]>);

impl Serialize for CacheKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(s)
    }
}

impl<'de> Deserialize<'de> for CacheKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(Zeroizing::new(<[u8; 32]>::deserialize(d)?)))
    }
}

impl core::fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CacheKey(..)")
    }
}

/// One cached part of an attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntry {
    pub media: MediaId,
    pub conversation: ConversationId,
    pub message: MessageId,
    pub part: MediaPart,
    /// Plaintext length.
    pub len: u64,
    pub last_used_ms: u64,
    pub render: RenderDecision,
    /// Vault blobs of the entry.
    pub pieces: u32,
    /// While a download streams in: pieces written so far. Such an entry
    /// is not complete and is not returned by [`MediaCache::find`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<u32>,
    /// Plaintext bytes of each piece (the last one may hold fewer).
    pub piece_bytes: u32,
    /// Its pieces open only once it is complete: the file must be checked
    /// whole before any of it is shown.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub checked_whole: bool,
    /// Our copy of a file still going up, the only one an upload can be
    /// finished from after a restart: never evicted.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub pinned: bool,
}

impl CacheEntry {
    /// Plaintext bytes of each piece (the last one may hold fewer).
    #[must_use]
    pub fn piece_len(&self) -> usize {
        self.piece_bytes as usize
    }

    /// Pieces that open now.
    #[must_use]
    pub fn readable(&self) -> u32 {
        match (self.partial, self.pieces) {
            (Some(_), _) if self.checked_whole => 0,
            (Some(ready), _) => ready,
            (None, n) => n,
        }
    }
}

/// Plaintext bytes per piece of an entry of `len` bytes sealed whole: the
/// segment of its chunk class.
#[must_use]
pub fn piece_len(len: u64) -> usize {
    let class = if len <= SizeClass::Small.segment_len() as u64 { SizeClass::Small } else { SizeClass::Large };
    class.segment_len()
}

/// Pieces of a file of `len` bytes; an empty file is one empty piece.
#[must_use]
pub fn piece_count(len: u64) -> u32 {
    // At most 100 MB / 15 344 B pieces, which fits.
    len.div_ceil(piece_len(len) as u64).max(1) as u32
}

/// What a caller passes to [`MediaCache::insert`] besides the bytes.
pub struct NewEntry {
    pub conversation: ConversationId,
    pub message: MessageId,
    pub part: MediaPart,
    pub render: RenderDecision,
}

/// Index of the cache, kept in the client state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MediaCache {
    /// Created with the first entry.
    key: Option<CacheKey>,
    entries: Vec<CacheEntry>,
}

/// The result of an insertion: the pieces to store, and the entries pushed
/// out to make room, whose blobs the platform deletes.
#[derive(Debug)]
pub struct Inserted {
    pub media: MediaId,
    pub pieces: Vec<Vec<u8>>,
    pub evicted: Vec<MediaId>,
}

impl MediaCache {
    #[must_use]
    pub fn entries(&self) -> &[CacheEntry] {
        &self.entries
    }

    /// Plaintext bytes held.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.entries.iter().map(|e| e.len).sum()
    }

    /// The complete entry of (`message`, `part`).
    #[must_use]
    pub fn find(&self, message: &MessageId, part: MediaPart) -> Option<&CacheEntry> {
        self.entries.iter().find(|e| e.message == *message && e.part == part && e.partial.is_none())
    }

    #[must_use]
    pub fn entry(&self, media: &MediaId) -> Option<&CacheEntry> {
        self.entries.iter().find(|e| e.media == *media)
    }

    fn key(&mut self) -> Result<CacheKey, AttachmentError> {
        if let Some(k) = &self.key {
            return Ok(k.clone());
        }
        let k = CacheKey(Zeroizing::new(kdf::random().map_err(|_| AttachmentError::Random)?));
        self.key = Some(k.clone());
        Ok(k)
    }

    /// Makes room for `len` bytes as the entry of (`message`, `part`),
    /// replacing an earlier one; returns the ids pushed out.
    fn make_room(&mut self, entry: &NewEntry, len: u64, cap: u64) -> Result<Vec<MediaId>, AttachmentError> {
        let held: u64 = self.entries.iter().filter(|e| e.pinned && e.message != entry.message).map(|e| e.len).sum();
        if held.saturating_add(len) > cap {
            return Err(AttachmentError::TooLarge);
        }
        let mut evicted = Vec::new();
        if let Some(at) = self.entries.iter().position(|e| e.message == entry.message && e.part == entry.part) {
            evicted.push(self.entries.remove(at).media);
        }
        evicted.extend(self.evict_to(cap - len, MAX_CACHE_ENTRIES - 1));
        Ok(evicted)
    }

    fn push(&mut self, entry: NewEntry, media: MediaId, len: u64, now_ms: u64, stream: Option<(usize, bool)>) {
        let (step, checked_whole) = stream.unwrap_or((piece_len(len), false));
        // A step is one segment, under 2^16; at least 15 312 bytes, so the
        // count stays under 2^14.
        let pieces = len.div_ceil(step as u64).max(1) as u32;
        self.entries.push(CacheEntry {
            media,
            conversation: entry.conversation,
            message: entry.message,
            part: entry.part,
            len,
            last_used_ms: now_ms,
            render: entry.render,
            pieces,
            partial: stream.map(|_| 0),
            piece_bytes: step as u32,
            checked_whole,
            pinned: false,
        });
    }

    /// Seals `data` as the entry of (`message`, `part`), replacing an
    /// earlier one, and evicts the least recently used entries until
    /// everything fits in `cap` bytes.
    ///
    /// # Errors
    /// `TooLarge` when `data` alone exceeds `cap`, `Random`.
    pub fn insert(&mut self, entry: NewEntry, data: &[u8], cap: u64, now_ms: u64) -> Result<Inserted, AttachmentError> {
        let len = u64::try_from(data.len()).map_err(|_| AttachmentError::TooLarge)?;
        if len > cap {
            return Err(AttachmentError::TooLarge);
        }
        let key = self.key()?;
        let media = MediaId::from_bytes(kdf::random().map_err(|_| AttachmentError::Random)?);
        let pieces = piece_count(len);
        let step = piece_len(len);
        let aad = aad(&media, &entry.message, entry.part, pieces, len);
        let stream = stream(&key, &media, LABEL_KEY, LABEL_NONCE)?;
        let sealed = (0..pieces)
            .map(|i| {
                let start = (i as usize * step).min(data.len());
                seal_piece(&stream, &aad, i, pieces, step, &data[start..data.len().min(start + step)])
            })
            .collect::<Result<Vec<_>, _>>()?;
        let evicted = self.make_room(&entry, len, cap)?;
        self.push(entry, media, len, now_ms, None);
        Ok(Inserted { media, pieces: sealed, evicted })
    }

    /// Starts an entry of `len` bytes that a download fills piece by piece
    /// with [`MediaCache::append`], `step` bytes each (the last one fewer);
    /// the room is taken now. With `checked_whole` nothing of it opens
    /// before [`MediaCache::checked`].
    ///
    /// # Errors
    /// `TooLarge` when `len` alone exceeds `cap`, `BadChunkLength` for a
    /// step that is not a chunk payload, `Random`.
    pub fn begin(
        &mut self,
        entry: NewEntry,
        len: u64,
        step: usize,
        checked_whole: bool,
        cap: u64,
        now_ms: u64,
    ) -> Result<(MediaId, Vec<MediaId>), AttachmentError> {
        if !(SizeClass::Small.payload_len(ManifestVersion::V1)..=SizeClass::Large.segment_len()).contains(&step) {
            return Err(AttachmentError::BadChunkLength);
        }
        self.key()?;
        let media = MediaId::from_bytes(kdf::random().map_err(|_| AttachmentError::Random)?);
        let evicted = self.make_room(&entry, len, cap)?;
        self.push(entry, media, len, now_ms, Some((step, checked_whole)));
        Ok((media, evicted))
    }

    /// Seals the next piece of a partial entry and returns its blob.
    ///
    /// # Errors
    /// `BadIndex` for no such partial entry (wiped, evicted, complete), a
    /// piece out of order or past the last, `BadChunkLength` for a piece of
    /// the wrong size.
    pub fn append(&mut self, media: &MediaId, piece: u32, plain: &[u8]) -> Result<Vec<u8>, AttachmentError> {
        let key = self.key.clone().ok_or(AttachmentError::BadIndex)?;
        let entry = self.entries.iter_mut().find(|e| e.media == *media).ok_or(AttachmentError::BadIndex)?;
        if entry.partial != Some(piece) || piece >= entry.pieces {
            return Err(AttachmentError::BadIndex);
        }
        let step = entry.piece_len();
        let expected = entry.len.saturating_sub(u64::from(piece) * step as u64).min(step as u64);
        if plain.len() as u64 != expected {
            return Err(AttachmentError::BadChunkLength);
        }
        let aad = aad(media, &entry.message, entry.part, entry.pieces, entry.len);
        let stream = stream(&key, media, LABEL_KEY, LABEL_NONCE)?;
        let blob = seal_piece(&stream, &aad, piece, entry.pieces, step, plain)?;
        entry.partial = Some(piece + 1);
        Ok(blob)
    }

    /// Marks a partial entry whose every piece is written complete, once
    /// the whole file has been checked.
    ///
    /// # Errors
    /// `BadIndex` for no such partial entry or one still missing pieces.
    pub fn complete(&mut self, media: &MediaId) -> Result<(), AttachmentError> {
        let entry = self.entries.iter_mut().find(|e| e.media == *media).ok_or(AttachmentError::BadIndex)?;
        if entry.partial != Some(entry.pieces) {
            return Err(AttachmentError::BadIndex);
        }
        entry.partial = None;
        Ok(())
    }

    /// Completes an entry that had to be checked whole, now that it was,
    /// with what its bytes say may be shown.
    ///
    /// # Errors
    /// Those of [`MediaCache::complete`].
    pub fn checked(&mut self, media: &MediaId, render: RenderDecision) -> Result<(), AttachmentError> {
        self.complete(media)?;
        if let Some(entry) = self.entries.iter_mut().find(|e| e.media == *media) {
            entry.render = render;
            entry.checked_whole = false;
        }
        Ok(())
    }

    /// Partial entries not in `active` (downloads that ended with the
    /// session): removed, their ids returned for deletion.
    pub fn drop_partial(&mut self, active: &[MediaId]) -> Vec<MediaId> {
        let (gone, kept): (Vec<CacheEntry>, Vec<CacheEntry>) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|e| e.partial.is_some() && !active.contains(&e.media));
        self.entries = kept;
        gone.into_iter().map(|e| e.media).collect()
    }

    /// Drops least recently used entries until at most `bytes` and
    /// `count` remain; returns their ids.
    /// Entries being downloaded, and pinned ones, stay.
    fn evict_to(&mut self, bytes: u64, count: usize) -> Vec<MediaId> {
        let mut out = Vec::new();
        while self.used() > bytes || self.entries.len() > count {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.partial.is_none() && !e.pinned)
                .min_by_key(|(_, e)| e.last_used_ms)
                .map(|(i, _)| i);
            let Some(oldest) = oldest else {
                break;
            };
            out.push(self.entries.remove(oldest).media);
        }
        out
    }

    /// Applies a smaller cap at once.
    pub fn shrink(&mut self, cap: u64) -> Vec<MediaId> {
        self.evict_to(cap, MAX_CACHE_ENTRIES)
    }

    /// Opens piece `piece` of entry `media` and marks the entry used. A
    /// partial entry opens up to the pieces written so far.
    ///
    /// # Errors
    /// `BadIndex` for an entry not in the index (evicted, wiped) or a
    /// piece not written yet, `Malformed` for a blob of another length or
    /// format, `ChunkAuth` for one sealed under another key, for another
    /// entry or at another position.
    pub fn open_piece(&mut self, media: &MediaId, piece: u32, blob: &[u8], now_ms: u64) -> Result<Zeroizing<Vec<u8>>, AttachmentError> {
        self.open(media, piece, blob, now_ms, false)
    }

    /// Opens a written piece of an entry waiting to be checked whole, for
    /// that check only.
    ///
    /// # Errors
    /// Those of [`MediaCache::open_piece`].
    pub fn open_unchecked(&mut self, media: &MediaId, piece: u32, blob: &[u8], now_ms: u64) -> Result<Zeroizing<Vec<u8>>, AttachmentError> {
        self.open(media, piece, blob, now_ms, true)
    }

    fn open(&mut self, media: &MediaId, piece: u32, blob: &[u8], now_ms: u64, unchecked: bool) -> Result<Zeroizing<Vec<u8>>, AttachmentError> {
        let key = self.key.as_ref().ok_or(AttachmentError::BadIndex)?;
        let entry = self.entries.iter_mut().find(|e| e.media == *media).ok_or(AttachmentError::BadIndex)?;
        let written = match (unchecked, entry.checked_whole, entry.partial) {
            (true, true, Some(n)) => n,
            (true, _, _) => 0,
            (false, _, _) => entry.readable(),
        };
        if piece >= written {
            return Err(AttachmentError::BadIndex);
        }
        let plain = open_piece(key, entry, piece, blob)?;
        entry.last_used_ms = now_ms;
        Ok(plain)
    }

    /// Removes entry `media` (its blob is gone from the vault).
    pub fn forget(&mut self, media: &MediaId) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.media != *media);
        self.entries.len() != before
    }

    /// Keeps the parts of `message` from eviction while it goes up.
    pub fn pin(&mut self, message: &MessageId, pinned: bool) {
        self.entries.iter_mut().filter(|e| e.message == *message).for_each(|e| e.pinned = pinned);
    }

    /// Removes the entries of a conversation.
    pub fn remove_conversation(&mut self, conversation: ConversationId) -> Vec<MediaId> {
        self.remove_where(|e| e.conversation == conversation)
    }

    /// Forgets the parts of message `message` of `conversation` (expired or
    /// deleted). Returns the ids to delete.
    pub fn remove_message(&mut self, conversation: ConversationId, message: &MessageId) -> Vec<MediaId> {
        self.remove_where(|e| e.conversation == conversation && e.message == *message)
    }

    fn remove_where(&mut self, gone: impl Fn(&CacheEntry) -> bool) -> Vec<MediaId> {
        let (gone, kept): (Vec<CacheEntry>, Vec<CacheEntry>) = std::mem::take(&mut self.entries).into_iter().partition(gone);
        self.entries = kept;
        gone.into_iter().map(|e| e.media).collect()
    }

    /// Forgets every entry and the key: blobs sealed so far can no longer
    /// be opened by anyone. Returns the ids to delete.
    pub fn wipe(&mut self) -> Vec<MediaId> {
        self.key = None;
        std::mem::take(&mut self.entries).into_iter().map(|e| e.media).collect()
    }
}

fn stream(key: &CacheKey, media: &MediaId, key_label: &[u8], nonce_label: &[u8]) -> Result<StreamBE32<ChaCha20Poly1305>, AttachmentError> {
    let k = Zeroizing::new(kdf::hkdf::<32>(key.0.as_slice(), &[], &[key_label, media.as_bytes()].concat()).map_err(|_| AttachmentError::Malformed)?);
    let nonce = kdf::hkdf::<7>(key.0.as_slice(), &[], &[nonce_label, media.as_bytes()].concat()).map_err(|_| AttachmentError::Malformed)?;
    Ok(StreamBE32::from_aead(ChaCha20Poly1305::new(k.as_ref().into()), &nonce.into()))
}

fn aad(media: &MediaId, message: &MessageId, part: MediaPart, pieces: u32, len: u64) -> Vec<u8> {
    [AAD_LABEL, media.as_bytes(), message.as_bytes(), &[part.to_u8()], &pieces.to_be_bytes(), &len.to_be_bytes()].concat()
}

fn seal_piece(
    stream: &StreamBE32<ChaCha20Poly1305>,
    aad: &[u8],
    piece: u32,
    pieces: u32,
    step: usize,
    plain: &[u8],
) -> Result<Vec<u8>, AttachmentError> {
    let mut padded = Zeroizing::new(vec![0u8; step]);
    padded[..plain.len()].copy_from_slice(plain);
    let sealed = stream
        .encrypt(piece, piece + 1 == pieces, Payload { msg: padded.as_slice(), aad })
        .map_err(|_| AttachmentError::ChunkAuth)?;
    Ok([&MAGIC[..], &[FORMAT], &sealed].concat())
}

fn open_piece(key: &CacheKey, entry: &CacheEntry, piece: u32, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, AttachmentError> {
    let step = entry.piece_len();
    if blob.len() != HEADER_LEN + step + TAG_LEN || &blob[..4] != MAGIC || blob[4] != FORMAT {
        return Err(AttachmentError::Malformed);
    }
    let aad = aad(&entry.media, &entry.message, entry.part, entry.pieces, entry.len);
    let mut plain = Zeroizing::new(
        stream(key, &entry.media, LABEL_KEY, LABEL_NONCE)?
            .decrypt(piece, piece + 1 == entry.pieces, Payload { msg: &blob[HEADER_LEN..], aad: &aad })
            .map_err(|_| AttachmentError::ChunkAuth)?,
    );
    // At most one piece, so it fits usize.
    let used = entry.len.saturating_sub(u64::from(piece) * step as u64).min(step as u64) as usize;
    plain.truncate(used);
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DetectedType, RenderPolicy};

    const MB: u64 = 1_000_000;
    const LARGE: usize = 59_376;
    const SMALL: usize = 15_344;

    fn render() -> RenderDecision {
        RenderDecision { detected: DetectedType::Other, policy: RenderPolicy::DownloadOnly, blob_type: "application/octet-stream".into() }
    }

    fn entry(n: u8, part: MediaPart) -> NewEntry {
        NewEntry {
            conversation: ConversationId::from_bytes([n % 2; 16]),
            message: MessageId::from_bytes([n; 16]),
            part,
            render: render(),
        }
    }

    fn bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(31) ^ seed).collect()
    }

    fn open_all(cache: &mut MediaCache, added: &Inserted, now: u64) -> Result<Vec<u8>, AttachmentError> {
        let mut out = Vec::new();
        for (i, blob) in added.pieces.iter().enumerate() {
            out.extend_from_slice(&cache.open_piece(&added.media, i as u32, blob, now)?);
        }
        Ok(out)
    }

    #[test]
    fn entries_round_trip_at_piece_edges() {
        let mut cache = MediaCache::default();
        let lens = [0, 1, SMALL - 1, SMALL, SMALL + 1, LARGE, LARGE + 1, 3 * LARGE];
        for (n, len) in lens.into_iter().enumerate() {
            let data = bytes(len, n as u8);
            let added = cache.insert(entry(n as u8, MediaPart::Full), &data, 10 * MB, 1).unwrap();
            let step = if len <= SMALL { SMALL } else { LARGE };
            assert_eq!(added.pieces.len(), len.div_ceil(step).max(1), "{len}");
            // Every blob has the same size: the class shows, the length
            // within it does not.
            assert!(added.pieces.iter().all(|p| p.len() == 5 + step + 16), "{len}");
            assert!(added.evicted.is_empty());
            assert_eq!(open_all(&mut cache, &added, 2).unwrap(), data, "{len}");
        }
        assert_eq!(cache.entries().len(), lens.len());
        assert_eq!(cache.used(), lens.iter().sum::<usize>() as u64);
    }

    /// A blob only opens as the piece it was sealed for, untouched, under
    /// the key of this cache.
    #[test]
    fn hostile_blobs_are_refused() {
        let mut cache = MediaCache::default();
        let data = bytes(2 * LARGE + 10, 1);
        let a = cache.insert(entry(1, MediaPart::Full), &data, 10 * MB, 1).unwrap();
        let b = cache.insert(entry(2, MediaPart::Full), &data, 10 * MB, 1).unwrap();
        assert_eq!(cache.open_piece(&a.media, 0, &b.pieces[0], 2).unwrap_err(), AttachmentError::ChunkAuth, "another entry's blob");
        let mut flipped = a.pieces[0].clone();
        flipped[HEADER_LEN + 3] ^= 1;
        assert_eq!(cache.open_piece(&a.media, 0, &flipped, 2).unwrap_err(), AttachmentError::ChunkAuth);
        assert_eq!(cache.open_piece(&a.media, 1, &a.pieces[0], 2).unwrap_err(), AttachmentError::ChunkAuth, "reordered");
        assert_eq!(cache.open_piece(&a.media, 1, &a.pieces[2], 2).unwrap_err(), AttachmentError::ChunkAuth, "last as middle");
        assert_eq!(cache.open_piece(&a.media, 3, &a.pieces[2], 2).unwrap_err(), AttachmentError::BadIndex, "past the end");
        let blob = &a.pieces[1];
        assert_eq!(cache.open_piece(&a.media, 1, &blob[..blob.len() - 1], 2).unwrap_err(), AttachmentError::Malformed);
        assert_eq!(cache.open_piece(&a.media, 1, &[blob.as_slice(), &[0]].concat(), 2).unwrap_err(), AttachmentError::Malformed);
        let mut magic = blob.clone();
        magic[0] = b'X';
        assert_eq!(cache.open_piece(&a.media, 1, &magic, 2).unwrap_err(), AttachmentError::Malformed);
        let mut format = blob.clone();
        format[4] = 2;
        assert_eq!(cache.open_piece(&a.media, 1, &format, 2).unwrap_err(), AttachmentError::Malformed);
        let unknown = MediaId::from_bytes([9; 16]);
        assert_eq!(cache.open_piece(&unknown, 0, &a.pieces[0], 2).unwrap_err(), AttachmentError::BadIndex);
        // The same index under another key (a state restored next to
        // blobs of another device): nothing opens.
        let mut other = MediaCache::default();
        other.insert(entry(7, MediaPart::Full), b"x", MB, 1).unwrap();
        other.entries = cache.entries.clone();
        assert_eq!(other.open_piece(&a.media, 0, &a.pieces[0], 2).unwrap_err(), AttachmentError::ChunkAuth);
    }

    /// A download writes its pieces in order; those written open in any
    /// order while the rest is missing, and the entry is found only once
    /// complete.
    #[test]
    fn partial_entries_open_what_is_written() {
        let mut cache = MediaCache::default();
        let data = bytes(3 * LARGE + 7, 4);
        let e = entry(4, MediaPart::Full);
        let message = e.message;
        let (media, evicted) = cache.begin(e, data.len() as u64, LARGE, false, 10 * MB, 1).unwrap();
        assert!(evicted.is_empty());
        assert!(cache.find(&message, MediaPart::Full).is_none());
        let piece = |i: usize| &data[i * LARGE..data.len().min((i + 1) * LARGE)];
        assert_eq!(cache.append(&media, 1, piece(1)).unwrap_err(), AttachmentError::BadIndex, "out of order");
        assert_eq!(cache.append(&media, 0, &piece(0)[1..]).unwrap_err(), AttachmentError::BadChunkLength);
        let mut blobs = vec![cache.append(&media, 0, piece(0)).unwrap(), cache.append(&media, 1, piece(1)).unwrap()];
        assert_eq!(cache.entry(&media).unwrap().readable(), 2);
        assert_eq!(*cache.open_piece(&media, 1, &blobs[1], 2).unwrap(), piece(1));
        assert_eq!(*cache.open_piece(&media, 0, &blobs[0], 2).unwrap(), piece(0));
        assert_eq!(cache.open_piece(&media, 2, &blobs[1], 2).unwrap_err(), AttachmentError::BadIndex, "not written yet");
        // Partial entries are never evicted, and a session that ends drops
        // them unless still downloading.
        assert_eq!(cache.shrink(0), Vec::<MediaId>::new());
        assert!(cache.drop_partial(&[media]).is_empty());
        assert_eq!(cache.complete(&media).unwrap_err(), AttachmentError::BadIndex, "pieces missing");
        blobs.push(cache.append(&media, 2, piece(2)).unwrap());
        blobs.push(cache.append(&media, 3, piece(3)).unwrap());
        assert_eq!(cache.append(&media, 4, b"").unwrap_err(), AttachmentError::BadIndex, "past the last");
        assert!(cache.find(&message, MediaPart::Full).is_none(), "not complete before the hash is checked");
        cache.complete(&media).unwrap();
        assert_eq!(cache.find(&message, MediaPart::Full).unwrap().media, media);
        assert_eq!(cache.append(&media, 3, piece(3)).unwrap_err(), AttachmentError::BadIndex, "complete");
        let mut out = Vec::new();
        for (i, blob) in blobs.iter().enumerate() {
            out.extend_from_slice(&cache.open_piece(&media, i as u32, blob, 3).unwrap());
        }
        assert_eq!(out, data);

        let (stale, _) = cache.begin(entry(5, MediaPart::Full), 10, SMALL, false, MB, 4).unwrap();
        assert_eq!(cache.drop_partial(&[]), [stale]);
        assert_eq!(cache.begin(entry(6, MediaPart::Full), MB + 1, LARGE, false, MB, 5).unwrap_err(), AttachmentError::TooLarge);
        assert_eq!(cache.begin(entry(6, MediaPart::Full), 10, 100, false, MB, 5).unwrap_err(), AttachmentError::BadChunkLength);
    }

    /// An entry to be checked whole (an image, a voice memo) opens nothing
    /// while it streams in, opens for the check once every piece is
    /// written, and for everyone once checked, with the decision of the
    /// check.
    #[test]
    fn entries_checked_whole_open_only_after_the_check() {
        const PAYLOAD: usize = 59_344;
        let mut cache = MediaCache::default();
        let data = bytes(2 * PAYLOAD + 9, 2);
        let e = entry(7, MediaPart::Full);
        let message = e.message;
        let (media, _) = cache.begin(e, data.len() as u64, PAYLOAD, true, 10 * MB, 1).unwrap();
        assert_eq!(cache.entry(&media).unwrap().pieces, 3);
        let piece = |i: usize| &data[i * PAYLOAD..data.len().min((i + 1) * PAYLOAD)];
        let mut blobs = vec![cache.append(&media, 0, piece(0)).unwrap()];
        assert!(blobs[0].len() == 5 + PAYLOAD + 16);
        assert_eq!(cache.entry(&media).unwrap().readable(), 0);
        assert_eq!(cache.open_piece(&media, 0, &blobs[0], 2).unwrap_err(), AttachmentError::BadIndex);
        assert_eq!(*cache.open_unchecked(&media, 0, &blobs[0], 2).unwrap(), piece(0));
        blobs.push(cache.append(&media, 1, piece(1)).unwrap());
        blobs.push(cache.append(&media, 2, piece(2)).unwrap());
        assert_eq!(cache.open_piece(&media, 2, &blobs[2], 2).unwrap_err(), AttachmentError::BadIndex);
        assert!(cache.find(&message, MediaPart::Full).is_none());
        let shown = RenderDecision { detected: DetectedType::Jpeg, policy: RenderPolicy::InlineImage, blob_type: "image/jpeg".into() };
        cache.checked(&media, shown.clone()).unwrap();
        let found = cache.find(&message, MediaPart::Full).unwrap();
        assert_eq!((found.render.clone(), found.readable()), (shown, 3));
        let mut out = Vec::new();
        for (i, blob) in blobs.iter().enumerate() {
            out.extend_from_slice(&cache.open_piece(&media, i as u32, blob, 3).unwrap());
        }
        assert_eq!(out, data);
        // Only an entry still waiting for its check opens unchecked.
        assert_eq!(cache.open_unchecked(&media, 0, &blobs[0], 4).unwrap_err(), AttachmentError::BadIndex);
        // The index keeps both fields across a state export.
        let restored: MediaCache = serde_json::from_slice(&serde_json::to_vec(&cache).unwrap()).unwrap();
        assert_eq!(restored.entries(), cache.entries());
    }

    /// Pins format 1: the bytes of the last of two pieces sealed under a
    /// fixed cache key for a fixed entry.
    #[test]
    fn format_1_known_answer() {
        let key = CacheKey(Zeroizing::new([0x42; 32]));
        let media = MediaId::from_bytes([5; 16]);
        let message = MessageId::from_bytes([6; 16]);
        let len = LARGE as u64 + 3;
        let aad = aad(&media, &message, MediaPart::Full, 2, len);
        let stream = stream(&key, &media, LABEL_KEY, LABEL_NONCE).unwrap();
        let blob = seal_piece(&stream, &aad, 1, 2, LARGE, b"end").unwrap();
        assert_eq!(&blob[..5], b"QXMC\x01");
        assert_eq!(hex::encode(kdf::sha256(&[&blob])), CACHE_KAT);
    }

    const CACHE_KAT: &str = "eff86375df657a409ea0facb5162aa771ff1f26a57395833eda84f8e4758212d";

    #[test]
    fn the_least_recently_used_entries_leave_first() {
        let mut cache = MediaCache::default();
        let cap = 10 * MB;
        let mb3 = bytes(3 * MB as usize, 0);
        let first = cache.insert(entry(1, MediaPart::Full), &mb3, cap, 10).unwrap();
        let second = cache.insert(entry(2, MediaPart::Full), &mb3, cap, 20).unwrap();
        let third = cache.insert(entry(3, MediaPart::Full), &mb3, cap, 30).unwrap();
        // Opening the oldest makes it the newest.
        cache.open_piece(&first.media, 0, &first.pieces[0], 40).unwrap();
        let fourth = cache.insert(entry(4, MediaPart::Full), &mb3, cap, 50).unwrap();
        assert_eq!(fourth.evicted, [second.media]);
        assert!(cache.used() <= cap);
        // 9 MB held: an entry of 8 MB leaves room for none of them.
        let big = cache.insert(entry(5, MediaPart::Full), &bytes(8 * MB as usize, 1), cap, 60).unwrap();
        assert_eq!(big.evicted, [third.media, first.media, fourth.media]);
        assert_eq!(cache.entries().len(), 1);
        assert!(cache.open_piece(&first.media, 0, &first.pieces[0], 70).is_err(), "evicted entries no longer open");
        assert_eq!(cache.insert(entry(6, MediaPart::Full), &bytes(11, 0), 10, 80).unwrap_err(), AttachmentError::TooLarge);
        // A new copy of the same part replaces the old one.
        let again = cache.insert(entry(5, MediaPart::Full), b"small", cap, 90).unwrap();
        assert_eq!(again.evicted, [big.media]);
        assert_eq!(cache.shrink(0), [again.media]);
        assert!(cache.entries().is_empty());
    }

    #[test]
    fn the_entry_count_is_bounded() {
        let mut cache = MediaCache::default();
        for n in 0..MAX_CACHE_ENTRIES + 3 {
            let mut e = entry(0, MediaPart::Thumbnail);
            e.message = MessageId::from_bytes(kdf::random().unwrap());
            cache.insert(e, b"t", MB, n as u64).unwrap();
        }
        assert_eq!(cache.entries().len(), MAX_CACHE_ENTRIES);
        assert_eq!(cache.entries().iter().map(|e| e.last_used_ms).min(), Some(3));
    }

    /// A wipe forgets the key: blobs sealed before it never open again,
    /// even when the index is put back.
    #[test]
    fn a_wipe_makes_every_old_blob_unreadable() {
        let mut cache = MediaCache::default();
        let a = cache.insert(entry(1, MediaPart::Full), b"secret photo", MB, 1).unwrap();
        let t = cache.insert(entry(1, MediaPart::Thumbnail), b"thumb", MB, 1).unwrap();
        let index = cache.entries.clone();
        let mut wiped = cache.wipe();
        wiped.sort();
        let mut expected = vec![a.media, t.media];
        expected.sort();
        assert_eq!(wiped, expected);
        assert!(cache.entries().is_empty() && cache.key.is_none());
        assert_eq!(cache.open_piece(&a.media, 0, &a.pieces[0], 2).unwrap_err(), AttachmentError::BadIndex);
        cache.insert(entry(2, MediaPart::Full), b"new", MB, 3).unwrap();
        cache.entries.extend(index);
        assert_eq!(cache.open_piece(&a.media, 0, &a.pieces[0], 4).unwrap_err(), AttachmentError::ChunkAuth);
        // The index survives a state export (JSON in the state extension).
        let restored: MediaCache = serde_json::from_slice(&serde_json::to_vec(&cache).unwrap()).unwrap();
        assert_eq!(restored.entries(), cache.entries());
    }

    #[test]
    fn removing_a_conversation_drops_its_entries() {
        let mut cache = MediaCache::default();
        let even = cache.insert(entry(2, MediaPart::Full), b"a", MB, 1).unwrap();
        cache.insert(entry(3, MediaPart::Full), b"b", MB, 1).unwrap();
        assert_eq!(cache.remove_conversation(ConversationId::from_bytes([0; 16])), [even.media]);
        assert_eq!(cache.entries().len(), 1);
        assert!(cache.forget(&cache.entries()[0].media.clone()));
        assert!(cache.entries().is_empty());
    }
}

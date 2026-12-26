//! MLS objects larger than one Poste object (Welcomes with their ratchet
//! tree, trees sent apart, large commits) as bundles of chunks.
//!
//! The content is encrypted with STREAM (Hoang, Reyhanitabar, Rogaway,
//! Vizár, <https://eprint.iacr.org/2015/189.pdf>) over ChaCha20-Poly1305,
//! from RustCrypto `aead` 0.5.2 `stream` (`StreamBE32`: 7-byte nonce
//! prefix, 32-bit big-endian counter, last-segment flag byte;
//! at <https://docs.rs/aead/0.5.2/aead/stream/struct.StreamBE32.html>
//! and <https://github.com/RustCrypto/traits/blob/aead-v0.5.2/aead/src/stream.rs>).
//! It is the construction of file attachments, under labels of its own.
//!
//! Segment `i` of a replica is chunk `i`, one write-once large object. The
//! counter binds the position (no reordering or swapping), the
//! authenticated last flag stops truncation and extension, and the AAD
//! binds kind, replica, chunk count and index. The plaintext is
//! zero-padded to the Padmé count of segments inside the stream, so the
//! padding chunks are fetched and authenticated like the others. The
//! manifest carries a hash of the whole content.
//!
//! Several recipients read R replicas, each under its own key, as for
//! files, so the Poste cannot tell
//! that recipients of two replicas got the same object.

mod keys;
mod manifest;
mod types;

use chacha20poly1305::aead::stream::{NewStream, StreamBE32, StreamPrimitive};
use chacha20poly1305::aead::{KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use qxp_wire::body::ErrorCode;
use zeroize::Zeroizing;

pub use keys::{assign_replicas, delete_cap, ChunkLocator};
pub use manifest::{Carried, Manifest, MANIFEST_LEN};
pub use types::{
    padme, reads_per_chunk, BundleKey, BundleKind, ChunkCount, ContentHash, DeleteSeed, ExpiryHour, ManifestVersion,
    ReplicaCount, ReplicaIndex, CHUNK_CLASS, CHUNK_LEN, MAX_BUNDLE_LEN, MAX_CHUNKS, MAX_CHUNK_READS, MAX_TTL_HOURS,
    SEGMENT_LEN,
};

use crate::envelope::{cap_hash, ObjectUpload};
use crate::model::ObjectId;
use crate::seams::Poste;
use crate::CoreError;

/// Why a bundle was refused; one variant per cause so that callers count
/// each one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    #[error("bundle manifest malformed")]
    Malformed,
    #[error("bundle manifest version unsupported")]
    UnsupportedVersion,
    #[error("bundle kind unknown")]
    UnknownKind,
    #[error("bundle of another kind")]
    WrongKind,
    #[error("bundle too large")]
    TooLarge,
    #[error("replica count or index out of range")]
    BadReplica,
    #[error("more recipients than the read limit allows")]
    TooManyRecipients,
    #[error("bundle lifetime out of range")]
    BadExpiry,
    #[error("bundle expired")]
    Expired,
    #[error("chunk index out of range")]
    BadIndex,
    #[error("chunk class or length wrong")]
    BadChunk,
    #[error("wrong number of chunks")]
    ChunkCountMismatch,
    #[error("chunk missing on the Poste")]
    Missing,
    #[error("chunk authentication failed")]
    ChunkAuth,
    #[error("chunk padding not zero")]
    BadPadding,
    #[error("content hash mismatch")]
    HashMismatch,
    #[error("random generator failed")]
    Random,
    #[error("poste: {0}")]
    Poste(CoreError),
}

impl From<BundleError> for CoreError {
    fn from(e: BundleError) -> Self {
        match e {
            BundleError::UnsupportedVersion => Self::Unsupported,
            BundleError::TooLarge => Self::TooLarge,
            BundleError::ChunkAuth | BundleError::HashMismatch => Self::AuthFailed,
            BundleError::Missing => Self::NotFound,
            BundleError::Random => Self::Random,
            BundleError::Poste(e) => e,
            _ => Self::Invalid,
        }
    }
}

/// One sealed chunk, ready for `OBJECT_PUT`.
pub struct SealedChunk {
    pub replica: ReplicaIndex,
    pub index: u16,
    pub object_id: ObjectId,
    pub read_cap_hash: [u8; 32],
    pub delete_cap_hash: [u8; 32],
    /// Reads for the recipients of this replica.
    pub max_reads: u16,
    /// Exactly [`CHUNK_LEN`] bytes.
    pub content: Vec<u8>,
}

impl SealedChunk {
    #[must_use]
    pub fn upload(&self) -> ObjectUpload<'_> {
        ObjectUpload {
            id: self.object_id.as_bytes(),
            class: CHUNK_CLASS,
            read_cap_hash: self.read_cap_hash,
            delete_cap_hash: self.delete_cap_hash,
            content: &self.content,
        }
    }
}

pub struct SealedBundle {
    pub manifest: Manifest,
    pub delete_seed: DeleteSeed,
    pub ttl_hours: u16,
    pub chunks: Vec<SealedChunk>,
}

impl SealedBundle {
    /// What a recipient of `replica` needs.
    ///
    /// # Errors
    /// `BadReplica`.
    pub fn carried(&self, replica: ReplicaIndex) -> Result<Carried, BundleError> {
        self.manifest.check_position(replica, 0)?;
        Ok(Carried::Chunked { replica, manifest: self.manifest.clone() })
    }
}

/// Who reads a bundle and for how long.
#[derive(Debug, Clone, Copy)]
pub struct Audience {
    /// Devices that fetch it (joiners of a Welcome, members other than the
    /// committer for a commit).
    pub recipients: u32,
    /// 4 in the Standard profile, 16 in Maximal.
    pub max_replicas: ReplicaCount,
    pub ttl_hours: u16,
}

const AAD_LABEL: &[u8; 13] = b"qxp/bundle/v1";

/// `"qxp/bundle/v1" ‖ kind ‖ r ‖ c ‖ i`. The object id is left out: it is
/// a function of the key, replica and index, all bound already.
fn chunk_aad(kind: BundleKind, replica: ReplicaIndex, chunks: ChunkCount, index: u16) -> [u8; 19] {
    let mut aad = [0u8; 19];
    aad[..13].copy_from_slice(AAD_LABEL);
    aad[13] = kind.to_u8();
    aad[14] = replica.get();
    aad[15..17].copy_from_slice(&chunks.get().to_be_bytes());
    aad[17..].copy_from_slice(&index.to_be_bytes());
    aad
}

fn replica_stream(key: &BundleKey, replica: ReplicaIndex) -> Result<StreamBE32<ChaCha20Poly1305>, BundleError> {
    let k = keys::replica_key(key, replica)?;
    let nonce = keys::replica_nonce(key, replica)?;
    Ok(StreamBE32::from_aead(ChaCha20Poly1305::new(k.as_ref().into()), &nonce.into()))
}

fn fill_segment(content: &[u8], index: u16, plain: &mut [u8]) {
    let start = (usize::from(index) * SEGMENT_LEN).min(content.len());
    let part = &content[start..content.len().min(start + SEGMENT_LEN)];
    plain.fill(0);
    plain[..part.len()].copy_from_slice(part);
}

/// Encrypts `content` under a fresh bundle key into as many replicas as
/// the audience calls for.
///
/// # Errors
/// `Malformed` for empty content, `TooLarge` past [`MAX_BUNDLE_LEN`],
/// `BadExpiry`, `TooManyRecipients` when one replica would need more than
/// [`MAX_CHUNK_READS`] reads, `Random`.
pub fn seal(kind: BundleKind, content: &[u8], audience: Audience, now_ms: u64) -> Result<SealedBundle, BundleError> {
    seal_with(BundleKey::generate()?, DeleteSeed::generate()?, kind, content, audience, now_ms)
}

fn seal_with(
    key: BundleKey,
    delete_seed: DeleteSeed,
    kind: BundleKind,
    content: &[u8],
    audience: Audience,
    now_ms: u64,
) -> Result<SealedBundle, BundleError> {
    let chunks = ChunkCount::for_len(content.len())?;
    let replicas = ReplicaCount::for_recipients(audience.recipients, chunks, audience.max_replicas);
    let manifest = Manifest {
        version: ManifestVersion::CURRENT,
        kind,
        replicas,
        chunks,
        // <= MAX_BUNDLE_LEN, checked by ChunkCount::for_len
        len: content.len() as u32,
        expiry: ExpiryHour::after(now_ms, audience.ttl_hours)?,
        key,
        hash: ContentHash::of(content),
    };
    let mut sealed = Vec::with_capacity(usize::from(replicas.get()) * usize::from(chunks.get()));
    let mut plain = Zeroizing::new(vec![0u8; SEGMENT_LEN]);
    let last = chunks.last();
    for replica in replicas.indices() {
        let reads = reads_per_chunk(replicas.members(audience.recipients.max(1), replica));
        let max_reads = u16::try_from(reads)
            .ok()
            .filter(|&r| r <= MAX_CHUNK_READS)
            .ok_or(BundleError::TooManyRecipients)?;
        let mut encryptor = replica_stream(&manifest.key, replica)?.encryptor();
        for index in 0..last {
            fill_segment(content, index, &mut plain);
            let aad = chunk_aad(kind, replica, chunks, index);
            let ct = encryptor
                .encrypt_next(Payload { msg: &plain, aad: &aad })
                .map_err(|_| BundleError::ChunkAuth)?;
            sealed.push(sealed_chunk(&manifest, &delete_seed, replica, index, max_reads, ct)?);
        }
        // `encrypt_last` consumes the encryptor: nothing can follow.
        fill_segment(content, last, &mut plain);
        let aad = chunk_aad(kind, replica, chunks, last);
        let ct = encryptor
            .encrypt_last(Payload { msg: &plain, aad: &aad })
            .map_err(|_| BundleError::ChunkAuth)?;
        sealed.push(sealed_chunk(&manifest, &delete_seed, replica, last, max_reads, ct)?);
    }
    Ok(SealedBundle { manifest, delete_seed, ttl_hours: audience.ttl_hours, chunks: sealed })
}

fn sealed_chunk(
    manifest: &Manifest,
    delete_seed: &DeleteSeed,
    replica: ReplicaIndex,
    index: u16,
    max_reads: u16,
    content: Vec<u8>,
) -> Result<SealedChunk, BundleError> {
    let locator = manifest.locator(replica, index)?;
    Ok(SealedChunk {
        replica,
        index,
        object_id: locator.object_id,
        read_cap_hash: cap_hash(locator.read_cap.as_bytes()),
        delete_cap_hash: cap_hash(delete_cap(delete_seed, replica, index)?.as_bytes()),
        max_reads,
        content,
    })
}

/// Decrypts chunk `index` of `replica` as fetched with `OBJECT_GET` and
/// returns its plaintext without padding. The tag is checked before any
/// byte is used, the padding after.
///
/// # Errors
/// `BadReplica`, `BadIndex`, `BadChunk`, `ChunkAuth` (wrong key, position
/// or last flag, altered bytes), `BadPadding`.
pub fn open_chunk(
    manifest: &Manifest,
    replica: ReplicaIndex,
    index: u16,
    class: u8,
    content: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BundleError> {
    manifest.check_position(replica, index)?;
    if class != CHUNK_CLASS || content.len() != CHUNK_LEN {
        return Err(BundleError::BadChunk);
    }
    let aad = chunk_aad(manifest.kind, replica, manifest.chunks, index);
    let mut plain = Zeroizing::new(
        replica_stream(&manifest.key, replica)?
            .decrypt(u32::from(index), index == manifest.chunks.last(), Payload { msg: content, aad: &aad })
            .map_err(|_| BundleError::ChunkAuth)?,
    );
    let start = usize::from(index) * SEGMENT_LEN;
    let used = (manifest.len as usize).saturating_sub(start).min(SEGMENT_LEN);
    if plain[used..].iter().fold(0u8, |acc, &b| acc | b) != 0 {
        return Err(BundleError::BadPadding);
    }
    plain.truncate(used);
    Ok(plain)
}

/// Decrypts the whole content from the chunks of one replica, in index
/// order, and checks the hash; nothing is returned unless every check
/// passed.
///
/// # Errors
/// `Expired`, `WrongKind`, `ChunkCountMismatch`, `HashMismatch`, and those
/// of [`open_chunk`].
pub fn open(
    manifest: &Manifest,
    expected: BundleKind,
    replica: ReplicaIndex,
    chunks: &[(u8, &[u8])],
    now_ms: u64,
) -> Result<Zeroizing<Vec<u8>>, BundleError> {
    check_usable(manifest, expected, now_ms)?;
    if chunks.len() != usize::from(manifest.chunks.get()) {
        return Err(BundleError::ChunkCountMismatch);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(manifest.len as usize));
    for (index, (class, content)) in (0..manifest.chunks.get()).zip(chunks) {
        out.extend_from_slice(&open_chunk(manifest, replica, index, *class, content)?);
    }
    finish(manifest, out)
}

fn check_usable(manifest: &Manifest, expected: BundleKind, now_ms: u64) -> Result<(), BundleError> {
    if manifest.kind != expected {
        return Err(BundleError::WrongKind);
    }
    if manifest.expiry.passed(now_ms) {
        return Err(BundleError::Expired);
    }
    Ok(())
}

fn finish(manifest: &Manifest, out: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, BundleError> {
    if !ContentHash::of(&out).matches(&manifest.hash) {
        return Err(BundleError::HashMismatch);
    }
    Ok(out)
}

/// Writes every chunk of every replica, in order.
///
/// # Errors
/// `Poste` with the failed request's error; chunks already written stay
/// until they expire or are deleted with the delete seed.
pub async fn upload<P: Poste + ?Sized>(poste: &mut P, bundle: &SealedBundle) -> Result<(), BundleError> {
    for chunk in &bundle.chunks {
        poste.chunk_put(chunk, bundle.ttl_hours).await.map_err(BundleError::Poste)?;
    }
    Ok(())
}

/// Fetches and opens the chunks of `replica`. A chunk is checked as soon
/// as it arrives, so a bad one stops the download.
///
/// # Errors
/// `Missing` when the Poste has no such object (expired, read out or
/// withheld), `Poste` for other request errors, and those of [`open`].
pub async fn download<P: Poste + ?Sized>(
    poste: &mut P,
    manifest: &Manifest,
    expected: BundleKind,
    replica: ReplicaIndex,
    now_ms: u64,
) -> Result<Zeroizing<Vec<u8>>, BundleError> {
    check_usable(manifest, expected, now_ms)?;
    manifest.check_position(replica, 0)?;
    let mut out = Zeroizing::new(Vec::with_capacity(manifest.len as usize));
    for index in 0..manifest.chunks.get() {
        let at = manifest.locator(replica, index)?;
        let (class, content) = match poste.object_get(at.object_id, at.read_cap).await {
            Ok(object) => object,
            Err(CoreError::Remote(code)) if code == ErrorCode::NotFound as u16 => return Err(BundleError::Missing),
            Err(e) => return Err(BundleError::Poste(e)),
        };
        out.extend_from_slice(&open_chunk(manifest, replica, index, class, &content)?);
    }
    finish(manifest, out)
}

/// The object a recipient was given: inline as is, chunked from the
/// Poste. The caller checks what an inline object is; a manifest of
/// another kind is refused here.
///
/// # Errors
/// Those of [`download`].
pub async fn receive<P: Poste + ?Sized>(
    poste: &mut P,
    carried: &Carried,
    expected: BundleKind,
    now_ms: u64,
) -> Result<Zeroizing<Vec<u8>>, BundleError> {
    match carried {
        Carried::Inline(bytes) => Ok(Zeroizing::new(bytes.clone())),
        Carried::Chunked { replica, manifest } => download(poste, manifest, expected, *replica, now_ms).await,
    }
}

#[cfg(test)]
mod tests;

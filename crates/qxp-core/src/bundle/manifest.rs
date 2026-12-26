//! Manifest version 1, fixed length:
//!
//! ```text
//! version u8 ‖ kind u8 ‖ replicas u8 ‖ chunks u16 ‖ len u32 ‖
//! expiry_hour u32 ‖ key [32] ‖ hash [32]                      = 77 bytes
//! ```
//!
//! Object ids and read capabilities are derived from `key`, not listed, so
//! the manifest stays this size for a 120 MB tree. The decoder refuses any
//! value `seal` would not write: a chunk count other than the Padmé count
//! of `len`, more than [`MAX_CHUNKS`] objects, an unknown kind.

use super::keys::{self, ChunkLocator};
use super::types::{
    BundleKey, BundleKind, ChunkCount, ContentHash, ExpiryHour, ManifestVersion, ReplicaCount, ReplicaIndex, MAX_CHUNKS,
};
use super::BundleError;

pub const MANIFEST_LEN: usize = 77;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub version: ManifestVersion,
    pub kind: BundleKind,
    pub replicas: ReplicaCount,
    pub chunks: ChunkCount,
    pub len: u32,
    pub expiry: ExpiryHour,
    pub key: BundleKey,
    pub hash: ContentHash,
}

impl Manifest {
    #[must_use]
    pub fn encode(&self) -> [u8; MANIFEST_LEN] {
        let mut out = [0u8; MANIFEST_LEN];
        out[0] = self.version.to_u8();
        out[1] = self.kind.to_u8();
        out[2] = self.replicas.get();
        out[3..5].copy_from_slice(&self.chunks.get().to_be_bytes());
        out[5..9].copy_from_slice(&self.len.to_be_bytes());
        out[9..13].copy_from_slice(&self.expiry.hours().to_be_bytes());
        out[13..45].copy_from_slice(self.key.as_bytes());
        out[45..].copy_from_slice(self.hash.as_bytes());
        out
    }

    /// # Errors
    /// `UnsupportedVersion` for a version byte other than 1, `Malformed` for
    /// a wrong length or chunk count, `UnknownKind`, `BadReplica`,
    /// `TooLarge`.
    pub fn decode(bytes: &[u8]) -> Result<Self, BundleError> {
        let version = ManifestVersion::from_u8(*bytes.first().ok_or(BundleError::Malformed)?)?;
        let b: &[u8; MANIFEST_LEN] = bytes.try_into().map_err(|_| BundleError::Malformed)?;
        let kind = BundleKind::from_u8(b[1])?;
        let replicas = ReplicaCount::new(b[2])?;
        let chunks = u16::from_be_bytes([b[3], b[4]]);
        let len = u32::from_be_bytes([b[5], b[6], b[7], b[8]]);
        let expected = ChunkCount::for_len(usize::try_from(len).map_err(|_| BundleError::TooLarge)?)?;
        if chunks != expected.get() {
            return Err(BundleError::Malformed);
        }
        if u32::from(replicas.get()) * u32::from(chunks) > MAX_CHUNKS {
            return Err(BundleError::BadReplica);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&b[13..45]);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&b[45..]);
        Ok(Self {
            version,
            kind,
            replicas,
            chunks: expected,
            len,
            expiry: ExpiryHour::from_hours(u32::from_be_bytes([b[9], b[10], b[11], b[12]])),
            key: BundleKey::from_bytes(key),
            hash: ContentHash::from_bytes(hash),
        })
    }

    pub(super) fn check_position(&self, replica: ReplicaIndex, index: u16) -> Result<(), BundleError> {
        if replica.get() >= self.replicas.get() {
            return Err(BundleError::BadReplica);
        }
        if index >= self.chunks.get() {
            return Err(BundleError::BadIndex);
        }
        Ok(())
    }

    /// Object id and read capability of chunk `index` of `replica`.
    ///
    /// # Errors
    /// `BadReplica`, `BadIndex`.
    pub fn locator(&self, replica: ReplicaIndex, index: u16) -> Result<ChunkLocator, BundleError> {
        self.check_position(replica, index)?;
        keys::locator(&self.key, replica, index)
    }

    /// Replica of each recipient leaf (see [`keys::assign_replicas`]).
    pub fn assign_replicas(&self, leaves: &[u32]) -> Result<Vec<(u32, ReplicaIndex)>, BundleError> {
        keys::assign_replicas(&self.key, self.replicas, leaves)
    }
}

/// An MLS object as one recipient receives it: inline when it fits the
/// carrying message, otherwise the manifest and the replica to read.
///
/// ```text
/// 0x01 ‖ bytes
/// 0x02 ‖ replica u8 ‖ manifest
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Carried {
    Inline(Vec<u8>),
    Chunked { replica: ReplicaIndex, manifest: Manifest },
}

const TAG_INLINE: u8 = 1;
const TAG_CHUNKED: u8 = 2;

impl Carried {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Inline(bytes) => [&[TAG_INLINE][..], bytes].concat(),
            Self::Chunked { replica, manifest } => [&[TAG_CHUNKED, replica.get()][..], &manifest.encode()].concat(),
        }
    }

    /// # Errors
    /// `Malformed` for an unknown tag or an empty inline object; the
    /// manifest's errors; `BadReplica` for a replica the manifest lacks.
    pub fn decode(bytes: &[u8]) -> Result<Self, BundleError> {
        match bytes {
            [TAG_INLINE, rest @ ..] if !rest.is_empty() => Ok(Self::Inline(rest.to_vec())),
            [TAG_CHUNKED, replica, rest @ ..] => {
                let manifest = Manifest::decode(rest)?;
                let replica = ReplicaIndex::new(*replica);
                if replica.get() >= manifest.replicas.get() {
                    return Err(BundleError::BadReplica);
                }
                Ok(Self::Chunked { replica, manifest })
            }
            _ => Err(BundleError::Malformed),
        }
    }
}

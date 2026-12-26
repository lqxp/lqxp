//! Everything derived from the file key. Each replica has its own STREAM
//! key, nonce prefix, object ids and read capabilities, so two replicas
//! share no identifier and no ciphertext. Labels;
//! none is a prefix of another, so every HKDF info string is distinct.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::types::{ChunkIndex, DeleteSeed, FileKey, ReplicaCount, ReplicaIndex};
use super::AttachmentError;
use crate::kdf;
use crate::model::{DeleteCap, ObjectId, ReadCap};

pub(crate) const LABEL_KEY: &[u8] = b"qxp/sarcina/v2/key";
pub(crate) const LABEL_NONCE: &[u8] = b"qxp/sarcina/v2/nonce";
pub(crate) const LABEL_ID: &[u8] = b"qxp/sarcina/v2/id";
pub(crate) const LABEL_READ_CAP: &[u8] = b"qxp/sarcina/v2/read-cap";
pub(crate) const LABEL_DELETE_CAP: &[u8] = b"qxp/sarcina/v2/delete-cap";
pub(crate) const LABEL_SLOT: &[u8] = b"qxp/sarcina/v2/slot";

/// Where a chunk of one replica lives on the Poste and the capability that
/// reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkLocator {
    pub replica: ReplicaIndex,
    pub index: ChunkIndex,
    pub object_id: ObjectId,
    pub read_cap: ReadCap,
}

fn hkdf<const N: usize>(secret: &[u8; 32], label: &[u8], replica: Option<ReplicaIndex>, index: Option<ChunkIndex>) -> Result<[u8; N], AttachmentError> {
    let mut info = Vec::with_capacity(label.len() + 5);
    info.extend_from_slice(label);
    if let Some(r) = replica {
        info.push(r.get());
    }
    if let Some(i) = index {
        info.extend_from_slice(&i.get().to_be_bytes());
    }
    kdf::hkdf::<N>(secret, &[], &info).map_err(|_| AttachmentError::Malformed)
}

pub(crate) fn replica_key(key: &FileKey, replica: ReplicaIndex) -> Result<Zeroizing<[u8; 32]>, AttachmentError> {
    Ok(Zeroizing::new(hkdf(key.as_bytes(), LABEL_KEY, Some(replica), None)?))
}

pub(crate) fn replica_nonce(key: &FileKey, replica: ReplicaIndex) -> Result<[u8; 7], AttachmentError> {
    hkdf(key.as_bytes(), LABEL_NONCE, Some(replica), None)
}

/// Object id and read capability of chunk `index` of `replica`.
pub fn chunk_locator(key: &FileKey, replica: ReplicaIndex, index: ChunkIndex) -> Result<ChunkLocator, AttachmentError> {
    Ok(ChunkLocator {
        replica,
        index,
        object_id: ObjectId::from_bytes(hkdf(key.as_bytes(), LABEL_ID, Some(replica), Some(index))?),
        read_cap: ReadCap::from_bytes(hkdf(key.as_bytes(), LABEL_READ_CAP, Some(replica), Some(index))?),
    })
}

/// Delete capability of chunk `index` of `replica`, for the sender only.
pub fn delete_cap(seed: &DeleteSeed, replica: ReplicaIndex, index: ChunkIndex) -> Result<DeleteCap, AttachmentError> {
    Ok(DeleteCap::from_bytes(hkdf(seed.as_bytes(), LABEL_DELETE_CAP, Some(replica), Some(index))?))
}

/// Spreads recipient devices (MLS leaf indices) over the replicas: the
/// leaves are ordered by a PRF keyed from the file key, and position `p`
/// reads replica `p mod R`. Every member computes the same assignment from
/// the same tree, and it changes with every file, so no fixed grouping of
/// members builds up across files. Returns `(leaf, replica)` pairs in that
/// order; duplicate leaves are an error.
pub fn assign_replicas(
    key: &FileKey,
    replicas: ReplicaCount,
    leaves: &[u32],
) -> Result<Vec<(u32, ReplicaIndex)>, AttachmentError> {
    let slot_key = Zeroizing::new(hkdf::<32>(key.as_bytes(), LABEL_SLOT, None, None)?);
    let mut tagged = Vec::with_capacity(leaves.len());
    for &leaf in leaves {
        let mut mac = Hmac::<Sha256>::new_from_slice(slot_key.as_ref()).map_err(|_| AttachmentError::Malformed)?;
        mac.update(&leaf.to_be_bytes());
        let tag: [u8; 32] = mac.finalize().into_bytes().into();
        tagged.push((tag, leaf));
    }
    tagged.sort_unstable();
    if tagged.windows(2).any(|w| w[0].1 == w[1].1) {
        return Err(AttachmentError::Malformed);
    }
    let r = usize::from(replicas.get());
    Ok(tagged
        .into_iter()
        .enumerate()
        // p % r < r <= 16
        .map(|(p, (_, leaf))| (leaf, ReplicaIndex::new((p % r) as u8)))
        .collect())
}

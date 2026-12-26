//! Everything derived from the bundle key. Each replica has its own STREAM
//! key, nonce prefix, object ids and read capabilities, so two replicas
//! share no identifier and no ciphertext. No label is a prefix of another,
//! and none is shared with attachments.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::types::{BundleKey, DeleteSeed, ReplicaCount, ReplicaIndex};
use super::BundleError;
use crate::kdf;
use crate::model::{DeleteCap, ObjectId, ReadCap};

const LABEL_KEY: &[u8] = b"qxp/bundle/v1/key";
const LABEL_NONCE: &[u8] = b"qxp/bundle/v1/nonce";
const LABEL_ID: &[u8] = b"qxp/bundle/v1/id";
const LABEL_READ_CAP: &[u8] = b"qxp/bundle/v1/read-cap";
const LABEL_DELETE_CAP: &[u8] = b"qxp/bundle/v1/delete-cap";
const LABEL_SLOT: &[u8] = b"qxp/bundle/v1/slot";

/// Where chunk `index` of `replica` lives and the capability that reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkLocator {
    pub replica: ReplicaIndex,
    pub index: u16,
    pub object_id: ObjectId,
    pub read_cap: ReadCap,
}

fn hkdf<const N: usize>(secret: &[u8; 32], label: &[u8], replica: Option<ReplicaIndex>, index: Option<u16>) -> Result<[u8; N], BundleError> {
    let mut info = Vec::with_capacity(label.len() + 3);
    info.extend_from_slice(label);
    if let Some(r) = replica {
        info.push(r.get());
    }
    if let Some(i) = index {
        info.extend_from_slice(&i.to_be_bytes());
    }
    kdf::hkdf::<N>(secret, &[], &info).map_err(|_| BundleError::Malformed)
}

pub(super) fn replica_key(key: &BundleKey, replica: ReplicaIndex) -> Result<Zeroizing<[u8; 32]>, BundleError> {
    Ok(Zeroizing::new(hkdf(key.as_bytes(), LABEL_KEY, Some(replica), None)?))
}

pub(super) fn replica_nonce(key: &BundleKey, replica: ReplicaIndex) -> Result<[u8; 7], BundleError> {
    hkdf(key.as_bytes(), LABEL_NONCE, Some(replica), None)
}

pub(super) fn locator(key: &BundleKey, replica: ReplicaIndex, index: u16) -> Result<ChunkLocator, BundleError> {
    Ok(ChunkLocator {
        replica,
        index,
        object_id: ObjectId::from_bytes(hkdf(key.as_bytes(), LABEL_ID, Some(replica), Some(index))?),
        read_cap: ReadCap::from_bytes(hkdf(key.as_bytes(), LABEL_READ_CAP, Some(replica), Some(index))?),
    })
}

/// Delete capability of chunk `index` of `replica`, for the sender only.
pub fn delete_cap(seed: &DeleteSeed, replica: ReplicaIndex, index: u16) -> Result<DeleteCap, BundleError> {
    Ok(DeleteCap::from_bytes(hkdf(seed.as_bytes(), LABEL_DELETE_CAP, Some(replica), Some(index))?))
}

/// Spreads recipients (MLS leaf indices) over the replicas: leaves are
/// ordered by a PRF keyed from the bundle key and position `p` reads
/// replica `p mod R`. Every member computes the same assignment from the
/// same tree, and it changes with every bundle, so members sharing a
/// replica are not the same set from one commit to the next. Returns
/// `(leaf, replica)` pairs in that order.
///
/// # Errors
/// `Malformed` on a duplicate leaf.
pub fn assign_replicas(key: &BundleKey, replicas: ReplicaCount, leaves: &[u32]) -> Result<Vec<(u32, ReplicaIndex)>, BundleError> {
    let slot_key = Zeroizing::new(hkdf::<32>(key.as_bytes(), LABEL_SLOT, None, None)?);
    let mut tagged = Vec::with_capacity(leaves.len());
    for &leaf in leaves {
        let mut mac = Hmac::<Sha256>::new_from_slice(slot_key.as_ref()).map_err(|_| BundleError::Malformed)?;
        mac.update(&leaf.to_be_bytes());
        let tag: [u8; 32] = mac.finalize().into_bytes().into();
        tagged.push((tag, leaf));
    }
    tagged.sort_unstable();
    // Equal leaves have equal tags, so they end up adjacent.
    if tagged.windows(2).any(|w| w[0].1 == w[1].1) {
        return Err(BundleError::Malformed);
    }
    let r = usize::from(replicas.get());
    Ok(tagged
        .into_iter()
        .enumerate()
        // p % r < r <= 16
        .map(|(p, (_, leaf))| (leaf, ReplicaIndex::new((p % r) as u8)))
        .collect())
}

//! Signed feed checkpoints: ML-DSA-65 over
//! `"qxp/checkpoint/v1" ‖ feed_id ‖ epoch ‖ first_seq ‖ tree_size ‖ root ‖ time`.

use qxp_wire::body::{Checkpoint, FeedCosignature, CHECKPOINT_LEN, FEED_COSIGNATURE_LEN, MLDSA65_SIG_LEN};
use serde::{Deserialize, Serialize};

use crate::sig::{MlDsa65Key, MlDsa65Public};
use crate::{kdf, CoreError, Result};

/// FIPS 204 context string of checkpoint signatures (the domain separation
/// string is also inside the signed message).
pub const CHECKPOINT_SIG_CONTEXT: &[u8] = b"qxp.2 checkpoint";

/// A verified checkpoint, owned (stored by clients for gossip).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub feed_id: u32,
    pub epoch: u64,
    pub first_seq: u64,
    pub tree_size: u64,
    pub root: [u8; 32],
    pub time_ms: u64,
    pub key_id: [u8; 32],
    #[serde(with = "serde_bytes_vec")]
    pub signature: Vec<u8>,
}

/// A checkpoint whose signature was checked against a pinned key: a
/// verifier takes it without checking the same bytes again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCheckpoint(SignedCheckpoint);

impl VerifiedCheckpoint {
    /// [`SignedCheckpoint::verify`].
    pub fn verify(body: &[u8], key: &MlDsa65Public) -> Result<Self> {
        SignedCheckpoint::verify(body, key).map(Self)
    }

    #[must_use]
    pub fn into_inner(self) -> SignedCheckpoint {
        self.0
    }
}

impl std::ops::Deref for VerifiedCheckpoint {
    type Target = SignedCheckpoint;

    fn deref(&self) -> &SignedCheckpoint {
        &self.0
    }
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        Vec::<u8>::deserialize(d)
    }
}

impl SignedCheckpoint {
    /// Wire body of this checkpoint.
    pub fn encode(&self) -> Result<[u8; CHECKPOINT_LEN]> {
        let mut out = [0u8; CHECKPOINT_LEN];
        Checkpoint {
            feed_id: self.feed_id,
            epoch: self.epoch,
            first_seq: self.first_seq,
            tree_size: self.tree_size,
            root: self.root,
            time_ms: self.time_ms,
            key_id: self.key_id,
            signature: &self.signature,
        }
        .encode(&mut out)?;
        Ok(out)
    }

    /// Parses and verifies a wire checkpoint against the pinned key. A
    /// checkpoint whose sequence range ends past `u64::MAX` is `Invalid`.
    pub fn verify(body: &[u8], key: &MlDsa65Public) -> Result<Self> {
        let cp = Checkpoint::decode(body)?;
        // Every reader computes `first_seq + tree_size`; the key holder
        // signs whatever it likes.
        if cp.first_seq.checked_add(cp.tree_size).is_none() {
            return Err(CoreError::Invalid);
        }
        if !kdf::ct_eq(&cp.key_id, &key.key_id()) {
            return Err(CoreError::UntrustedKey);
        }
        key.verify(&cp.to_signed_message(), CHECKPOINT_SIG_CONTEXT, cp.signature)?;
        Ok(Self {
            feed_id: cp.feed_id,
            epoch: cp.epoch,
            first_seq: cp.first_seq,
            tree_size: cp.tree_size,
            root: cp.root,
            time_ms: cp.time_ms,
            key_id: cp.key_id,
            signature: cp.signature.to_vec(),
        })
    }

    /// Parses a wire checkpoint WITHOUT checking its signature: only for a
    /// party that stores data keyed by the checkpoint and verifies
    /// something else bound to it (the Vitrine checks witness
    /// cosignatures). Clients use [`SignedCheckpoint::verify`].
    pub fn decode_unverified(body: &[u8]) -> Result<Self> {
        let cp = Checkpoint::decode(body)?;
        Ok(Self {
            feed_id: cp.feed_id,
            epoch: cp.epoch,
            first_seq: cp.first_seq,
            tree_size: cp.tree_size,
            root: cp.root,
            time_ms: cp.time_ms,
            key_id: cp.key_id,
            signature: cp.signature.to_vec(),
        })
    }

    /// Short digest used in gossip ("comparaison des têtes").
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        kdf::sha256(&[
            b"qxp/checkpoint-digest/v1",
            &self.feed_id.to_be_bytes(),
            &self.epoch.to_be_bytes(),
            &self.first_seq.to_be_bytes(),
            &self.tree_size.to_be_bytes(),
            &self.root,
        ])
    }
}

/// Domain separation of witness cosignatures of feed checkpoints (distinct
/// from those of log heads).
pub const FEED_COSIGNATURE_CONTEXT: &[u8] = b"qxp/feed-cosignature/v1";
/// FIPS 204 context string of feed checkpoint cosignatures.
pub const FEED_COSIGNATURE_SIG_CONTEXT: &[u8] = b"qxp.2 feed witness";

/// Message a witness signs for a feed checkpoint it verified: the feed key
/// (its id), the tree head of the epoch, and the witness's own clock.
#[must_use]
pub fn feed_cosigned_message(cp: &SignedCheckpoint, time_ms: u64) -> Vec<u8> {
    let mut out = FEED_COSIGNATURE_CONTEXT.to_vec();
    out.extend_from_slice(&cp.key_id);
    out.extend_from_slice(&cp.feed_id.to_be_bytes());
    out.extend_from_slice(&cp.epoch.to_be_bytes());
    out.extend_from_slice(&cp.first_seq.to_be_bytes());
    out.extend_from_slice(&cp.tree_size.to_be_bytes());
    out.extend_from_slice(&cp.root);
    out.extend_from_slice(&time_ms.to_be_bytes());
    out
}

/// The `FEED_COSIGNATURE` body of a witness cosignature of `cp`, as the
/// witness answers it (JSON: its whole key, the signature in base64).
pub fn feed_cosignature(cp: &SignedCheckpoint, cosig: &crate::translog::CosignatureJson) -> Result<[u8; FEED_COSIGNATURE_LEN]> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let witness = b64.decode(cosig.witness.trim()).map_err(|_| CoreError::Invalid)?;
    let signature = b64.decode(cosig.signature.trim()).map_err(|_| CoreError::Invalid)?;
    let body = FeedCosignature {
        feed_id: cp.feed_id,
        epoch: cp.epoch,
        tree_size: cp.tree_size,
        witness: MlDsa65Public::from_bytes(&witness)?.key_id(),
        time_ms: cosig.time_ms,
        signature: &signature,
    };
    Ok(body.encode()?)
}

/// Server-side signer.
pub struct CheckpointSigner {
    key: MlDsa65Key,
}

impl CheckpointSigner {
    #[must_use]
    pub fn new(key: MlDsa65Key) -> Self {
        Self { key }
    }

    #[must_use]
    pub fn public(&self) -> [u8; crate::sig::MLDSA65_PK_LEN] {
        self.key.public()
    }

    /// Signs a tree head.
    pub fn sign(
        &self,
        feed_id: u32,
        epoch: u64,
        first_seq: u64,
        tree_size: u64,
        root: [u8; 32],
        time_ms: u64,
    ) -> Result<SignedCheckpoint> {
        let message = Checkpoint::signed_message(feed_id, epoch, first_seq, tree_size, &root, time_ms);
        let signature = self.key.sign(&message, CHECKPOINT_SIG_CONTEXT)?;
        debug_assert_eq!(signature.len(), MLDSA65_SIG_LEN);
        Ok(SignedCheckpoint {
            feed_id,
            epoch,
            first_seq,
            tree_size,
            root,
            time_ms,
            key_id: self.key.key_id(),
            signature: signature.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_sign_verify_and_reject_other_key_or_field() {
        let signer = CheckpointSigner::new(MlDsa65Key::generate().unwrap());
        let public = MlDsa65Public::from_bytes(&signer.public()).unwrap();
        let cp = signer.sign(1, 7, 100, 42, [9; 32], 123_456).unwrap();
        let body = cp.encode().unwrap();
        let verified = SignedCheckpoint::verify(&body, &public).unwrap();
        assert_eq!(verified, cp);

        // Any field change breaks the signature.
        for offset in [0usize, 4, 12, 20, 28, 60] {
            let mut bad = body;
            bad[offset] ^= 0x01;
            assert!(SignedCheckpoint::verify(&bad, &public).is_err(), "offset {offset}");
        }
        // A checkpoint signed by another key is refused even if valid.
        let other = CheckpointSigner::new(MlDsa65Key::generate().unwrap());
        let foreign = other.sign(1, 7, 100, 42, [9; 32], 123_456).unwrap();
        assert_eq!(
            SignedCheckpoint::verify(&foreign.encode().unwrap(), &public),
            Err(CoreError::UntrustedKey)
        );
    }
}

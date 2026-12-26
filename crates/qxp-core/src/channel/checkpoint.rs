//! Signed channel checkpoints and their witness cosignatures.
//!
//! Checkpoint: `version ‖ channel_id ‖ tree_size:u64 ‖ root ‖ time_ms:u64 ‖
//! key_id ‖ signature`, ML-DSA-65 by the Poste checkpoint key over
//! `"qxp/channel-checkpoint/v1" ‖ channel_id ‖ tree_size ‖ root ‖ time_ms`.
//! Cosignature: `version ‖ witness key_id ‖ time_ms:u64 ‖ signature`, over
//! `"qxp/channel-cosignature/v1" ‖ checkpoint key_id ‖ channel_id ‖
//! tree_size ‖ root ‖ witness time_ms`.
//!
//! On the feed connection a channel checkpoint travels as a `CHECKPOINT`
//! body under the channel's `feed_id`, with epoch and first sequence 0;
//! the channel id is not sent, the reader puts back the one it pins, so a
//! checkpoint of another channel fails its signature.

use qxp_wire::body::Checkpoint as WireCheckpoint;

use super::ChannelId;
use crate::sig::{MlDsa65Key, MlDsa65Public, MLDSA65_SIG_LEN};
use crate::{kdf, CoreError, Result};

const VERSION: u8 = 1;
pub const CHECKPOINT_DOMAIN: &[u8] = b"qxp/channel-checkpoint/v1";
pub const CHECKPOINT_SIG_CONTEXT: &[u8] = b"qxp.2 channel checkpoint";
pub const COSIGNATURE_DOMAIN: &[u8] = b"qxp/channel-cosignature/v1";
pub const COSIGNATURE_SIG_CONTEXT: &[u8] = b"qxp.2 channel witness";
pub const CHECKPOINT_LEN: usize = 1 + 32 + 8 + 32 + 8 + 32 + MLDSA65_SIG_LEN;
pub const COSIGNATURE_LEN: usize = 1 + 32 + 8 + MLDSA65_SIG_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelCheckpoint {
    pub channel: ChannelId,
    pub tree_size: u64,
    pub root: [u8; 32],
    pub time_ms: u64,
    /// SHA-256 of the signing key.
    pub key_id: [u8; 32],
    pub signature: Vec<u8>,
}

fn take<const N: usize>(bytes: &[u8], at: &mut usize) -> Result<[u8; N]> {
    let end = *at + N;
    let out = bytes.get(*at..end).ok_or(CoreError::Invalid)?.try_into().map_err(|_| CoreError::Invalid)?;
    *at = end;
    Ok(out)
}

impl ChannelCheckpoint {
    #[must_use]
    pub fn signed_message(channel: &ChannelId, tree_size: u64, root: &[u8; 32], time_ms: u64) -> Vec<u8> {
        let mut out = CHECKPOINT_DOMAIN.to_vec();
        out.extend_from_slice(&channel.0);
        out.extend_from_slice(&tree_size.to_be_bytes());
        out.extend_from_slice(root);
        out.extend_from_slice(&time_ms.to_be_bytes());
        out
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CHECKPOINT_LEN);
        out.push(VERSION);
        out.extend_from_slice(&self.channel.0);
        out.extend_from_slice(&self.tree_size.to_be_bytes());
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.time_ms.to_be_bytes());
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses a checkpoint without checking its signature.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CHECKPOINT_LEN {
            return Err(CoreError::Invalid);
        }
        if bytes[0] != VERSION {
            return Err(CoreError::Unsupported);
        }
        let mut at = 1;
        let channel = ChannelId(take(bytes, &mut at)?);
        let tree_size = u64::from_be_bytes(take(bytes, &mut at)?);
        let root = take(bytes, &mut at)?;
        let time_ms = u64::from_be_bytes(take(bytes, &mut at)?);
        let key_id = take(bytes, &mut at)?;
        Ok(Self { channel, tree_size, root, time_ms, key_id, signature: bytes[at..].to_vec() })
    }

    /// The `CHECKPOINT` body of this checkpoint under `feed_id`.
    pub fn to_wire(&self, feed_id: u32) -> Result<[u8; qxp_wire::body::CHECKPOINT_LEN]> {
        let mut out = [0u8; qxp_wire::body::CHECKPOINT_LEN];
        WireCheckpoint {
            feed_id,
            epoch: 0,
            first_seq: 0,
            tree_size: self.tree_size,
            root: self.root,
            time_ms: self.time_ms,
            key_id: self.key_id,
            signature: &self.signature,
        }
        .encode(&mut out)?;
        Ok(out)
    }

    /// Reads a `CHECKPOINT` body of the channel feed `feed_id` as a
    /// checkpoint of `channel`, without checking its signature.
    ///
    /// # Errors
    /// `Invalid` for another feed, or an epoch or first sequence other
    /// than 0.
    pub fn from_wire(channel: &ChannelId, feed_id: u32, body: &[u8]) -> Result<Self> {
        let cp = WireCheckpoint::decode(body)?;
        if cp.feed_id != feed_id || cp.epoch != 0 || cp.first_seq != 0 {
            return Err(CoreError::Invalid);
        }
        Ok(Self {
            channel: *channel,
            tree_size: cp.tree_size,
            root: cp.root,
            time_ms: cp.time_ms,
            key_id: cp.key_id,
            signature: cp.signature.to_vec(),
        })
    }

    /// Parses and verifies a checkpoint against the pinned Poste key.
    ///
    /// # Errors
    /// `UntrustedKey` when another key signed it, `BadSignature` when the
    /// signature does not verify.
    pub fn verify(bytes: &[u8], key: &MlDsa65Public) -> Result<Self> {
        let cp = Self::decode(bytes)?;
        if !kdf::ct_eq(&cp.key_id, &key.key_id()) {
            return Err(CoreError::UntrustedKey);
        }
        let message = Self::signed_message(&cp.channel, cp.tree_size, &cp.root, cp.time_ms);
        key.verify(&message, CHECKPOINT_SIG_CONTEXT, &cp.signature)?;
        Ok(cp)
    }
}

/// Poste side: signs channel tree heads.
pub struct ChannelCheckpointSigner {
    key: MlDsa65Key,
}

impl ChannelCheckpointSigner {
    #[must_use]
    pub fn new(key: MlDsa65Key) -> Self {
        Self { key }
    }

    #[must_use]
    pub fn public(&self) -> [u8; crate::sig::MLDSA65_PK_LEN] {
        self.key.public()
    }

    pub fn sign(&self, channel: &ChannelId, tree_size: u64, root: [u8; 32], time_ms: u64) -> Result<ChannelCheckpoint> {
        let message = ChannelCheckpoint::signed_message(channel, tree_size, &root, time_ms);
        let signature = self.key.sign(&message, CHECKPOINT_SIG_CONTEXT)?;
        Ok(ChannelCheckpoint { channel: *channel, tree_size, root, time_ms, key_id: self.key.key_id(), signature: signature.to_vec() })
    }
}

/// A witness's statement that it saw `checkpoint` and that it extends the
/// last channel head the witness cosigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelCosignature {
    pub witness: [u8; 32],
    pub time_ms: u64,
    pub signature: Vec<u8>,
}

impl ChannelCosignature {
    #[must_use]
    pub fn signed_message(cp: &ChannelCheckpoint, time_ms: u64) -> Vec<u8> {
        let mut out = COSIGNATURE_DOMAIN.to_vec();
        out.extend_from_slice(&cp.key_id);
        out.extend_from_slice(&cp.channel.0);
        out.extend_from_slice(&cp.tree_size.to_be_bytes());
        out.extend_from_slice(&cp.root);
        out.extend_from_slice(&time_ms.to_be_bytes());
        out
    }

    pub fn sign(witness: &MlDsa65Key, cp: &ChannelCheckpoint, time_ms: u64) -> Result<Self> {
        let signature = witness.sign(&Self::signed_message(cp, time_ms), COSIGNATURE_SIG_CONTEXT)?;
        Ok(Self { witness: witness.key_id(), time_ms, signature: signature.to_vec() })
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(COSIGNATURE_LEN);
        out.push(VERSION);
        out.extend_from_slice(&self.witness);
        out.extend_from_slice(&self.time_ms.to_be_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != COSIGNATURE_LEN {
            return Err(CoreError::Invalid);
        }
        if bytes[0] != VERSION {
            return Err(CoreError::Unsupported);
        }
        let mut at = 1;
        let witness = take(bytes, &mut at)?;
        let time_ms = u64::from_be_bytes(take(bytes, &mut at)?);
        Ok(Self { witness, time_ms, signature: bytes[at..].to_vec() })
    }

    pub fn verify(&self, witness: &MlDsa65Public, cp: &ChannelCheckpoint) -> Result<()> {
        if !kdf::ct_eq(&self.witness, &witness.key_id()) {
            return Err(CoreError::UntrustedKey);
        }
        witness.verify(&Self::signed_message(cp, self.time_ms), COSIGNATURE_SIG_CONTEXT, &self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::CHECKPOINT_SIG_CONTEXT as FEED_CHECKPOINT_SIG_CONTEXT;

    #[test]
    fn every_field_is_signed_and_feed_signatures_do_not_transfer() {
        let key = MlDsa65Key::from_seed(&[3; 32]);
        let public = MlDsa65Public::from_bytes(&key.public()).unwrap();
        let cp = ChannelCheckpointSigner::new(MlDsa65Key::from_seed(&[3; 32])).sign(&ChannelId([1; 32]), 5, [2; 32], 77).unwrap();
        let bytes = cp.encode();
        assert_eq!(bytes.len(), CHECKPOINT_LEN);
        assert_eq!(ChannelCheckpoint::verify(&bytes, &public).unwrap(), cp);
        for offset in [1, 33, 41, 73, 81, 113, CHECKPOINT_LEN - 1] {
            let mut bad = bytes.clone();
            bad[offset] ^= 1;
            assert!(ChannelCheckpoint::verify(&bad, &public).is_err(), "offset {offset}");
        }
        let mut version = bytes.clone();
        version[0] = 2;
        assert_eq!(ChannelCheckpoint::decode(&version), Err(CoreError::Unsupported));

        // The same message under the feed checkpoint context does not verify.
        let message = ChannelCheckpoint::signed_message(&cp.channel, 5, &[2; 32], 77);
        let feed_sig = key.sign(&message, FEED_CHECKPOINT_SIG_CONTEXT).unwrap();
        let forged = ChannelCheckpoint { signature: feed_sig.to_vec(), ..cp.clone() };
        assert_eq!(ChannelCheckpoint::verify(&forged.encode(), &public), Err(CoreError::BadSignature));

        let witness = MlDsa65Key::from_seed(&[4; 32]);
        let cosig = ChannelCosignature::sign(&witness, &cp, 99).unwrap();
        assert_eq!(ChannelCosignature::decode(&cosig.encode()).unwrap(), cosig);
        let witness_public = MlDsa65Public::from_bytes(&witness.public()).unwrap();
        cosig.verify(&witness_public, &cp).unwrap();
        let other = ChannelCheckpoint { tree_size: 6, ..cp };
        assert_eq!(cosig.verify(&witness_public, &other), Err(CoreError::BadSignature));
        assert_eq!(cosig.verify(&public, &other), Err(CoreError::UntrustedKey));
    }

    #[test]
    fn wire_form_round_trips_and_binds_the_pinned_channel() {
        let key = MlDsa65Key::from_seed(&[3; 32]);
        let public = MlDsa65Public::from_bytes(&key.public()).unwrap();
        let cp = ChannelCheckpointSigner::new(key).sign(&ChannelId([1; 32]), 5, [2; 32], 77).unwrap();
        let wire = cp.to_wire(9).unwrap();
        let back = ChannelCheckpoint::from_wire(&cp.channel, 9, &wire).unwrap();
        assert_eq!(back, cp);
        ChannelCheckpoint::verify(&back.encode(), &public).unwrap();
        // Another channel pinned by the reader: the signature fails.
        let other = ChannelCheckpoint::from_wire(&ChannelId([4; 32]), 9, &wire).unwrap();
        assert_eq!(ChannelCheckpoint::verify(&other.encode(), &public), Err(CoreError::BadSignature));
        assert_eq!(ChannelCheckpoint::from_wire(&cp.channel, 1, &wire), Err(CoreError::Invalid));
        for offset in [4, 12] {
            let mut bad = wire;
            bad[offset + 7] = 1;
            assert_eq!(ChannelCheckpoint::from_wire(&cp.channel, 9, &bad), Err(CoreError::Invalid), "offset {offset}");
        }
        assert!(ChannelCheckpoint::from_wire(&cp.channel, 9, &wire[1..]).is_err());
    }
}

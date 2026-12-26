//! The default read-only public channel: a Merkle log of signed entries.
//!
//! The channel root is an offline SLH-DSA-SHA2-128s key; it signs the
//! genesis, moderator certificates (each certifies one ML-DSA-44 key),
//! revocations and removals. Moderators sign posts and removals of their own
//! posts. Entries are cut into leaves of at most [`LEAF_MAX_LEN`] bytes and
//! appended to an RFC 9162 tree whose heads the Poste signs (ML-DSA-65) and
//! witnesses cosign. A reader holds every leaf from index 0, so recomputing
//! the root from its frontier proves that a new checkpoint extends the last
//! verified one; [`ChannelVerifier`] applies an entry only once a cosigned
//! checkpoint covers it.
//!
//! Every signed type has its own FIPS 204/205 context string and its own
//! domain prefix in the signed message, distinct from feed checkpoints and
//! the transparency log, and the channel id is inside every signed message.

mod checkpoint;
mod entry;
mod keyfile;
mod log;
mod snapshot;
mod verify;

pub use checkpoint::{
    ChannelCheckpoint, ChannelCheckpointSigner, ChannelCosignature, CHECKPOINT_DOMAIN, CHECKPOINT_LEN,
    CHECKPOINT_SIG_CONTEXT, COSIGNATURE_DOMAIN, COSIGNATURE_LEN, COSIGNATURE_SIG_CONTEXT,
};
pub use entry::{
    envelope_of_leaf, leaf_of_envelope, split_into_leaves, ChannelText, DisplayName, EntryBody, EntryError, EntryKind, Genesis, Leaf, ModeratorCert,
    ModeratorRevoke, Post, RevokeReason, Retract, RootRetract, Sealed, SealedBytes, SignedEntry, ENTRY_DOMAIN, ENTRY_VERSION,
    LEAF_HEADER_LEN, LEAF_MAX_LEN, LEAF_MAX_PAYLOAD, MAX_ENTRY_LEN, MAX_NAME_LEN, MAX_PARTS,
    MAX_SEALED_LEN, MAX_TEXT_LEN,
};
pub use keyfile::{
    seal_moderator, seal_root, KeyFile, KeyFileCosts, KeyFileKind, DEFAULT_COSTS, KEY_FILE_MAGIC, KEY_FILE_VERSION,
    MIN_PASSPHRASE_CHARS,
};
pub use log::{Accepted, ChannelLog};
pub use snapshot::{SNAPSHOT_MAGIC, SNAPSHOT_VERSION};
pub use verify::{
    ChannelDiagnostics, ChannelEvent, ChannelFault, ChannelTrust, ChannelUpdate, ChannelVerifier, CHANNEL_FRESH_MS,
    CHANNEL_HEARTBEAT_MS, MAX_MODERATORS, MAX_UPDATE_LEAVES,
};

use serde::{Deserialize, Serialize};

use crate::kdf;
use crate::sig::SLHDSA_PK_LEN;

/// Domain prefix of the channel id.
pub const CHANNEL_ID_DOMAIN: &[u8] = b"qxp/channel-id/v1";

/// `SHA-256("qxp/channel-id/v1" ‖ root public key)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChannelId(pub [u8; 32]);

impl ChannelId {
    #[must_use]
    pub fn of_root(root: &[u8; SLHDSA_PK_LEN]) -> Self {
        Self(kdf::sha256(&[CHANNEL_ID_DOMAIN, root]))
    }
}

/// SHA-256 of a moderator's encoded ML-DSA-44 verifying key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ModeratorId(pub [u8; 32]);

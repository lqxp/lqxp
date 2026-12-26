//! Call media protection: SFrame keys per device entry from the MLS
//! exporter ([`keys`]), ML-DSA-44 frame authentication ([`auth`]), the
//! sealed signalling the Studio relays between members ([`signal`]), and
//! the ringing and answering of a call over the conversation ([`machine`]).
//!
//! SFrame alone lets any member forge the frames of any other member
//! (RFC 9605 §7.2): every member can derive every sender key. Each entry
//! therefore announces a fresh ML-DSA-44 statement key signed by its MLS
//! leaf key, and signs the digests of the frames it sent every second.

pub mod auth;
pub mod closed;
pub mod host;
pub mod keys;
pub mod live;
pub mod machine;
pub mod signal;

use thiserror::Error;

use crate::mls::Provider;
use crate::Result;

pub use auth::{
    frame_digest, Announcement, CallAlarm, DigestList, FrameCheck, FrameSigner, FrameVerifier, LayerId,
    SignedAnnouncement, Statement, StatementBundle, VerifiedEntry, VerifierDiagnostics, VerifyState,
    ANNOUNCEMENT_DOMAIN, ANNOUNCEMENT_LEN, MAX_BUNDLE_LEN, MAX_LAYERS, MAX_RECORD_LEN, PEER_BINDING_DOMAIN, STATEMENT_CONTEXT,
    STATEMENT_DOMAIN, STATEMENT_PERIOD_MS, STATEMENT_TIMEOUT_MS,
};
pub use keys::{
    parse_header, BaseKey, CallRef, EntryNonce, Kid, ReceivedFrame, ReceiverDiagnostics, ReceiverKeys, SenderEntry,
    MAX_CTR, MAX_UNVERIFIED, REPLAY_WINDOW, SFRAME_SUITE,
};
pub use signal::{CallCap, CallNonce, Signal, SignalKind, SignalReceiver, SignalSender, MAX_SIGNAL_PAYLOAD};

/// The MLS group a call belongs to: a 1:1 conversation or a group of the
/// group engine.
pub trait CallGroup {
    fn epoch(&self) -> u64;
    fn own_leaf(&self) -> u32;
    /// `MLS-Exporter(label, context_hash || suffix, 32)`.
    fn export_with(&self, provider: &Provider, label: &str, suffix: &[u8]) -> Result<[u8; 32]>;
    /// Encoded ML-DSA-44 signature key of `leaf` in the current epoch.
    fn leaf_signature_key(&self, leaf: u32) -> Option<Vec<u8>>;
}

/// Signs with this device's leaf key in the call's group.
pub trait LeafSigner {
    fn sign_with_leaf_key(&self, message: &[u8]) -> Result<Vec<u8>>;
}

/// Why call input was refused. Static, no peer data.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    #[error("malformed call data")]
    Malformed,
    #[error("unknown format version")]
    UnknownVersion,
    #[error("no key for this key id")]
    UnknownKid,
    #[error("frame replayed or too old")]
    Replayed,
    #[error("frame authentication failed")]
    AuthFailed,
    #[error("key id already held by another entry")]
    KidCollision,
    #[error("limit reached")]
    Full,
    #[error("announcement of another epoch")]
    EpochMismatch,
    #[error("leaf not in the group")]
    NotMember,
    #[error("signature verification failed")]
    BadSignature,
    #[error("announcement does not match its key id")]
    Inconsistent,
    #[error("counter not increasing")]
    CounterOrder,
    #[error("frame of another member than the stream's")]
    WrongSender,
}

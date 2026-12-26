//! A hostile relay for tests: with the `hostile` feature, Pons can be told
//! to tamper with what it forwards the way a malicious relay could, so that
//! client tests prove each attack is detected or survived. Never built into
//! `qxp` (the feature is enabled only by this crate's own tests).

use std::collections::HashMap;

use str0m::media::Mid;

use crate::relay::{MemberId, StreamId};

/// What the relay does to the media and data-channel messages it forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Adds a random frame of the same length after every 5th frame.
    Inject,
    /// Sends every frame twice.
    Replay,
    /// Sends each frame with a random payload no datagram can hold.
    Oversize,
    /// Swaps every two frames of a stream.
    Reorder,
    /// Drops every 3rd video frame.
    DropVideo,
    /// Sends each video frame as if it were of another simulcast layer.
    SwapLayers,
    /// Sends each frame on another sender's stream of the same kind.
    SwapSenders,
    /// Drops every data-channel message (frame statements).
    DropStatements,
    /// Sends every data-channel message twice, and the one before again.
    ReplayStatements,
    /// Says another member sent each data-channel message.
    RewritePeer,
}

#[derive(Default)]
pub(crate) struct HostileState {
    pub(crate) fault: Option<Fault>,
    pub(crate) frames: u64,
    pub(crate) held: HashMap<StreamId, (MemberId, Mid, crate::relay::Unit)>,
    pub(crate) last_channel: HashMap<MemberId, Vec<u8>>,
}

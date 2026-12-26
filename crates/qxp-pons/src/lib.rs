//! Pons, the media relay of qxp.2 calls.
//!
//! Every call goes through Pons: members reach it over our TURN server
//! (relay-only browsers) or directly, it terminates DTLS-SRTP per hop and
//! forwards RTP payloads, which are SFrame ciphertexts it cannot open, plus
//! the members' data-channel messages (frame statements). It holds no media
//! key and keeps everything in memory.
//!
//! Nothing here logs. The UDP source of a member is kept only to route its
//! next datagrams back to it, and is forgotten when the member leaves.

#![forbid(unsafe_code)]

pub mod budget;
#[cfg(feature = "hostile")]
pub mod hostile;
pub mod native;
pub mod relay;
pub mod sdp_policy;
pub mod turn;
pub mod udp;

pub use budget::{Layer, MediaMask};
pub use relay::{Admitted, CallKey, LayerChoice, MemberId, PeerNo, Pons, PonsConfig, RosterLine, StreamId, TrackKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PonsError {
    #[error("the relay is at its call limit")]
    CapacityFull,
    #[error("the call has its maximum number of members")]
    SessionFull,
    #[error("this peer number is already in the call")]
    DuplicatePeer,
    #[error("unknown member")]
    UnknownMember,
    #[error("the member already negotiated")]
    AlreadyNegotiated,
    #[error("SDP too large")]
    SdpTooLarge,
    #[error("SDP refused: {0}")]
    SdpPolicy(&'static str),
    #[error("SDP does not parse or cannot be answered")]
    SdpParse,
    #[error("TURN secret shorter than 32 bytes")]
    WeakSecret,
    #[error("operating system random generator failed")]
    Random,
    #[error("DTLS certificate generation failed")]
    Crypto,
    #[error("invalid relay configuration")]
    Config,
    #[error("socket error")]
    Io,
}

/// What Pons refused, dropped or forwarded since it started. No entry
/// names a member, a call or an address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub members: u64,
    pub budget_used_kbps: u64,
    pub refused_capacity: u64,
    pub refused_session_full: u64,
    pub refused_duplicate_peer: u64,
    pub refused_offers: u64,
    pub expired: u64,
    pub oversize: u64,
    pub malformed: u64,
    pub unknown_source: u64,
    pub stun_unknown_user: u64,
    pub not_accepted: u64,
    pub rejected_input: u64,
    /// Sessions ended, or datagrams dropped, because the WebRTC stack
    /// panicked on them. Never expected: each one is a bug to report.
    pub stack_faults: u64,
    pub transmit_dropped: u64,
    pub send_errors: u64,
    pub unknown_stream: u64,
    pub unknown_codec: u64,
    pub no_free_slot: u64,
    pub roster_dropped: u64,
    pub random_failures: u64,
    pub channel_oversize: u64,
    pub channel_dropped: u64,
    pub rtp_forwarded: u64,
    /// RTP packets taken from members, by track kind.
    pub rtp_in_audio: u64,
    pub rtp_in_video: u64,
    /// Video packets sent to receivers.
    pub rtp_forwarded_video: u64,
    /// Copies not sent because the receiver chose another layer or none.
    pub layer_skipped: u64,
    /// Keyframes asked of senders when a receiver starts on their stream.
    pub keyframes_requested: u64,
    /// Receivers moved from one simulcast layer of a stream to another.
    pub layer_switches: u64,
    /// Of those, switches whose timestamps would have jumped by more than
    /// one second without rebasing (the layers had different RTP bases).
    pub layer_ts_rebased: u64,
    pub channel_forwarded: u64,
    /// Sending lines refused because the member was not admitted for
    /// that media (a broadcast viewer, a room listener, audio only).
    pub refused_sources: u64,
    /// Data-channel messages of members admitted to send nothing.
    pub channel_refused: u64,
    /// Receive and send system calls on the relay socket.
    pub recv_calls: u64,
    pub send_calls: u64,
    /// Native connections whose token was unknown, wrong or already used.
    pub native_refused: u64,
    /// Native connections closed before their `HELLO` to make room: too
    /// many were waiting for it.
    pub native_pending_evicted: u64,
    /// Native connections that did not start with a well-formed `HELLO` in
    /// time, or closed before it.
    pub native_no_hello: u64,
    /// Native members closed for a record that broke the format or rules.
    pub native_malformed: u64,
    /// Records a native connection could not take in time.
    pub native_dropped: u64,
    /// Native video frames not sent to WebRTC receivers (no packetizer).
    pub native_video_to_webrtc: u64,
}

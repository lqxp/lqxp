//! Call control inside a conversation (content type `CallEvent`, body
//! schema 1): ringing, answers and hang-ups travel as ordinary MLS
//! messages, so the Poste cannot tell them from text.

use prost::Message;

/// `CallMessage.kind` values.
pub mod call_kind {
    pub const INVITE: u32 = 1;
    pub const ACCEPT: u32 = 2;
    pub const DECLINE: u32 = 3;
    pub const CANCEL: u32 = 4;
    pub const LEAVE: u32 = 5;
    /// Group calls: host controls (`call::host`).
    pub const JOIN_REQUEST: u32 = 6;
    pub const ADMIT: u32 = 7;
    pub const DENY: u32 = 8;
    pub const MUTE_ALL: u32 = 9;
    pub const REMOVE: u32 = 10;
    /// Closed group calls (`call::closed`): a member's request key, and
    /// the capability a host seals to it.
    pub const KEY_REQUEST: u32 = 11;
    pub const KEY_GRANT: u32 = 12;
}

#[derive(Clone, PartialEq, Message)]
pub struct CallMessage {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// Nonce of the call capability, 32 bytes; invitations only.
    #[prost(bytes = "vec", tag = "2")]
    pub nonce: Vec<u8>,
    /// Call reference, 32 bytes; every kind but the invitation.
    #[prost(bytes = "vec", tag = "3")]
    pub call_ref: Vec<u8>,
    /// Media mask of the invitation (audio 1, video 2, screen 4).
    #[prost(uint32, tag = "4")]
    pub media: u32,
    /// How long the invitation rings, counted from `AppMessage.sent_at_ms`.
    #[prost(uint32, tag = "5")]
    pub ring_ms: u32,
    /// Epoch whose exporter derives the capability; invitations only.
    #[prost(uint64, tag = "6")]
    pub epoch: u64,
    /// Member a host control names (`MemberRef`, 32 bytes): admit, deny
    /// and remove only.
    #[prost(bytes = "vec", tag = "7")]
    pub member: Vec<u8>,
    /// The call has a waiting room; group invitations only.
    #[prost(bool, tag = "8")]
    pub waiting_room: bool,
    /// Key request: the X-Wing public key. Key grant: the sealed
    /// capability.
    #[prost(bytes = "vec", tag = "9")]
    pub key: Vec<u8>,
    /// Feed position of the removal the key is for (0: none yet); key
    /// requests and grants only.
    #[prost(uint64, tag = "10")]
    pub rotation: u64,
    /// Key grant: the request it answers (`call::closed::request_id`).
    #[prost(bytes = "vec", tag = "11")]
    pub request: Vec<u8>,
}

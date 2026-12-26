//! Objects of the Poste plane: references to encrypted objects and the
//! content of invitation objects.

use prost::Message;

/// Reference to an encrypted object.
#[derive(Clone, PartialEq, Message)]
pub struct ObjectRefMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub read_cap: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub key: Vec<u8>,
    #[prost(uint32, tag = "4")]
    pub class: u32,
    #[prost(bytes = "vec", tag = "5")]
    pub digest: Vec<u8>,
}

/// Content of an invitation object.
#[derive(Clone, PartialEq, Message)]
pub struct InvitePayload {
    #[prost(bytes = "vec", tag = "1")]
    pub key_package: Vec<u8>,
    #[prost(string, tag = "2")]
    pub display_name: String,
}

/// Reply of an invitee, sealed under the invitation reply key.
#[derive(Clone, PartialEq, Message)]
pub struct InviteReply {
    #[prost(message, optional, tag = "1")]
    pub welcome: Option<ObjectRefMsg>,
    #[prost(string, tag = "2")]
    pub display_name: String,
}

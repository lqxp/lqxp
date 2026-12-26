//! Protobuf messages of `qxp.2` (Protobuf for control
//! messages; every application message carries its content
//! type and schema inside the ciphertext). Field numbers are never reused;
//! removed fields become `reserved`.
//!
//! The schemas live here (prost derive) and are shared by every client
//! through this crate (natively and in WebAssembly), so there is no second
//! hand-written implementation to keep in sync.
//!
//! One module per plane or subsystem (`app`, `poste`, `guichet`,
//! `concordia`, `calls`); every message is re-exported here, so callers use
//! `crate::proto::X`.

use prost::Message;

mod app;
mod calls;
mod concordia;
mod guichet;
mod poste;

pub use app::*;
pub use calls::*;
pub use guichet::*;
pub use poste::*;

/// Decodes a bounded Protobuf body.
pub fn decode<M: Message + Default>(bytes: &[u8]) -> crate::Result<M> {
    M::decode(bytes).map_err(|_| crate::CoreError::Invalid)
}

/// Encodes a Protobuf message.
#[must_use]
pub fn encode<M: Message>(message: &M) -> Vec<u8> {
    message.encode_to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_are_tolerated_and_round_trip() {
        let msg = AppMessage {
            schema: APP_SCHEMA,
            body: b"salut".to_vec(),
            msg_id: vec![1; 16],
            sent_at_ms: 42,
            feed_head: Some(FeedHead { feed_id: 1, epoch: 2, tree_size: 3, root: vec![4; 32] }),
            log_head: Some(LogHeadMsg { tree_size: 5, root: vec![6; 32] }),
            content_code: 1,
            content_schema: 2,
            counter: 7,
            receipt: None,
            accepts: ACCEPTS_WRITTEN,
        };
        let mut bytes = encode(&msg);
        // Append an unknown field (tag 99, varint): must be ignored.
        bytes.extend_from_slice(&[0x98, 0x06, 0x01]);
        let back: AppMessage = decode(&bytes).unwrap();
        assert_eq!(back, msg);
        assert!(decode::<AppMessage>(&[0xff, 0xff, 0xff]).is_err());
    }

    /// A field number listed for a `oneof` without a variant of its own
    /// makes prost panic on four bytes of anyone (found by fuzzing).
    #[test]
    fn no_field_number_panics_in_a_choice() {
        fn every_number<M: Message + Default>() {
            for number in 1u32..=64 {
                for wire_type in 0u32..=5 {
                    let mut bytes = Vec::new();
                    prost::encoding::encode_varint(u64::from(number << 3 | wire_type), &mut bytes);
                    bytes.extend_from_slice(&[0; 9]);
                    let _ = decode::<M>(&bytes);
                }
            }
        }
        every_number::<AccountRequest>();
        every_number::<AccountReply>();
        every_number::<RecoveryRequest>();
        every_number::<ChecklistMsg>();
        every_number::<EventMsg>();
        every_number::<SharedNoteMsg>();
        every_number::<WhiteboardOpMsg>();
        every_number::<GroupEventMsg>();
    }
}

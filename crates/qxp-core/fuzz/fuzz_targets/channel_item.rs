#![no_main]
//! What a channel reader takes from the feed connection: the leaf in an
//! `ITEM` envelope and the channel checkpoint in a `CHECKPOINT` body.
//! Each has one accepted encoding: what is accepted re-encodes to the same
//! bytes, and a checkpoint is accepted only for the reader's feed with
//! epoch and first sequence 0.
use libfuzzer_sys::fuzz_target;
use qxp_core::channel::{envelope_of_leaf, leaf_of_envelope, ChannelCheckpoint, ChannelId, Leaf, LEAF_MAX_LEN};
use qxp_wire::body::{Checkpoint, Item};

const FEED: u32 = 2;

fuzz_target!(|data: &[u8]| {
    if let Ok(item) = Item::decode(data) {
        let envelope: &[u8; LEAF_MAX_LEN] = item.envelope.try_into().unwrap();
        if let Ok(leaf) = leaf_of_envelope(envelope) {
            assert!(Leaf::decode(leaf).is_ok());
            assert_eq!(&envelope_of_leaf(leaf).unwrap(), envelope);
        }
    }
    if let Ok(envelope) = <&[u8; LEAF_MAX_LEN]>::try_from(data) {
        if let Ok(leaf) = leaf_of_envelope(envelope) {
            assert_eq!(&envelope_of_leaf(leaf).unwrap(), envelope);
        }
    }
    if let Ok(cp) = ChannelCheckpoint::from_wire(&ChannelId([7; 32]), FEED, data) {
        let wire = Checkpoint::decode(data).unwrap();
        assert!(wire.feed_id == FEED && wire.epoch == 0 && wire.first_seq == 0);
        assert_eq!(&cp.to_wire(FEED).unwrap()[..], data);
    }
});

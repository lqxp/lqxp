#![no_main]
//! Channel checkpoints and witness cosignatures: a decoded one re-encodes
//! byte for byte; only the pinned key's signature verifies.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qxp_core::channel::{ChannelCheckpoint, ChannelCosignature, CHECKPOINT_LEN, COSIGNATURE_LEN};
use qxp_core::sig::{MlDsa65Key, MlDsa65Public};

fn key() -> &'static MlDsa65Public {
    static KEY: OnceLock<MlDsa65Public> = OnceLock::new();
    KEY.get_or_init(|| MlDsa65Public::from_bytes(&MlDsa65Key::from_seed(&[0x50; 32]).public()).unwrap())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(cp) = ChannelCheckpoint::decode(data) {
        assert_eq!(data.len(), CHECKPOINT_LEN);
        assert_eq!(cp.encode(), data);
        if let Ok(verified) = ChannelCheckpoint::verify(data, key()) {
            assert_eq!(verified, cp);
            assert_eq!(cp.key_id, key().key_id());
        }
    }
    if let Ok(cosig) = ChannelCosignature::decode(data) {
        assert_eq!(data.len(), COSIGNATURE_LEN);
        assert_eq!(cosig.encode(), data);
    }
});

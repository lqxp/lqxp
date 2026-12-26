#![no_main]
//! Wire checkpoints against the pinned key of the version-1 fixtures: a
//! checkpoint that verifies re-encodes to the same bytes, and a key from
//! the configuration parses only at its exact length.
mod offline;

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use qxp_core::checkpoint::SignedCheckpoint;
use qxp_core::sig::{MlDsa65Public, MLDSA65_PK_LEN};

fn key() -> &'static MlDsa65Public {
    static KEY: OnceLock<MlDsa65Public> = OnceLock::new();
    KEY.get_or_init(|| MlDsa65Public::from_bytes(&B64.decode(offline::config().checkpoint_key).unwrap()).unwrap())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(cp) = SignedCheckpoint::verify(data, key()) {
        assert_eq!(cp.encode().unwrap().as_slice(), data);
        assert_eq!(cp.key_id, key().key_id());
    }
    if let Ok(k) = MlDsa65Public::from_bytes(data) {
        assert_eq!(data.len(), MLDSA65_PK_LEN);
        assert_eq!(k.bytes().as_slice(), data);
    }
});

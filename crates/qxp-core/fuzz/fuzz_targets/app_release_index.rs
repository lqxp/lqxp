#![no_main]
//! Signed app release index (`"QXRI"` version 1) and the updater state:
//! what our server serves to the app updater. Decoding is canonical, the
//! limits hold, and nothing verifies without the root's signature chain.

use libfuzzer_sys::fuzz_target;
use qxp_core::release::{IndexFault, SignedIndex, MAX_ARTIFACTS, MAX_ARTIFACT_SIZE, MAX_INDEX_LEN};
use qxp_core::update::UpdateState;

/// A root key that certified nothing.
const ROOT: [u8; 32] = [0; 32];

fuzz_target!(|data: &[u8]| {
    if let Ok(index) = SignedIndex::decode(data) {
        assert!(data.len() <= MAX_INDEX_LEN);
        let body = &index.body;
        assert!((index.has_unknown() || !body.artifacts.is_empty()) && body.artifacts.len() <= MAX_ARTIFACTS);
        assert!(body.artifacts.windows(2).all(|w| w[0].platform < w[1].platform), "two encodings of one index");
        assert!(body.artifacts.iter().all(|a| a.size > 0 && a.size <= MAX_ARTIFACT_SIZE));
        assert_eq!(SignedIndex::decode(data).map(|i| i.digest()), Ok(index.digest()));
        assert_eq!(index.verify(&ROOT, 0), Err(IndexFault::BadSignature));
    }
    if let Ok(state) = UpdateState::decode(data) {
        assert_eq!(UpdateState::decode(&state.encode().unwrap()), Ok(state));
    }
});

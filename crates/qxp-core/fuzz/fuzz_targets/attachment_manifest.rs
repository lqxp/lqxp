#![no_main]
use libfuzzer_sys::fuzz_target;
use qxp_core::attachment::{ChunkIndex, Manifest, ReplicaIndex, MANIFEST_MAX_LEN};

fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = Manifest::decode(data) {
        // Accepted input is canonical: it re-encodes to the same bytes.
        assert!(data.len() <= MANIFEST_MAX_LEN);
        assert_eq!(manifest.encode().as_slice(), data);
        let last = ChunkIndex::new(manifest.chunk_count().get() - 1);
        let top = ReplicaIndex::new(manifest.replicas().get() - 1);
        assert!(manifest.locator(top, last).is_ok());
        assert!(manifest.locator(top, ChunkIndex::new(last.get() + 1)).is_err());
    }
});

#![no_main]
//! A bundle manifest or `Carried` value as a hostile peer or server can
//! write it: refused whole or decoded, never a panic. What decodes is the
//! canonical encoding, and every chunk position it names has a locator.
use libfuzzer_sys::fuzz_target;
use qxp_core::bundle::{Carried, Manifest, ReplicaIndex, MAX_CHUNKS};

fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = Manifest::decode(data) {
        assert_eq!(manifest.encode().as_slice(), data);
        let (r, c) = (manifest.replicas.get(), manifest.chunks.get());
        assert!(u32::from(r) * u32::from(c) <= MAX_CHUNKS);
        assert!(manifest.locator(ReplicaIndex::new(r - 1), c - 1).is_ok());
        assert!(manifest.locator(ReplicaIndex::new(r), 0).is_err());
        assert!(manifest.locator(ReplicaIndex::new(0), c).is_err());
    }
    if let Ok(carried) = Carried::decode(data) {
        assert_eq!(carried.encode(), data);
        if let Carried::Chunked { replica, manifest } = carried {
            assert!(replica.get() < manifest.replicas.get());
        }
    }
});

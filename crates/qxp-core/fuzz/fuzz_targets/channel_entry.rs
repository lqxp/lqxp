#![no_main]
//! Channel entries and leaves: a decoded entry or leaf re-encodes byte for
//! byte, and an entry cut into leaves comes back whole from them.
use libfuzzer_sys::fuzz_target;
use qxp_core::channel::{split_into_leaves, EntryBody, Leaf, SignedEntry, LEAF_MAX_LEN, MAX_ENTRY_LEN, MAX_PARTS, MAX_SEALED_LEN};

fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = SignedEntry::decode(data) {
        assert!(data.len() <= MAX_ENTRY_LEN);
        assert_eq!(entry.encode(), data, "non-canonical entry accepted");
        if let EntryBody::Sealed(sealed) = &entry.body {
            let len = sealed.sealed.as_bytes().len();
            assert!((1..=MAX_SEALED_LEN).contains(&len), "sealed body of {len} bytes accepted");
        }
        let leaves = split_into_leaves(data).unwrap();
        assert!(leaves.len() <= usize::from(MAX_PARTS));
        let mut joined = Vec::new();
        for (i, leaf) in leaves.iter().enumerate() {
            assert!(leaf.len() <= LEAF_MAX_LEN);
            let parsed = Leaf::decode(leaf).unwrap();
            assert_eq!((usize::from(parsed.part), usize::from(parsed.parts)), (i, leaves.len()));
            assert_eq!(parsed.kind, entry.body.kind());
            joined.extend_from_slice(parsed.payload);
        }
        assert_eq!(joined, data);
    }
    if let Ok(leaf) = Leaf::decode(data) {
        assert!(data.len() <= LEAF_MAX_LEN);
        assert!(leaf.part < leaf.parts && leaf.parts <= MAX_PARTS);
        assert_eq!(leaf.encode(), data, "non-canonical leaf accepted");
    }
});

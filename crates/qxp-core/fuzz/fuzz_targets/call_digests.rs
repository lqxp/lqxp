#![no_main]
//! Per-layer digest lists and statement bundles: accepted input re-encodes
//! byte for byte, CTRs strictly increase and stay inside the bounds.
use libfuzzer_sys::fuzz_target;
use qxp_core::call::{DigestList, StatementBundle};

fn check_list(list: &DigestList) {
    assert!(list.frames.len() <= 240);
    assert!(list.frames.windows(2).all(|w| w[0].0 < w[1].0));
}

fuzz_target!(|data: &[u8]| {
    if let Ok(list) = DigestList::decode(data) {
        check_list(&list);
        assert_eq!(list.encode(), data, "non-canonical digest list accepted");
    }
    if let Ok(bundle) = StatementBundle::decode(data) {
        let s = &bundle.statement;
        assert!(s.ctr_start <= s.ctr_end);
        assert!(s.layers.len() <= 8 && s.layers.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(bundle.lists.len() <= s.layers.len());
        bundle.lists.iter().for_each(check_list);
        assert_eq!(bundle.encode(), data, "non-canonical bundle accepted");
    }
});

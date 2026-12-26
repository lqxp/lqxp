#![no_main]
//! Message store blobs (`"QXPM"` version 1), read back from a vault an
//! attacker with disk or IndexedDB access can rewrite: refused whole or
//! read whole, never a panic, and accepted pages encode to a blob that
//! decodes to the same pages and the same bytes.
use libfuzzer_sys::fuzz_target;
use qxp_core::client::message_store::{decode_pages, encode_pages, PAGE_RECORDS};

fuzz_target!(|data: &[u8]| {
    let Ok(pages) = decode_pages(data) else {
        return;
    };
    assert!(pages.iter().all(|p| !p.records.is_empty() && p.records.len() <= PAGE_RECORDS));
    let blob = encode_pages(&pages).expect("accepted pages encode");
    assert_eq!(decode_pages(&blob).expect("encoded pages decode"), pages);
    assert_eq!(encode_pages(&pages).expect("re-encode"), blob, "encoding is stable");
});

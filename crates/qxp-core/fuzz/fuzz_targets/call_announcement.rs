#![no_main]
//! Call entry announcements: an accepted one has the fixed length and
//! re-encodes byte for byte.
use libfuzzer_sys::fuzz_target;
use qxp_core::call::{SignedAnnouncement, ANNOUNCEMENT_LEN};

fuzz_target!(|data: &[u8]| {
    if let Ok(a) = SignedAnnouncement::decode(data) {
        assert_eq!(data.len(), ANNOUNCEMENT_LEN);
        assert_eq!(a.encode(), data, "non-canonical announcement accepted");
    }
});

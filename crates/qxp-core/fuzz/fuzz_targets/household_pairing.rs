#![no_main]
//! Household pairing inputs: the QR a new device scans, and the first
//! object (O1) the scanner posts, read by the displaying device. An
//! accepted QR re-encodes to its bytes; O1 is refused or answered without
//! panic, and only at its exact layout.
use libfuzzer_sys::fuzz_target;
use qxp_core::household::pairing::{Displayer, Invitation, Side};

fuzz_target!(|data: &[u8]| {
    if let Ok(invitation) = Invitation::from_qr(data) {
        assert_eq!(invitation.to_qr().unwrap().as_slice(), data, "non-canonical pairing QR accepted");
    }
    let (displayer, _) = Displayer::new(Side::Authority, None, "fuzz").unwrap();
    if displayer.receive_commit(data).is_ok() {
        assert_eq!(data.first(), Some(&1));
    }
});

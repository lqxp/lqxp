#![no_main]
//! SFrame headers and frames: an accepted header is the shortest encoding
//! of its KID and CTR, and any input given to the receiver is either
//! decrypted or refused and counted.
use libfuzzer_sys::fuzz_target;
use qxp_core::call::{parse_header, BaseKey, ReceiverKeys};
use sframe::header::SframeHeader;
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    if let Ok((kid, ctr, len)) = parse_header(data) {
        let header = SframeHeader::new(kid.0, ctr);
        let mut out = [0u8; 17];
        header.serialize(&mut out[..header.len()]).unwrap();
        assert_eq!(&out[..header.len()], &data[..len], "non-canonical header accepted");
    }
    // KID 0x171c69e73147e79a: the frames of the `call.sframe.*` vectors decrypt.
    let base = BaseKey::from_secret(Zeroizing::new(std::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(135))), 6);
    let mut keys = ReceiverKeys::new();
    keys.install(&base, 0).unwrap();
    let decrypted = keys.decrypt(data, 0).is_ok();
    let d = keys.diagnostics();
    let refused = d.malformed + d.unknown_kid + d.replayed + d.auth_failed;
    assert_eq!(refused, u64::from(!decrypted));
});

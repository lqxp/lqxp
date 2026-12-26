#![no_main]
//! A Kêr membership certificate as a hostile member or server can carry
//! it: refused whole or decoded, never a panic. What decodes is the one
//! canonical 2 533-byte encoding.
use libfuzzer_sys::fuzz_target;
use qxp_core::ker::cert::MemberCert;

fuzz_target!(|data: &[u8]| {
    if let Ok(cert) = MemberCert::decode(data) {
        assert_eq!(cert.encode().as_slice(), data);
    }
});

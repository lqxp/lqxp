#![no_main]
//! Scanned QR text (safety numbers and invitation links), pasted invitation
//! links and typed short invite codes. Accepted inputs re-encode to what was
//! read: one spelling per value.
use libfuzzer_sys::fuzz_target;
use qxp_core::client::{decode_invite, encode_invite};
use qxp_core::invitecode;
use qxp_core::qr::{self, QrPayload, MAX_PAYLOAD, SAFETY_VERSION};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match qr::decode(text) {
        Ok(QrPayload::SafetyNumber { version, shower, scanner }) => {
            assert_eq!(version, SAFETY_VERSION);
            assert_eq!(qr::encode_safety(&shower, &scanner), text.trim());
        }
        Ok(QrPayload::Invite { link, secret }) => {
            assert!(link.len() <= MAX_PAYLOAD);
            assert_eq!(decode_invite(&link), Ok(secret));
        }
        Err(_) => {}
    }
    if let Ok(secret) = decode_invite(text) {
        let tail = text.rsplit("invite=").next().unwrap_or(text).trim();
        assert_eq!(encode_invite(&secret), tail);
    }
    if let Ok(code) = invitecode::normalize(text) {
        assert_eq!(code.len(), invitecode::CODE_LEN);
        assert_eq!(invitecode::normalize(&code).as_deref(), Ok(code.as_str()));
    }
});

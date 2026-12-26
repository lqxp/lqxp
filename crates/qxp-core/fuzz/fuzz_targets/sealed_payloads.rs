#![no_main]
//! The plaintext framing behind the AEAD of feed envelopes, objects
//! (attachments, commits fetched by reference, invitations) and typing
//! signals. Whoever holds the key (any group member) chooses that
//! plaintext, so it is sealed here under a fixed key exactly as a peer
//! would and opened: the length prefix and the zero padding are checked
//! without panic, and what opens is what `seal_*` writes for the same
//! payload. Raw input given to the openers is refused.
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use libfuzzer_sys::fuzz_target;
use qxp_core::envelope::{open_envelope, open_invite_object, open_object, seal_envelope, seal_object_with, ObjectKeys};
use qxp_core::kdf;
use qxp_core::signal;
use qxp_wire::body::object_class_len;

const KEY: [u8; 32] = [7; 32];
const LABEL: [u8; 32] = [9; 32];
const ENVELOPE_LEN: usize = 4096;

fn keys() -> ObjectKeys {
    ObjectKeys { id: [1; 32], read_cap: [2; 32], delete_cap: [3; 32], key: KEY }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        // Envelope: salt ‖ ChaCha20-Poly1305(HKDF(key, salt), label).
        let salt = [5u8; 16];
        let mut plain = vec![0u8; ENVELOPE_LEN - 16 - 16];
        let n = body.len().min(plain.len());
        plain[..n].copy_from_slice(&body[..n]);
        let k = kdf::hkdf::<32>(&KEY, &salt, b"qxp/envelope/v1").unwrap();
        let ct = ChaCha20Poly1305::new(&k.into())
            .encrypt(&[0u8; 12].into(), Payload { msg: &plain, aad: &LABEL })
            .unwrap();
        let sealed = [&salt[..], &ct].concat();
        if let Ok(payload) = open_envelope(&KEY, &LABEL, &sealed) {
            let again = seal_envelope(&KEY, &LABEL, &payload).unwrap();
            assert_eq!(open_envelope(&KEY, &LABEL, &again).unwrap(), payload);
            assert_eq!(&plain[2..2 + payload.len()], payload.as_slice());
        }
        assert!(open_envelope(&KEY, &LABEL, body).is_err());
        if let Ok(sealed) = signal::seal(&KEY, &LABEL, signal::SignalKind::Typing(qxp_core::translog::KtRole::Inviter), u64::from(mode) * 7_919) {
            let window = signal::window_of(u64::from(mode) * 7_919);
            let opened = signal::open(&KEY, &LABEL, window, &sealed).unwrap();
            assert_eq!(opened.window, window);
        }
        assert!(signal::open(&KEY, &LABEL, 0, body).is_err());
    } else {
        // Object of a class: ChaCha20-Poly1305(key, id) over len:u32 ‖ data ‖ zeros.
        let keys = keys();
        let class = mode >> 1;
        let Some(class_len) = object_class_len(class) else {
            assert!(open_invite_object(&keys, class, body).is_err());
            return;
        };
        let mut plain = body.to_vec();
        plain.resize(class_len - 16, 0);
        let ct = ChaCha20Poly1305::new(&keys.key.into())
            .encrypt(&[0u8; 12].into(), Payload { msg: &plain, aad: &keys.id })
            .unwrap();
        if let Ok(opened) = open_invite_object(&keys, class, &ct) {
            let len = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
            assert_eq!(opened.as_slice(), &plain[4..4 + len]);
            let resealed = seal_object_with(&keys, &opened).unwrap();
            assert_eq!(open_object(&resealed.reference, resealed.reference.class, &resealed.content).unwrap(), opened);
        }
        assert!(open_invite_object(&keys, class, body).is_err());
    }
});

#![no_main]
//! Signature and credential decoding where the key or the signature comes
//! from a peer: ML-DSA-44 device and session keys (MLS leaves, Guichet
//! session proofs), ML-DSA-65 checkpoint and witness signatures, SLH-DSA
//! identity signatures, and MLS credential identities (`IK ‖ certificate`).
//! A real signature with any byte changed never verifies (no malleable
//! encodings), and an accepted certificate re-encodes to its bytes.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qxp_core::identity::{verify_credential, DeviceCertificate, CERT_LEN, CREDENTIAL_LEN};
use qxp_core::sig::{verify_identity, IdentityKey, MlDsa44Key, MlDsa44Public, MlDsa65Key, MlDsa65Public};

const MESSAGE: &[u8] = b"qxp fuzz message";
const CONTEXT: &[u8] = b"qxp.2 fuzz";

struct Keys {
    d44: (MlDsa44Public, Vec<u8>),
    d65: (MlDsa65Public, Vec<u8>),
    slh: ([u8; 32], Vec<u8>),
}

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let k44 = MlDsa44Key::from_seed(&[1; 32]);
        let k65 = MlDsa65Key::from_seed(&[2; 32]);
        let ik = IdentityKey::generate().unwrap();
        Keys {
            d44: (MlDsa44Public::from_bytes(&k44.public()).unwrap(), k44.sign(MESSAGE, CONTEXT).unwrap().to_vec()),
            d65: (MlDsa65Public::from_bytes(&k65.public()).unwrap(), k65.sign(MESSAGE, CONTEXT).unwrap().to_vec()),
            slh: (ik.public(), ik.sign(MESSAGE, CONTEXT).unwrap()),
        }
    })
}

fn flipped(real: &[u8], mask: &[u8]) -> Vec<u8> {
    let mut sig = real.to_vec();
    for group in mask.chunks_exact(3) {
        let at = usize::from(u16::from_be_bytes([group[0], group[1]])) % sig.len();
        sig[at] ^= group[2];
    }
    sig
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let k = keys();
    match mode % 6 {
        0 => {
            let sig = flipped(&k.d44.1, rest);
            assert_eq!(k.d44.0.verify(MESSAGE, CONTEXT, &sig).is_ok(), sig == k.d44.1, "ML-DSA-44");
        }
        1 => {
            let sig = flipped(&k.d65.1, rest);
            assert_eq!(k.d65.0.verify(MESSAGE, CONTEXT, &sig).is_ok(), sig == k.d65.1, "ML-DSA-65");
        }
        2 => {
            let sig = flipped(&k.slh.1, rest);
            assert_eq!(verify_identity(&k.slh.0, MESSAGE, CONTEXT, &sig).is_ok(), sig == k.slh.1, "SLH-DSA");
        }
        3 => {
            if let Ok(key) = MlDsa44Public::from_bytes(rest) {
                assert!(key.verify(MESSAGE, CONTEXT, &k.d44.1).is_err() || rest == k.d44.0.bytes());
            }
            let _ = k.d44.0.verify(MESSAGE, CONTEXT, rest);
            let _ = k.d65.0.verify(MESSAGE, CONTEXT, rest);
        }
        4 => {
            if let Ok(cert) = DeviceCertificate::decode(rest) {
                assert_eq!(rest.len(), CERT_LEN);
                assert_eq!(cert.encode(), rest);
            }
        }
        _ => {
            let (identity, leaf) = rest.split_at(CREDENTIAL_LEN.min(rest.len()));
            let _ = verify_credential(identity, leaf);
        }
    }
});

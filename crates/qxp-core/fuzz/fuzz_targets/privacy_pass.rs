#![no_main]
//! Privacy Pass type 2 (RFC 9578): tokens as the Poste parses and verifies
//! them, issuer keys as logged (SPKI) or loaded (DER), token requests as
//! the Guichet frames them, token responses as the client unblinds them,
//! and challenges. Keys and tokens of the Go reference vectors.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qxp_core::kdf;
use qxp_core::tokens::{self, Challenge, TokenPublicKey, TOKEN_LEN};

struct Vector {
    public: TokenPublicKey,
    key_id: [u8; 32],
    challenge_digest: [u8; 32],
    token: Vec<u8>,
}

fn vector() -> &'static Vector {
    static VECTOR: OnceLock<Vector> = OnceLock::new();
    VECTOR.get_or_init(|| {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/data/privacypass_public_go.json")).unwrap();
        let hex = |name: &str| hex::decode(all[0][name].as_str().unwrap()).unwrap();
        let public = tokens::public_key_from_spki(&hex("pkS")).unwrap();
        Vector {
            key_id: tokens::token_key_id(&public).unwrap(),
            public,
            challenge_digest: kdf::sha256(&[&hex("token_challenge")]),
            token: hex("token"),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let v = vector();
    match mode % 6 {
        0 => {
            if let Ok(parsed) = tokens::parse(rest) {
                assert_eq!(rest.len(), TOKEN_LEN);
                if tokens::verify(&v.public, &v.key_id, &v.challenge_digest, &parsed).is_ok() {
                    assert_eq!(rest, v.token.as_slice(), "a second valid token for one nonce");
                }
            }
        }
        1 => {
            // A real token with bytes flipped.
            let mut token = v.token.clone();
            for group in rest.chunks_exact(3) {
                let at = usize::from(u16::from_be_bytes([group[0], group[1]])) % token.len();
                token[at] ^= group[2];
            }
            let ok = tokens::parse(&token).and_then(|p| tokens::verify(&v.public, &v.key_id, &v.challenge_digest, &p));
            assert_eq!(ok.is_ok(), token == v.token, "altered token verified");
        }
        2 => {
            if let Ok(public) = tokens::public_key_from_spki(rest) {
                let spki = tokens::public_key_spki(&public).expect("parsed key encodes");
                let id = tokens::token_key_id(&public).expect("key id");
                assert_eq!(id, kdf::sha256(&[&spki]));
                assert_eq!(spki, rest, "SPKI accepted in a non-canonical encoding");
            }
        }
        3 => {
            if let Ok(public) = tokens::public_key_from_der(rest) {
                let _ = tokens::token_key_id(&public);
            }
            let _ = tokens::blinded_message(&v.key_id, rest);
        }
        4 => {
            let challenge = Challenge::new("issuer.test", "origin.test", tokens::Context::Deposit, 20_000).unwrap();
            let (_, pending) = tokens::request(&v.public, &challenge).unwrap();
            assert!(tokens::finalize(&v.public, &pending, rest).is_err(), "forged token response accepted");
        }
        _ => {
            let a = usize::from(rest.first().copied().unwrap_or(0));
            let b = usize::from(rest.get(1).copied().unwrap_or(0));
            let body = rest.get(2..).unwrap_or(&[]);
            let (issuer, tail) = body.split_at(a.min(body.len()));
            let (context, origin) = tail.split_at(b.min(tail.len()));
            if let Ok(c) = Challenge::from_parts(issuer, context, origin) {
                assert_eq!(c.bytes().len(), 2 + 2 + issuer.len() + 1 + context.len() + 2 + origin.len());
            }
        }
    }
});

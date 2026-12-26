//! RFC 9578 type 0x0002 interoperability with the Go reference vectors
//! (client side: framing and verification; the issuer's blind signature is
//! checked against the same vectors in `qxp-planes/tests/issuer.rs`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qxp_core::tokens;

#[derive(serde::Deserialize)]
struct Vector {
    #[serde(rename = "skS")]
    sk_s: String,
    #[serde(rename = "pkS")]
    pk_s: String,
    token_challenge: String,
    token_request: String,
    token_response: String,
    token: String,
}

#[test]
fn go_reference_vectors() {
    let vectors: Vec<Vector> =
        serde_json::from_str(include_str!("data/privacypass_public_go.json")).unwrap();
    assert_eq!(vectors.len(), 5);
    for v in vectors {
        let pk = tokens::public_key_from_spki(&hex::decode(&v.pk_s).unwrap()).unwrap();
        let key_id = tokens::token_key_id(&pk).unwrap();
        let challenge_digest = qxp_core::kdf::sha256(&[&hex::decode(&v.token_challenge).unwrap()]);

        let token = hex::decode(&v.token).unwrap();
        let parsed = tokens::parse(&token).unwrap();
        assert_eq!(parsed.key_id, &key_id, "token_key_id = SHA-256(SPKI)");
        assert_eq!(parsed.challenge_digest, &challenge_digest);
        tokens::verify(&pk, &key_id, &challenge_digest, &parsed).unwrap();

        let request = hex::decode(&v.token_request).unwrap();
        assert_eq!(request.len(), tokens::TOKEN_REQUEST_LEN);
        assert_eq!(tokens::blinded_message(&key_id, &request).unwrap(), &request[3..]);
        assert!(!v.sk_s.is_empty() && v.token_response.len() == 2 * tokens::TOKEN_RESPONSE_LEN);
    }
}

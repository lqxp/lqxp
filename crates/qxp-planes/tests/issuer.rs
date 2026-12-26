//! Issuer of the Privacy Pass tokens (OpenSSL, RUSTSEC-2023-0071): known
//! answers of the RFC 9578 Go reference vectors.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qxp_planes::guichet::issuer::IssuerSecret;

#[derive(serde::Deserialize)]
struct Vector {
    #[serde(rename = "skS")]
    sk_s: String,
    #[serde(rename = "pkS")]
    pk_s: String,
    token_request: String,
    token_response: String,
}

#[test]
fn issuance_matches_the_go_reference_vectors() {
    let vectors: Vec<Vector> =
        serde_json::from_str(include_str!("../../qxp-core/tests/data/privacypass_public_go.json")).unwrap();
    assert_eq!(vectors.len(), 5);
    for v in vectors {
        let pem = hex::decode(&v.sk_s).unwrap();
        let der = openssl::pkey::PKey::private_key_from_pem(&pem)
            .unwrap()
            .private_key_to_pkcs8()
            .unwrap();
        let issuer = IssuerSecret::from_der(&der).unwrap();
        assert_eq!(issuer.spki().unwrap(), hex::decode(&v.pk_s).unwrap(), "same SPKI, same key id");
        // RSA signing is deterministic: the response is the vector's.
        let response = issuer.issue(&hex::decode(&v.token_request).unwrap()).unwrap();
        assert_eq!(hex::encode(response), v.token_response);
    }
}

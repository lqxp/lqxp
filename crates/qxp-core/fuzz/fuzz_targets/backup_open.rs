#![no_main]
//! Account backup chunks as the Poste serves them. Raw chunks must fail
//! authentication; chunks sealed under the right key around any padded
//! plaintext reach the length, padding and `BackupContent` decoders, and an
//! accepted content seals and opens again to the same value.
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use libfuzzer_sys::fuzz_target;
use qxp_core::backup::BackupKeys;
use qxp_core::{kdf, CoreError};
use qxp_wire::body::{BACKUP_CHUNK_LEN, BACKUP_PART_COUNTS};

const VAULT_KEY: [u8; 32] = [0x5a; 32];
const DOMAIN: &[u8] = b"qxp/backup/v1";

fn seal(keys: &BackupKeys, version: u64, parts: u8, plain_prefix: &[u8]) -> Vec<Vec<u8>> {
    let key: [u8; 32] = kdf::hkdf(&VAULT_KEY, DOMAIN, b"key").unwrap();
    let total = usize::from(parts) * BACKUP_CHUNK_LEN;
    let mut padded = vec![0u8; total - 24 - 16];
    let n = plain_prefix.len().min(padded.len());
    padded[..n].copy_from_slice(&plain_prefix[..n]);
    let mut aad = DOMAIN.to_vec();
    aad.extend_from_slice(&keys.slot);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.push(parts);
    let nonce = [7u8; 24];
    let sealed = XChaCha20Poly1305::new((&key).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &padded, aad: &aad })
        .unwrap();
    let mut all = nonce.to_vec();
    all.extend_from_slice(&sealed);
    all.chunks(BACKUP_CHUNK_LEN).map(<[u8]>::to_vec).collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Some((version, rest)) = rest.split_at_checked(8) else {
        return;
    };
    let version = u64::from_be_bytes(version.try_into().unwrap());
    let keys = BackupKeys::derive(&VAULT_KEY).unwrap();
    let parts = BACKUP_PART_COUNTS[usize::from(mode & 0x7f) % BACKUP_PART_COUNTS.len()];
    if mode & 0x80 != 0 {
        // Chunks not sealed by the key holder.
        let mut chunks: Vec<Vec<u8>> = vec![vec![0u8; BACKUP_CHUNK_LEN]; usize::from(parts)];
        let count = chunks.len();
        for (i, b) in rest.iter().enumerate() {
            chunks[i / BACKUP_CHUNK_LEN % count][i % BACKUP_CHUNK_LEN] = *b;
        }
        let err = keys.open(version, parts, &chunks).expect_err("unsealed chunks opened");
        assert_eq!(err, CoreError::AuthFailed);
        return;
    }
    let chunks = seal(&keys, version, parts, rest);
    if let Ok(content) = keys.open(version, parts, &chunks) {
        let (again_parts, again) = keys.seal(version, &content).expect("an opened backup seals again");
        assert!(keys.open(version, again_parts, &again).expect("resealed backup opens") == content);
        // Bound to its version and size class.
        assert!(keys.open(version.wrapping_add(1), parts, &chunks).is_err());
    }
});

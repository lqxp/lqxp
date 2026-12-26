#![no_main]
//! App vault records from local storage (desktop and Android keep them on
//! disk, where malware or a backup tool can rewrite them): the field
//! envelope accepts only its canonical encoding, sealed state and page
//! records are refused or opened without panic, a state that opens seals
//! back to the same contents, conversation ids in file names parse only
//! in their canonical form, and a passphrase slot naming Argon2 costs the
//! app never writes is refused before Argon2 runs.
use libfuzzer_sys::fuzz_target;
use qxp_core::appvault::{decode_envelope, encode_envelope, Vault, VaultError, ACCEPTED_COSTS, SLOT_LEN};
use qxp_core::model::ConversationId;
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    if let Ok(fields) = decode_envelope(data) {
        assert_eq!(encode_envelope(&fields).unwrap().as_slice(), data, "non-canonical envelope accepted");
    }
    let vault = Vault::from_parts([7; 16], Zeroizing::new([7; 32]));
    if let Ok(state) = vault.open_state(data) {
        assert_eq!(vault.open_state(&vault.seal_state(&state).unwrap()).unwrap(), state);
    }
    let conversation = ConversationId::from_bytes([7; 16]);
    assert!(vault.open_page(conversation, 0, data).is_err());
    // A slot with accepted costs runs Argon2 at 64 MiB: too slow to fuzz,
    // and its header is authenticated by the AEAD.
    let costs = data.get(17..29).map(|c| {
        let n = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap());
        (n(0), n(4), n(8))
    });
    if data.len() != SLOT_LEN || !costs.is_some_and(|c| ACCEPTED_COSTS.contains(&c)) {
        let opened = Vault::open_passphrase_slot(data, b"vault fixture passphrase 2026");
        assert!(matches!(opened, Err(e) if e != VaultError::WrongPassphrase), "slot costs not checked before Argon2");
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(id) = ConversationId::from_text(text) {
            assert_eq!(id.to_text(), text, "non-canonical conversation id accepted");
        }
    }
});

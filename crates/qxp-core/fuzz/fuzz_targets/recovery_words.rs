#![no_main]
//! Typed recovery words (24 BIP-39 words). An accepted phrase prints back
//! as the same words, so a restore never derives keys from a phrase the
//! user did not type.
use libfuzzer_sys::fuzz_target;
use qxp_core::recovery::{RecoveryPhrase, WORDS};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(phrase) = RecoveryPhrase::parse(text) else {
        return;
    };
    let words = phrase.words().expect("words of a parsed phrase");
    assert_eq!(words.len(), WORDS);
    let typed: Vec<String> = text.split_whitespace().map(str::to_lowercase).collect();
    assert_eq!(words, typed);
    let again = RecoveryPhrase::parse(&words.join(" ")).expect("printed words parse");
    assert_eq!(*again.vault_key().unwrap(), *phrase.vault_key().unwrap());
});

#![no_main]
//! Search terms of any text (a message or a query): bounded in number and
//! length, sorted and distinct, never a panic; a text always matches a
//! query made of itself.
use libfuzzer_sys::fuzz_target;
use qxp_core::search::{matches_all, query_terms, terms, MAX_TERMS_PER_MESSAGE, MAX_TERM_CHARS, MIN_TERM_CHARS};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let t = terms(text);
    assert!(t.len() <= MAX_TERMS_PER_MESSAGE);
    assert!(t.iter().all(|w| (MIN_TERM_CHARS..=MAX_TERM_CHARS).contains(&w.chars().count())));
    assert!(t.windows(2).all(|w| w[0] < w[1]));
    let q = query_terms(text);
    assert_eq!(matches_all(&t, &q), !q.is_empty());
});

//! Local search (SRC): an inverted index over the texts of the message
//! store, on this device only. The server never sees a query or a term.
//!
//! The index is not persisted: it is built from the message pages when
//! they load and follows every change of the store, so it holds exactly
//! the texts the store holds (a removed or expired message leaves it at
//! once) and has no format of its own that could be tampered with or
//! leak at rest. Its size follows the store's: at most
//! [`MAX_TERMS_PER_MESSAGE`] terms per kept message.
//!
//! Terms: NFKC, lower case, split on anything that is not a letter or a
//! digit, then the UTS #39 confusable skeleton without combining marks,
//! lower case again. "Café", "CAFE" and "cаfe" (Cyrillic а) are one term.
//! A query matches a message holding, for each query term, a term that
//! starts with it. Scripts written without spaces index whole runs, so
//! they match from the start of a run only.

use std::collections::{BTreeMap, BTreeSet};

use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;
use unicode_security::skeleton;

use crate::model::{ConversationId, MessageId};

/// Longest query, in UTF-8 bytes.
pub const MAX_QUERY_BYTES: usize = 256;
/// Query terms beyond this many are ignored.
pub const MAX_QUERY_TERMS: usize = 8;
/// Distinct terms kept per message: a text of 1 024 bytes has at most
/// 341 terms of two characters, so only crafted texts reach it.
pub const MAX_TERMS_PER_MESSAGE: usize = 256;
/// Terms are cut to this many characters: a prefix query longer than
/// that still matches.
pub const MAX_TERM_CHARS: usize = 32;
/// Shorter terms are not indexed: one letter matches nearly everything.
pub const MIN_TERM_CHARS: usize = 2;

/// The distinct terms of a text, sorted.
#[must_use]
pub fn terms(text: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for word in text.nfkc().collect::<String>().to_lowercase().split(|c: char| !c.is_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        let term: String = skeleton(word)
            .filter(|c| !is_combining_mark(*c))
            .flat_map(char::to_lowercase)
            .take(MAX_TERM_CHARS)
            .collect();
        if term.chars().count() >= MIN_TERM_CHARS {
            out.insert(term);
            if out.len() == MAX_TERMS_PER_MESSAGE {
                break;
            }
        }
    }
    out.into_iter().collect()
}

/// Terms of a query, at most [`MAX_QUERY_TERMS`].
#[must_use]
pub fn query_terms(query: &str) -> Vec<String> {
    let mut t = terms(query);
    t.truncate(MAX_QUERY_TERMS);
    t
}

/// Whether every query term starts one of `doc_terms` (sorted).
#[must_use]
pub fn matches_all(doc_terms: &[String], query: &[String]) -> bool {
    !query.is_empty()
        && query.iter().all(|q| {
            let at = doc_terms.partition_point(|t| t.as_str() < q.as_str());
            doc_terms.get(at).is_some_and(|t| t.starts_with(q.as_str()))
        })
}

pub(crate) type DocKey = (ConversationId, MessageId);

struct Doc {
    terms: Vec<String>,
    /// Ordering time of the message (newest first in results).
    at_ms: u64,
}

#[derive(Default)]
pub(crate) struct SearchIndex {
    postings: BTreeMap<String, BTreeSet<DocKey>>,
    docs: BTreeMap<DocKey, Doc>,
}

impl SearchIndex {
    /// Indexes the text of a message (`None`: nothing to index), replacing
    /// what was indexed for it before.
    pub(crate) fn set(&mut self, key: DocKey, text: Option<&str>, at_ms: u64) {
        self.remove(&key);
        let terms = text.map(terms).unwrap_or_default();
        if terms.is_empty() {
            return;
        }
        for t in &terms {
            self.postings.entry(t.clone()).or_default().insert(key);
        }
        self.docs.insert(key, Doc { terms, at_ms });
    }

    pub(crate) fn remove(&mut self, key: &DocKey) {
        let Some(doc) = self.docs.remove(key) else {
            return;
        };
        for t in doc.terms {
            if let Some(keys) = self.postings.get_mut(&t) {
                keys.remove(key);
                if keys.is_empty() {
                    self.postings.remove(&t);
                }
            }
        }
    }

    pub(crate) fn remove_conversation(&mut self, conversation: ConversationId) {
        let keys: Vec<DocKey> = self.docs.range(conversation_range(conversation)).map(|(k, _)| *k).collect();
        for key in keys {
            self.remove(&key);
        }
    }

    /// Messages that match every query term (as a prefix), newest first,
    /// at most `limit`, within one conversation when given.
    pub(crate) fn search(&self, query: &[String], conversation: Option<ConversationId>, limit: usize) -> Vec<DocKey> {
        let mut sets: Vec<BTreeSet<DocKey>> = Vec::with_capacity(query.len());
        for q in query {
            let mut keys = BTreeSet::new();
            let from = (std::ops::Bound::Included(q.as_str()), std::ops::Bound::Unbounded);
            for (_, posting) in self.postings.range::<str, _>(from).take_while(|(t, _)| t.starts_with(q.as_str())) {
                match conversation {
                    Some(c) => keys.extend(posting.range(conversation_range(c))),
                    None => keys.extend(posting.iter()),
                }
            }
            sets.push(keys);
        }
        sets.sort_by_key(BTreeSet::len);
        let Some((first, rest)) = sets.split_first() else {
            return Vec::new();
        };
        let mut hits: Vec<(u64, DocKey)> = first
            .iter()
            .filter(|k| rest.iter().all(|s| s.contains(k)))
            .map(|k| (self.docs.get(k).map_or(0, |d| d.at_ms), *k))
            .collect();
        hits.sort_unstable_by(|a, b| b.cmp(a));
        hits.into_iter().take(limit).map(|(_, k)| k).collect()
    }

    #[cfg(test)]
    pub(crate) fn terms_of(&self, key: &DocKey) -> Option<&[String]> {
        self.docs.get(key).map(|d| d.terms.as_slice())
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.docs.len()
    }
}

fn conversation_range(c: ConversationId) -> std::ops::RangeInclusive<DocKey> {
    (c, MessageId::from_bytes([0; 16]))..=(c, MessageId::from_bytes([0xff; 16]))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use proptest::prelude::*;

    #[test]
    fn terms_fold_case_accents_and_confusables() {
        let latin = terms("Rendez-vous au CAFÉ à 18h, d'accord ?");
        assert_eq!(terms("rendez vous au cafe a 18h d accord"), latin);
        // Cyrillic а and е in "cаfе", fullwidth letters, ligature: same terms.
        assert_eq!(terms("c\u{430}f\u{435}"), terms("cafe"));
        assert_eq!(terms("\u{ff23}\u{ff21}\u{ff26}\u{ff25}"), terms("cafe"));
        assert_eq!(terms("\u{fb01}ne"), terms("fine"));
        // One-letter words are not indexed; duplicates count once.
        assert!(terms("a b c").is_empty());
        assert_eq!(terms("ok ok OK").len(), 1);
        // Long words are cut, so a long prefix still matches.
        let long = "x".repeat(100);
        assert_eq!(terms(&long)[0].chars().count(), MAX_TERM_CHARS);
        assert!(matches_all(&terms(&long), &query_terms(&"x".repeat(40))));
    }

    #[test]
    fn crafted_texts_stay_bounded() {
        let many: String = (0..2_000u32).map(|i| format!("w{i:04} ")).collect();
        assert_eq!(terms(&many).len(), MAX_TERMS_PER_MESSAGE);
        let query: String = (0..50u32).map(|i| format!("q{i:02} ")).collect();
        assert_eq!(query_terms(&query).len(), MAX_QUERY_TERMS);
        // Only separators, or marks alone: nothing to index.
        assert!(terms(&"\u{301}".repeat(500)).is_empty());
        assert!(terms(&"- . , ! ".repeat(100)).is_empty());
    }

    #[test]
    fn prefixes_must_all_match() {
        let doc = terms("Le train de 18 h 42 part de Lyon");
        assert!(matches_all(&doc, &query_terms("ly")));
        assert!(matches_all(&doc, &query_terms("LYON train")));
        assert!(!matches_all(&doc, &query_terms("lyon avion")));
        assert!(!matches_all(&doc, &query_terms("yon")), "prefix, not substring");
        assert!(!matches_all(&doc, &query_terms("")));
        assert!(!matches_all(&doc, &query_terms("l")), "too short to be a term");
    }

    fn key(c: u8, m: u8) -> DocKey {
        (ConversationId::from_bytes([c; 16]), MessageId::from_bytes([m; 16]))
    }

    #[test]
    fn index_follows_changes_and_orders_newest_first() {
        let mut index = SearchIndex::default();
        index.set(key(1, 1), Some("lunch at noon"), 10);
        index.set(key(1, 2), Some("lunch moved"), 30);
        index.set(key(2, 3), Some("Lunch?"), 20);
        let q = query_terms("lun");
        assert_eq!(index.search(&q, None, 10), [key(1, 2), key(2, 3), key(1, 1)]);
        assert_eq!(index.search(&q, None, 2), [key(1, 2), key(2, 3)]);
        assert_eq!(index.search(&q, Some(ConversationId::from_bytes([2; 16])), 10), [key(2, 3)]);
        // An edit replaces the terms; a removal takes them away.
        index.set(key(1, 2), Some("dinner instead"), 30);
        assert_eq!(index.search(&q, None, 10), [key(2, 3), key(1, 1)]);
        index.remove_conversation(ConversationId::from_bytes([2; 16]));
        assert_eq!(index.search(&q, None, 10), [key(1, 1)]);
        index.set(key(1, 1), None, 10);
        assert!(index.search(&q, None, 10).is_empty());
        assert_eq!(index.len(), 1);
        assert!(index.postings.keys().all(|t| t == "dinner" || t == "instead"), "no stale term");
    }

    proptest! {
        /// The index answers what a scan of every text answers.
        #[test]
        fn index_agrees_with_a_scan(
            texts in proptest::collection::vec(("[a-dé ]{0,24}", 0u8..3), 1..40),
            removed in proptest::collection::vec(any::<prop::sample::Index>(), 0..10),
            query in "[a-dé ]{1,8}",
        ) {
            let mut index = SearchIndex::default();
            let mut kept: BTreeMap<DocKey, (String, u64)> = BTreeMap::new();
            for (i, (text, c)) in texts.iter().enumerate() {
                let k = key(*c, u8::try_from(i).unwrap());
                let at = u64::try_from(i).unwrap();
                index.set(k, Some(text), at);
                kept.insert(k, (text.clone(), at));
            }
            for r in removed {
                let keys: Vec<DocKey> = kept.keys().copied().collect();
                if keys.is_empty() {
                    break;
                }
                let k = *r.get(&keys);
                index.remove(&k);
                kept.remove(&k);
            }
            let q = query_terms(&query);
            let mut expected: Vec<(u64, DocKey)> = kept
                .iter()
                .filter(|(_, (text, _))| matches_all(&terms(text), &q))
                .map(|(k, (_, at))| (*at, *k))
                .collect();
            expected.sort_unstable_by(|a, b| b.cmp(a));
            let expected: Vec<DocKey> = expected.into_iter().map(|(_, k)| k).collect();
            prop_assert_eq!(index.search(&q, None, usize::MAX), expected);
            for (k, (text, _)) in &kept {
                let t = terms(text);
                prop_assert_eq!(index.terms_of(k).unwrap_or(&[]), t.as_slice());
            }
        }

        #[test]
        fn arbitrary_text_never_panics(text in "\\PC{0,300}") {
            let t = terms(&text);
            prop_assert!(t.len() <= MAX_TERMS_PER_MESSAGE);
            prop_assert!(t.iter().all(|w| (MIN_TERM_CHARS..=MAX_TERM_CHARS).contains(&w.chars().count())));
            prop_assert!(t.windows(2).all(|w| w[0] < w[1]));
        }
    }
}

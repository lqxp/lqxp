#![no_main]
//! Transparency log answers of the Vitrine: binary `LogEntry` (canonical:
//! re-encodes byte for byte), release versions, and the JSON heads, entry
//! lookups with inclusion proofs, consistency proofs, entry pages,
//! backup version lookups, key-transparency map proofs, and the verdict
//! on a walk of label generations.
mod offline;

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use qxp_core::ktmap::{KtMap, MapProof, Terminal};
use qxp_core::merkle::{leaf_hash, CompactRange};
use qxp_core::sig::MlDsa44Key;
use qxp_core::translog::{
    backup_version_entry, decode_entries, decode_proof, kt_chain, parse_version, verify_backup_versions, verify_entry,
    release_delegation_entry, verify_extends, verify_release_revocation, version_at_least, BackupVersionsJson, ConsistencyJson, EntriesJson, EntryProofJson,
    HeadJson, KtChain, LogEntry, MAX_BACKUP_VERSIONS, MAX_VERSION_LEN,
};

fn log_key() -> &'static [u8] {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(|| B64.decode(offline::config().log_key).unwrap())
}

fn backup_key() -> &'static [u8] {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(|| MlDsa44Key::from_seed(&[1; 32]).public().to_vec())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = LogEntry::decode(data) {
        assert_eq!(entry.encode(), data, "non-canonical log entry accepted");
        // A one-leaf tree of that entry: the lookup proof is empty.
        if let LogEntry::BackupVersion { version, blob_sha256, .. } = entry {
            let mut range = CompactRange::new();
            range.append(leaf_hash(data)).unwrap();
            let answer = BackupVersionsJson {
                tree_size: 1,
                versions: vec![qxp_core::translog::BackupVersionJson {
                    index: 0,
                    entry: B64.encode(data),
                    signature: B64.encode(&data[..data.len().min(40)]),
                    proof: Vec::new(),
                }],
            };
            if let Ok(found) = verify_backup_versions(&answer, backup_key(), 1, &range.root()) {
                assert!(found.versions.is_empty(), "a version without its signature verified");
                assert_eq!(found.forged, 1);
            }
            assert!(backup_version_entry(backup_key(), version, &blob_sha256, &data[1..]).is_err());
        }
        match entry {
            LogEntry::ReleaseDelegation { delegation } => {
                let _ = release_delegation_entry(&[0; 32], &delegation);
            }
            LogEntry::ReleaseRevocation { .. } => {
                let _ = verify_release_revocation(data, &[0; 32]);
            }
            _ => {}
        }
    }
    // Map proofs: canonical, and a decoded proof that verifies against a
    // map of two labels proves what that map holds.
    if let Ok(proof) = MapProof::decode(data) {
        assert_eq!(proof.encode(), data, "non-canonical map proof accepted");
        let mut map = KtMap::default();
        map.insert(&[0x11; 32], &[1; 32]).unwrap();
        map.insert(&[0xee; 32], &[2; 32]).unwrap();
        for label in [[0x11; 32], [0xee; 32], [0x10; 32]] {
            if let Ok(found) = proof.verify(&label, &map.root()) {
                assert_eq!(found, map.prove(&label).verify(&label, &map.root()).unwrap(), "two answers under one root");
            }
        }
        if let Terminal::Leaf { label, value } = proof.terminal {
            let _ = proof.verify(&label, &value);
        }
    }
    // A walk: the first byte splits the rest into found and expected
    // commitments. Proven only on equal series; a mismatch names the
    // first differing generation.
    if let Some((&split, rest)) = data.split_first() {
        let (commitments, _) = rest.as_chunks::<32>();
        let at = usize::from(split).min(commitments.len());
        let (found, expected) = commitments.split_at(at);
        match kt_chain(found, expected) {
            KtChain::Proven => assert_eq!(found, expected),
            KtChain::Behind => assert!(found.len() < expected.len() && expected.starts_with(found)),
            KtChain::Ahead => assert!(found.len() > expected.len() && found.starts_with(expected)),
            KtChain::Mismatch(n) => {
                let n = n as usize;
                assert!(found[..n] == expected[..n] && found[n] != expected[n]);
            }
        }
    }
    if let Ok(answer) = serde_json::from_slice::<BackupVersionsJson>(data) {
        if let Ok(found) = verify_backup_versions(&answer, backup_key(), answer.tree_size, &[0; 32]) {
            assert!(found.versions.len() + found.forged <= MAX_BACKUP_VERSIONS);
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Some((a, b, c, _)) = parse_version(text) {
            assert!(text.len() <= MAX_VERSION_LEN);
            assert!(version_at_least(text, text));
            assert!(version_at_least(text, &format!("{a}.{b}.{c}-0")));
        }
        if let Some((x, y)) = text.split_once(' ') {
            if version_at_least(x, y) && version_at_least(y, x) {
                let (px, py) = (parse_version(x).unwrap(), parse_version(y).unwrap());
                assert_eq!(px, py, "two different versions each at least the other");
            }
        }
    }
    if let Ok(answer) = serde_json::from_slice::<EntryProofJson>(data) {
        if let Ok((head, entry)) = verify_entry(&answer, log_key()) {
            assert!(answer.index < head.tree_size);
            let _ = entry.encode();
        }
    }
    if let Ok(head) = serde_json::from_slice::<HeadJson>(data) {
        if let Ok(h) = head.to_head() {
            assert_eq!(HeadJson::from_head(&h).to_head().unwrap(), h);
        }
    }
    if let Ok((older, newer, proof)) = serde_json::from_slice::<(HeadJson, HeadJson, ConsistencyJson)>(data) {
        if let (Ok(o), Ok(n)) = (older.to_head(), newer.to_head()) {
            if verify_extends(&o, &n, &proof).is_ok() && o.tree_size != 0 && o.tree_size == n.tree_size {
                assert_eq!(o.root, n.root);
            }
        }
    }
    if let Ok(proof) = serde_json::from_slice::<ConsistencyJson>(data) {
        if let Ok(hashes) = decode_proof(&proof) {
            assert_eq!(hashes.len(), proof.proof.len());
        }
    }
    if let Ok(page) = serde_json::from_slice::<EntriesJson>(data) {
        let _ = decode_entries(&page);
    }
});

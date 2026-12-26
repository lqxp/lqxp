#![no_main]
//! RFC 9162 proof verification and our proof generation.
//!
//! * Hostile parameters (any sizes, index, roots, proof) never panic, on
//!   the verifying side and on the side that builds proofs for a client.
//! * On a real tree, honest proofs verify and any altered proof, root or
//!   leaf is rejected.
//! * Differential: our proofs at past sizes (`inclusion_at`,
//!   `consistency_between`, `root_at`, the compact range) match the
//!   ct-merkle proofs at the current size.
use libfuzzer_sys::fuzz_target;
use qxp_core::merkle::{verify_consistency, verify_inclusion, CompactRange, ProofTree};

fn u64_at(data: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    for (i, v) in b.iter_mut().enumerate() {
        *v = data.get(at + i).copied().unwrap_or(0);
    }
    u64::from_be_bytes(b)
}

fn hashes(data: &[u8]) -> Vec<[u8; 32]> {
    data.as_chunks::<32>().0.iter().take(70).copied().collect()
}

fn hostile(data: &[u8]) {
    let (a, b, c) = (u64_at(data, 0), u64_at(data, 8), u64_at(data, 16));
    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    for (i, v) in data.iter().skip(24).take(32).enumerate() {
        r1[i] = *v;
        r2[31 - i] = *v;
    }
    let proof = hashes(data.get(56..).unwrap_or(&[]));
    let _ = verify_consistency(a, &r1, b, &r2, &proof);
    let _ = verify_inclusion(data, c, b, &r1, &proof);
    let _ = CompactRange::from_frontier(a, proof.clone()).map(|r| r.root());
}

fn honest(data: &[u8]) {
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let n = u64::from(n % 80) + 1;
    let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
    let mut range = CompactRange::new();
    for i in 0..n {
        let leaf = [&i.to_be_bytes()[..], rest.get(..4).unwrap_or(&[])].concat();
        range.append(qxp_core::merkle::leaf_hash(&leaf)).unwrap();
        tree.push(leaf).unwrap();
    }
    assert_eq!(range.root(), tree.root());
    assert_eq!(tree.root_at(n).unwrap(), tree.root());
    let pick = |at: usize, m: u64| u64::from(rest.get(at).copied().unwrap_or(0)) % m;
    let size = pick(4, n) + 1;
    let index = pick(5, size);
    let old = pick(6, size) + 1;
    let flip = usize::from(rest.get(7).copied().unwrap_or(0));
    // Sizes a client asks the Poste for (`PROOF_REQ`): refused or proven.
    let (a, b) = (u64_at(rest, 8), u64_at(rest, 16));
    if let Ok(p) = tree.consistency_between(a, b) {
        verify_consistency(a, &tree.root_at(a).unwrap(), b, &tree.root_at(b).unwrap(), &p).expect("served consistency proof");
    }
    if let Ok(p) = tree.inclusion_at(a, b) {
        verify_inclusion(tree.get(a).unwrap(), a, b, &tree.root_at(b).unwrap(), &p).expect("served inclusion proof");
    }
    let root = tree.root_at(size).unwrap();
    let old_root = tree.root_at(old).unwrap();
    let leaf = tree.get(index).unwrap().clone();

    let proof = tree.inclusion_at(index, size).unwrap();
    verify_inclusion(&leaf, index, size, &root, &proof).expect("honest inclusion proof");
    if size == n {
        assert_eq!(proof, tree.inclusion(index).unwrap(), "inclusion differs from ct-merkle");
    }
    if !proof.is_empty() {
        let mut bad = proof.clone();
        bad[flip % proof.len()][flip / 8 % 32] ^= 1 << (flip % 8);
        assert!(verify_inclusion(&leaf, index, size, &root, &bad).is_err(), "altered inclusion proof");
        assert!(verify_inclusion(&leaf, index, size, &root, &proof[..proof.len() - 1]).is_err());
    }
    let mut longer = proof.clone();
    longer.push(root);
    assert!(verify_inclusion(&leaf, index, size, &root, &longer).is_err(), "inclusion proof with a trailing hash");
    let mut bad_root = root;
    bad_root[flip % 32] ^= 1;
    assert!(verify_inclusion(&leaf, index, size, &bad_root, &proof).is_err());
    let mut bad_leaf = leaf.clone();
    bad_leaf.push(0);
    assert!(verify_inclusion(&bad_leaf, index, size, &root, &proof).is_err());

    let proof = tree.consistency_between(old, size).unwrap();
    verify_consistency(old, &old_root, size, &root, &proof).expect("honest consistency proof");
    if size == n {
        assert_eq!(proof, tree.consistency(old).unwrap(), "consistency differs from ct-merkle");
    }
    if old < size {
        let mut bad = proof.clone();
        bad[flip % proof.len()][flip / 8 % 32] ^= 1 << (flip % 8);
        assert!(verify_consistency(old, &old_root, size, &root, &bad).is_err(), "altered consistency proof");
        assert!(verify_consistency(old, &old_root, size, &root, &proof[..proof.len() - 1]).is_err());
        let mut longer = proof.clone();
        longer.push(root);
        assert!(verify_consistency(old, &old_root, size, &root, &longer).is_err(), "consistency proof with a trailing hash");
        assert!(verify_consistency(old, &old_root, size, &bad_root, &proof).is_err());
        let mut bad_old = old_root;
        bad_old[flip % 32] ^= 1;
        assert!(verify_consistency(old, &bad_old, size, &root, &proof).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    hostile(data);
    honest(data);
});

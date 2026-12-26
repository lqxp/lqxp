//! RFC 9162 §2.1 Merkle trees for the feed.
//!
//! Leaf data: `seq (u64 BE) ‖ label (32) ‖ SHA-256(envelope)`; leaf hash
//! `SHA-256(0x00 ‖ data)`, node hash `SHA-256(0x01 ‖ left ‖ right)`.
//!
//! Proof generation and verification delegate to `ct-merkle` (RFC 6962/9162
//! implementation). [`CompactRange`] keeps only the perfect-subtree roots
//! ("frontier") so that a client receiving every item of the feed can
//! recompute the root after each item and compare it with a signed
//! checkpoint before acting on anything. It is cross-checked
//! against `ct-merkle` in the tests.

use ct_merkle::{mem_backed_tree::MemoryBackedTree, ConsistencyProof, InclusionProof, RootHash};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha2_011::Sha256 as Sha256New;

use crate::{CoreError, Result};

/// Length of the canonical leaf data.
pub const LEAF_DATA_LEN: usize = 8 + 32 + 32;

/// Leaf data of a feed item.
#[must_use]
pub fn leaf_data(seq: u64, label: &[u8; 32], envelope: &[u8]) -> [u8; LEAF_DATA_LEN] {
    let mut out = [0u8; LEAF_DATA_LEN];
    out[..8].copy_from_slice(&seq.to_be_bytes());
    out[8..40].copy_from_slice(label);
    out[40..].copy_from_slice(&crate::kdf::sha256(&[envelope]));
    out
}

/// Leaf data from the SHA-256 digest of the envelope (server rebuilding a
/// tree without loading every envelope).
#[must_use]
pub fn leaf_data_from_digest(seq: u64, label: &[u8; 32], envelope_digest: &[u8; 32]) -> [u8; LEAF_DATA_LEN] {
    let mut out = [0u8; LEAF_DATA_LEN];
    out[..8].copy_from_slice(&seq.to_be_bytes());
    out[8..40].copy_from_slice(label);
    out[40..].copy_from_slice(envelope_digest);
    out
}

/// RFC 9162 leaf hash.
#[must_use]
pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(data);
    hasher.finalize().into()
}

/// RFC 9162 interior node hash.
#[must_use]
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Root of the empty tree: SHA-256 of the empty string.
#[must_use]
pub fn empty_root() -> [u8; 32] {
    crate::kdf::sha256(&[])
}

/// Perfect-subtree roots of a tree of `size` leaves, left to right.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CompactRange {
    size: u64,
    peaks: Vec<[u8; 32]>,
}

impl CompactRange {
    /// Empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuilds a range from its peaks (trusted only once its root matches
    /// a verified checkpoint).
    pub fn from_frontier(size: u64, peaks: Vec<[u8; 32]>) -> Result<Self> {
        if peaks.len() != size.count_ones() as usize {
            return Err(CoreError::Invalid);
        }
        Ok(Self { size, peaks })
    }

    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub fn peaks(&self) -> &[[u8; 32]] {
        &self.peaks
    }

    /// Appends one leaf hash.
    pub fn append(&mut self, leaf: [u8; 32]) -> Result<()> {
        let mut node = leaf;
        let mut s = self.size;
        while s & 1 == 1 {
            let left = self.peaks.pop().ok_or(CoreError::State("compact range"))?;
            node = node_hash(&left, &node);
            s >>= 1;
        }
        self.peaks.push(node);
        self.size = self.size.checked_add(1).ok_or(CoreError::Invalid)?;
        Ok(())
    }

    /// Root hash (RFC 9162 MTH).
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut iter = self.peaks.iter().rev();
        let Some(last) = iter.next() else {
            return empty_root();
        };
        iter.fold(*last, |acc, peak| node_hash(peak, &acc))
    }
}

/// The hashes of a tree, without its leaves: 64 bytes a leaf, against
/// the leaf itself and its nodes in a [`ProofTree`]. Enough for every
/// proof between any two sizes; the Poste keeps one per loaded channel
/// log and reads the leaves from the database.
#[derive(Clone, Default)]
pub struct HashTree {
    range: CompactRange,
    /// `levels[k][i]`: root of the perfect subtree of leaves
    /// `[i·2^k, (i+1)·2^k)`; consistency proofs between any two sizes are
    /// built from them in O(log² n) hashes (gossip compares
    /// heads of any size).
    levels: Vec<Vec<[u8; 32]>>,
}

impl HashTree {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends one leaf by its [`leaf_hash`].
    pub fn push_hash(&mut self, leaf: [u8; 32]) -> Result<()> {
        self.range.append(leaf)?;
        let mut node = leaf;
        let mut level = 0;
        loop {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            self.levels[level].push(node);
            let count = self.levels[level].len();
            if count % 2 == 1 {
                break;
            }
            node = node_hash(&self.levels[level][count - 2], &node);
            level += 1;
        }
        Ok(())
    }

    #[must_use]
    pub fn len(&self) -> u64 {
        self.range.size()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.range.size() == 0
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.range.root()
    }

    /// Frontier at the current size.
    #[must_use]
    pub fn frontier(&self) -> &CompactRange {
        &self.range
    }

    /// RFC 9162 MTH of the leaves `[start, start + n)`, where `start` is a
    /// multiple of the largest power of two not above `n` (every range of
    /// the proof recursion is).
    fn range_hash(&self, start: u64, n: u64) -> Result<[u8; 32]> {
        if n == 0 {
            return Ok(empty_root());
        }
        let peaks = self.peaks_at(start, n)?;
        let mut iter = peaks.iter().rev();
        let last = *iter.next().ok_or(CoreError::Invalid)?;
        Ok(iter.fold(last, |acc, peak| node_hash(peak, &acc)))
    }

    /// Perfect-subtree roots of the leaves `[start, start + n)`, largest
    /// first (the order of `CompactRange::peaks`).
    fn peaks_at(&self, start: u64, n: u64) -> Result<Vec<[u8; 32]>> {
        let mut peaks = Vec::new();
        let mut pos = start;
        for bit in (0..64u32).rev() {
            let size = 1u64 << bit;
            if n & size == 0 {
                continue;
            }
            let level = self.levels.get(bit as usize).ok_or(CoreError::Invalid)?;
            let index = usize::try_from(pos >> bit).map_err(|_| CoreError::Invalid)?;
            peaks.push(*level.get(index).ok_or(CoreError::Invalid)?);
            pos += size;
        }
        Ok(peaks)
    }

    /// The frontier when the tree had `size` leaves: what a reader resumes
    /// from to recompute a later root from the entries logged since.
    pub fn frontier_at(&self, size: u64) -> Result<CompactRange> {
        if size > self.len() {
            return Err(CoreError::Invalid);
        }
        CompactRange::from_frontier(size, self.peaks_at(0, size)?)
    }

    /// Root of the tree when it had `size` leaves.
    pub fn root_at(&self, size: u64) -> Result<[u8; 32]> {
        if size > self.len() {
            return Err(CoreError::Invalid);
        }
        self.range_hash(0, size)
    }

    /// RFC 9162 §2.1.4.1 consistency proof from `old_size` to `new_size`
    /// (both at most the current size).
    pub fn consistency_between(&self, old_size: u64, new_size: u64) -> Result<Vec<[u8; 32]>> {
        if old_size == 0 || old_size > new_size || new_size > self.len() {
            return Err(CoreError::Invalid);
        }
        let mut out = Vec::new();
        if old_size < new_size {
            self.subproof(old_size, 0, new_size, true, &mut out)?;
        }
        Ok(out)
    }

    fn subproof(&self, m: u64, start: u64, n: u64, complete: bool, out: &mut Vec<[u8; 32]>) -> Result<()> {
        if m == n {
            if !complete {
                out.push(self.range_hash(start, n)?);
            }
            return Ok(());
        }
        // Largest power of two strictly smaller than n (n >= 2 here).
        let k = 1u64 << (63 - (n - 1).leading_zeros());
        if m <= k {
            self.subproof(m, start, k, complete, out)?;
            out.push(self.range_hash(start + k, n - k)?);
        } else {
            self.subproof(m - k, start + k, n - k, false, out)?;
            out.push(self.range_hash(start, k)?);
        }
        Ok(())
    }

    /// RFC 9162 §2.1.3.1 inclusion proof of leaf `index` in the tree when
    /// it had `size` leaves (a sender checks its deposit against a signed
    /// checkpoint that may be older than the current tree).
    pub fn inclusion_at(&self, index: u64, size: u64) -> Result<Vec<[u8; 32]>> {
        if index >= size || size > self.len() {
            return Err(CoreError::Invalid);
        }
        let mut out = Vec::new();
        self.path(index, 0, size, &mut out)?;
        Ok(out)
    }

    fn path(&self, m: u64, start: u64, n: u64, out: &mut Vec<[u8; 32]>) -> Result<()> {
        if n <= 1 {
            return Ok(());
        }
        let k = 1u64 << (63 - (n - 1).leading_zeros());
        if m < k {
            self.path(m, start, k, out)?;
            out.push(self.range_hash(start + k, n - k)?);
        } else {
            self.path(m - k, start + k, n - k, out)?;
            out.push(self.range_hash(start, k)?);
        }
        Ok(())
    }
}

/// In-memory tree with proofs (server side: one per feed epoch, and the
/// transparency log with variable-length entries).
pub struct ProofTree<T: AsRef<[u8]> = [u8; LEAF_DATA_LEN]> {
    tree: MemoryBackedTree<Sha256New, T>,
    hashes: HashTree,
}

impl<T: AsRef<[u8]>> Default for ProofTree<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: AsRef<[u8]>> ProofTree<T> {
    #[must_use]
    pub fn new() -> Self {
        Self { tree: MemoryBackedTree::new(), hashes: HashTree::new() }
    }

    /// Appends one leaf.
    pub fn push(&mut self, data: T) -> Result<()> {
        self.hashes.push_hash(leaf_hash(data.as_ref()))?;
        self.tree.push(data);
        Ok(())
    }

    /// Root of the tree when it had `size` leaves.
    pub fn root_at(&self, size: u64) -> Result<[u8; 32]> {
        self.hashes.root_at(size)
    }

    /// RFC 9162 §2.1.4.1 consistency proof from `old_size` to `new_size`
    /// (both at most the current size).
    pub fn consistency_between(&self, old_size: u64, new_size: u64) -> Result<Vec<[u8; 32]>> {
        self.hashes.consistency_between(old_size, new_size)
    }

    /// RFC 9162 §2.1.3.1 inclusion proof of leaf `index` in the tree when
    /// it had `size` leaves (a sender checks its deposit against a signed
    /// checkpoint that may be older than the current tree).
    pub fn inclusion_at(&self, index: u64, size: u64) -> Result<Vec<[u8; 32]>> {
        self.hashes.inclusion_at(index, size)
    }

    /// Leaf data at `index`.
    #[must_use]
    pub fn get(&self, index: u64) -> Option<&T> {
        usize::try_from(index).ok().and_then(|i| self.tree.get(i))
    }

    #[must_use]
    pub fn len(&self) -> u64 {
        self.tree.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.hashes.root()
    }

    /// Frontier at the current size.
    #[must_use]
    pub fn frontier(&self) -> &CompactRange {
        self.hashes.frontier()
    }

    /// The frontier when the tree had `size` leaves.
    pub fn frontier_at(&self, size: u64) -> Result<CompactRange> {
        self.hashes.frontier_at(size)
    }

    /// Consistency proof from `old_size` to the current size.
    pub fn consistency(&self, old_size: u64) -> Result<Vec<[u8; 32]>> {
        let len = self.tree.len();
        if old_size == 0 || old_size > len {
            return Err(CoreError::Invalid);
        }
        // `prove_consistency` takes the number of leaves added since the old
        // tree, relative to the current tree.
        let additions = usize::try_from(len - old_size).map_err(|_| CoreError::Invalid)?;
        let proof = self.tree.prove_consistency(additions);
        Ok(split_digests(proof.as_bytes()))
    }

    /// Inclusion proof of leaf `index` in the current tree.
    pub fn inclusion(&self, index: u64) -> Result<Vec<[u8; 32]>> {
        if index >= self.tree.len() {
            return Err(CoreError::Invalid);
        }
        let index = usize::try_from(index).map_err(|_| CoreError::Invalid)?;
        let proof = self.tree.prove_inclusion(index);
        Ok(split_digests(proof.as_bytes()))
    }
}

fn split_digests(bytes: &[u8]) -> Vec<[u8; 32]> {
    bytes.as_chunks::<32>().0.to_vec()
}

/// Largest tree a proof is checked against. ct-merkle's index arithmetic
/// overflows (and panics) past 2^63 leaves; sizes come from signed heads a
/// hostile operator chooses, and no real feed or log comes near 2^62.
const MAX_TREE_SIZE: u64 = 1 << 62;

fn root_hash(root: &[u8; 32], size: u64) -> RootHash<Sha256New> {
    RootHash::new((*root).into(), size)
}

/// Verifies that the tree `(old_size, old_root)` is a prefix of
/// `(new_size, new_root)`.
pub fn verify_consistency(
    old_size: u64,
    old_root: &[u8; 32],
    new_size: u64,
    new_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<()> {
    if old_size > MAX_TREE_SIZE || new_size > MAX_TREE_SIZE {
        return Err(CoreError::MerkleMismatch);
    }
    if old_size == new_size {
        return if proof.is_empty() && crate::kdf::ct_eq(old_root, new_root) {
            Ok(())
        } else {
            Err(CoreError::MerkleMismatch)
        };
    }
    let proof = ConsistencyProof::<Sha256New>::from_digests(proof.iter().map(|d| d.into()));
    root_hash(new_root, new_size)
        .verify_consistency(&root_hash(old_root, old_size), &proof)
        .map_err(|_| CoreError::MerkleMismatch)
}

/// Verifies that `data` is leaf `index` of the tree `(size, root)`.
pub fn verify_inclusion(
    data: &[u8],
    index: u64,
    size: u64,
    root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<()> {
    if size > MAX_TREE_SIZE {
        return Err(CoreError::MerkleMismatch);
    }
    let proof = InclusionProof::<Sha256New>::from_digests(proof.iter().map(|d| d.into()));
    root_hash(root, size)
        .verify_inclusion(&data, index, &proof)
        .map_err(|_| CoreError::MerkleMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn leaf(i: u64) -> [u8; LEAF_DATA_LEN] {
        let mut label = [0u8; 32];
        label[..8].copy_from_slice(&i.to_be_bytes());
        leaf_data(i, &label, &i.to_le_bytes())
    }

    #[test]
    fn proofs_for_absurd_tree_sizes_are_refused() {
        let root = [7u8; 32];
        for size in [u64::MAX, (1 << 63) + 1, (1 << 62) + 1] {
            assert_eq!(verify_inclusion(b"leaf", 0, size, &root, &[]), Err(CoreError::MerkleMismatch), "{size}");
            assert_eq!(verify_consistency(1, &root, size, &root, &[]), Err(CoreError::MerkleMismatch), "{size}");
            assert_eq!(verify_consistency(size - 1, &root, size, &root, &[]), Err(CoreError::MerkleMismatch), "{size}");
        }
    }

    #[test]
    fn inclusion_proofs_at_any_past_size_verify() {
        let mut tree: ProofTree<[u8; LEAF_DATA_LEN]> = ProofTree::new();
        for i in 0..40u64 {
            tree.push(leaf(i)).unwrap();
        }
        for size in 1..=40u64 {
            let root = tree.root_at(size).unwrap();
            for index in 0..size {
                let proof = tree.inclusion_at(index, size).unwrap();
                verify_inclusion(&leaf(index), index, size, &root, &proof).unwrap();
                // Another leaf or another size does not verify.
                assert!(verify_inclusion(&leaf(index + 1), index, size, &root, &proof).is_err());
            }
        }
        assert!(tree.inclusion_at(5, 5).is_err());
        assert!(tree.inclusion_at(0, 41).is_err());
        // At the current size it is the classic proof.
        assert_eq!(tree.inclusion_at(7, 40).unwrap(), tree.inclusion(7).unwrap());
    }

    #[test]
    fn empty_and_single_leaf_roots_follow_rfc9162() {
        assert_eq!(
            hex::encode(CompactRange::new().root()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut range = CompactRange::new();
        range.append(leaf_hash(b"")).unwrap();
        // RFC 6962 test vector: hash of the empty leaf.
        assert_eq!(
            hex::encode(range.root()),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }

    #[test]
    fn compact_range_matches_ct_merkle_up_to_300_leaves() {
        let mut tree = ProofTree::new();
        let mut range = CompactRange::new();
        for i in 0..300u64 {
            tree.push(leaf(i)).unwrap();
            range.append(leaf_hash(&leaf(i))).unwrap();
            let reference = tree.tree.root();
            assert_eq!(&range.root()[..], reference.as_bytes().as_slice(), "size {}", i + 1);
            assert_eq!(range.peaks().len(), (i + 1).count_ones() as usize);
        }
    }

    #[test]
    fn proofs_verify_and_tampering_fails() {
        let mut tree = ProofTree::new();
        let mut roots = vec![];
        for i in 0..77u64 {
            tree.push(leaf(i)).unwrap();
            roots.push(tree.root());
        }
        let size = tree.len();
        let root = tree.root();
        for old in [1u64, 2, 3, 31, 32, 33, 76, 77] {
            let proof = tree.consistency(old).unwrap();
            verify_consistency(old, &roots[old as usize - 1], size, &root, &proof).unwrap();
            if !proof.is_empty() {
                let mut bad = proof.clone();
                bad[0][0] ^= 1;
                assert!(verify_consistency(old, &roots[old as usize - 1], size, &root, &bad).is_err());
            }
        }
        // A forked history (different leaf 5) is not consistent.
        let mut fork = ProofTree::new();
        for i in 0..77u64 {
            fork.push(if i == 5 { leaf(999) } else { leaf(i) }).unwrap();
        }
        let proof = tree.consistency(40).unwrap();
        assert!(verify_consistency(40, &roots[39], size, &fork.root(), &proof).is_err());

        for index in [0u64, 1, 17, 64, 76] {
            let proof = tree.inclusion(index).unwrap();
            verify_inclusion(&leaf(index), index, size, &root, &proof).unwrap();
            assert!(verify_inclusion(&leaf(index + 1), index, size, &root, &proof).is_err());
        }
    }

    #[test]
    fn consistency_between_any_two_sizes() {
        let mut tree = ProofTree::new();
        let mut roots = vec![];
        for i in 0..70u64 {
            tree.push(leaf(i)).unwrap();
            roots.push(tree.root());
        }
        for new in 1..=70u64 {
            assert_eq!(tree.root_at(new).unwrap(), roots[new as usize - 1]);
            for old in 1..=new {
                let proof = tree.consistency_between(old, new).unwrap();
                verify_consistency(old, &roots[old as usize - 1], new, &roots[new as usize - 1], &proof)
                    .unwrap_or_else(|e| panic!("{old} -> {new}: {e}"));
                if new == 70 {
                    // Same proof as ct-merkle's for the current size.
                    assert_eq!(proof, tree.consistency(old).unwrap());
                }
                if old < new && old > 1 {
                    // Another old root is refused.
                    assert!(verify_consistency(old, &roots[old as usize - 2], new, &roots[new as usize - 1], &proof)
                        .is_err());
                }
            }
        }
        assert!(tree.consistency_between(0, 5).is_err());
        assert!(tree.consistency_between(6, 5).is_err());
        assert!(tree.consistency_between(5, 71).is_err());
        assert!(tree.root_at(71).is_err());
    }

    #[test]
    fn frontier_must_match_popcount() {
        assert!(CompactRange::from_frontier(5, vec![[0; 32]]).is_err());
        assert!(CompactRange::from_frontier(5, vec![[0; 32], [1; 32]]).is_ok());
    }

    /// The frontier of a past size resumes to the root of every later size
    /// from the leaves logged since, and only from those.
    #[test]
    fn a_frontier_at_a_past_size_resumes_to_a_later_root() {
        let mut tree = ProofTree::new();
        let mut roots = vec![];
        for i in 0..50u64 {
            tree.push(leaf(i)).unwrap();
            roots.push(tree.root());
        }
        let root_at = |size: u64| if size == 0 { empty_root() } else { roots[size as usize - 1] };
        for from in 0..50u64 {
            let mut resumed = tree.frontier_at(from).unwrap();
            assert_eq!(resumed.root(), root_at(from));
            for new in from + 1..=50u64 {
                resumed.append(leaf_hash(&leaf(new - 1))).unwrap();
                assert_eq!(resumed.root(), root_at(new), "{from} -> {new}");
            }
            // A frontier one leaf older, with the leaves logged since
            // `from`: one is missing, so the root differs.
            if from > 0 {
                let mut older = tree.frontier_at(from - 1).unwrap();
                for i in from..50u64 {
                    older.append(leaf_hash(&leaf(i))).unwrap();
                }
                assert_ne!(older.root(), root_at(50));
            }
        }
        assert_eq!(tree.frontier_at(50).unwrap().peaks(), tree.frontier().peaks());
        assert!(tree.frontier_at(51).is_err());
    }

    proptest! {
        #[test]
        fn frontier_resumes_like_a_fresh_tree(split in 1u64..200, total in 1u64..300) {
            let total = total.max(split);
            let mut full = CompactRange::new();
            let mut resumed = CompactRange::new();
            for i in 0..split {
                full.append(leaf_hash(&leaf(i))).unwrap();
                resumed.append(leaf_hash(&leaf(i))).unwrap();
            }
            // Serialize/deserialize the frontier like a persisted client.
            let mut resumed = CompactRange::from_frontier(resumed.size(), resumed.peaks().to_vec()).unwrap();
            for i in split..total {
                full.append(leaf_hash(&leaf(i))).unwrap();
                resumed.append(leaf_hash(&leaf(i))).unwrap();
            }
            prop_assert_eq!(full.root(), resumed.root());
        }
    }
}

//! Verifiable map of key-transparency labels: a sparse Merkle tree of
//! depth 256 indexed by the label bits, built as in the Diem/Jellyfish
//! sparse Merkle tree: an empty subtree hashes to 32 zero bytes, a subtree
//! holding one leaf hashes to that leaf, any other subtree to
//! `SHA-256(0x03 ‖ left ‖ right)`. Leaves are `SHA-256(0x02 ‖ label ‖ value)`
//! (0x00/0x01 are the RFC 9162 prefixes of the log).
//!
//! A root fixes at most one value per label: following the label's bits
//! from the root, each node opens to a unique pair of children, and a leaf
//! hash can never open as a node (other prefix). So a lookup proves
//! presence and absence, and two clients shown the same root see the same
//! value under a label. That the map only grows (a label, once set, keeps
//! its value) is checked by the witnesses, which replay every epoch
//! before they cosign the log head that commits its root.

use crate::kdf::{ct_eq, sha256};
use crate::{CoreError, Result};

/// Hash of an empty subtree.
pub const EMPTY: [u8; 32] = [0; 32];
/// Longest proof accepted. Labels are keyed hashes: two of them share a
/// prefix of more than 64 bits with negligible probability, so honest
/// proofs are about log2(entries) siblings long.
pub const MAX_PROOF_DEPTH: usize = qxp_wire::body::KT_MAX_DEPTH;

#[must_use]
pub fn leaf_hash(label: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[0x02], label, value])
}

#[must_use]
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[0x03], left, right])
}

fn bit(label: &[u8; 32], depth: usize) -> usize {
    usize::from((label[depth / 8] >> (7 - depth % 8)) & 1)
}

/// Where a lookup ends: an empty subtree, or the one leaf of its subtree
/// (the label looked up, or another one sharing its first bits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Terminal {
    Empty,
    Leaf { label: [u8; 32], value: [u8; 32] },
}

/// Proof of what a map holds under a label: the siblings from the root
/// down (`siblings[d]` is the sibling at depth `d + 1`), then the terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapProof {
    pub siblings: Vec<[u8; 32]>,
    pub terminal: Terminal,
}

impl MapProof {
    /// The value under `label` in the map of `root`, or `None` when the
    /// proof shows the label is absent. Fails if the proof does not lead
    /// to `root`.
    pub fn verify(&self, label: &[u8; 32], root: &[u8; 32]) -> Result<Option<[u8; 32]>> {
        let depth = self.siblings.len();
        if depth > MAX_PROOF_DEPTH {
            return Err(CoreError::Invalid);
        }
        let (mut hash, found) = match &self.terminal {
            Terminal::Empty => (EMPTY, None),
            Terminal::Leaf { label: l, value } => {
                // The leaf must sit in the label's subtree.
                if (0..depth).any(|d| bit(l, d) != bit(label, d)) {
                    return Err(CoreError::Invalid);
                }
                (leaf_hash(l, value), (l == label).then_some(*value))
            }
        };
        for d in (0..depth).rev() {
            let sibling = &self.siblings[d];
            hash = if bit(label, d) == 0 { node_hash(&hash, sibling) } else { node_hash(sibling, &hash) };
        }
        if ct_eq(&hash, root) {
            Ok(found)
        } else {
            Err(CoreError::Invalid)
        }
    }

    /// Wire form: `count:u8 ‖ siblings ‖ kind:u8 [‖ label ‖ value]`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 32 * self.siblings.len() + 64);
        // `MAX_PROOF_DEPTH` < 256; a longer proof is never built by an
        // honest map and would fail `decode`.
        out.push(u8::try_from(self.siblings.len()).unwrap_or(u8::MAX));
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        match &self.terminal {
            Terminal::Empty => out.push(0),
            Terminal::Leaf { label, value } => {
                out.push(1);
                out.extend_from_slice(label);
                out.extend_from_slice(value);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (&count, rest) = bytes.split_first().ok_or(CoreError::Invalid)?;
        let count = usize::from(count);
        if count > MAX_PROOF_DEPTH || rest.len() < 32 * count + 1 {
            return Err(CoreError::Invalid);
        }
        let (hashes, rest) = rest.split_at(32 * count);
        let siblings = hashes.as_chunks::<32>().0.to_vec();
        let terminal = match rest {
            [0] => Terminal::Empty,
            [1, tail @ ..] if tail.len() == 64 => Terminal::Leaf {
                label: tail[..32].try_into().map_err(|_| CoreError::Invalid)?,
                value: tail[32..].try_into().map_err(|_| CoreError::Invalid)?,
            },
            _ => return Err(CoreError::Invalid),
        };
        Ok(Self { siblings, terminal })
    }
}

enum Node {
    Empty,
    Leaf { label: [u8; 32], value: [u8; 32] },
    /// Holds at least two leaves.
    Inner { hash: [u8; 32], children: Box<[Node; 2]> },
}

impl Node {
    fn hash(&self) -> [u8; 32] {
        match self {
            Self::Empty => EMPTY,
            Self::Leaf { label, value } => leaf_hash(label, value),
            Self::Inner { hash, .. } => *hash,
        }
    }

    fn inner(children: [Node; 2]) -> Self {
        Self::Inner {
            hash: node_hash(&children[0].hash(), &children[1].hash()),
            children: Box::new(children),
        }
    }

    /// The subtree at `depth` holding the two distinct leaves `a` and `b`.
    fn split(a: Node, b: Node, label_a: &[u8; 32], label_b: &[u8; 32], depth: usize) -> Self {
        let (side_a, side_b) = (bit(label_a, depth), bit(label_b, depth));
        if side_a == side_b {
            let mut children = [Self::Empty, Self::Empty];
            children[side_a] = Self::split(a, b, label_a, label_b, depth + 1);
            Self::inner(children)
        } else if side_a == 0 {
            Self::inner([a, b])
        } else {
            Self::inner([b, a])
        }
    }

    fn insert(&mut self, label: &[u8; 32], value: &[u8; 32], depth: usize) -> Result<()> {
        match self {
            Self::Empty => *self = Self::Leaf { label: *label, value: *value },
            Self::Leaf { label: l, .. } if l == label => return Err(CoreError::State("label already set")),
            Self::Leaf { label: l, .. } => {
                let other = *l;
                let old = std::mem::replace(self, Self::Empty);
                *self = Self::split(old, Self::Leaf { label: *label, value: *value }, &other, label, depth);
            }
            Self::Inner { hash, children } => {
                children[bit(label, depth)].insert(label, value, depth + 1)?;
                *hash = node_hash(&children[0].hash(), &children[1].hash());
            }
        }
        Ok(())
    }
}

/// The map itself (Vitrine and witnesses). Labels are set once.
// whole map in memory, about 150 bytes a label (45 MB for
// 300 000 labels); move cold subtrees to the database past that.
pub struct KtMap {
    root: Node,
    len: u64,
}

impl Default for KtMap {
    fn default() -> Self {
        Self { root: Node::Empty, len: 0 }
    }
}

impl KtMap {
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.root.hash()
    }

    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Sets `label` to `value`; fails if the label is already set.
    pub fn insert(&mut self, label: &[u8; 32], value: &[u8; 32]) -> Result<()> {
        self.root.insert(label, value, 0)?;
        self.len += 1;
        Ok(())
    }

    /// Proof of the value under `label`, or of its absence.
    #[must_use]
    pub fn prove(&self, label: &[u8; 32]) -> MapProof {
        let mut siblings = Vec::new();
        let mut node = &self.root;
        loop {
            match node {
                Node::Empty => return MapProof { siblings, terminal: Terminal::Empty },
                Node::Leaf { label: l, value } => {
                    return MapProof {
                        siblings,
                        terminal: Terminal::Leaf { label: *l, value: *value },
                    }
                }
                Node::Inner { children, .. } => {
                    let side = bit(label, siblings.len());
                    siblings.push(children[1 - side].hash());
                    node = &children[side];
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn label(i: u32) -> [u8; 32] {
        sha256(&[b"label", &i.to_be_bytes()])
    }

    #[test]
    fn every_label_proves_its_value_and_others_prove_absent() {
        let mut map = KtMap::default();
        assert_eq!(map.root(), EMPTY);
        assert_eq!(map.prove(&label(0)).verify(&label(0), &EMPTY).unwrap(), None);
        for i in 0..300 {
            map.insert(&label(i), &label(i + 1000)).unwrap();
        }
        let root = map.root();
        for i in 0..300 {
            let proof = map.prove(&label(i));
            assert!(proof.siblings.len() < 24);
            assert_eq!(proof.verify(&label(i), &root).unwrap(), Some(label(i + 1000)));
            assert_eq!(MapProof::decode(&proof.encode()).unwrap(), proof);
        }
        for i in 300..600 {
            assert_eq!(map.prove(&label(i)).verify(&label(i), &root).unwrap(), None);
        }
        assert_eq!(map.insert(&label(7), &label(7)), Err(CoreError::State("label already set")));
        assert_eq!(map.len(), 300);
        assert_eq!(map.root(), root);
    }

    #[test]
    fn the_root_does_not_depend_on_insertion_order() {
        let mut a = KtMap::default();
        let mut b = KtMap::default();
        for i in 0..64 {
            a.insert(&label(i), &label(i)).unwrap();
            b.insert(&label(63 - i), &label(63 - i)).unwrap();
        }
        assert_eq!(a.root(), b.root());
    }

    #[test]
    fn labels_sharing_a_long_prefix_still_prove() {
        let mut map = KtMap::default();
        let a = [0u8; 32];
        let mut b = [0u8; 32];
        b[31] = 1;
        map.insert(&a, &[1; 32]).unwrap();
        map.insert(&b, &[2; 32]).unwrap();
        let proof = map.prove(&b);
        assert_eq!(proof.siblings.len(), 256);
        // Built, but above what a lookup accepts.
        assert_eq!(proof.verify(&b, &map.root()), Err(CoreError::Invalid));
        let mut c = [0u8; 32];
        c[0] = 0x80;
        map.insert(&c, &[3; 32]).unwrap();
        assert_eq!(map.prove(&c).verify(&c, &map.root()).unwrap(), Some([3; 32]));
    }

    #[test]
    fn a_doctored_proof_is_refused() {
        let mut map = KtMap::default();
        for i in 0..40 {
            map.insert(&label(i), &label(i)).unwrap();
        }
        let root = map.root();
        let proof = map.prove(&label(3));
        // Another value under the label.
        let mut other = proof.clone();
        other.terminal = Terminal::Leaf { label: label(3), value: [9; 32] };
        assert!(other.verify(&label(3), &root).is_err());
        // Absent instead of present.
        let mut hidden = proof.clone();
        hidden.terminal = Terminal::Empty;
        assert!(hidden.verify(&label(3), &root).is_err());
        // The proof of another label, shown for this one.
        assert!(map.prove(&label(4)).verify(&label(3), &root).is_err());
        // One sibling short or changed.
        let mut short = proof.clone();
        short.siblings.pop();
        assert!(short.verify(&label(3), &root).is_err());
        let mut flipped = proof;
        flipped.siblings[0][0] ^= 1;
        assert!(flipped.verify(&label(3), &root).is_err());
        // A leaf outside the label's subtree cannot prove absence.
        let far = map.prove(&label(5));
        let mut moved = map.prove(&label(3));
        moved.terminal = far.terminal;
        assert!(moved.verify(&label(3), &root).is_err());
    }

    #[test]
    fn malformed_encodings_are_refused() {
        assert!(MapProof::decode(&[]).is_err());
        assert!(MapProof::decode(&[0]).is_err());
        assert!(MapProof::decode(&[0, 2]).is_err());
        assert!(MapProof::decode(&[1, 0]).is_err());
        assert!(MapProof::decode(&[0, 1, 0]).is_err());
        assert!(MapProof::decode(&[0, 0, 0]).is_err());
        let mut long = vec![97u8];
        long.extend_from_slice(&[0; 97 * 32 + 1]);
        assert!(MapProof::decode(&long).is_err());
    }
}

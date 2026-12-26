//! The shape of a group's ratchet tree, as far as commit sizes go.
//!
//! An update path encrypts one path secret to every node of the resolution
//! of each copath node (RFC 9420 §4.1.1). A blank parent
//! resolves to every leaf below it, a parent with unmerged leaves to itself
//! and those leaves. A group built by one commit has blank parents, so a
//! removal there carries one X-Wing ciphertext (1 120 B) per device; with
//! the parents set it carries one per level.
//!
//! [`TreeShape::update_due`] names, from the tree alone, the one leaf that
//! should send a self update for each large subtree whose root is blank or
//! has unmerged leaves: the lowest occupied leaf below it. Every member
//! computes the same answer, so a subtree gets one update, not one per
//! device.
//!
//! OpenMLS keeps the unmerged-leaf lists private; they are read here from
//! the TLS encoding of the exported tree (RFC 9420 §7.8: `optional<Node>`
//! entries, `ParentNode { HPKEPublicKey; opaque parent_hash<V>; uint32
//! unmerged_leaves<V> }`), with the length of each leaf taken from OpenMLS's
//! own encoding of that leaf.

use openmls::prelude::tls_codec::{Serialize as _, Size as _};
use openmls::prelude::RatchetTreeIn;

use crate::{CoreError, Result};

/// Subtrees of at least this many leaf slots get a self update when their
/// root is blank or has unmerged leaves (level 4). Below that, a removal
/// pays at most 15 ciphertexts per small subtree on its copath.
pub const HYGIENE_SUBTREE_LEAVES: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parent {
    Blank,
    Set { unmerged: u32 },
}

/// Occupied leaves and parent states of one epoch's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeShape {
    /// Leaf slots, a power of two.
    width: u32,
    leaves: Vec<bool>,
    /// By parent position (array index `2p + 1`).
    parents: Vec<Parent>,
}

fn level(x: u32) -> u32 {
    x.trailing_ones()
}

fn first_leaf(x: u32) -> u32 {
    let k = level(x);
    (x >> (k + 1)) << k
}

fn parent(x: u32) -> u32 {
    let k = level(x);
    if (x >> (k + 1)) & 1 == 0 {
        x + (1 << k)
    } else {
        x - (1 << k)
    }
}

fn sibling(x: u32) -> u32 {
    2 * parent(x) - x
}

/// MLS variable-length integer (RFC 9420 §2.1.2).
fn varint(bytes: &mut &[u8]) -> Result<usize> {
    let (&first, _) = bytes.split_first().ok_or(CoreError::Serialization)?;
    let len = 1usize << (first >> 6);
    if len > 4 {
        return Err(CoreError::Serialization);
    }
    let (head, rest) = bytes.split_at_checked(len).ok_or(CoreError::Serialization)?;
    let mut v = usize::from(first & 0x3f);
    for b in &head[1..] {
        v = (v << 8) | usize::from(*b);
    }
    *bytes = rest;
    Ok(v)
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (head, rest) = bytes.split_at_checked(n).ok_or(CoreError::Serialization)?;
    *bytes = rest;
    Ok(head)
}

fn unmerged_count(mut node: &[u8]) -> Result<u32> {
    let key = varint(&mut node)?;
    take(&mut node, key)?;
    let hash = varint(&mut node)?;
    take(&mut node, hash)?;
    let list = varint(&mut node)?;
    take(&mut node, list)?;
    if list % 4 != 0 || !node.is_empty() {
        return Err(CoreError::Serialization);
    }
    u32::try_from(list / 4).map_err(|_| CoreError::Serialization)
}

impl TreeShape {
    pub fn of(tree: &RatchetTreeIn) -> Result<Self> {
        let encoded = tree.tls_serialize_detached().map_err(|_| CoreError::Serialization)?;
        let leaf_lens: Vec<usize> = tree.leaves().map(|l| l.tls_serialized_len()).collect();
        let parent_nodes: Vec<Vec<u8>> =
            tree.parents().map(|p| p.tls_serialize_detached()).collect::<std::result::Result<_, _>>().map_err(|_| CoreError::Serialization)?;
        let mut rest = encoded.as_slice();
        let total = varint(&mut rest)?;
        if total != rest.len() {
            return Err(CoreError::Serialization);
        }
        let (mut leaves, mut parents) = (Vec::new(), Vec::new());
        let (mut li, mut pi) = (0usize, 0usize);
        let mut index = 0u32;
        while !rest.is_empty() {
            let present = take(&mut rest, 1)?[0];
            let is_leaf = index.is_multiple_of(2);
            match present {
                0 if is_leaf => leaves.push(false),
                0 => parents.push(Parent::Blank),
                1 => {
                    let kind = take(&mut rest, 1)?[0];
                    match (kind, is_leaf) {
                        (1, true) => {
                            take(&mut rest, *leaf_lens.get(li).ok_or(CoreError::Serialization)?)?;
                            li += 1;
                            leaves.push(true);
                        }
                        (2, false) => {
                            let node = parent_nodes.get(pi).ok_or(CoreError::Serialization)?;
                            if take(&mut rest, node.len())? != node.as_slice() {
                                return Err(CoreError::Serialization);
                            }
                            pi += 1;
                            parents.push(Parent::Set { unmerged: unmerged_count(node)? });
                        }
                        _ => return Err(CoreError::Serialization),
                    }
                }
                _ => return Err(CoreError::Serialization),
            }
            index += 1;
        }
        let width = u32::try_from(leaves.len()).map_err(|_| CoreError::Serialization)?.next_power_of_two();
        leaves.resize(width as usize, false);
        parents.resize((width as usize).saturating_sub(1), Parent::Blank);
        Ok(Self { width, leaves, parents })
    }

    fn root(&self) -> u32 {
        self.width - 1
    }

    fn occupied(&self, leaf: u32) -> bool {
        self.leaves.get(leaf as usize).copied().unwrap_or(false)
    }

    fn parent_state(&self, x: u32) -> Parent {
        self.parents.get((x / 2) as usize).copied().unwrap_or(Parent::Blank)
    }

    /// Nodes an update path encrypts to below `x`.
    fn resolution(&self, x: u32) -> u32 {
        if x.is_multiple_of(2) {
            return u32::from(self.occupied(x / 2));
        }
        match self.parent_state(x) {
            Parent::Set { unmerged } => 1 + unmerged,
            Parent::Blank => {
                let half = 1 << (level(x) - 1);
                self.resolution(x - half) + self.resolution(x + half)
            }
        }
    }

    fn direct_path(&self, leaf: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut x = 2 * leaf;
        while x != self.root() && self.width > 1 {
            x = parent(x);
            out.push(x);
        }
        out
    }

    /// HPKE ciphertexts in an update path from `leaf` (before removals
    /// and adds of the same commit are applied).
    #[must_use]
    pub fn path_ciphertexts(&self, leaf: u32) -> u32 {
        let mut x = 2 * leaf;
        let mut n = 0;
        while x != self.root() && self.width > 1 {
            n += self.resolution(sibling(x));
            x = parent(x);
        }
        n
    }

    /// Parent nodes that are blank or carry unmerged leaves.
    #[must_use]
    pub fn stale_parents(&self) -> usize {
        (0..self.width.saturating_sub(1))
            .map(|p| 2 * p + 1)
            .filter(|&x| self.has_occupied(x) && self.parent_state(x) != Parent::Set { unmerged: 0 })
            .count()
    }

    fn has_occupied(&self, x: u32) -> bool {
        self.lowest_occupied(x).is_some()
    }

    fn lowest_occupied(&self, x: u32) -> Option<u32> {
        let start = first_leaf(x);
        (start..start + (1 << level(x))).find(|&l| self.occupied(l))
    }

    /// The level of the largest subtree `leaf` should repair with a self
    /// update, if any: a node of its direct path covering at least
    /// `min_leaves` slots is blank or has unmerged leaves, and `leaf` is
    /// the lowest occupied leaf below it. Larger subtrees go first: their
    /// keys make the repairs below them cheaper.
    #[must_use]
    pub fn repair_level(&self, leaf: u32, min_leaves: u32) -> Option<u32> {
        self.direct_path(leaf)
            .into_iter()
            .filter(|&x| {
                (1u32 << level(x)) >= min_leaves
                    && self.parent_state(x) != Parent::Set { unmerged: 0 }
                    && self.lowest_occupied(x) == Some(leaf)
            })
            .map(level)
            .max()
    }

    #[must_use]
    pub fn update_due(&self, leaf: u32, min_leaves: u32) -> bool {
        self.repair_level(leaf, min_leaves).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_arithmetic_matches_rfc_9420_appendix_c() {
        // Eight leaves: root 7, leaf 0's direct path 1, 3, 7; copath 2, 5, 11.
        assert_eq!((parent(0), parent(1), parent(3), parent(11)), (1, 3, 7, 7));
        assert_eq!((sibling(0), sibling(1), sibling(3), sibling(5)), (2, 5, 11, 1));
        assert_eq!((first_leaf(11), level(11), first_leaf(5), first_leaf(14)), (4, 2, 2, 7));
    }

    #[test]
    fn varints_follow_the_mls_encoding() {
        let mut b: &[u8] = &[0x25, 0x40, 0x25, 0x80, 0, 0x01, 0x00, 7];
        assert_eq!((varint(&mut b).unwrap(), varint(&mut b).unwrap(), varint(&mut b).unwrap()), (0x25, 0x25, 0x100));
        assert_eq!(b, &[7]);
        let mut bad: &[u8] = &[0xc0, 0, 0, 0, 0, 0, 0, 0];
        assert!(varint(&mut bad).is_err());
    }

    #[test]
    fn blank_parents_resolve_to_every_leaf_below() {
        let shape = TreeShape { width: 8, leaves: vec![true; 8], parents: vec![Parent::Blank; 7] };
        assert_eq!(shape.path_ciphertexts(0), 7);
        assert_eq!(shape.stale_parents(), 7);
        // Lowest leaf of every subtree of at least 4 slots: 0 (root, 0-3) and 4.
        let due: Vec<u32> = (0..8).filter(|&l| shape.update_due(l, 4)).collect();
        assert_eq!(due, vec![0, 4]);
        let mut set = shape.clone();
        set.parents = vec![Parent::Set { unmerged: 0 }; 7];
        assert_eq!((set.path_ciphertexts(0), set.stale_parents()), (3, 0));
        set.parents[5] = Parent::Set { unmerged: 2 };
        assert_eq!(set.path_ciphertexts(0), 5);
        assert_eq!((0..8).filter(|&l| set.update_due(l, 4)).collect::<Vec<_>>(), vec![4]);
    }
}

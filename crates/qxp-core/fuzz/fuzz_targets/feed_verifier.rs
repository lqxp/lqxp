#![no_main]
//! The feed verifier against a hostile Poste that holds the checkpoint key.
//!
//! The Poste keeps two trees that share a prefix and then fork, and plays
//! any sequence of items (real or altered), checkpoints of either tree,
//! freely chosen signed checkpoints, consistency proofs and pushed
//! inclusion paths (honest, from the other tree, or garbage), on several
//! connections, requests lost with their connection and reconnections.
//! Invariants:
//! * no panic, whatever is signed;
//! * an item is released only if it is the leaf at its position in one of
//!   the two trees (altered items never come out);
//! * within the first epoch, when the verifier moves from one side of the
//!   fork to the other past the point where they diverge (a connection
//!   may not name the head an earlier one saw), the head it
//!   leaves still waits for its proof against an anchor.
use std::collections::VecDeque;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qxp_core::checkpoint::CheckpointSigner;
use qxp_core::feed::{FeedProgress, FeedState, FeedVerifier, Head, Need, UNANCHORED_KEPT};
use qxp_core::merkle::{leaf_data, ProofTree};
use qxp_core::sig::{MlDsa65Key, MlDsa65Public};
use qxp_wire::body::{Item, ENVELOPE_LEN, ITEM_LEN, LABEL_LEN};

const FEED: u32 = 1;

fn signer() -> &'static CheckpointSigner {
    static SIGNER: OnceLock<CheckpointSigner> = OnceLock::new();
    SIGNER.get_or_init(|| CheckpointSigner::new(MlDsa65Key::from_seed(&[0x42; 32])))
}

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn u64(&mut self) -> Option<u64> {
        let (b, rest) = self.0.split_at_checked(8)?;
        self.0 = rest;
        Some(u64::from_be_bytes(b.try_into().ok()?))
    }
}

/// One side of the fork: tags of its leaves (label and envelope bytes).
struct Side {
    tags: Vec<u8>,
    tree: ProofTree,
}

impl Side {
    fn push(&mut self, tag: u8) {
        let seq = self.tags.len() as u64;
        self.tree.push(leaf_data(seq, &[tag; LABEL_LEN], &[tag; ENVELOPE_LEN])).unwrap();
        self.tags.push(tag);
    }
    fn len(&self) -> u64 {
        self.tags.len() as u64
    }
}

fn item(seq: u64, tag: u8) -> [u8; ITEM_LEN] {
    let mut out = [0u8; ITEM_LEN];
    Item { seq, label: &[tag; LABEL_LEN], envelope: &[tag; ENVELOPE_LEN] }.encode(&mut out).unwrap();
    out
}

fn proof_for(side: &Side, need: &Need) -> Vec<[u8; 32]> {
    let Need::Consistency { checkpoint, from_size } = need;
    side.tree.consistency_between(*from_size, checkpoint.tree_size).unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Family {
    A,
    B,
}

fuzz_target!(|data: &[u8]| {
    let mut input = Bytes(data);
    let key = MlDsa65Public::from_bytes(&signer().public()).unwrap();
    let mut v = FeedVerifier::new(key, FeedState::new(FEED), FeedProgress::default()).with_anchor_ms(4);
    let mut sides = [Side { tags: Vec::new(), tree: ProofTree::new() }, Side { tags: Vec::new(), tree: ProofTree::new() }];
    let mut diverged_at: Option<u64> = None;
    let mut needs: VecDeque<Need> = VecDeque::new();
    let mut followed: Option<(Family, u64)> = None;
    let mut time = 1u64;

    let released = |seq: u64, label: [u8; LABEL_LEN], envelope: &[u8; ENVELOPE_LEN], sides: &[Side; 2]| {
        let real = sides.iter().any(|s| {
            usize::try_from(seq)
                .ok()
                .and_then(|i| s.tags.get(i))
                .is_some_and(|&t| label == [t; LABEL_LEN] && envelope.iter().all(|&b| b == t))
        });
        assert!(real, "released an item that is in neither tree: seq {seq}");
    };

    while let Some(op) = input.u8() {
        if sides[0].len() > 300 {
            break;
        }
        match op % 10 {
            0 => {
                let tag = input.u8().unwrap_or(0) & 0x7f;
                sides[0].push(tag);
                sides[1].push(tag);
            }
            1 => {
                let tag = input.u8().unwrap_or(0) & 0x7f;
                diverged_at.get_or_insert(sides[0].len());
                sides[0].push(tag);
                sides[1].push(tag | 0x80);
            }
            2 => {
                let s = &sides[usize::from(op >> 7)];
                if s.len() == 0 {
                    continue;
                }
                let seq = u64::from(input.u8().unwrap_or(0)) % s.len();
                let tag = if op & 0x40 != 0 { input.u8().unwrap_or(0) } else { s.tags[seq as usize] };
                let _ = v.on_item(&item(seq, tag), u64::from(op & 3));
            }
            3 => {
                let s = &sides[usize::from(op >> 7)];
                let size = u64::from(input.u8().unwrap_or(0)) % (s.len() + 1);
                let root = s.tree.root_at(size).unwrap();
                if op & 0x40 != 0 {
                    time += 1;
                }
                let cp = signer().sign(FEED, 1, 0, size, root, time).unwrap();
                let body = cp.encode().unwrap();
                let need = if op & 0x20 != 0 { v.on_checkpoint_elsewhere(&body) } else { v.on_checkpoint(&body, u64::from(op & 3)) };
                if let Ok(Some(need)) = need {
                    needs.push_back(need);
                }
            }
            4 => {
                let Some(need) = needs.pop_front() else {
                    continue;
                };
                let proof = match op >> 6 {
                    0 => proof_for(&sides[0], &need),
                    1 => proof_for(&sides[1], &need),
                    _ => input.0.as_chunks::<32>().0.iter().take(usize::from(op & 7)).copied().collect(),
                };
                let Need::Consistency { checkpoint, from_size } = &need;
                let _ = v.on_consistency(checkpoint, *from_size, &proof);
            }
            5 => {
                if let Some(need) = needs.pop_front() {
                    v.forget_request(&need);
                }
            }
            6 => {
                needs.clear();
                if op & 0x80 != 0 {
                    v.reset_pending();
                } else {
                    v.connection_opened();
                }
            }
            7 => {
                // Anything the key holder cares to sign.
                let epoch = input.u64().unwrap_or(1);
                let first_seq = input.u64().unwrap_or(0);
                let tree_size = input.u64().unwrap_or(0);
                let mut root = [0u8; 32];
                root[0] = input.u8().unwrap_or(0);
                let time_ms = input.u64().unwrap_or(0);
                let cp = signer().sign(FEED, epoch, first_seq, tree_size, root, time_ms).unwrap();
                if let Ok(Some(need)) = v.on_checkpoint(&cp.encode().unwrap(), u64::from(op & 3)) {
                    needs.push_back(need);
                }
            }
            8 => {
                // Pushed paths of a few items at a size of either tree (or
                // garbage), as the Poste sends them after a checkpoint.
                let s = &sides[usize::from(op >> 7)];
                let size = u64::from(input.u8().unwrap_or(0)) % (s.len() + 1);
                let mut paths = Vec::new();
                for _ in 0..(op >> 4 & 3) + 1 {
                    let seq = u64::from(input.u8().unwrap_or(0));
                    let path = if op & 0x08 != 0 {
                        input.0.as_chunks::<32>().0.iter().take(usize::from(op & 7)).copied().collect()
                    } else {
                        s.tree.inclusion_at(seq, size).unwrap_or_default()
                    };
                    paths.push((seq, path));
                }
                v.on_paths(1, size, paths);
            }
            9 if op & 0x80 != 0 => v.connection_closed(u64::from(op & 3)),
            _ => {
                let head = Head { epoch: input.u64().unwrap_or(1), tree_size: input.u64().unwrap_or(0), root: [input.u8().unwrap_or(0); 32] };
                let _ = v.compare_head(&head);
                let _ = v.nothing_to_refetch();
                let _ = v.verified_until();
                let _ = v.covering_checkpoint(u64::from(op));
            }
        }
        for item in v.take_settled().items {
            released(item.seq, item.label, &item.envelope, &sides);
        }
        if let (Some(div), Some(last)) = (diverged_at, &v.state().last) {
            if last.epoch == 1 && last.first_seq == 0 && last.tree_size > div {
                let family = [Family::A, Family::B].into_iter().zip(&sides).find_map(|(f, s)| {
                    (last.tree_size <= s.len() && s.tree.root_at(last.tree_size).ok() == Some(last.root)).then_some(f)
                });
                if let Some(f) = family {
                    if let Some((before, size)) = followed {
                        // Past the bound of heads kept, the oldest one is
                        // dropped unchecked (`UNANCHORED_KEPT`).
                        let full = v.progress().unanchored.len() == UNANCHORED_KEPT;
                        assert!(before == f || full || v.awaiting_anchor(1, size), "left the {before:?} head of size {size} unchecked: {last:?}");
                    }
                    followed = Some((f, last.tree_size));
                }
            }
        }
    }
});

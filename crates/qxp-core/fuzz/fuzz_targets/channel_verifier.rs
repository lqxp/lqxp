#![no_main]
//! The channel verifier against a Poste that holds the checkpoint key and
//! a witness key, appends any leaf (real entries, their parts in any order,
//! garbage, posts of an uncertified key) and checkpoints anywhere.
//! Invariants: no panic; a refused update changes nothing; an accepted one
//! moves the reader to the checkpoint's size; a post comes out only if the
//! certified moderator signed it, and each sequence number once.
use std::collections::BTreeSet;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qxp_core::channel::{
    split_into_leaves, ChannelCheckpointSigner, ChannelCosignature, ChannelEvent, ChannelId, ChannelText, ChannelTrust,
    ChannelUpdate, ChannelVerifier, DisplayName, EntryBody, Genesis, ModeratorCert, ModeratorId, Post, SignedEntry,
};
use qxp_core::merkle::ProofTree;
use qxp_core::sig::{IdentityKey, MlDsa44Key, MlDsa65Key, MlDsa65Public};

struct Fixed {
    root: IdentityKey,
    /// Leaves of the genesis and of Alice's certificate.
    root_leaves: Vec<Vec<u8>>,
    poste: ChannelCheckpointSigner,
    witness: MlDsa65Key,
}

fn fixed() -> &'static Fixed {
    static FIXED: OnceLock<Fixed> = OnceLock::new();
    FIXED.get_or_init(|| {
        let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        let root = IdentityKey::from_bytes(&sk.to_bytes()).unwrap();
        let genesis = EntryBody::Genesis(Genesis {
            created_day: 100,
            name: DisplayName::new("fuzz".into()).unwrap(),
            description: ChannelText::new("fuzz".into()).unwrap(),
            listed: false,
        });
        let cert = EntryBody::ModeratorCert(Box::new(ModeratorCert {
            public: alice().public(),
            serial: 1,
            not_before_day: 100,
            not_after_day: 200,
            display_name: DisplayName::new("Alice".into()).unwrap(),
        }));
        let mut root_leaves = Vec::new();
        for body in [genesis, cert] {
            root_leaves.extend(split_into_leaves(&SignedEntry::sign_root(body, &root).unwrap().encode()).unwrap());
        }
        Fixed { root, root_leaves, poste: ChannelCheckpointSigner::new(MlDsa65Key::from_seed(&[0x50; 32])), witness: MlDsa65Key::from_seed(&[0x60; 32]) }
    })
}

fn alice() -> MlDsa44Key {
    MlDsa44Key::from_seed(&[0xA1; 32])
}

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn take(&mut self, n: usize) -> &[u8] {
        let (head, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        head
    }
}

fn post_leaf(key: &MlDsa44Key, channel: &ChannelId, seq: u64, day: u32, text: &[u8]) -> Option<(String, Vec<u8>)> {
    let text = ChannelText::new(String::from_utf8_lossy(text).into_owned()).ok()?;
    let body = Post { moderator: ModeratorId(key.key_id()), seq, day, reply_to: None, text: text.clone() };
    let entry = SignedEntry::sign_moderator(EntryBody::Post(body), channel, key).ok()?;
    Some((text.as_str().to_owned(), split_into_leaves(&entry.encode()).ok()?.remove(0)))
}

fuzz_target!(|data: &[u8]| {
    let f = fixed();
    let trust = ChannelTrust {
        root: f.root.public(),
        checkpoint_key: MlDsa65Public::from_bytes(&MlDsa65Key::from_seed(&[0x50; 32]).public()).unwrap(),
        witnesses: vec![MlDsa65Public::from_bytes(&f.witness.public()).unwrap()],
        threshold: 1,
    };
    let channel = ChannelId::of_root(&f.root.public());
    let mut verifier = ChannelVerifier::new(trust).unwrap();
    let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
    let mut signed: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut shown: BTreeSet<u64> = BTreeSet::new();
    let mut input = Bytes(data);
    let mut ops = 0;
    while let Some(op) = input.byte() {
        ops += 1;
        if ops > 64 {
            break;
        }
        match op % 6 {
            0 => {
                let seq = u64::from(input.byte().unwrap_or(1) % 8);
                let day = 95 + u32::from(input.byte().unwrap_or(0) % 110);
                let len = usize::from(input.byte().unwrap_or(1));
                if let Some((text, leaf)) = post_leaf(&alice(), &channel, seq, day, input.take(len)) {
                    signed.insert((seq, text));
                    tree.push(leaf).unwrap();
                }
            }
            1 => {
                let len = usize::from(input.byte().unwrap_or(0)) * 17;
                tree.push(input.take(len).to_vec()).unwrap();
            }
            2 => {
                let i = usize::from(input.byte().unwrap_or(0)) % f.root_leaves.len();
                tree.push(f.root_leaves[i].clone()).unwrap();
            }
            3 => {
                for leaf in &f.root_leaves {
                    tree.push(leaf.clone()).unwrap();
                }
            }
            4 => {
                let len = usize::from(input.byte().unwrap_or(1));
                if let Some((_, leaf)) = post_leaf(&MlDsa44Key::from_seed(&[0xBB; 32]), &channel, 1, 150, input.take(len)) {
                    tree.push(leaf).unwrap();
                }
            }
            _ => {
                // Checkpoint at any size, sending any range of leaves.
                let size = u64::from(input.byte().unwrap_or(0)) % (tree.len() + 1);
                let from = verifier.tree_size().min(size);
                let skip = input.byte().unwrap_or(0) % 4 == 0;
                let cp = f.poste.sign(&channel, size, tree.root_at(size).unwrap(), 1).unwrap();
                let cosig = ChannelCosignature::sign(&f.witness, &cp, 2).unwrap().encode();
                let mut leaves: Vec<Vec<u8>> = (from..size).map(|i| tree.get(i).unwrap().clone()).collect();
                if skip && !leaves.is_empty() {
                    leaves.remove(0);
                }
                let before = (verifier.tree_size(), verifier.head().cloned());
                match verifier.update(&ChannelUpdate { checkpoint: &cp.encode(), cosignatures: &[cosig], leaves: &leaves }) {
                    Ok(events) => {
                        assert_eq!(verifier.tree_size(), size);
                        for event in events {
                            if let ChannelEvent::Post { moderator, seq, text, .. } = event {
                                assert_eq!(moderator, ModeratorId(alice().key_id()));
                                assert!(signed.contains(&(seq, text.as_str().to_owned())), "unsigned post shown");
                                assert!(shown.insert(seq), "sequence number shown twice");
                            }
                        }
                    }
                    Err(_) => assert_eq!((verifier.tree_size(), verifier.head().cloned()), before),
                }
            }
        }
    }
});

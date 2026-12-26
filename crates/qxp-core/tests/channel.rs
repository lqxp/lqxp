//! The read-only public channel log against hostile Postes, moderators and
//! roots: every refusal is a typed fault or a typed rejected entry, and is
//! counted.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::num::NonZeroU64;
use std::sync::OnceLock;

use proptest::prelude::*;
use qxp_core::channel::{
    split_into_leaves, ChannelCheckpointSigner, ChannelLog, ChannelCosignature, ChannelEvent, ChannelFault, ChannelId, ChannelText,
    ChannelTrust, ChannelUpdate, ChannelVerifier, DisplayName, CHANNEL_FRESH_MS, EntryBody, EntryError, Genesis, ModeratorCert,
    ModeratorId, ModeratorRevoke, Post, Retract, RevokeReason, RootRetract, Sealed, SealedBytes, SignedEntry, LEAF_MAX_PAYLOAD, MAX_SEALED_LEN,
};
use qxp_core::merkle::ProofTree;
use qxp_core::sig::{IdentityKey, MlDsa44Key, MlDsa65Key, MlDsa65Public};

const DAY: u32 = 20_400;

fn root_key(tag: u8) -> IdentityKey {
    let seed = |n: u8| [tag.wrapping_add(n); 16];
    let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&seed(0), &seed(1), &seed(2));
    IdentityKey::from_bytes(&sk.to_bytes()).unwrap()
}

fn root() -> &'static IdentityKey {
    static ROOT: OnceLock<IdentityKey> = OnceLock::new();
    ROOT.get_or_init(|| root_key(1))
}

fn channel() -> ChannelId {
    ChannelId::of_root(&root().public())
}

fn moderator(tag: u8) -> MlDsa44Key {
    MlDsa44Key::from_seed(&[tag; 32])
}

fn mod_id(key: &MlDsa44Key) -> ModeratorId {
    ModeratorId(key.key_id())
}

fn poste_key() -> MlDsa65Key {
    MlDsa65Key::from_seed(&[0x50; 32])
}

fn witness_key(tag: u8) -> MlDsa65Key {
    MlDsa65Key::from_seed(&[0x60 + tag; 32])
}

fn trust() -> ChannelTrust {
    ChannelTrust {
        root: root().public(),
        checkpoint_key: MlDsa65Public::from_bytes(&poste_key().public()).unwrap(),
        witnesses: vec![
            MlDsa65Public::from_bytes(&witness_key(0).public()).unwrap(),
            MlDsa65Public::from_bytes(&witness_key(1).public()).unwrap(),
        ],
        threshold: 1,
    }
}

fn text(s: &str) -> ChannelText {
    ChannelText::new(s.into()).unwrap()
}

fn name(s: &str) -> DisplayName {
    DisplayName::new(s.into()).unwrap()
}

fn genesis_body() -> EntryBody {
    EntryBody::Genesis(Genesis { created_day: DAY, name: name("QxChat announcements"), description: text("News from the QxChat team."), listed: false })
}

fn cert_body(key: &MlDsa44Key, serial: u64, days: (u32, u32), display: &str) -> EntryBody {
    EntryBody::ModeratorCert(Box::new(ModeratorCert {
        public: key.public(),
        serial,
        not_before_day: days.0,
        not_after_day: days.1,
        display_name: name(display),
    }))
}

/// Root entries are slow to sign (SLH-DSA-128s): signed once per process.
fn genesis_and_cert() -> &'static (SignedEntry, SignedEntry) {
    static ENTRIES: OnceLock<(SignedEntry, SignedEntry)> = OnceLock::new();
    ENTRIES.get_or_init(|| {
        (
            SignedEntry::sign_root(genesis_body(), root()).unwrap(),
            SignedEntry::sign_root(cert_body(&moderator(1), 1, (DAY, DAY + 365), "Alice"), root()).unwrap(),
        )
    })
}

fn post(key: &MlDsa44Key, seq: u64, body: &str) -> SignedEntry {
    post_on(key, seq, DAY + 1, body)
}

fn post_on(key: &MlDsa44Key, seq: u64, day: u32, body: &str) -> SignedEntry {
    let post = Post { moderator: mod_id(key), seq, day, reply_to: None, text: text(body) };
    SignedEntry::sign_moderator(EntryBody::Post(post), &channel(), key).unwrap()
}

fn revoke(key: &MlDsa44Key, last_valid_seq: u64) -> SignedEntry {
    let body = EntryBody::ModeratorRevoke(ModeratorRevoke { moderator: mod_id(key), last_valid_seq, reason: RevokeReason::Compromised });
    SignedEntry::sign_root(body, root()).unwrap()
}

/// The Poste side: the tree of leaves, its signer and the witnesses.
struct Log {
    tree: ProofTree<Vec<u8>>,
    poste: ChannelCheckpointSigner,
    sent: u64,
}

impl Log {
    fn new() -> Self {
        Self { tree: ProofTree::new(), poste: ChannelCheckpointSigner::new(poste_key()), sent: 0 }
    }

    /// A log holding the genesis and Alice's certificate.
    fn started() -> Self {
        let mut log = Self::new();
        let (genesis, cert) = genesis_and_cert();
        log.append(genesis);
        log.append(cert);
        log
    }

    fn append(&mut self, entry: &SignedEntry) -> u64 {
        let index = self.tree.len();
        for leaf in split_into_leaves(&entry.encode()).unwrap() {
            self.tree.push(leaf).unwrap();
        }
        index
    }

    fn leaves(&self, from: u64, to: u64) -> Vec<Vec<u8>> {
        (from..to).map(|i| self.tree.get(i).unwrap().clone()).collect()
    }

    fn checkpoint_at(&self, size: u64) -> Vec<u8> {
        self.poste.sign(&channel(), size, self.tree.root_at(size).unwrap(), 1_762_000_000_000 + size).unwrap().encode()
    }

    fn cosign(cp: &[u8], witness: u8) -> Vec<u8> {
        let cp = qxp_core::channel::ChannelCheckpoint::decode(cp).unwrap();
        ChannelCosignature::sign(&witness_key(witness), &cp, 1_762_000_000_500).unwrap().encode()
    }

    /// Sends every leaf not yet sent under a cosigned checkpoint.
    fn sync(&mut self, verifier: &mut ChannelVerifier) -> Result<Vec<ChannelEvent>, ChannelFault> {
        let size = self.tree.len();
        let cp = self.checkpoint_at(size);
        let cosigs = vec![Self::cosign(&cp, 0)];
        let leaves = self.leaves(self.sent, size);
        let events = verifier.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &cosigs, leaves: &leaves })?;
        self.sent = size;
        Ok(events)
    }
}

fn verifier() -> ChannelVerifier {
    ChannelVerifier::new(trust()).unwrap()
}

fn rejected(events: &[ChannelEvent]) -> Vec<(u64, EntryError)> {
    events
        .iter()
        .filter_map(|e| match e {
            ChannelEvent::Rejected { index, error } => Some((*index, *error)),
            _ => None,
        })
        .collect()
}

fn post_texts(events: &[ChannelEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            ChannelEvent::Post { text, .. } => Some(text.as_str().to_owned()),
            _ => None,
        })
        .collect()
}

#[test]
fn moderated_channel_reads_in_order_across_checkpoints() {
    let alice = moderator(1);
    let mut log = Log::started();
    let mut v = verifier();
    let events = log.sync(&mut v).unwrap();
    assert!(matches!(&events[0], ChannelEvent::Genesis { index: 0, created_day: DAY, name, .. } if name.as_str() == "QxChat announcements"));
    assert!(matches!(&events[1], ChannelEvent::ModeratorCertified { index: 2, serial: 1, .. }));
    assert_eq!(events.len(), 2);
    assert_eq!(v.moderator_name(&mod_id(&alice)).unwrap().as_str(), "Alice");

    let first = log.append(&post(&alice, 1, "Welcome"));
    let reply = Post { moderator: mod_id(&alice), seq: 2, day: DAY + 1, reply_to: NonZeroU64::new(first), text: text("Second") };
    let second = log.append(&SignedEntry::sign_moderator(EntryBody::Post(reply), &channel(), &alice).unwrap());
    let events = log.sync(&mut v).unwrap();
    assert_eq!(
        events[1],
        ChannelEvent::Post { index: second, moderator: mod_id(&alice), seq: 2, day: DAY + 1, reply_to: Some(first), text: text("Second") }
    );
    assert_eq!(post_texts(&events), ["Welcome", "Second"]);

    let retract = Retract { moderator: mod_id(&alice), seq: 3, target: first };
    let at = log.append(&SignedEntry::sign_moderator(EntryBody::Retract(retract), &channel(), &alice).unwrap());
    let root_retract = log.append(&SignedEntry::sign_root(EntryBody::RootRetract(RootRetract { target: second }), root()).unwrap());
    let events = log.sync(&mut v).unwrap();
    assert_eq!(
        events,
        [
            ChannelEvent::Retracted { index: at, target: first, by_root: false },
            ChannelEvent::Retracted { index: root_retract, target: second, by_root: true },
        ]
    );
    assert_eq!(v.tree_size(), log.tree.len());
    assert_eq!(v.diagnostics().rejected_entries, 0);
}

#[test]
fn posts_by_uncertified_or_impersonating_keys_are_rejected() {
    let alice = moderator(1);
    let mallory = moderator(9);
    let mut log = Log::started();
    let mut v = verifier();
    log.sync(&mut v).unwrap();

    let uncertified = log.append(&post(&mallory, 1, "Free tokens"));
    // Mallory's signature under Alice's name.
    let mut forged = post(&mallory, 1, "Alice says hi");
    if let EntryBody::Post(p) = &mut forged.body {
        p.moderator = mod_id(&alice);
    }
    let impersonated = log.append(&forged);
    let events = log.sync(&mut v).unwrap();
    assert_eq!(rejected(&events), [(uncertified, EntryError::UnknownModerator), (impersonated, EntryError::BadSignature)]);
    assert!(post_texts(&events).is_empty());
    assert_eq!(v.diagnostics().rejected_entries, 2);
    // Alice's real first post still counts: the forgery took no sequence number.
    log.append(&post(&alice, 1, "Real"));
    assert_eq!(post_texts(&log.sync(&mut v).unwrap()), ["Real"]);
}

#[test]
fn certificate_signed_by_another_root_is_rejected() {
    let bob = moderator(2);
    let mut log = Log::started();
    let other_root = root_key(40);
    // Signed for the other root's channel, then appended to ours.
    let foreign = SignedEntry::sign_root(cert_body(&bob, 1, (DAY, DAY + 10), "Bob"), &other_root).unwrap();
    let cert = log.append(&foreign);
    let bobs = log.append(&post(&bob, 1, "Hello"));
    let mut v = verifier();
    let events = log.sync(&mut v).unwrap();
    assert_eq!(rejected(&events), [(cert, EntryError::BadSignature), (bobs, EntryError::UnknownModerator)]);
}

#[test]
fn modified_text_is_caught_by_the_root_or_the_moderator_signature() {
    let alice = moderator(1);
    let mut log = Log::started();
    let mut v = verifier();
    log.sync(&mut v).unwrap();
    let index = log.append(&post(&alice, 1, "Meeting at 10"));
    let honest_cp = log.checkpoint_at(log.tree.len());
    let cosigs = vec![Log::cosign(&honest_cp, 0)];

    // One bit flipped in the text under the honest checkpoint: the leaves no
    // longer hash to the signed root.
    let mut leaves = log.leaves(log.sent, log.tree.len());
    let at = leaves[0].len() - 2_420 - 3;
    leaves[0][at] ^= 0x01;
    assert_eq!(
        v.update(&ChannelUpdate { checkpoint: &honest_cp, cosignatures: &cosigs, leaves: &leaves }),
        Err(ChannelFault::LeavesMismatch)
    );
    assert_eq!(v.tree_size(), 5);

    // A Poste that signs the modified tree: the moderator signature fails.
    let mut tampered = Log::started();
    tampered.sent = 5;
    tampered.tree.push(leaves[0].clone()).unwrap();
    let events = tampered.sync(&mut v).unwrap();
    assert_eq!(rejected(&events), [(index, EntryError::BadSignature)]);
    let d = v.diagnostics();
    assert_eq!((d.refused_updates, d.rejected_entries), (1, 1));
}

#[test]
fn sequence_numbers_refuse_replays_duplicates_and_gaps() {
    let alice = moderator(1);
    let mut log = Log::started();
    let mut v = verifier();
    log.sync(&mut v).unwrap();
    log.append(&post(&alice, 1, "One"));
    let duplicate = log.append(&post(&alice, 1, "One, other text"));
    let gap = log.append(&post(&alice, 3, "Three"));
    log.append(&post(&alice, 2, "Two"));
    let events = log.sync(&mut v).unwrap();
    assert_eq!(rejected(&events), [(duplicate, EntryError::SeqReplay), (gap, EntryError::SeqGap)]);
    assert_eq!(post_texts(&events), ["One", "Two"]);
}

#[test]
fn revoked_moderator_cannot_post_after_or_backdate_before_its_revocation() {
    let alice = moderator(1);
    let mut log = Log::started();
    let mut v = verifier();
    log.sync(&mut v).unwrap();
    log.append(&post(&alice, 1, "Legit 1"));
    log.append(&post(&alice, 2, "Legit 2"));
    // Written with the stolen key before the owner noticed.
    let stolen = log.append(&post(&alice, 3, "Send coins here"));
    let events = log.sync(&mut v).unwrap();
    assert_eq!(post_texts(&events), ["Legit 1", "Legit 2", "Send coins here"]);

    let revocation = log.append(&revoke(&alice, 2));
    let after = log.append(&post(&alice, 4, "Still me"));
    let in_cutoff = log.append(&post(&alice, 2, "Late legit"));
    let recert = log.append(&SignedEntry::sign_root(cert_body(&alice, 2, (DAY, DAY + 900), "Alice"), root()).unwrap());
    let events = log.sync(&mut v).unwrap();
    assert_eq!(
        events[..2],
        [
            ChannelEvent::ModeratorRevoked { index: revocation, moderator: mod_id(&alice), last_valid_seq: 2, reason: RevokeReason::Compromised },
            ChannelEvent::Withdrawn { index: stolen },
        ]
    );
    assert_eq!(rejected(&events), [(after, EntryError::Revoked), (in_cutoff, EntryError::Revoked), (recert, EntryError::Revoked)]);
    assert_eq!(v.diagnostics().withdrawn, 1);
}

/// An attack on revocations, refused: the
/// operator never appends the owner's revocation and keeps the log as it
/// was, or keeps appending posts of the stolen key. A reader refuses a head
/// its witnesses cosigned more than an hour ago, so withholding the
/// revocation means serving no fresh head at all; and the owner, reading
/// the same log, sees that its revocation is missing.
#[test]
fn heads_cosigned_too_long_ago_are_refused_and_the_owner_sees_a_missing_revocation() {
    let alice = moderator(1);
    let mut log = Log::started();
    log.append(&post(&alice, 1, "Legit"));
    let size = log.tree.len();
    let cp = log.checkpoint_at(size);
    let witnessed = 1_762_000_000_500;
    let cosigs = vec![Log::cosign(&cp, 0)];
    let leaves = log.leaves(0, size);
    let update = ChannelUpdate { checkpoint: &cp, cosignatures: &cosigs, leaves: &leaves };

    let mut v = verifier();
    assert_eq!(v.update_at(&update, witnessed + CHANNEL_FRESH_MS + 1), Err(ChannelFault::Stale));
    assert_eq!((v.tree_size(), v.diagnostics().refused_updates), (0, 1), "nothing applied, counted");
    let (events, at) = v.update_at(&update, witnessed + CHANNEL_FRESH_MS).unwrap();
    assert_eq!((post_texts(&events), at), (vec!["Legit".to_owned()], witnessed));
    assert!(!v.revoked(&mod_id(&alice)));

    // Two witnesses required: the head counts from the earlier of the two
    // cosignatures, when both witnesses had seen it.
    let mut two = trust();
    two.threshold = 2;
    let mut v2 = ChannelVerifier::new(two).unwrap();
    let parsed = qxp_core::channel::ChannelCheckpoint::decode(&cp).unwrap();
    let late = ChannelCosignature::sign(&witness_key(1), &parsed, witnessed + 10).unwrap().encode();
    let early = ChannelCosignature::sign(&witness_key(0), &parsed, witnessed - 5_000).unwrap().encode();
    let both = [late, early];
    let update = ChannelUpdate { checkpoint: &cp, cosignatures: &both, leaves: &leaves };
    assert_eq!(v2.update_at(&update, witnessed).unwrap().1, witnessed - 5_000);

    // Once the revocation is in a verified head, the owner sees it.
    log.sent = size;
    log.append(&revoke(&alice, 1));
    log.sync(&mut v).unwrap();
    assert!(v.revoked(&mod_id(&alice)));
}

#[test]
fn withdrawn_retract_restores_its_post() {
    let alice = moderator(1);
    let mut log = Log::started();
    let mut v = verifier();
    let target = log.append(&post(&alice, 1, "Keep me"));
    let retract = Retract { moderator: mod_id(&alice), seq: 2, target };
    let retract_at = log.append(&SignedEntry::sign_moderator(EntryBody::Retract(retract), &channel(), &alice).unwrap());
    log.append(&revoke(&alice, 1));
    let events = log.sync(&mut v).unwrap();
    let tail = &events[events.len() - 2..];
    assert_eq!(tail, [ChannelEvent::Withdrawn { index: retract_at }, ChannelEvent::Restored { index: target }]);
}

#[test]
fn moderator_rules_on_validity_serials_targets_and_genesis() {
    let alice = moderator(1);
    let bob = moderator(2);
    let mut log = Log::started();
    let mut v = verifier();
    let late = log.append(&post_on(&alice, 1, DAY + 366, "Expired"));
    let early = log.append(&post_on(&alice, 1, DAY - 1, "Too early"));
    let stale = log.append(&SignedEntry::sign_root(cert_body(&alice, 1, (DAY, DAY + 900), "Alice"), root()).unwrap());
    let empty = log.append(&SignedEntry::sign_root(cert_body(&bob, 1, (DAY + 5, DAY), "Bob"), root()).unwrap());
    let unknown_revoke = log.append(&revoke(&bob, 0));
    let bad_target = log.append(&SignedEntry::sign_root(EntryBody::RootRetract(RootRetract { target: 0 }), root()).unwrap());
    let other = log.append(&post(&alice, 1, "Mine"));
    let not_own = {
        let cert = SignedEntry::sign_root(cert_body(&bob, 1, (DAY, DAY + 10), "Bob"), root()).unwrap();
        log.append(&cert);
        let retract = Retract { moderator: mod_id(&bob), seq: 1, target: other };
        log.append(&SignedEntry::sign_moderator(EntryBody::Retract(retract), &channel(), &bob).unwrap())
    };
    let second_genesis = log.append(&genesis_and_cert().0);
    let events = log.sync(&mut v).unwrap();
    assert_eq!(
        rejected(&events),
        [
            (late, EntryError::OutsideValidity),
            (early, EntryError::OutsideValidity),
            (stale, EntryError::StaleSerial),
            (empty, EntryError::BadValidity),
            (unknown_revoke, EntryError::UnknownModerator),
            (bad_target, EntryError::UnknownTarget),
            (not_own, EntryError::NotOwnPost),
            (second_genesis, EntryError::DuplicateGenesis),
        ]
    );

    // A log that does not start with the genesis shows nothing.
    let mut headless = Log::new();
    let cert = headless.append(&genesis_and_cert().1);
    let mut v = verifier();
    assert_eq!(rejected(&headless.sync(&mut v).unwrap()), [(cert, EntryError::MissingGenesis)]);
}

#[test]
fn leaves_out_of_order_orphaned_or_cut_by_a_checkpoint_are_rejected() {
    let alice = moderator(1);
    let (genesis, cert) = genesis_and_cert();
    let mut log = Log::new();
    log.append(genesis);
    // The certificate's three leaves with the last two swapped.
    let cert_leaves = split_into_leaves(&cert.encode()).unwrap();
    assert_eq!(cert_leaves.len(), 3);
    for i in [0, 2, 1] {
        log.tree.push(cert_leaves[i].clone()).unwrap();
    }
    let after = log.append(&post(&alice, 1, "No moderator"));
    let mut v = verifier();
    let events = log.sync(&mut v).unwrap();
    assert_eq!(
        rejected(&events),
        [(2, EntryError::PartsOutOfOrder), (3, EntryError::OrphanPart), (4, EntryError::OrphanPart), (after, EntryError::UnknownModerator)]
    );

}

/// A cosigned head may end inside an entry (a hostile Poste can choose
/// where): the parts read so far wait for the rest, also across a restart,
/// so a revocation cannot be dropped for chosen readers.
#[test]
fn a_head_inside_an_entry_keeps_its_parts_for_the_next_head() {
    let alice = moderator(1);
    let mut log = Log::started();
    log.append(&post(&alice, 1, "one"));
    let second = log.append(&post(&alice, 2, "two"));
    let mut v = verifier();
    log.sync(&mut v).unwrap();
    let start = log.append(&revoke(&alice, 1));
    let end = log.tree.len();
    assert!(end - start >= 2, "a revocation spans several leaves");
    for cut in start + 1..end {
        let mut v = ChannelVerifier::restore(trust(), &v.snapshot().unwrap()).unwrap();
        let cp = log.checkpoint_at(cut);
        let events = v.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &[Log::cosign(&cp, 1)], leaves: &log.leaves(start, cut) }).unwrap();
        assert!(events.is_empty(), "nothing shown before the entry is complete: {events:?}");
        let mut v = ChannelVerifier::restore(trust(), &v.snapshot().unwrap()).unwrap();
        let cp = log.checkpoint_at(end);
        let events = v.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &[Log::cosign(&cp, 0)], leaves: &log.leaves(cut, end) }).unwrap();
        assert!(rejected(&events).is_empty(), "{events:?}");
        assert!(matches!(events[0], ChannelEvent::ModeratorRevoked { index, last_valid_seq: 1, .. } if index == start));
        assert_eq!(events[1], ChannelEvent::Withdrawn { index: second });
        assert_eq!(v.diagnostics().rejected_entries, 0);
    }
}

#[test]
fn hostile_checkpoints_are_refused_without_changing_the_state() {
    let alice = moderator(1);
    let mut log = Log::started();
    let mut v = verifier();
    log.sync(&mut v).unwrap();
    let head = v.head().cloned();
    log.append(&post(&alice, 1, "A"));
    log.append(&post(&alice, 2, "B"));
    let size = log.tree.len();
    let cp = log.checkpoint_at(size);
    let cosigs = vec![Log::cosign(&cp, 0)];
    let leaves = log.leaves(log.sent, size);
    let update = |checkpoint: &[u8], cosignatures: &[Vec<u8>], leaves: &[Vec<u8>], v: &mut ChannelVerifier| {
        v.update(&ChannelUpdate { checkpoint, cosignatures, leaves })
    };

    assert_eq!(update(&cp, &cosigs, &leaves[..1], &mut v), Err(ChannelFault::Withheld));
    let reordered = vec![leaves[1].clone(), leaves[0].clone()];
    assert_eq!(update(&cp, &cosigs, &reordered, &mut v), Err(ChannelFault::LeavesMismatch));
    let mut extra = leaves.clone();
    extra.push(leaves[0].clone());
    assert_eq!(update(&cp, &cosigs, &extra, &mut v), Err(ChannelFault::LeavesMismatch));
    assert_eq!(update(&cp, &[], &leaves, &mut v), Err(ChannelFault::NotWitnessed));
    // A cosignature by a witness the reader does not trust, then the same
    // trusted cosignature twice under a threshold of two.
    let stranger = ChannelCosignature::sign(&witness_key(7), &qxp_core::channel::ChannelCheckpoint::decode(&cp).unwrap(), 1).unwrap();
    assert_eq!(update(&cp, &[stranger.encode()], &leaves, &mut v), Err(ChannelFault::NotWitnessed));
    let mut strict = ChannelVerifier::new(ChannelTrust { threshold: 2, ..trust() }).unwrap();
    let full = log.leaves(0, size);
    assert_eq!(update(&cp, &[cosigs[0].clone(), cosigs[0].clone()], &full, &mut strict), Err(ChannelFault::NotWitnessed));
    let both = vec![cosigs[0].clone(), Log::cosign(&cp, 1)];
    assert_eq!(post_texts(&update(&cp, &both, &full, &mut strict).unwrap()), ["A", "B"]);

    let foreign = ChannelCheckpointSigner::new(MlDsa65Key::from_seed(&[0x51; 32])).sign(&channel(), size, log.tree.root(), 1).unwrap().encode();
    assert_eq!(update(&foreign, &[Log::cosign(&foreign, 0)], &leaves, &mut v), Err(ChannelFault::UntrustedKey));
    let other_channel = ChannelCheckpointSigner::new(poste_key()).sign(&ChannelId([9; 32]), size, log.tree.root(), 1).unwrap().encode();
    assert_eq!(update(&other_channel, &[Log::cosign(&other_channel, 0)], &leaves, &mut v), Err(ChannelFault::WrongChannel));
    let mut forged = cp.clone();
    forged[50] ^= 1;
    assert_eq!(update(&forged, &cosigs, &leaves, &mut v), Err(ChannelFault::BadSignature));
    assert_eq!(update(&cp[..100], &cosigs, &leaves, &mut v), Err(ChannelFault::Malformed));
    let too_many = vec![leaves[0].clone(); qxp_core::channel::MAX_UPDATE_LEAVES + 1];
    assert_eq!(update(&cp, &cosigs, &too_many, &mut v), Err(ChannelFault::TooManyLeaves));

    assert_eq!(v.tree_size(), 5);
    assert_eq!(v.head().cloned(), head);
    assert_eq!(v.diagnostics().refused_updates, 10);
    assert_eq!(post_texts(&update(&cp, &cosigs, &leaves, &mut v).unwrap()), ["A", "B"]);

    // Older head, then a different log of the same size.
    let old = log.checkpoint_at(4);
    assert_eq!(update(&old, &[Log::cosign(&old, 0)], &[], &mut v), Err(ChannelFault::Rollback));
    let mut fork = Log::started();
    fork.append(&post(&alice, 1, "A"));
    fork.append(&post(&alice, 2, "B, edited"));
    let split = fork.checkpoint_at(size);
    assert_eq!(update(&split, &[Log::cosign(&split, 0)], &[], &mut v), Err(ChannelFault::SplitView));
    assert_eq!(v.diagnostics().split_views, 1);
}

#[test]
fn gossiped_heads_must_be_consistent_with_the_verified_head() {
    let alice = moderator(1);
    let mut log = Log::started();
    let mut v = verifier();
    assert_eq!(v.check_gossip(&log.checkpoint_at(4), &[]), Ok(()), "nothing verified yet");
    log.append(&post(&alice, 1, "A"));
    log.sync(&mut v).unwrap();
    log.append(&post(&alice, 2, "B"));
    log.append(&post(&alice, 3, "C"));
    let (mine, newer) = (6, log.tree.len());
    v.check_gossip(&log.checkpoint_at(newer), &log.tree.consistency_between(mine, newer).unwrap()).unwrap();
    v.check_gossip(&log.checkpoint_at(4), &log.tree.consistency_between(4, mine).unwrap()).unwrap();
    v.check_gossip(&log.checkpoint_at(mine), &[]).unwrap();

    let mut fork = Log::started();
    fork.append(&post(&alice, 1, "A, other"));
    fork.append(&post(&alice, 2, "B"));
    let proof = fork.tree.consistency_between(mine, 7).unwrap();
    assert_eq!(v.check_gossip(&fork.checkpoint_at(7), &proof), Err(ChannelFault::SplitView));
    assert_eq!(v.check_gossip(&fork.checkpoint_at(mine), &[]), Err(ChannelFault::SplitView));
    assert_eq!(v.diagnostics().split_views, 2);
}

#[test]
fn verifier_requires_at_least_one_witness() {
    assert!(ChannelVerifier::new(ChannelTrust { threshold: 0, ..trust() }).is_err());
    assert!(ChannelVerifier::new(ChannelTrust { threshold: 3, ..trust() }).is_err());
    assert!(ChannelVerifier::new(ChannelTrust { witnesses: Vec::new(), threshold: 0, ..trust() }).is_err());
}

#[test]
fn signers_refuse_bodies_they_may_not_sign() {
    let alice = moderator(1);
    let bob = moderator(2);
    assert!(SignedEntry::sign_root(EntryBody::Post(Post { moderator: mod_id(&alice), seq: 1, day: DAY, reply_to: None, text: text("x") }), root()).is_err());
    let bobs = Post { moderator: mod_id(&bob), seq: 1, day: DAY, reply_to: None, text: text("x") };
    assert!(SignedEntry::sign_moderator(EntryBody::Post(bobs), &channel(), &alice).is_err());
    assert!(SignedEntry::sign_moderator(genesis_body(), &channel(), &alice).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Where the Poste puts its checkpoints does not change what a reader
    /// sees.
    #[test]
    fn checkpoint_boundaries_do_not_change_the_events(posts in 1usize..8, cuts in proptest::collection::vec(any::<bool>(), 12)) {
        let alice = moderator(1);
        let mut log = Log::started();
        for seq in 1..=posts {
            log.append(&post(&alice, seq as u64, &format!("post {seq}")));
        }
        let size = log.tree.len();
        // Signed once: both readers get the same last head.
        let last = log.checkpoint_at(size);
        let mut one_shot = verifier();
        let all = one_shot.update(&ChannelUpdate {
            checkpoint: &last,
            cosignatures: &[Log::cosign(&last, 0)],
            leaves: &log.leaves(0, size),
        }).unwrap();

        let mut stepped = verifier();
        let mut events = Vec::new();
        let mut from = 0;
        for (to, cut) in (1..=size).zip(cuts.iter().chain(std::iter::repeat(&false))) {
            if *cut || to == size {
                let cp = if to == size { last.clone() } else { log.checkpoint_at(to) };
                let leaves = log.leaves(from, to);
                let got = stepped.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &[Log::cosign(&cp, 1)], leaves: &leaves }).unwrap();
                events.extend(got);
                from = to;
            }
        }
        prop_assert_eq!(events, all);
        prop_assert_eq!(stepped.tree_size(), one_shot.tree_size());
        prop_assert_eq!(stepped.head(), one_shot.head());
    }
}

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p3");

/// Version-1 formats as first written. With `QXP_WRITE_CHANNEL_FIXTURES=1`
/// a missing file is written; an existing one is never overwritten.
fn fixture(name: &str, sha256: &str, fresh: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let path = std::path::Path::new(FIXTURES).join(name);
    if !path.exists() && std::env::var_os("QXP_WRITE_CHANNEL_FIXTURES").is_some() {
        std::fs::create_dir_all(FIXTURES).unwrap();
        std::fs::write(&path, fresh()).unwrap();
    }
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {name}: {e}"));
    assert_eq!(hex::encode(Sha256::digest(&bytes)), sha256, "fixture {name} was rewritten");
    bytes
}

fn fixture_post() -> SignedEntry {
    let body = Post { moderator: mod_id(&moderator(1)), seq: 2, day: DAY + 1, reply_to: NonZeroU64::new(5), text: text("Bonjour, ça va ? \u{1f44b}\nSecond line.") };
    SignedEntry::sign_moderator(EntryBody::Post(body), &channel(), &moderator(1)).unwrap()
}

/// The first post of the committed checkpoint and reader snapshots, with
/// the signature they were built on: signing it again gives other bytes,
/// so another leaf.
fn committed_first() -> SignedEntry {
    let bytes = fixture("channel-first-v1.bin", "27d4c2e01446bc4d81c7052ec4a0adf9a5df2129ba913318d7f80bbb0e7f5256", || post_on(&moderator(1), 1, DAY, "First").encode());
    SignedEntry::decode(&bytes).unwrap()
}

fn committed_post() -> Vec<u8> {
    fixture("channel-post-v1.bin", "06b273468ed0dc83260faeaeddb0c19b8a6750170e347ba7486a31b326101bd0", || fixture_post().encode())
}

#[test]
fn channel_v1_fixtures_decode_verify_and_re_encode() {
    let alice = moderator(1);
    let decode = |bytes: &[u8]| {
        let entry = SignedEntry::decode(bytes).unwrap();
        assert_eq!(entry.encode(), bytes, "canonical re-encoding");
        entry
    };

    let genesis = decode(&fixture("channel-genesis-v1.bin", "ca4823681eab31e0723d11a61cb516f8d57cdb47e0eb3274f3d199dff1308888", || genesis_and_cert().0.encode()));
    genesis.verify_root(&root().public()).unwrap();
    assert_eq!(genesis.body, genesis_body());

    let cert = decode(&fixture("channel-cert-v1.bin", "90850f646ccc1a58e7508156dd98433cd19c31a052563885690e3e322df2bc7b", || genesis_and_cert().1.encode()));
    cert.verify_root(&root().public()).unwrap();
    assert_eq!(cert.body, cert_body(&alice, 1, (DAY, DAY + 365), "Alice"));

    let revocation = decode(&fixture("channel-revoke-v1.bin", "3a44886acb8472085d2418d65f15591c3e50a83506f700e311c22a54a252778a", || revoke(&alice, 2).encode()));
    revocation.verify_root(&root().public()).unwrap();
    assert_eq!(
        revocation.body,
        EntryBody::ModeratorRevoke(ModeratorRevoke { moderator: mod_id(&alice), last_valid_seq: 2, reason: RevokeReason::Compromised })
    );

    let post = decode(&committed_post());
    post.verify_moderator(&channel(), &qxp_core::sig::MlDsa44Public::from_bytes(&alice.public()).unwrap()).unwrap();
    assert_eq!(post.body, fixture_post().body);

    // Genesis, certificate, a first post at index 5 and the fixture post
    // answering it, under a cosigned checkpoint.
    let mut log = Log::new();
    let first = committed_first();
    assert_eq!(first.body, post_on(&alice, 1, DAY, "First").body);
    for entry in [&genesis, &cert, &first, &post] {
        log.append(entry);
    }
    let size = log.tree.len();
    let cp = fixture("channel-checkpoint-v1.bin", "adf0d39e9ae42245e68465a1c3d1ff79850d0ea6e848670451f2d299b07d1422", || log.checkpoint_at(size));
    let cosig = fixture("channel-cosignature-v1.bin", "6a74512e83a66c67f5aaccac7e08146bd77e456a96939764b771cb19790da505", || Log::cosign(&cp, 0));
    assert_eq!(ChannelCosignature::decode(&cosig).unwrap().encode(), cosig);
    let mut v = verifier();
    let events = v.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &[cosig], leaves: &log.leaves(0, size) }).unwrap();
    assert_eq!(post_texts(&events), ["First", "Bonjour, ça va ? \u{1f44b}\nSecond line."]);
    assert_eq!(qxp_core::channel::ChannelCheckpoint::decode(&cp).unwrap().encode(), cp);
}

/// A log holding the genesis and Alice's certificate (days DAY..DAY+365).
fn poste_log() -> ChannelLog {
    let (genesis, cert) = genesis_and_cert();
    let mut log = ChannelLog::new(root().public());
    for entry in [genesis, cert] {
        let accepted = log.check(&entry.encode(), DAY).unwrap();
        log.commit(accepted).unwrap();
    }
    log
}

#[test]
fn the_poste_appends_only_what_readers_accept() {
    let alice = moderator(1);
    let mut log = poste_log();
    assert_eq!(log.channel(), channel());
    let size = log.size();
    let (genesis, cert) = genesis_and_cert();
    let stored = split_into_leaves(&genesis.encode()).unwrap().len() + split_into_leaves(&cert.encode()).unwrap().len();
    assert_eq!(size, stored as u64);

    let first = post_on(&alice, 1, DAY + 1, "hello").encode();
    let accepted = log.check(&first, DAY + 1).unwrap();
    assert_eq!((accepted.first_index, accepted.leaves.len()), (size, 1));
    // Checked twice before the commit: the second check sees no change.
    let again = log.check(&first, DAY + 1).unwrap();
    log.commit(accepted).unwrap();
    assert_eq!(log.size(), size + 1);
    // Accepted against an older log: refused, nothing changes.
    assert_eq!(log.commit(again).err(), Some(EntryError::Malformed));
    assert_eq!(log.size(), size + 1);
    // The same post again: a replayed sequence number.
    assert_eq!(log.check(&first, DAY + 1).err(), Some(EntryError::SeqReplay));

    // Forged: one bit of the signature flipped.
    let mut forged = post_on(&alice, 2, DAY + 1, "forged").encode();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(log.check(&forged, DAY + 1).err(), Some(EntryError::BadSignature));
    // An uncertified key, and a post signed for another channel.
    assert_eq!(log.check(&post_on(&moderator(9), 1, DAY + 1, "x").encode(), DAY + 1).err(), Some(EntryError::UnknownModerator));
    let other = ChannelId::of_root(&root_key(7).public());
    let body = Post { moderator: mod_id(&alice), seq: 2, day: DAY + 1, reply_to: None, text: text("elsewhere") };
    let elsewhere = SignedEntry::sign_moderator(EntryBody::Post(body), &other, &alice).unwrap();
    assert_eq!(log.check(&elsewhere.encode(), DAY + 1).err(), Some(EntryError::BadSignature));
    // Dated two days away from the Poste's day.
    assert_eq!(log.check(&post_on(&alice, 2, DAY + 3, "late").encode(), DAY + 1).err(), Some(EntryError::WrongDay));
    // Expired: the certificate ends at DAY + 365; a post dated on its last
    // day is refused the day after.
    let expired = post_on(&alice, 2, DAY + 365, "expired").encode();
    assert_eq!(log.check(&expired, DAY + 366).err(), Some(EntryError::OutsideValidity));
    assert!(log.check(&expired, DAY + 365).is_ok());
    // Garbage and an oversized entry.
    assert_eq!(log.check(&[1, 4, 0], DAY).err(), Some(EntryError::Malformed));
    assert_eq!(log.check(&vec![1; 15_361], DAY).err(), Some(EntryError::Malformed));
    assert_eq!(log.size(), size + 1);

    // Revoked: nothing after the revocation.
    let accepted = log.check(&revoke(&alice, 1).encode(), DAY + 1).unwrap();
    log.commit(accepted).unwrap();
    assert_eq!(log.check(&post_on(&alice, 2, DAY + 1, "after").encode(), DAY + 1).err(), Some(EntryError::Revoked));
}

#[test]
fn a_restarted_poste_rebuilds_the_same_log_from_its_leaves() {
    let alice = moderator(1);
    let mut log = poste_log();
    let mut stored: Vec<Vec<u8>> = Vec::new();
    let (genesis, cert) = genesis_and_cert();
    for entry in [genesis.encode(), cert.encode()] {
        stored.extend(split_into_leaves(&entry).unwrap());
    }
    for seq in 1..=3 {
        let accepted = log.check(&post_on(&alice, seq, DAY + 1, "p").encode(), DAY + 1).unwrap();
        stored.extend(accepted.leaves.iter().cloned());
        log.commit(accepted).unwrap();
    }
    let rebuilt = ChannelLog::replay(root().public(), stored.iter().map(Vec::as_slice)).unwrap();
    assert_eq!(rebuilt.size(), log.size());
    assert_eq!(rebuilt.check(&post_on(&alice, 3, DAY + 1, "p").encode(), DAY + 1).err(), Some(EntryError::SeqReplay));
    assert!(rebuilt.check(&post_on(&alice, 4, DAY + 1, "p").encode(), DAY + 1).is_ok());

    // A changed database: a leaf dropped, a part moved, a text modified.
    let mut dropped = stored.clone();
    dropped.remove(1);
    assert!(ChannelLog::replay(root().public(), dropped.iter().map(Vec::as_slice)).is_err());
    let mut cut = stored.clone();
    cut.truncate(3);
    assert_eq!(ChannelLog::replay(root().public(), cut.iter().map(Vec::as_slice)).err(), Some(EntryError::Truncated));
    let mut swapped = stored.clone();
    swapped.swap(0, 1);
    assert_eq!(ChannelLog::replay(root().public(), swapped.iter().map(Vec::as_slice)).err(), Some(EntryError::OrphanPart));
    let mut modified = stored.clone();
    let leaf = modified.last_mut().unwrap();
    let at = leaf.len() / 2;
    leaf[at] ^= 1;
    assert_eq!(ChannelLog::replay(root().public(), modified.iter().map(Vec::as_slice)).err(), Some(EntryError::BadSignature));
}

/// Genesis, Alice and Bob certified, posts, a removal and Bob revoked
/// with a cut-off: every rule's state is in use.
fn busy_log() -> (Log, ChannelVerifier) {
    let (alice, bob) = (moderator(1), moderator(2));
    let mut log = Log::started();
    log.append(&SignedEntry::sign_root(cert_body(&bob, 1, (DAY, DAY + 365), "Bob"), root()).unwrap());
    let first = log.append(&post(&alice, 1, "one"));
    log.append(&post(&bob, 1, "bob one"));
    log.append(&post(&bob, 2, "bob two"));
    log.append(&SignedEntry::sign_moderator(EntryBody::Retract(Retract { moderator: mod_id(&alice), seq: 2, target: first }), &channel(), &alice).unwrap());
    log.append(&revoke(&bob, 1));
    let mut v = verifier();
    log.sync(&mut v).unwrap();
    (log, v)
}

#[test]
fn a_restored_verifier_goes_on_like_the_original() {
    let (alice, bob) = (moderator(1), moderator(2));
    let (mut log, mut original) = busy_log();
    let mut restored = ChannelVerifier::restore(trust(), &original.snapshot().unwrap()).unwrap();
    assert_eq!(restored.tree_size(), original.tree_size());
    assert_eq!(restored.head().unwrap().encode(), original.head().unwrap().encode());
    assert_eq!(restored.diagnostics(), original.diagnostics());
    assert_eq!(restored.moderator_name(&mod_id(&bob)).unwrap().as_str(), "Bob");
    assert_eq!(restored.snapshot().unwrap(), original.snapshot().unwrap(), "stable encoding");

    // Valid and invalid entries after the snapshot give the same events.
    for entry in [post(&alice, 3, "after"), post(&alice, 3, "replay"), post(&bob, 3, "revoked"), post(&alice, 5, "gap")] {
        log.append(&entry);
    }
    let size = log.tree.len();
    let cp = log.checkpoint_at(size);
    let cosigs = vec![Log::cosign(&cp, 1)];
    let leaves = log.leaves(log.sent, size);
    let update = ChannelUpdate { checkpoint: &cp, cosignatures: &cosigs, leaves: &leaves };
    let expected = original.update(&update).unwrap();
    assert_eq!(restored.update(&update).unwrap(), expected);
    assert_eq!(post_texts(&expected), ["after"]);
    assert_eq!(rejected(&expected).iter().map(|r| r.1).collect::<Vec<_>>(), [EntryError::SeqReplay, EntryError::Revoked, EntryError::SeqGap]);
    // A head older than the restored one is still a rollback.
    let old = log.checkpoint_at(3);
    let old_cosigs = vec![Log::cosign(&old, 0)];
    assert_eq!(restored.update(&ChannelUpdate { checkpoint: &old, cosignatures: &old_cosigs, leaves: &[] }), Err(ChannelFault::Rollback));
}

#[test]
fn hostile_snapshots_are_refused() {
    let (_, v) = busy_log();
    let good = v.snapshot().unwrap();
    assert_eq!(&good[..4], qxp_core::channel::SNAPSHOT_MAGIC);
    // Another channel root.
    let other = ChannelTrust { root: root_key(9).public(), ..trust() };
    assert!(matches!(ChannelVerifier::restore(other, &good), Err(qxp_core::CoreError::Invalid)));
    // Another Poste key: the head no longer verifies.
    let mallory = ChannelTrust { checkpoint_key: MlDsa65Public::from_bytes(&witness_key(5).public()).unwrap(), ..trust() };
    assert!(matches!(ChannelVerifier::restore(mallory, &good), Err(qxp_core::CoreError::UntrustedKey)));
    let mut newer = good.clone();
    newer[5] = 3;
    assert!(matches!(ChannelVerifier::restore(trust(), &newer), Err(qxp_core::CoreError::State(_))));
    assert!(ChannelVerifier::restore(trust(), &good[..good.len() - 1]).is_err());
    assert!(ChannelVerifier::restore(trust(), b"QXCV").is_err());
    // A frontier peak changed: it no longer hashes to the signed head.
    let peaks_at = 4 + 2 + 32 + 1 + 1;
    let mut forked = good.clone();
    forked[peaks_at] ^= 1;
    assert!(matches!(ChannelVerifier::restore(trust(), &forked), Err(qxp_core::CoreError::Invalid)));
}

#[test]
fn channel_verifier_v1_fixture_restores_and_reads_on() {
    let alice = moderator(1);
    let mut log = Log::started();
    log.append(&committed_first());
    log.append(&SignedEntry::decode(&committed_post()).unwrap());
    let mut v = verifier();
    log.sync(&mut v).unwrap();
    let bytes = fixture("channel-verifier-v1.bin", "1c3963dab7af68f9fd2b8683674a73079bfa44593a92bf6a9ed4e8da2f06b7a1", || v.snapshot().unwrap());
    let mut restored = ChannelVerifier::restore(trust(), &bytes).unwrap();
    assert_eq!(restored.tree_size(), log.tree.len());
    assert_eq!(restored.moderator_name(&mod_id(&alice)).unwrap().as_str(), "Alice");
    log.append(&post(&alice, 3, "third"));
    let size = log.tree.len();
    let cp = log.checkpoint_at(size);
    let cosigs = vec![Log::cosign(&cp, 0)];
    let events = restored.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &cosigs, leaves: &log.leaves(log.sent, size) }).unwrap();
    assert_eq!(post_texts(&events), ["third"]);
}

const FIXTURE_PASSPHRASE: &str = "operator offline passphrase";

#[test]
fn channel_key_file_v1_fixtures_open_with_their_passphrase() {
    use qxp_core::channel::{seal_moderator, seal_root, KeyFile, KeyFileCosts, KeyFileKind};
    let cheap = KeyFileCosts { m_kib: 256, t: 1, p: 1 };
    let root_file = fixture("channel-root-key-v1.bin", "5ffdf3475d806b77ad25c646e267a84081755e0c89b89a9b4d80fdc2db16abe2", || seal_root(root(), FIXTURE_PASSPHRASE, cheap).unwrap());
    let read = KeyFile::decode(&root_file).unwrap();
    assert_eq!((read.kind, read.public), (KeyFileKind::Root, &root().public()[..]));
    let opened = read.open_root(FIXTURE_PASSPHRASE).unwrap();
    // The opened root signs entries the channel accepts.
    SignedEntry::sign_root(genesis_body(), &opened).unwrap().verify_root(&root().public()).unwrap();

    let mod_file = fixture("channel-moderator-key-v1.bin", "fcb13c173194efb96201b40366900579ffceb758a500d4bb191cb00d1f7abf16", || seal_moderator(&moderator(1), FIXTURE_PASSPHRASE, cheap).unwrap());
    let read = KeyFile::decode(&mod_file).unwrap();
    assert_eq!((read.kind, read.public), (KeyFileKind::Moderator, &moderator(1).public()[..]));
    assert_eq!(read.open_moderator(FIXTURE_PASSPHRASE).unwrap().seed(), moderator(1).seed());
    assert!(read.open_moderator("another offline passphrase").is_err());
}

#[test]
fn channel_verifier_cut_fixture_keeps_the_parts_of_a_cut_entry() {
    let alice = moderator(1);
    let mut log = Log::started();
    log.append(&committed_first());
    log.sync(&mut verifier()).unwrap();
    let start = log.append(&revoke(&alice, 0));
    let end = log.tree.len();
    let mut v = verifier();
    let cp = log.checkpoint_at(start + 1);
    v.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &[Log::cosign(&cp, 0)], leaves: &log.leaves(0, start + 1) }).unwrap();
    let bytes = fixture("channel-verifier-cut-v1.bin", "280411dcff8ad575a60a32e5bb91eca956b8afb2ff31a542ed9556f2fca43363", || v.snapshot().unwrap());
    assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), 1);
    let mut restored = ChannelVerifier::restore(trust(), &bytes).unwrap();
    assert_eq!(restored.snapshot().unwrap(), bytes, "stable encoding");
    let cp = log.checkpoint_at(end);
    let events = restored.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &[Log::cosign(&cp, 0)], leaves: &log.leaves(start + 1, end) }).unwrap();
    assert!(matches!(events[0], ChannelEvent::ModeratorRevoked { index, last_valid_seq: 0, .. } if index == start));
    assert_eq!(events.len(), 2, "the first post is withdrawn: {events:?}");
}

#[test]
fn snapshots_with_inconsistent_pending_parts_are_refused() {
    let alice = moderator(1);
    let mut log = Log::started();
    let start = log.append(&revoke(&alice, 0));
    let mut v = verifier();
    let cp = log.checkpoint_at(start + 1);
    v.update(&ChannelUpdate { checkpoint: &cp, cosignatures: &[Log::cosign(&cp, 0)], leaves: &log.leaves(0, start + 1) }).unwrap();
    let good = v.snapshot().unwrap();
    ChannelVerifier::restore(trust(), &good).unwrap();
    // The pending record is at the end: start (varint), kind, parts, next, bytes.
    let tail = good.len() - (LEAF_MAX_PAYLOAD + 2) - 3 - 1;
    let mut start_moved = good.clone();
    start_moved[tail] ^= 1;
    assert!(ChannelVerifier::restore(trust(), &start_moved).is_err());
    let mut complete = good.clone();
    complete[tail + 3] = complete[tail + 2];
    assert!(ChannelVerifier::restore(trust(), &complete).is_err());
}

fn sealed_on(key: &MlDsa44Key, seq: u64, day: u32, bytes: Vec<u8>) -> SignedEntry {
    let body = Sealed { moderator: mod_id(key), seq, day, sealed: SealedBytes::new(bytes).unwrap() };
    SignedEntry::sign_moderator(EntryBody::Sealed(body), &channel(), key).unwrap()
}

fn sealed_events(events: &[ChannelEvent]) -> Vec<(u64, u64, u32, usize)> {
    events
        .iter()
        .filter_map(|e| match e {
            ChannelEvent::Sealed { index, seq, day, sealed, .. } => Some((*index, *seq, *day, sealed.len())),
            _ => None,
        })
        .collect()
}

/// Kind 7: a body the Poste and the public reader cannot read, signed
/// like a post. It shares its signer's sequence numbers with posts.
#[test]
fn sealed_entries_follow_the_rules_of_posts() {
    let alice = moderator(1);
    let mut log = Log::started();
    let mut v = verifier();
    // One leaf, four leaves (the largest body), between posts.
    let small = log.append(&sealed_on(&alice, 1, DAY + 1, vec![7; 1_623]));
    log.append(&post(&alice, 2, "a post between"));
    let large_entry = sealed_on(&alice, 3, DAY + 1, vec![9; MAX_SEALED_LEN]);
    assert_eq!(large_entry.encode().len(), 15_360);
    assert_eq!(split_into_leaves(&large_entry.encode()).unwrap().len(), 4);
    let large = log.append(&large_entry);
    let events = log.sync(&mut v).unwrap();
    assert_eq!(rejected(&events), []);
    assert_eq!(sealed_events(&events), [(small, 1, DAY + 1, 1_623), (large, 3, DAY + 1, MAX_SEALED_LEN)]);
    assert_eq!(post_texts(&events), ["a post between"], "a sealed entry is never a post");
    assert!(events.iter().any(|e| matches!(e, ChannelEvent::Sealed { moderator, sealed, .. } if *moderator == mod_id(&alice) && sealed[..] == [7; 1_623])));

    // Refused: a key no certificate names, a replayed and a skipped
    // sequence number, a day outside the certificate.
    let stranger = log.append(&sealed_on(&moderator(9), 1, DAY + 1, vec![1]));
    let replay = log.append(&sealed_on(&alice, 3, DAY + 1, vec![1]));
    let replay_of_a_post = log.append(&sealed_on(&alice, 2, DAY + 1, vec![1]));
    let gap = log.append(&sealed_on(&alice, 5, DAY + 1, vec![1]));
    let expired = log.append(&sealed_on(&alice, 4, DAY + 366, vec![1]));
    // Signed for another channel.
    let other = ChannelId::of_root(&root_key(7).public());
    let body = Sealed { moderator: mod_id(&alice), seq: 4, day: DAY + 1, sealed: SealedBytes::new(vec![1]).unwrap() };
    let elsewhere = log.append(&SignedEntry::sign_moderator(EntryBody::Sealed(body), &other, &alice).unwrap());
    let events = log.sync(&mut v).unwrap();
    assert_eq!(
        rejected(&events),
        [
            (stranger, EntryError::UnknownModerator),
            (replay, EntryError::SeqReplay),
            (replay_of_a_post, EntryError::SeqReplay),
            (gap, EntryError::SeqGap),
            (expired, EntryError::OutsideValidity),
            (elsewhere, EntryError::BadSignature),
        ]
    );
    assert_eq!(sealed_events(&events), []);

    // A revocation with a cut-off withdraws the sealed entries above it,
    // and nothing sealed is accepted after it.
    let fourth = log.append(&sealed_on(&alice, 4, DAY + 1, vec![4; 10]));
    log.sync(&mut v).unwrap();
    log.append(&revoke(&alice, 2));
    let after = log.append(&sealed_on(&alice, 5, DAY + 1, vec![5]));
    let events = log.sync(&mut v).unwrap();
    let withdrawn: Vec<u64> = events.iter().filter_map(|e| match e { ChannelEvent::Withdrawn { index } => Some(*index), _ => None }).collect();
    assert_eq!(withdrawn, [large, fourth]);
    assert_eq!(rejected(&events), [(after, EntryError::Revoked)]);

    // The state survives a snapshot: a later cut-off still finds them.
    let restored = ChannelVerifier::restore(trust(), &v.snapshot().unwrap()).unwrap();
    assert_eq!(restored.snapshot().unwrap(), v.snapshot().unwrap());
}

/// The signature context of a sealed entry is its own: the signature of a
/// post does not verify as one of a sealed entry, nor the reverse, and the
/// kind is inside the signed message.
#[test]
fn a_post_signature_is_not_a_sealed_signature() {
    let alice = moderator(1);
    let key = qxp_core::sig::MlDsa44Public::from_bytes(&alice.public()).unwrap();
    let text_body = "same bytes";
    let a_post = post(&alice, 1, text_body);
    let a_sealed = sealed_on(&alice, 1, DAY + 1, text_body.as_bytes().to_vec());
    a_post.verify_moderator(&channel(), &key).unwrap();
    a_sealed.verify_moderator(&channel(), &key).unwrap();
    let post_as_sealed = SignedEntry { body: a_sealed.body.clone(), signature: a_post.signature.clone() };
    let sealed_as_post = SignedEntry { body: a_post.body.clone(), signature: a_sealed.signature.clone() };
    assert_eq!(post_as_sealed.verify_moderator(&channel(), &key), Err(EntryError::BadSignature));
    assert_eq!(sealed_as_post.verify_moderator(&channel(), &key), Err(EntryError::BadSignature));
    // Through the log too.
    let mut log = Log::started();
    let mut v = verifier();
    let first = log.append(&post_as_sealed);
    let second = log.append(&sealed_as_post);
    assert_eq!(rejected(&log.sync(&mut v).unwrap()), [(first, EntryError::BadSignature), (second, EntryError::BadSignature)]);
    // The root cannot sign one, and a moderator cannot sign for another.
    assert!(SignedEntry::sign_root(a_sealed.body.clone(), root()).is_err());
    assert!(SignedEntry::sign_moderator(a_sealed.body.clone(), &channel(), &moderator(2)).is_err());
    assert_eq!(a_sealed.verify_root(&root().public()), Err(EntryError::BadSignature));
}

#[test]
fn sealed_bodies_have_one_encoding_and_bounded_lengths() {
    let alice = moderator(1);
    assert!(SealedBytes::new(Vec::new()).is_err(), "an empty body");
    assert!(SealedBytes::new(vec![0; MAX_SEALED_LEN + 1]).is_err(), "12 893 bytes");
    assert!(SealedBytes::new(vec![0; MAX_SEALED_LEN]).is_ok());
    let entry = sealed_on(&alice, 1, DAY + 1, vec![0xAB; 300]);
    let bytes = entry.encode();
    assert_eq!(SignedEntry::decode(&bytes).unwrap(), entry);
    assert_eq!(bytes[..2], [1, 7]);
    // header (2) + moderator + seq + day + len, then the body.
    let len_at = 2 + 32 + 8 + 4;
    assert_eq!(bytes[len_at..len_at + 2], 300u16.to_be_bytes());
    let with_len = |len: u16| {
        let mut b = bytes.clone();
        b[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
        b
    };
    // A length of zero, one that leaves a short or a long signature, one
    // beyond the entry.
    for bad in [with_len(0), with_len(299), with_len(301), with_len(u16::MAX)] {
        assert_eq!(SignedEntry::decode(&bad).err(), Some(EntryError::Malformed));
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(SignedEntry::decode(&trailing).err(), Some(EntryError::Malformed));
    assert_eq!(SignedEntry::decode(&bytes[..bytes.len() - 1]).err(), Some(EntryError::Malformed));
    // 12 893 bytes of body: beyond the entry cap, so never five leaves.
    let mut long = bytes[..len_at].to_vec();
    long.extend_from_slice(&12_893u16.to_be_bytes());
    long.extend_from_slice(&vec![0; 12_893 + 2_420]);
    assert_eq!(long.len(), 15_361);
    assert_eq!(SignedEntry::decode(&long).err(), Some(EntryError::Malformed));
    assert!(split_into_leaves(&long).is_err());
}

/// The Poste applies to a sealed entry what it applies to a post: a
/// certificate valid on its own day, and a date within one day of it.
#[test]
fn the_poste_checks_a_sealed_entry_like_a_post() {
    let alice = moderator(1);
    let mut log = poste_log();
    let size = log.size();
    let first = sealed_on(&alice, 1, DAY + 1, vec![3; 5_714]).encode();
    let accepted = log.check(&first, DAY + 1).unwrap();
    assert_eq!((accepted.first_index, accepted.leaves.len()), (size, 2));
    log.commit(accepted).unwrap();
    assert_eq!(log.signed_by_moderator(&SignedEntry::decode(&first).unwrap()), Some(mod_id(&alice)), "charged to its signer");
    assert_eq!(log.check(&first, DAY + 1).err(), Some(EntryError::SeqReplay));
    assert_eq!(log.check(&sealed_on(&alice, 2, DAY + 3, vec![1]).encode(), DAY + 1).err(), Some(EntryError::WrongDay));
    assert_eq!(log.check(&sealed_on(&alice, 2, DAY + 365, vec![1]).encode(), DAY + 366).err(), Some(EntryError::OutsideValidity));
    assert_eq!(log.check(&sealed_on(&moderator(9), 1, DAY + 1, vec![1]).encode(), DAY + 1).err(), Some(EntryError::UnknownModerator));
    // A post takes the next number after a sealed entry.
    assert_eq!(log.check(&post_on(&alice, 1, DAY + 1, "x").encode(), DAY + 1).err(), Some(EntryError::SeqReplay));
    assert!(log.check(&post_on(&alice, 2, DAY + 1, "x").encode(), DAY + 1).is_ok());
    let stored = ChannelLog::replay(root().public(), [genesis_and_cert().0.encode(), genesis_and_cert().1.encode(), first.clone()].iter().flat_map(|e| split_into_leaves(e).unwrap()).collect::<Vec<_>>().iter().map(Vec::as_slice)).unwrap();
    assert_eq!(stored.size(), log.size());
    let accepted = log.check(&revoke(&alice, 1).encode(), DAY + 1).unwrap();
    log.commit(accepted).unwrap();
    assert_eq!(log.check(&sealed_on(&alice, 2, DAY + 1, vec![1]).encode(), DAY + 1).err(), Some(EntryError::Revoked));
}

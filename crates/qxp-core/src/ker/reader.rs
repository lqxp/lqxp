//! Builds a [`KerLog`] from entries already verified by the channel layer.
//!
//! This is not another trust source: [`ChannelVerifier`] has checked the
//! witnessed head, the Merkle tree, every root/moderator signature and the
//! sequence rules before these events exist. This module only associates
//! each event with its raw leaves (needed for the pinned RFC 9162 roots)
//! and lets [`KerLog`] open and fold the Kêr state.

use crate::channel::{ChannelEvent, ChannelVerifier};
use crate::ker::{KerLog, KerRule, LogEntry};

/// Appends one verified channel update to `log`. `events` and `leaves` are
/// the result and input of the same [`ChannelVerifier::update`] call;
/// `log.size()` must be the verifier's tree size before that call.
/// `Withdrawn` and `Restored` are not new entries: the Kêr fold recomputes
/// revocation cut-offs from the revocation entries themselves.
///
/// # Errors
/// `Malformed` for non-contiguous event indices or leaves not exactly
/// covered by entries; `UnknownStaff` if a certified moderator's public key
/// is unavailable. Nothing is appended on error.
pub fn append_verified(log: &mut KerLog, verifier: &ChannelVerifier, events: &[ChannelEvent], leaves: &[Vec<u8>]) -> Result<usize, KerRule> {
    let base = log.size();
    let end = base.checked_add(leaves.len() as u64).ok_or(KerRule::Malformed)?;
    let events: Vec<&ChannelEvent> = events.iter().filter(|event| !matches!(event, ChannelEvent::Withdrawn { .. } | ChannelEvent::Restored { .. })).collect();
    if events.is_empty() {
        return if leaves.is_empty() { Ok(0) } else { Err(KerRule::Malformed) };
    }
    let mut prepared = Vec::with_capacity(events.len());
    for (position, event) in events.iter().enumerate() {
        let index = event_index(event);
        let next = events.get(position + 1).map_or(end, |event| event_index(event));
        if index != base + prepared.iter().map(|(_, leaves): &(LogEntry, usize)| *leaves as u64).sum::<u64>() || next <= index || next > end {
            return Err(KerRule::Malformed);
        }
        let entry = match event {
            ChannelEvent::Genesis { name, description, .. } => LogEntry::Genesis { name: name.as_str().into(), description: description.as_str().into() },
            ChannelEvent::ModeratorCertified { moderator, display_name, not_before_day, not_after_day, .. } => LogEntry::StaffCert {
                staff: *moderator,
                class: display_name.as_str().into(),
                public: verifier.moderator_public(moderator).ok_or(KerRule::UnknownStaff)?,
                not_before_day: *not_before_day,
                not_after_day: *not_after_day,
            },
            ChannelEvent::ModeratorRevoked { moderator, last_valid_seq, .. } => LogEntry::StaffRevoke { staff: *moderator, last_valid_seq: *last_valid_seq },
            ChannelEvent::Sealed { moderator, seq, day, sealed, .. } => LogEntry::Sealed { staff: *moderator, seq: *seq, day: *day, sealed: sealed.clone() },
            ChannelEvent::Post { .. } | ChannelEvent::Retracted { .. } => LogEntry::Clear,
            ChannelEvent::Rejected { .. } => LogEntry::Rejected,
            ChannelEvent::Withdrawn { .. } | ChannelEvent::Restored { .. } => return Err(KerRule::Malformed),
        };
        prepared.push((entry, usize::try_from(next - index).map_err(|_| KerRule::Malformed)?));
    }
    if prepared.iter().map(|(_, count)| *count).sum::<usize>() != leaves.len() {
        return Err(KerRule::Malformed);
    }
    let mut next = log.clone();
    let mut at = 0usize;
    for (entry, count) in &prepared {
        let raw: Vec<&[u8]> = leaves[at..at + *count].iter().map(Vec::as_slice).collect();
        next.push(entry.clone(), &raw)?;
        at += *count;
    }
    *log = next;
    Ok(prepared.len())
}

fn event_index(event: &ChannelEvent) -> u64 {
    match *event {
        ChannelEvent::Genesis { index, .. }
        | ChannelEvent::ModeratorCertified { index, .. }
        | ChannelEvent::ModeratorRevoked { index, .. }
        | ChannelEvent::Post { index, .. }
        | ChannelEvent::Sealed { index, .. }
        | ChannelEvent::Retracted { index, .. }
        | ChannelEvent::Withdrawn { index }
        | ChannelEvent::Restored { index }
        | ChannelEvent::Rejected { index, .. } => index,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::channel::{
        split_into_leaves, ChannelCheckpointSigner, ChannelCosignature, ChannelId, ChannelText, ChannelTrust, ChannelUpdate, DisplayName, EntryBody, EntryKind,
        Genesis, Leaf, ModeratorCert, ModeratorId, ModeratorRevoke, RevokeReason, Sealed, SealedBytes, SignedEntry,
    };
    use crate::ker::{encode_plain, seal_plain, KerRole, Op, SealedAt};
    use crate::merkle::ProofTree;
    use crate::model::{ContactKeyId, KerId, MemberRef, Permissions};
    use crate::sig::{IdentityKey, MlDsa44Key, MlDsa65Key};

    fn verifier(root: &IdentityKey) -> ChannelVerifier {
        let checkpoint = MlDsa65Key::generate().unwrap();
        let witness = MlDsa65Key::generate().unwrap();
        ChannelVerifier::new(ChannelTrust {
            root: root.public(),
            checkpoint_key: crate::sig::MlDsa65Public::from_bytes(&checkpoint.public()).unwrap(),
            witnesses: vec![crate::sig::MlDsa65Public::from_bytes(&witness.public()).unwrap()],
            threshold: 1,
        })
        .unwrap()
    }

    #[test]
    fn event_leaves_must_be_contiguous_and_complete() {
        let root = IdentityKey::generate().unwrap();
        let verifier = verifier(&root);
        let genesis = |index| ChannelEvent::Genesis {
            index,
            created_day: 20_400,
            name: DisplayName::new("ker".into()).unwrap(),
            description: ChannelText::new("ker".into()).unwrap(),
            listed: false,
        };
        let event = genesis(0);
        let leaves = vec![vec![0; 40], vec![1; 40]];
        let mut log = KerLog::new(&root.public(), vec![[1; 32]]);
        assert_eq!(append_verified(&mut log, &verifier, std::slice::from_ref(&event), &leaves), Ok(1));
        assert_eq!(log.size(), 2);
        assert!(log.root_at(2).is_some());
        assert_eq!(log.head().rejected, vec![]);
        // A non-contiguous second entry, a wrong starting index, or an
        // update with leaves but no entry changes nothing.
        let rejected = ChannelEvent::Rejected { index: 5, error: crate::channel::EntryError::Malformed };
        let before = log.root_at(log.size());
        let next_event = genesis(2);
        assert_eq!(append_verified(&mut log, &verifier, &[next_event, rejected], &leaves), Err(KerRule::Malformed));
        assert_eq!((log.size(), log.root_at(log.size())), (2, before));
        let wrong = genesis(3);
        assert_eq!(append_verified(&mut log, &verifier, &[wrong], &leaves), Err(KerRule::Malformed));
        assert_eq!((log.size(), log.root_at(log.size())), (2, before));
        assert_eq!(append_verified(&mut log, &verifier, &[], &[vec![9; 40]]), Err(KerRule::Malformed));
        assert_eq!(append_verified(&mut log, &verifier, &[], &[]), Ok(0));
    }

    /// A state log signed for real, and the Poste that serves it.
    struct Chain {
        root: IdentityKey,
        owner: MlDsa44Key,
        staff: MlDsa44Key,
        poste: MlDsa65Key,
        witness: MlDsa65Key,
        leaves: Vec<Vec<u8>>,
    }

    const DAY: u32 = 20_400;
    const READ_KEY: [u8; 32] = [1; 32];

    fn id(key: &MlDsa44Key) -> ModeratorId {
        ModeratorId(key.key_id())
    }

    impl Chain {
        /// Genesis, the owner key and a staff key with role 0.
        fn new() -> Self {
            let mut c = Self {
                root: IdentityKey::generate().unwrap(),
                owner: MlDsa44Key::generate().unwrap(),
                staff: MlDsa44Key::generate().unwrap(),
                poste: MlDsa65Key::from_seed(&[0x50; 32]),
                witness: MlDsa65Key::from_seed(&[0x60; 32]),
                leaves: Vec::new(),
            };
            let description = ChannelText::new("ker".into()).unwrap();
            c.root_entry(EntryBody::Genesis(Genesis { created_day: DAY, name: DisplayName::new("ker".into()).unwrap(), description, listed: false }));
            let (owner_public, staff_public) = (c.owner.public(), c.staff.public());
            c.certify(&owner_public, "owner");
            c.certify(&staff_public, "staff");
            let (owner, staff) = (id(&c.owner), id(&c.staff));
            c.owner_ops(1, &[
                Op::PutStaff { staff: owner, member: member(1), roles: 0 },
                Op::PutRole(KerRole { id: 0, name: "Team".into(), colour: 0, perms: Permissions::BAN, flags: 0 }),
                Op::PutStaff { staff, member: member(2), roles: 1 },
            ]);
            c
        }

        fn append(&mut self, entry: &SignedEntry) {
            self.leaves.extend(split_into_leaves(&entry.encode()).unwrap());
        }

        fn root_entry(&mut self, body: EntryBody) {
            let entry = SignedEntry::sign_root(body, &self.root).unwrap();
            self.append(&entry);
        }

        fn certify(&mut self, public: &[u8; crate::sig::MLDSA44_PK_LEN], class: &str) {
            let display_name = DisplayName::new(class.into()).unwrap();
            self.root_entry(EntryBody::ModeratorCert(Box::new(ModeratorCert { public: *public, serial: 1, not_before_day: DAY, not_after_day: DAY + 90, display_name })));
        }

        fn revoke_staff(&mut self, last_valid_seq: u64) {
            let moderator = id(&self.staff);
            self.root_entry(EntryBody::ModeratorRevoke(ModeratorRevoke { moderator, last_valid_seq, reason: RevokeReason::Compromised }));
        }

        fn plain(&mut self, by_owner: bool, seq: u64, plain: &[u8]) {
            let channel = ChannelId::of_root(&self.root.public());
            let key = if by_owner { &self.owner } else { &self.staff };
            let at = SealedAt { channel, staff: id(key), seq, day: DAY };
            let sealed = SealedBytes::new(seal_plain(&READ_KEY, 0, &at, plain).unwrap()).unwrap();
            let entry = SignedEntry::sign_moderator(EntryBody::Sealed(Sealed { moderator: id(key), seq, day: DAY, sealed }), &channel, key).unwrap();
            self.append(&entry);
        }

        fn ops_plain(&self, ops: &[Op]) -> Vec<u8> {
            encode_plain(&KerId::of_root(&self.root.public()), ops).unwrap()
        }

        fn owner_ops(&mut self, seq: u64, ops: &[Op]) {
            let plain = self.ops_plain(ops);
            self.plain(true, seq, &plain);
        }

        fn trust(&self) -> ChannelTrust {
            let public = |key: &MlDsa65Key| crate::sig::MlDsa65Public::from_bytes(&key.public()).unwrap();
            ChannelTrust { root: self.root.public(), checkpoint_key: public(&self.poste), witnesses: vec![public(&self.witness)], threshold: 1 }
        }

        fn reader(&self) -> (ChannelVerifier, KerLog) {
            (ChannelVerifier::new(self.trust()).unwrap(), KerLog::new(&self.root.public(), vec![READ_KEY]))
        }

        /// What `reader` lacks up to leaf `to`, under one witnessed head.
        fn read(&self, (verifier, log): &mut (ChannelVerifier, KerLog), to: usize) {
            let mut tree = ProofTree::new();
            for leaf in &self.leaves[..to] {
                tree.push(leaf.clone()).unwrap();
            }
            let size = to as u64;
            let signer = ChannelCheckpointSigner::new(MlDsa65Key::from_seed(&[0x50; 32]));
            let head = signer.sign(&log.channel(), size, tree.root_at(size).unwrap(), 1_762_000_000_000 + size).unwrap();
            let cosignature = ChannelCosignature::sign(&self.witness, &head, 1_762_000_000_000 + size).unwrap().encode();
            let new = &self.leaves[usize::try_from(log.size()).unwrap()..to];
            let events = verifier.update(&ChannelUpdate { checkpoint: &head.encode(), cosignatures: &[cosignature], leaves: new }).unwrap();
            append_verified(log, verifier, &events, new).unwrap();
        }
    }

    fn member(b: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([b; 32]))
    }

    /// A stolen staff key stops every reader; the owner revokes it. The
    /// revocation sits after the stop, and every reader still reads it: all
    /// go on without an update of the app and hold the same state, whenever
    /// they read.
    #[test]
    fn the_revocation_of_the_key_that_stopped_them_starts_every_reader_again() {
        let mut c = Chain::new();
        let ban = c.ops_plain(&[Op::Ban(member(7))]);
        c.plain(false, 1, &ban);
        let before = c.leaves.len();
        // A plaintext version that no version of the app knows.
        let mut unknown = ban;
        unknown[0] = 0xEE;
        c.plain(false, 2, &unknown);
        let stopped = c.leaves.len();
        c.owner_ops(2, &[Op::Ban(member(8))]);
        let written_during = c.leaves.len();

        let (mut always, mut offline, mut restarted) = (c.reader(), c.reader(), c.reader());
        for at in [before, stopped, written_during] {
            c.read(&mut always, at);
        }
        c.read(&mut offline, before);
        c.read(&mut restarted, written_during);
        for (_, log) in [&always, &restarted] {
            assert_eq!((log.head().unknown_from, log.head().bans.len()), (Some(before as u64), 1));
        }

        c.revoke_staff(1);
        c.owner_ops(3, &[Op::Ban(member(9))]);
        let end = c.leaves.len();
        // The app was closed while it was stopped.
        restarted.0 = ChannelVerifier::restore(c.trust(), &restarted.0.snapshot().unwrap()).unwrap();
        let mut newcomer = c.reader();
        for reader in [&mut always, &mut offline, &mut restarted, &mut newcomer] {
            c.read(reader, end);
        }
        let state = newcomer.1.head();
        assert_eq!((state.unknown_from, state.bans.iter().copied().collect::<Vec<_>>()), (None, vec![member(7), member(8), member(9)]));
        for (who, (_, log)) in [("always there", &always), ("offline", &offline), ("restarted", &restarted)] {
            assert_eq!(log.head(), state, "{who}");
            assert_eq!((log.readable_size(), log.state_at(end as u64)), (end as u64, Ok(state.clone())), "{who}");
            assert_eq!(log.root_at(end as u64), newcomer.1.root_at(end as u64), "{who}");
        }
    }

    /// Rule 12: an entry kind this version does not know, and a staff
    /// class. The leaf of the first carries no signature that could be
    /// checked: the Poste alone can write it, so it must stop nobody.
    #[test]
    fn a_leaf_of_an_unknown_kind_and_an_unknown_class_stop_nobody() {
        let mut c = Chain::new();
        let mut leaf = Leaf { kind: EntryKind::Sealed, part: 0, parts: 1, payload: &[0; 40] }.encode();
        leaf[0] = 8;
        let kind_at = c.leaves.len() as u64;
        c.leaves.push(leaf);
        let class_at = c.leaves.len() as u64;
        c.certify(&MlDsa44Key::generate().unwrap().public(), "admin");
        c.owner_ops(2, &[Op::Ban(member(9))]);
        let mut reader = c.reader();
        c.read(&mut reader, c.leaves.len());
        let head = reader.1.head();
        assert_eq!(head.rejected, [(kind_at, KerRule::Channel), (class_at, KerRule::StaffClass)]);
        assert_eq!((head.unknown_from, head.bans.len()), (None, 1));
    }
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::household::group::validate_key_package;
use crate::model::{GroupRole, SentId};
use crate::household::cert::{member_credential, DeviceConvCert, DeviceRole};
use crate::household::group::LeafKey;
use crate::model::{ExpiryTimer, GroupEvent as Event, GroupKind, PollCreate, Text, TextFormat};
use crate::sig::IdentityKey;
use openmls_traits::OpenMlsProvider as _;

const TODAY: u32 = 20_400;
const NOW: u64 = 20_400 * 86_400_000;
const LARGE: usize = 32;

fn params() -> crate::label::SlotParams {
    crate::label::SlotParams::new(crate::label::PROVISIONAL_SLOT_SETTINGS).unwrap()
}

fn at(params: &crate::label::SlotParams) -> LabelAt<'_> {
    LabelAt { params, slot: NOW / params.slot_ms(), accepts: 1 }
}

/// Feed positions, in the order the helpers hand items to the devices.
static FEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_seq() -> u64 {
    FEED.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

struct Dev {
    provider: Provider,
    group: Option<GroupDevice>,
    leaf: Option<DeviceLeaf>,
    ck: [u8; 32],
}

impl Dev {
    fn new(ck: &IdentityKey, group_id: [u8; 32]) -> Self {
        let key = LeafKey::generate().unwrap();
        let cert = DeviceConvCert::issue(ck, group_id, key.public(), DeviceRole::Authority, TODAY).unwrap();
        Self { provider: Provider::default(), group: None, leaf: Some(key.certify(member_credential(&ck.public(), &cert))), ck: ck.public() }
    }

    fn g(&mut self) -> &mut GroupDevice {
        self.group.as_mut().unwrap()
    }

    fn with<T>(&mut self, f: impl FnOnce(&mut GroupDevice, &Provider) -> T) -> T {
        f(self.group.as_mut().unwrap(), &self.provider)
    }

    fn encrypt(&mut self, content: &AppContent, id: SentId, now: u64) -> GroupResult<OutgoingDeposit> {
        let params = params();
        self.group.as_mut().unwrap().encrypt(&self.provider, content, id, now, at(&params))
    }

    fn receive(&mut self, label: &Label, envelope: &[u8], today: u32) -> GroupResult<Received> {
        self.group.as_mut().unwrap().receive(&self.provider, label, envelope, next_seq(), today, NOW)
    }

    fn commit(&mut self, kps: &[Vec<u8>], removes: &[MemberRef], today: u32) -> GroupResult<HandshakeOut> {
        self.group.as_mut().unwrap().commit(&self.provider, kps, removes, today)
    }

    fn confirm_own_commit(&mut self, now: u64) -> GroupResult<()> {
        self.group.as_mut().unwrap().confirm_own_commit(&self.provider, Some(next_seq()), now)
    }

    fn apply_commit(&mut self, committer: u32, commit: &[u8], today: u32, now: u64) -> GroupResult<CommitApplied> {
        self.group.as_mut().unwrap().apply_commit(&self.provider, committer, commit, next_seq(), today, now)
    }

    fn apply_commit_with(
        &mut self,
        committer: u32,
        commit: &[u8],
        today: u32,
        now: u64,
        policy: &dyn Fn(&StagedCommitView) -> Result<(), PolicyViolation>,
    ) -> GroupResult<CommitApplied> {
        self.group.as_mut().unwrap().apply_commit_with(&self.provider, committer, commit, next_seq(), today, now, policy)
    }

    fn apply_proposals(&mut self, proposer: u32, bytes: &[u8]) -> GroupResult<usize> {
        self.group.as_mut().unwrap().apply_proposals(&self.provider, proposer, bytes, TODAY)
    }

    fn set_role(&mut self, member: MemberRef, role: Option<GroupRole>) -> GroupResult<HandshakeOut> {
        self.group.as_mut().unwrap().set_role(&self.provider, member, role)
    }

    fn key_package(&self) -> Vec<u8> {
        GroupDevice::key_package(&self.provider, self.leaf.as_ref().unwrap(), "").unwrap()
    }

    fn join(&mut self, welcome: &[u8], tree: &[u8], snapshot: &[u8]) {
        self.group = Some(GroupDevice::join(&self.provider, self.leaf.take().unwrap(), welcome, tree, snapshot, TODAY, LARGE).unwrap());
    }

    fn member(&self) -> MemberRef {
        member_of(&self.ck)
    }

    fn watches(&self, label: &Label) -> bool {
        self.group.as_ref().unwrap().watches(label, NOW)
    }

    /// A copy of this device's whole state, as a stolen backup would be.
    fn snapshot(&self) -> (Provider, Vec<u8>) {
        let provider = Provider::from_bytes(&self.provider.to_bytes().unwrap()).unwrap();
        (provider, self.group.as_ref().unwrap().export().unwrap())
    }
}

fn text(body: &str) -> AppContent {
    AppContent::Text(Text { body: body.into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() })
}

fn msg_id() -> SentId {
    SentId::from_bytes(kdf::random().unwrap())
}

/// The name of a message nobody has.
fn target() -> MessageId {
    MessageId::from_bytes(kdf::random().unwrap())
}

/// A group of `n` devices, one member each, built by the first device
/// with one commit; returns the devices and the commit and Welcome sizes.
fn group_of(n: usize) -> (Vec<Dev>, usize, usize) {
    group_of_kind(n, GroupKind::Classic)
}

fn group_of_kind(n: usize, kind: GroupKind) -> (Vec<Dev>, usize, usize) {
    let group_id: [u8; 32] = kdf::random().unwrap();
    let mut devs: Vec<Dev> = (0..n).map(|_| Dev::new(&IdentityKey::generate().unwrap(), group_id)).collect();
    let (commit, welcome, _) = build_group(&mut devs, group_id, kind);
    (devs, commit, welcome)
}

/// The first device creates the group and adds the others in one commit;
/// returns the commit and Welcome sizes and the KeyPackages it added.
fn build_group(devs: &mut [Dev], group_id: [u8; 32], kind: GroupKind) -> (usize, usize, Vec<Vec<u8>>) {
    let leaf = devs[0].leaf.take().unwrap();
    devs[0].group = Some(GroupDevice::create(&devs[0].provider, leaf, group_id, kind, "", LARGE).unwrap());
    let kps: Vec<Vec<u8>> = devs[1..].iter().map(Dev::key_package).collect();
    let creator = &mut devs[0];
    let out = creator.group.as_mut().unwrap().commit(&creator.provider, &kps, &[], TODAY).unwrap();
    assert!(creator.group.as_mut().unwrap().seal_commit(&creator.provider, &out, msg_id(), ReplicaCount::ONE, NOW, at(&params())).unwrap().is_none());
    creator.group.as_mut().unwrap().confirm_own_commit(&creator.provider, None, NOW).unwrap();
    let welcome = out.welcome.unwrap();
    let tree = creator.group.as_ref().unwrap().export_tree().unwrap();
    let snapshot = creator.group.as_ref().unwrap().snapshot(NOW).encode();
    let (sealed, carried) = GroupDevice::seal_welcome(&welcome, out.joiners, ReplicaCount::STANDARD_MAX, NOW).unwrap();
    let (tree_sealed, tree_carried) = GroupDevice::seal_tree(&tree, out.joiners, ReplicaCount::STANDARD_MAX, NOW).unwrap();
    for ((dev, carried), tree_carried) in devs[1..].iter_mut().zip(carried).zip(tree_carried) {
        dev.join(&open_carried(&sealed, &carried, BundleKind::Welcome), &open_carried(&tree_sealed, &tree_carried, BundleKind::RatchetTree), &snapshot);
    }
    (out.commit.len(), welcome.len(), kps)
}

fn open_carried(sealed: &SealedBundle, carried: &Carried, kind: BundleKind) -> Vec<u8> {
    let Carried::Chunked { replica, manifest } = carried else { panic!("inline") };
    open_replica(sealed, manifest, *replica, kind)
}

fn open_replica(sealed: &SealedBundle, manifest: &Manifest, replica: ReplicaIndex, kind: BundleKind) -> Vec<u8> {
    let chunks: Vec<(u8, &[u8])> = sealed
        .chunks
        .iter()
        .filter(|c| c.replica == replica)
        .map(|c| (bundle::CHUNK_CLASS, c.content.as_slice()))
        .collect();
    bundle::open(manifest, kind, replica, &chunks, NOW).unwrap().to_vec()
}

/// Delivers a deposit to every other device, as the feed would; each one
/// must watch its label. Returns what each read.
fn deliver(devs: &mut [Dev], from: usize, deposit: &OutgoingDeposit) -> Vec<Received> {
    let mut out = Vec::new();
    for (i, dev) in devs.iter_mut().enumerate() {
        if i == from || dev.group.as_ref().is_none_or(GroupDevice::is_removed) {
            continue;
        }
        assert!(dev.watches(&deposit.label), "device {i} does not watch the label");
        out.push(dev.receive(&deposit.label, &deposit.envelope, TODAY).unwrap());
    }
    out
}

/// Device `from` seals its commit; every other active device reads the
/// proposals pointer (if any) and the commit pointer.
fn commit_through(devs: &mut [Dev], from: usize, out: &HandshakeOut) -> SealedHandshake {
    let d = &mut devs[from];
    let sealed = d.group.as_mut().unwrap().seal_commit(&d.provider, out, msg_id(), ReplicaCount::STANDARD_MAX, NOW, at(&params())).unwrap().unwrap();
    if let Some((_, pointer)) = &sealed.proposals {
        for received in deliver(devs, from, pointer) {
            assert!(matches!(received, Received::Proposals { .. }));
        }
    }
    for received in deliver(devs, from, &sealed.pointer) {
        assert!(matches!(received, Received::Commit { .. }));
    }
    sealed
}

/// Every other active device queues the proposals, then applies the
/// commit.
fn apply_all(devs: &mut [Dev], from: usize, sealed: &SealedHandshake) {
    for (i, dev) in devs.iter_mut().enumerate() {
        if i == from || dev.group.as_ref().is_none_or(GroupDevice::is_removed) {
            continue;
        }
        let committer = devs_leaf(from);
        if let Some((bundle, _)) = &sealed.proposals {
            let proposals = open_replica(bundle, &bundle.manifest, ReplicaIndex::new(0), BundleKind::Proposals);
            dev.apply_proposals(committer, &proposals).unwrap();
        }
        let commit = open_replica(&sealed.commit, &sealed.commit.manifest, ReplicaIndex::new(0), BundleKind::Commit);
        dev.apply_commit(committer, &commit, TODAY, NOW).unwrap();
    }
}

fn commit_proposals(sealed: &SealedHandshake) -> Vec<u8> {
    let (bundle, _) = sealed.proposals.as_ref().unwrap();
    open_replica(bundle, &bundle.manifest, ReplicaIndex::new(0), BundleKind::Proposals)
}

fn commit_bytes(sealed: &SealedHandshake) -> Vec<u8> {
    open_replica(&sealed.commit, &sealed.commit.manifest, ReplicaIndex::new(0), BundleKind::Commit)
}

fn devs_leaf(i: usize) -> u32 {
    u32::try_from(i).unwrap()
}

#[test]
fn messages_reach_every_member_and_a_removed_member_reads_nothing() {
    let (mut devs, _, _) = group_of(3);
    assert_eq!(devs[0].g().members().len(), 3);
    for dev in &mut devs {
        assert_eq!((dev.g().epoch(), dev.g().devices()), (1, 3));
    }
    let b = devs[1].member();
    let hello = AppContent::Text(Text { mentions: vec![b], ..match text("hello @b") { AppContent::Text(t) => t, _ => unreachable!() } });
    let deposit = devs[0].encrypt(&hello, msg_id(), NOW).unwrap();
    let a = devs[0].member();
    for received in deliver(&mut devs, 0, &deposit) {
        assert!(matches!(received, Received::Content { sender, sender_leaf: 0, content, .. } if sender == a && content == hello));
    }
    let poll = AppContent::PollCreate(PollCreate { question: "When?".into(), options: vec!["now".into(), "later".into()], multi: false, closes_at_day: None });
    let deposit = devs[2].encrypt(&poll, msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 2, &deposit).len(), 2);

    // B writes in epoch 1 while A removes C; B's message is read in epoch 2.
    let late = devs[1].encrypt(&text("late"), msg_id(), NOW).unwrap();
    let (stolen_provider, stolen_record) = devs[2].snapshot();
    let c = devs[2].member();
    let out = devs[0].commit(&[], &[c], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);
    assert!(devs[2].g().is_removed());
    assert!(devs[2].g().watched_keys(NOW).is_empty());
    assert_eq!((devs[0].g().epoch(), devs[1].g().epoch(), devs[0].g().devices()), (2, 2, 2));
    assert!(matches!(
        devs[0].receive(&late.label, &late.envelope, TODAY).unwrap(),
        Received::Content { sender_leaf: 1, .. }
    ));

    let secret = devs[0].encrypt(&text("after C left"), msg_id(), NOW).unwrap();
    assert!(devs[1].watches(&secret.label));
    assert_eq!(devs[2].receive(&secret.label, &secret.envelope, TODAY), Err(GroupError::Removed));
    // C's state from before the removal derives no label of the new
    // epoch, and none of its keys opens the new envelope.
    let mut stolen = GroupDevice::restore(&stolen_provider, &stolen_record).unwrap();
    assert!(!stolen.watches(&secret.label, NOW));
    for keys in stolen.watched_keys(NOW) {
        let key = keys.envelope_key(secret.label.as_bytes()).unwrap();
        assert!(open_envelope(&key, secret.label.as_bytes(), &secret.envelope).is_err());
    }
    assert_eq!(stolen.receive(&stolen_provider, &secret.label, &secret.envelope, next_seq(), TODAY, NOW), Err(GroupError::UnknownLabel));
    assert_eq!(stolen.drops().unknown_label, 1);
}

#[test]
fn a_forged_commit_changes_nothing_and_the_next_valid_one_wins() {
    let (mut devs, _, _) = group_of(3);
    let c = devs[2].member();
    let mut out = devs[1].commit(&[], &[], TODAY).unwrap();
    let middle = out.commit.len() / 2;
    out.commit[middle] ^= 0x01;
    let sealed = commit_through(&mut devs, 1, &out);
    for i in [0, 2] {
        let commit = commit_bytes(&sealed);
        let dev = &mut devs[i];
        assert!(matches!(dev.apply_commit(1, &commit, TODAY, NOW), Err(GroupError::Core(_))));
        assert_eq!((dev.g().epoch(), dev.g().drops().mls_refused), (1, 1));
    }
    // A valid commit by A is ordered next: B's pending one loses.
    let out = devs[0].commit(&[], &[c], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);
    assert_eq!((devs[1].g().epoch(), devs[1].g().drops().own_commits_lost), (2, 1));
    let msg = devs[1].encrypt(&text("still here"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 1, &msg).len(), 1);
}

#[test]
fn a_commit_from_a_removed_device_or_another_leaf_is_refused() {
    let (mut devs, _, _) = group_of(4);
    let (c_provider, c_record) = devs[2].snapshot();
    let c = devs[2].member();
    let out = devs[0].commit(&[], &[c], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);

    // C kept its state from before the removal and commits from it.
    let mut c_old = GroupDevice::restore(&c_provider, &c_record).unwrap();
    let d = devs[3].member();
    let out = c_old.commit(&c_provider, &[], &[], TODAY).unwrap();
    let sealed = c_old.seal_commit(&c_provider, &out, msg_id(), ReplicaCount::ONE, NOW, at(&params())).unwrap().unwrap();
    let (pointer, commit) = (&sealed.pointer, commit_bytes(&sealed));
    for i in [0, 1, 3] {
        let dev = &mut devs[i];
        // Its pointer, a message of epoch 1 the feed put after C's
        // removal, is refused...
        assert_eq!(dev.receive(&pointer.label, &pointer.envelope, TODAY), Err(GroupError::Refused(Refusal::OlderEpoch)));
        // ...and its commit is for an epoch that is gone.
        assert!(matches!(dev.apply_commit(2, &commit, TODAY, NOW), Err(GroupError::Core(_))));
        assert_eq!((dev.g().epoch(), dev.g().devices()), (2, 3));
    }

    // A pointer from B naming a commit made by A is refused before merge.
    let out = devs[0].commit(&[], &[d], TODAY).unwrap();
    let dev = &mut devs[3];
    let refused = dev.apply_commit(1, &out.commit, TODAY, NOW);
    assert_eq!(refused, Err(GroupError::Refused(Refusal::Policy(PolicyFault::CommitRefused))));
    assert_eq!((dev.g().epoch(), dev.g().refused(Refusal::Policy(PolicyFault::CommitRefused))), (2, 1));
}

#[test]
fn a_replayed_welcome_is_refused() {
    let group_id: [u8; 32] = kdf::random().unwrap();
    let mut a = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let mut b = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let mut c = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    a.group = Some(GroupDevice::create(&a.provider, a.leaf.take().unwrap(), group_id, GroupKind::Classic, "", LARGE).unwrap());
    let out = a.commit(&[b.key_package()], &[], TODAY).unwrap();
    a.confirm_own_commit(NOW).unwrap();
    let welcome = out.welcome.unwrap();
    let tree = a.g().export_tree().unwrap();
    let replay_leaf = {
        let key = LeafKey::generate().unwrap();
        let cert = DeviceConvCert::issue(&IdentityKey::generate().unwrap(), group_id, key.public(), DeviceRole::Authority, TODAY).unwrap();
        key.certify(member_credential(&[0; 32], &cert))
    };
    let snapshot = a.g().snapshot(NOW).encode();
    b.join(&welcome, &tree, &snapshot);
    // The same Welcome again: its KeyPackage was used and deleted.
    assert!(matches!(GroupDevice::join(&b.provider, replay_leaf, &welcome, &tree, &snapshot, TODAY, LARGE), Err(GroupError::Core(_))));
    // To a device it was not sealed for.
    let c_leaf = c.leaf.take().unwrap();
    assert!(matches!(GroupDevice::join(&c.provider, c_leaf, &welcome, &tree, &snapshot, TODAY, LARGE), Err(GroupError::Core(_))));
    let msg = a.encrypt(&text("b still works"), msg_id(), NOW).unwrap();
    assert!(matches!(b.receive(&msg.label, &msg.envelope, TODAY).unwrap(), Received::Content { .. }));
}

#[test]
fn the_policy_hook_skips_a_refused_commit() {
    let (mut devs, _, _) = group_of(3);
    let c = devs[2].member();
    let out = devs[0].commit(&[], &[c], TODAY).unwrap();
    let dev = &mut devs[1];
    let refuse_removals = |v: &StagedCommitView| if v.removed.is_empty() { Ok(()) } else { Err(PolicyViolation::NotAllowed) };
    let outcome = dev.apply_commit_with(0, &out.commit, TODAY, NOW, &refuse_removals);
    assert_eq!(outcome, Err(GroupError::Refused(Refusal::Policy(PolicyFault::CommitRefused))));
    assert_eq!((dev.g().epoch(), dev.g().refused(Refusal::Policy(PolicyFault::CommitRefused))), (1, 1));
    // MLS consumed the commit's key: the skipped commit cannot come back,
    // and the next valid commit (C's, with an empty proposal list) merges.
    assert!(matches!(dev.apply_commit(0, &out.commit, TODAY, NOW), Err(GroupError::Core(_))));
    let out = devs[2].commit(&[], &[], TODAY).unwrap();
    devs[1].apply_commit(2, &out.commit, TODAY, NOW).unwrap();
    assert_eq!(devs[1].g().epoch(), 2);
}

#[test]
fn a_member_event_and_mentions_name_contact_keys_not_leaves() {
    let (mut devs, _, _) = group_of(3);
    let mute = Event::Mute { member: devs[2].member(), until_ms: NOW + 60_000 };
    let deposit = devs[0].encrypt(&AppContent::GroupEvent(mute.clone()), msg_id(), NOW).unwrap();
    let owner = devs[0].member();
    for received in deliver(&mut devs, 0, &deposit) {
        assert!(matches!(received, Received::Moderated { actor, event } if actor == owner && event == mute));
    }
    // A replayed deposit is refused and counted: MLS consumed its
    // generation the first time.
    let dev = &mut devs[1];
    assert!(matches!(dev.receive(&deposit.label, &deposit.envelope, TODAY), Err(GroupError::Core(_))));
    assert_eq!(dev.g().drops().mls_refused, 1);
}

#[test]
fn commits_beyond_the_device_limit_are_refused_before_any_work() {
    let (mut devs, _, _) = group_of(2);
    let fake: Vec<Vec<u8>> = vec![Vec::new(); MAX_GROUP_DEVICES - 1];
    let dev = &mut devs[0];
    assert_eq!(
        dev.commit(&fake, &[], TODAY).err(),
        Some(GroupError::TooManyDevices { limit: MAX_GROUP_DEVICES, wanted: MAX_GROUP_DEVICES + 1 })
    );
}

#[test]
fn the_record_restores_a_device_that_keeps_reading_and_writing() {
    let (mut devs, _, _) = group_of(3);
    let first = devs[0].encrypt(&text("one"), msg_id(), NOW).unwrap();
    deliver(&mut devs, 0, &first);
    let (provider, record) = devs[1].snapshot();
    assert_eq!(&record[..5], b"QXGR\x03");
    devs[1].provider = provider;
    devs[1].group = Some(GroupDevice::restore(&devs[1].provider, &record).unwrap());
    let second = devs[0].encrypt(&text("two"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 0, &second).len(), 2);
    let reply = devs[1].encrypt(&text("back"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 1, &reply).len(), 2);

    let mut newer = record.clone();
    newer[4] = record::RECORD_VERSION + 1;
    assert_eq!(GroupDevice::restore(&devs[1].provider, &newer).err(), Some(GroupError::Core(CoreError::Unsupported)));
    assert_eq!(GroupDevice::restore(&Provider::default(), &record).err(), Some(GroupError::Core(CoreError::StateCorrupted)));
    for cut in [0, 4, 5, record.len() - 1] {
        assert!(GroupDevice::restore(&devs[1].provider, &record[..cut]).is_err(), "cut at {cut}");
    }
}


/// Device `from` commits `out`; devices `skip` never get the proposals.
fn apply_skipping_proposals(devs: &mut [Dev], from: usize, sealed: &SealedHandshake, skip: &[usize]) {
    let proposals = commit_proposals(sealed);
    let commit = commit_bytes(sealed);
    for (i, dev) in devs.iter_mut().enumerate() {
        if i == from || dev.group.is_none() || skip.contains(&i) {
            continue;
        }
        dev.apply_proposals(devs_leaf(from), &proposals).unwrap();
        dev.apply_commit(devs_leaf(from), &commit, TODAY, NOW).unwrap();
    }
}

#[test]
fn adds_go_by_reference_and_the_commit_stays_small() {
    let (mut devs, creation_commit, _) = group_of(3);
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let mut joiners: Vec<Dev> = (0..2).map(|_| Dev::new(&IdentityKey::generate().unwrap(), group_id)).collect();
    let kps: Vec<Vec<u8>> = joiners.iter().map(Dev::key_package).collect();
    // B, a plain member of a classic group, may invite.
    let out = devs[1].commit(&kps, &[], TODAY).unwrap();
    assert_eq!((out.proposals.len(), out.joiners), (2, 2));
    let proposals_len: usize = out.proposals.iter().map(Vec::len).sum();
    assert!(proposals_len > 2 * 16_000, "{proposals_len}");
    // One 32-byte reference per KeyPackage instead of the KeyPackage.
    assert!(out.commit.len() < 20_000, "{}", out.commit.len());
    assert!(creation_commit < 20_000, "{creation_commit}");
    let sealed = commit_through(&mut devs, 1, &out);
    devs[1].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 1, &sealed);
    let (welcome, carried) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), 2, ReplicaCount::ONE, NOW).unwrap();
    let tree = devs[1].g().export_tree().unwrap();
    for (j, c) in joiners.iter_mut().zip(carried) {
        j.join(&open_carried(&welcome, &c, BundleKind::Welcome), &tree, &devs[1].g().snapshot(NOW).encode());
    }
    devs.extend(joiners);
    for dev in &mut devs {
        assert_eq!((dev.g().epoch(), dev.g().devices()), (2, 5));
    }
    let hello = devs[4].encrypt(&text("hi all"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 4, &hello).len(), 4);
}

#[test]
fn a_commit_whose_proposals_are_missing_is_refused() {
    let (mut devs, _, _) = group_of(3);
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let out = devs[0].commit(&[joiner.key_package()], &[], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_skipping_proposals(&mut devs, 0, &sealed, &[2]);
    // C never got the proposals (withheld by the server or lost).
    let dev = &mut devs[2];
    let refused = dev.apply_commit(0, &commit_bytes(&sealed), TODAY, NOW);
    assert_eq!(refused, Err(GroupError::Refused(Refusal::Policy(PolicyFault::MissingProposal))));
    assert_eq!((dev.g().epoch(), dev.g().drops().missing_proposals), (1, 1));
    assert_eq!(devs[1].g().epoch(), 2);
}

#[test]
fn a_forged_key_package_in_a_proposal_is_refused() {
    let (mut devs, _, _) = group_of(3);
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    // A modified client proposes a device certified for another group;
    // an honest one never builds a KeyPackage without the policy extension.
    let other: [u8; 32] = kdf::random().unwrap();
    let foreign = Dev::new(&IdentityKey::generate().unwrap(), other);
    let foreign_kp = validate_key_package(&foreign.provider, &foreign.key_package(), Roster::Group, &other, TODAY).unwrap().0;
    let bare = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let bare_bytes = bare.leaf.as_ref().unwrap().key_package(&bare.provider).unwrap();
    assert_eq!(
        validate_key_package(&bare.provider, &bare_bytes, Roster::Group, &group_id, TODAY).err(),
        Some(HouseholdError::Refused(Refusal::Policy(PolicyFault::MissingCapability)))
    );
    // MLS itself refuses to propose a leaf without a capability the group
    // requires (RFC 9420 §11.1).
    let bare_kp = validate_key_package(&bare.provider, &bare_bytes, Roster::OneToOne, &group_id, TODAY).unwrap().0;
    let a = &mut devs[0];
    let g = a.group.as_mut().unwrap();
    assert!(g.group.propose_add(&a.provider, &g.leaf, &bare_kp).is_err());
    assert_eq!(g.group.pending_proposals(), 0);
    for (kp, reason) in [(foreign_kp, Refusal::Cert(crate::household::cert::CertFault::WrongGroup))] {
        let a = &mut devs[0];
        let g = a.group.as_mut().unwrap();
        let proposal = g.group.propose_add(&a.provider, &g.leaf, &kp).unwrap();
        let (commit, _) = g.group.commit_by_reference(&a.provider, &g.leaf, &[], None).unwrap();
        g.group.clear_pending(&a.provider).unwrap();
        for i in [1, 2] {
            let dev = &mut devs[i];
            let before = dev.g().drops();
            let refused = dev.apply_proposals(0, &encode_proposals(std::slice::from_ref(&proposal)).unwrap());
            assert_eq!(refused, Err(GroupError::Refused(reason)));
            assert_eq!(dev.g().refused(reason), 1);
            let after_commit = dev.apply_commit(0, &commit, TODAY, NOW);
            assert_eq!(after_commit, Err(GroupError::Refused(Refusal::Policy(PolicyFault::MissingProposal))));
            assert_eq!(dev.g().drops().missing_proposals, before.missing_proposals + 1);
            assert_eq!(dev.g().epoch(), 1);
        }
    }
    // Nothing is left queued: members send again.
    let msg = devs[1].encrypt(&text("still fine"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 1, &msg).len(), 2);
}

#[test]
fn an_add_carried_in_the_commit_is_refused() {
    let (mut devs, _, _) = group_of(3);
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let kp = validate_key_package(&joiner.provider, &joiner.key_package(), Roster::Group, &group_id, TODAY).unwrap().0;
    let a = &mut devs[0];
    let g = a.group.as_mut().unwrap();
    let (inline, _) = g.group.commit(&a.provider, &g.leaf, vec![kp], &[]).unwrap();
    let dev = &mut devs[1];
    assert_eq!(dev.apply_commit(0, &inline, TODAY, NOW), Err(GroupError::Refused(Refusal::Policy(PolicyFault::AddByValue))));
    assert_eq!(dev.g().epoch(), 1);
}

/// A community of 5 members, B made admin by the owner A.
fn community() -> Vec<Dev> {
    let (mut devs, _, _) = group_of_kind(5, GroupKind::Community);
    let b = devs[1].member();
    let out = devs[0].set_role(b, Some(GroupRole::Admin)).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);
    for dev in &mut devs {
        assert_eq!(dev.g().policy().unwrap().role_of(b), Some(GroupRole::Admin));
    }
    devs
}

/// A forged commit ordered before ours is refused by every member, us
/// included, and leaves our pending commit as it was: ours is applied
/// next by every member and the group stays one.
#[test]
fn a_refused_commit_ordered_first_leaves_ours_pending() {
    let mut devs = community();
    let d = devs[3].member();
    // B (admin) locks the chat; the commit waits for the feed.
    let out = devs[1].with(|g, p| g.set_locked(p, true)).unwrap();
    let before = devs[0].g().epoch();
    // D, a plain member running a modified client, makes itself admin,
    // and the feed orders that commit first.
    let next = devs[3].g().policy().unwrap().with_role(d, Some(GroupRole::Admin)).unwrap();
    let forged = forged_commit(&mut devs, 3, &[], Some(&next));
    for i in [0, 1, 2, 4] {
        assert!(matches!(devs[i].apply_commit(devs_leaf(3), &forged, TODAY, NOW), Err(GroupError::Refused(_))), "device {i}");
        assert_eq!(devs[i].g().epoch(), before, "device {i}");
    }
    assert!(devs[1].g().has_pending_commit(), "our commit survives the refused one");
    assert_eq!(devs[1].g().drops().own_commits_lost, 0);
    let sealed = commit_through(&mut devs, 1, &out);
    devs[1].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 1, &sealed);
    let authenticator = devs[0].g().group.epoch_authenticator();
    for (i, dev) in devs.iter_mut().enumerate() {
        assert_eq!(dev.g().epoch(), before + 1, "device {i}");
        assert_eq!(dev.g().group.epoch_authenticator(), authenticator, "device {i}");
        assert!(dev.g().policy().unwrap().flags.contains(Flags::CHAT_LOCKED), "device {i}");
        assert_eq!(dev.g().policy().unwrap().role_of(d), None, "device {i}");
    }
}

/// `from` commits `extensions` (and removes `leaves`) as a modified
/// client would, skipping its own policy check.
fn forged_commit(devs: &mut [Dev], from: usize, leaves: &[u32], policy: Option<&Policy>) -> Vec<u8> {
    let d = &mut devs[from];
    let g = d.group.as_mut().unwrap();
    let extensions = policy.map(|p| group_context_extensions(p.encode()).unwrap());
    let (commit, _) = g.group.commit_by_reference(&d.provider, &g.leaf, leaves, extensions).unwrap();
    g.group.clear_pending(&d.provider).unwrap();
    commit
}

/// Every device but `from` refuses `commit` for `rule`, counts it once
/// and stays in its epoch.
fn refused_by_all(devs: &mut [Dev], from: usize, commit: &[u8], rule: PolicyRule) {
    for (i, dev) in devs.iter_mut().enumerate() {
        if i == from {
            continue;
        }
        let epoch = dev.g().epoch();
        let before = dev.g().drops().policy_rejected;
        let refused = dev.apply_commit(devs_leaf(from), commit, TODAY, NOW);
        assert_eq!(refused, Err(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(rule)))), "device {i}");
        assert_eq!((dev.g().epoch(), dev.g().drops().policy_rejected), (epoch, before + 1), "device {i}");
        assert_eq!(dev.g().refused(Refusal::Policy(PolicyFault::Rule(rule))), 1, "device {i}");
    }
}

#[test]
fn forged_role_change_rejected_by_every_member() {
    let mut devs = community();
    let c = devs[2].member();
    // C's own client refuses to make it admin...
    assert_eq!(
        devs[2].set_role(c, Some(GroupRole::Admin)).err(),
        Some(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::RolesNotAllowed))))
    );
    // ...a modified one commits it anyway: every other member skips it.
    let forged = devs[2].g().policy().unwrap().with_role(c, Some(GroupRole::Admin)).unwrap();
    let commit = forged_commit(&mut devs, 2, &[], Some(&forged));
    refused_by_all(&mut devs, 2, &commit, PolicyRule::RolesNotAllowed);
    // Two owners, as raw bytes: not a canonical policy.
    let mut two_owners = devs[2].g().policy().unwrap().encode();
    let entries = two_owners.len() - 36;
    let roles_len = usize::from(u16::from_be_bytes([two_owners[10], two_owners[11]]));
    let admin_at = (0..roles_len / policy::ROLE_ENTRY_LEN).map(|k| 12 + k * policy::ROLE_ENTRY_LEN).find(|&at| two_owners[at + 32] == 2).unwrap();
    assert!(admin_at < entries);
    two_owners[admin_at + 32] = 1;
    two_owners[admin_at + 33..admin_at + 35].copy_from_slice(&(crate::model::Permissions::GROUP.bits() as u16).to_be_bytes());
    let d = &mut devs[2];
    let g = d.group.as_mut().unwrap();
    let (commit, _) = g.group.commit_by_reference(&d.provider, &g.leaf, &[], Some(group_context_extensions(two_owners).unwrap())).unwrap();
    g.group.clear_pending(&d.provider).unwrap();
    refused_by_all(&mut devs, 2, &commit, PolicyRule::Malformed);
    // The next valid commit (the owner's) merges everywhere.
    let out = devs[0].set_role(c, Some(GroupRole::Moderator)).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);
    for dev in &mut devs {
        assert_eq!((dev.g().epoch(), dev.g().policy().unwrap().role_of(c)), (3, Some(GroupRole::Moderator)));
    }
}

#[test]
fn admin_removal_by_a_member_is_refused() {
    let mut devs = community();
    let (b_leaf, a_leaf) = (devs_leaf(1), devs_leaf(0));
    // A plain member removes the admin, with or without dropping its role.
    let commit = forged_commit(&mut devs, 3, &[b_leaf], None);
    refused_by_all(&mut devs, 3, &commit, PolicyRule::RemoveNotAllowed);
    // The admin removes the owner.
    let commit = forged_commit(&mut devs, 1, &[a_leaf], None);
    refused_by_all(&mut devs, 1, &commit, PolicyRule::OwnerRemoved);
    // A member adds someone to a community.
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let kp = validate_key_package(&joiner.provider, &joiner.key_package(), Roster::Group, &group_id, TODAY).unwrap().0;
    let d = &mut devs[3];
    let g = d.group.as_mut().unwrap();
    let proposal = g.group.propose_add(&d.provider, &g.leaf, &kp).unwrap();
    g.group.clear_pending_proposals(&d.provider).unwrap();
    let dev = &mut devs[0];
    let before = dev.g().drops().policy_rejected;
    let refused = dev.apply_proposals(3, &encode_proposals(&[proposal]).unwrap());
    assert_eq!(refused, Err(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::InviteNotAllowed)))));
    assert_eq!(dev.g().drops().policy_rejected, before + 1);
    // The admin removes a member: the role-less member goes; its own
    // client refuses to remove the owner first.
    let (a, d_member) = (devs[0].member(), devs[3].member());
    assert_eq!(
        devs[1].commit(&[], &[a], TODAY).err(),
        Some(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::OwnerRemoved))))
    );
    let out = devs[1].commit(&[], &[d_member], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 1, &out);
    devs[1].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 1, &sealed);
    assert_eq!((devs[0].g().devices(), devs[3].g().is_removed()), (4, true));
}

#[test]
fn removing_a_role_holder_drops_its_role() {
    let mut devs = community();
    let b = devs[1].member();
    let out = devs[0].commit(&[], &[b], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);
    for dev in devs.iter_mut().filter(|d| !d.group.as_ref().unwrap().is_removed()) {
        let p = dev.g().policy().unwrap();
        assert_eq!((p.role_of(b), p.roles().len()), (None, 1));
    }
}

#[test]
fn a_joiner_comes_in_by_link_with_approval_and_a_small_welcome() {
    use crate::envelope::{open_object, seal_object};
    use invite::{InviteCard, JoinReply, LinkKeys};
    let mut devs = community();
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    // A plain member of a community may not invite.
    assert_eq!(devs[3].g().create_invite("Club", 0, true, 1, TODAY).err(), Some(rule_refusal(PolicyRule::InviteNotAllowed)));
    let invite = devs[1].g().create_invite("Club", 5, true, 2, TODAY).unwrap();
    // Owner and admin may approve: two devices read each KeyPackage.
    let card = InviteCard::open(&invite.link, invite.card.reference.class, &invite.card.content, TODAY).unwrap();
    assert_eq!((card.group_id, card.approvers, card.uses, card.approval), (group_id, 2, 5, true));
    assert_eq!(LinkKeys::derive(&invite.link).unwrap().object.id, invite.card.reference.id);

    let mut joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let kp = seal_object(&joiner.key_package()).unwrap();
    let (request, ticket) = invite::join_request(&card, kp.reference.clone(), "Erin").unwrap();
    let deposit = request.seal(&invite.link, &card, at(&params())).unwrap();
    assert!(devs[1].g().request_keys(TODAY).iter().any(|k| k.matches(deposit.label.as_bytes())));
    let opened = devs[1].g().open_request(&deposit.label, &deposit.envelope, TODAY).unwrap();
    assert_eq!(opened.request.display_name, "Erin");
    let kp_bytes = open_object(&opened.request.key_package, kp.reference.class, &kp.content).unwrap();
    let previous_tree = devs[1].g().export_tree().unwrap();
    let out = devs[1].with(|g, p| g.approve(p, &[(opened.invite, kp_bytes.clone())], TODAY)).unwrap();
    assert_eq!(devs[1].g().invites().invites()[0].used, 1);
    let sealed = commit_through(&mut devs, 1, &out);
    devs[1].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 1, &sealed);
    let welcome_len = out.welcome.as_ref().unwrap().len();
    // The tree travels apart: the Welcome is a few kilobytes.
    assert!(welcome_len < 12_000, "{welcome_len}");
    let tree_bytes = devs[1].g().export_tree().unwrap();
    let (sealed_welcome, w) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), 1, ReplicaCount::STANDARD_MAX, NOW).unwrap();
    let (sealed_tree, t) = GroupDevice::seal_tree(&tree_bytes, 1, ReplicaCount::STANDARD_MAX, NOW).unwrap();
    let (sealed_snapshot, n) = GroupDevice::seal_snapshot(&devs[1].g().snapshot(NOW).encode(), 1, ReplicaCount::STANDARD_MAX, NOW).unwrap();
    let reply = JoinReply::Accepted { welcome: w[0].clone(), tree: t[0].clone(), snapshot: n[0].clone(), title: "Club".into() };
    let reply_deposit = reply.seal(&request.nonce, at(&params())).unwrap();
    assert!(ticket.reply_keys().unwrap().matches(reply_deposit.label.as_bytes()));
    let opened_reply = JoinReply::open(&ticket.nonce, &reply_deposit.label, &reply_deposit.envelope).unwrap();
    assert_eq!(JoinReply::decode(&opened_reply.encode().unwrap()), Ok(opened_reply.clone()));
    let JoinReply::Accepted { welcome, tree, snapshot, .. } = opened_reply else { panic!("accepted") };
    let welcome = open_carried(&sealed_welcome, &welcome, BundleKind::Welcome);
    let tree = open_carried(&sealed_tree, &tree, BundleKind::RatchetTree);
    let snapshot = open_carried(&sealed_snapshot, &snapshot, BundleKind::GroupSnapshot);
    // A tree of the previous epoch, or an altered one, does not match the
    // tree hash the Welcome's GroupInfo signs.
    let leaf = joiner.leaf.take().unwrap();
    leaf.store(&joiner.provider).unwrap();
    let (signature, identity) = (leaf.signature_public().to_vec(), leaf.identity().to_vec());
    let mut forged = tree.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    // OpenMLS spends the KeyPackage on a failed join: each bad try runs on
    // a copy of the joiner's storage.
    for bad in [&previous_tree, &forged] {
        let copy = Provider::from_bytes(&joiner.provider.to_bytes().unwrap()).unwrap();
        let leaf = DeviceLeaf::restore(&copy, &signature, identity.clone()).unwrap();
        assert!(matches!(GroupDevice::join(&copy, leaf, &welcome, bad, &snapshot, TODAY, LARGE), Err(GroupError::Core(_))));
    }
    let leaf = DeviceLeaf::restore(&joiner.provider, &signature, identity).unwrap();
    joiner.group = Some(GroupDevice::join(&joiner.provider, leaf, &welcome, &tree, &snapshot, TODAY, LARGE).unwrap());
    assert_eq!(joiner.g().id(), group_id.to_vec());
    devs.push(joiner);
    let hello = devs[5].encrypt(&text("hello, I am Erin"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 5, &hello).len(), 5);
    // The same request again: refused, counted.
    assert_eq!(devs[1].g().open_request(&deposit.label, &deposit.envelope, TODAY), Err(invite::InviteFault::Replayed));
    assert_eq!(devs[1].g().invites().drops().replayed, 1);
    // The owner held the same request: the joiner is in already, so no
    // second Add; counted as a replay. Another KeyPackage is not.
    let stranger = Dev::new(&IdentityKey::generate().unwrap(), group_id).key_package();
    assert!(!devs[0].with(|g, p| g.joined_already(p, &stranger, TODAY)));
    assert!(devs[0].with(|g, p| g.joined_already(p, &kp_bytes, TODAY)));
    assert_eq!(devs[0].g().invites().drops().replayed, 1);
}

#[test]
fn an_unauthorised_approval_is_refused_by_every_member() {
    let mut devs = community();
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    // C, a plain member, holds a leaked invite secret and approves anyway:
    // its local check refuses, and a modified client's Add proposal is
    // refused by every member.
    let invite = devs[1].g().create_invite("Club", 0, false, 1, TODAY).unwrap();
    devs[2].g().adopt_invite(invite.secret, 0, false, crate::model::Day(TODAY), TODAY).unwrap();
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let kp = joiner.key_package();
    assert_eq!(devs[2].with(|g, p| g.approve(p, &[(invite.id, kp.clone())], TODAY)).err(), Some(rule_refusal(PolicyRule::InviteNotAllowed)));
    let valid = validate_key_package(&joiner.provider, &kp, Roster::Group, &group_id, TODAY).unwrap().0;
    let d = &mut devs[2];
    let g = d.group.as_mut().unwrap();
    let proposal = g.group.propose_add(&d.provider, &g.leaf, &valid).unwrap();
    g.group.clear_pending_proposals(&d.provider).unwrap();
    let bytes = encode_proposals(&[proposal]).unwrap();
    for (i, dev) in devs.iter_mut().enumerate().filter(|(i, _)| *i != 2) {
        assert_eq!(dev.apply_proposals(2, &bytes), Err(rule_refusal(PolicyRule::InviteNotAllowed)), "device {i}");
        assert_eq!((dev.g().epoch(), dev.g().drops().policy_rejected), (2, 1));
    }
    // A KeyPackage certified for another group is refused before any MLS
    // work, a request against an expired invite is never opened.
    let other = Dev::new(&IdentityKey::generate().unwrap(), [9; 32]);
    assert!(matches!(devs[1].with(|g, p| g.approve(p, &[(invite.id, other.key_package())], TODAY)), Err(GroupError::Refused(_))));
    assert_eq!(devs[1].g().invites().invites()[0].used, 0, "nothing counted for a refused commit");
    assert_eq!(devs[1].with(|g, p| g.approve(p, &[(invite.id, kp)], TODAY + 1)).err(), Some(GroupError::Invite(invite::InviteFault::Expired)));
}

#[test]
fn a_plain_member_commits_a_leave_and_the_leaver_reads_nothing_after() {
    let mut devs = community();
    let b = devs[1].member();
    let stolen = devs[4].snapshot();
    // E (no role) leaves; the owner and the admin are offline, D commits.
    let e = devs[4].member();
    let leave = devs[4].with(|g, p| g.leave(p, at(&params()))).unwrap();
    for got in deliver(&mut devs, 4, &leave) {
        assert_eq!(got, Received::LeaveProposed { member: e, leaf: 4 });
    }
    // Nobody sends while the leave waits for its commit.
    assert_eq!(devs[2].encrypt(&text("blocked"), msg_id(), NOW).err(), Some(GroupError::ProposalsPending));
    let out = devs[3].with(|g, p| g.commit_leaves(p)).unwrap();
    let sealed = commit_through(&mut devs, 3, &out);
    devs[3].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 3, &sealed);
    assert!(devs[4].g().is_removed());
    assert_eq!(devs[0].g().devices(), 4);
    let after = devs[0].encrypt(&text("E is gone"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 0, &after).len(), 3);
    let (provider, record) = stolen;
    let mut old = GroupDevice::restore(&provider, &record).unwrap();
    assert_eq!(old.receive(&provider, &after.label, &after.envelope, next_seq(), TODAY, NOW), Err(GroupError::UnknownLabel));

    // The admin leaves: whoever commits drops its role in the same commit.
    let leave = devs[1].with(|g, p| g.leave(p, at(&params()))).unwrap();
    deliver(&mut devs, 1, &leave);
    let out = devs[2].with(|g, p| g.commit_leaves(p)).unwrap();
    let sealed = commit_through(&mut devs, 2, &out);
    devs[2].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 2, &sealed);
    assert_eq!((devs[0].g().policy().unwrap().role_of(b), devs[0].g().devices()), (None, 3));
}

#[test]
fn the_owner_cannot_leave_without_a_successor() {
    let mut devs = community();
    assert_eq!(devs[0].with(|g, p| g.leave(p, at(&params()))).err(), Some(rule_refusal(PolicyRule::OwnerLeft)));
    // A modified client asks anyway.
    let d = &mut devs[0];
    let g = d.group.as_mut().unwrap();
    let mls = g.group.leave(&d.provider, &g.leaf).unwrap();
    let keys = g.watched_keys(NOW).pop().unwrap();
    let label = keys.make_label(NOW / params().slot_ms(), 14).unwrap();
    let key = keys.envelope_key(&label).unwrap();
    let leave = OutgoingDeposit { label: Label::from_bytes(label), envelope: seal_envelope(&key, &label, &mls).unwrap() };
    for (i, dev) in devs.iter_mut().enumerate().skip(1) {
        let got = dev.receive(&leave.label, &leave.envelope, TODAY);
        assert_eq!(got, Err(rule_refusal(PolicyRule::OwnerLeft)), "device {i}");
        assert_eq!(dev.g().leaves_pending(), 0);
    }
}

#[test]
fn a_replayed_commit_does_not_roll_the_epoch_back() {
    let (mut devs, _, _) = group_of(3);
    let c = devs[2].member();
    let first = devs[0].with(|g, p| g.self_update(p)).unwrap();
    let sealed = commit_through(&mut devs, 0, &first);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);
    let old_commit = commit_bytes(&sealed);
    let out = devs[0].commit(&[], &[c], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);
    assert_eq!(devs[1].g().epoch(), 3);
    // Epoch 1's commit again, then epoch 2's: both refused and counted, the
    // epoch stays at 3 and messages still flow.
    for replay in [old_commit, commit_bytes(&sealed)] {
        let before = devs[1].g().drops().mls_refused;
        assert!(matches!(devs[1].apply_commit(0, &replay, TODAY, NOW), Err(GroupError::Core(_))));
        assert_eq!((devs[1].g().epoch(), devs[1].g().drops().mls_refused), (3, before + 1));
    }
    // The old pointer envelope again: its epoch stays watched for late
    // messages, and MLS refuses the replay.
    assert_eq!(devs[1].receive(&sealed.pointer.label, &sealed.pointer.envelope, TODAY), Err(GroupError::Core(CoreError::Mls("process"))));
    assert_eq!(devs[1].g().epoch(), 3);
    let msg = devs[1].encrypt(&text("still here"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 1, &msg).len(), 1);
}

#[test]
fn self_updates_repair_the_tree_and_shrink_removals() {
    let (mut devs, creation, _) = group_of(32);
    let shape = devs[0].g().tree_shape().unwrap();
    // The creator's path was set at creation; the rest of the tree is
    // blank, so a removal from leaf 31 encrypts to most devices.
    let blank_cost = shape.path_ciphertexts(31);
    let mut due: Vec<usize> = (0..32).filter(|&i| devs[i].g().update_due().unwrap()).collect();
    due.sort_by_key(|&i| std::cmp::Reverse(devs[i].g().repair_level().unwrap()));
    // One device per 16-slot subtree whose root needs keys: leaf 16 (leaf 0's
    // path is set).
    assert_eq!(due, vec![16]);
    let removal_before = {
        let d = &mut devs[31];
        let g = d.group.as_mut().unwrap();
        let (commit, _) = g.group.commit_by_reference(&d.provider, &g.leaf, &[30], None).unwrap();
        g.group.clear_pending(&d.provider).unwrap();
        commit.len()
    };
    let mut updates = Vec::new();
    for i in due {
        let out = devs[i].with(|g, p| g.self_update(p)).unwrap();
        updates.push(out.commit.len());
        let sealed = commit_through(&mut devs, i, &out);
        devs[i].confirm_own_commit(NOW).unwrap();
        apply_all(&mut devs, i, &sealed);
    }
    assert!((0..32).all(|i| !devs[i].g().update_due().unwrap()));
    let repaired = devs[0].g().tree_shape().unwrap();
    let removal_after = {
        let d = &mut devs[31];
        let g = d.group.as_mut().unwrap();
        let (commit, _) = g.group.commit_by_reference(&d.provider, &g.leaf, &[30], None).unwrap();
        g.group.clear_pending(&d.provider).unwrap();
        commit.len()
    };
    eprintln!(
        "32 devices: creation={creation} removal_blank={removal_before} ({blank_cost} ciphertexts) updates={updates:?} removal_repaired={removal_after} ({} ciphertexts)",
        repaired.path_ciphertexts(31)
    );
    assert!(repaired.path_ciphertexts(31) < blank_cost);
    assert!(removal_after < removal_before);
}

#[test]
fn a_leave_asked_in_a_past_epoch_is_refused_and_asked_again() {
    let (mut devs, _, _) = group_of(3);
    // C asks to leave before it reads A's update; B reads the update first.
    let leave = devs[2].with(|g, p| g.leave(p, at(&params()))).unwrap();
    let out = devs[0].with(|g, p| g.self_update(p)).unwrap();
    let d = &mut devs[0];
    let sealed = d.group.as_mut().unwrap().seal_commit(&d.provider, &out, msg_id(), ReplicaCount::STANDARD_MAX, NOW, at(&params())).unwrap().unwrap();
    devs[0].confirm_own_commit(NOW).unwrap();
    devs[1].apply_commit(0, &commit_bytes(&sealed), TODAY, NOW).unwrap();
    let got = devs[1].receive(&leave.label, &leave.envelope, TODAY);
    assert!(matches!(got, Err(GroupError::Core(_))), "{got:?}");
    assert_eq!(devs[1].g().drops().mls_refused, 1);
    // C reads the update: its ask is void and asked again.
    assert!(!devs[2].g().leave_due());
    devs[2].apply_commit(0, &commit_bytes(&sealed), TODAY, NOW).unwrap();
    assert!(devs[2].g().leave_due());
    let again = devs[2].with(|g, p| g.leave(p, at(&params()))).unwrap();
    assert!(!devs[2].g().leave_due());
    let c = devs[2].member();
    assert_eq!(devs[1].receive(&again.label, &again.envelope, TODAY), Ok(Received::LeaveProposed { member: c, leaf: 2 }));
    assert_eq!(devs[1].g().leaves_pending(), 1);
}

#[test]
fn two_members_commit_the_same_leave_and_the_later_one_follows_the_first() {
    let mut devs = community();
    let leave = devs[4].with(|g, p| g.leave(p, at(&params()))).unwrap();
    deliver(&mut devs, 4, &leave);
    // C and D both commit E's leave; the feed orders D's first.
    let lost = devs[2].with(|g, p| g.commit_leaves(p)).unwrap();
    let d = &mut devs[2];
    d.group.as_mut().unwrap().seal_commit(&d.provider, &lost, msg_id(), ReplicaCount::STANDARD_MAX, NOW, at(&params())).unwrap().unwrap();
    let out = devs[3].with(|g, p| g.commit_leaves(p)).unwrap();
    let sealed = commit_through(&mut devs, 3, &out);
    devs[3].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 3, &sealed);
    assert_eq!((devs[2].g().epoch(), devs[2].g().devices(), devs[2].g().drops().own_commits_lost), (devs[0].g().epoch(), 4, 1));
    let hello = devs[2].encrypt(&text("still in step"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut devs, 2, &hello).len(), 3);
}

#[test]
fn the_timer_is_set_by_policy_managers_and_reaches_joiners() {
    let mut devs = community();
    let with_timer = |dev: &mut Dev, timer| {
        let mut next = dev.g().policy().unwrap();
        next.timer = timer;
        next
    };
    // A plain member's client refuses; a modified one commits anyway and
    // every other member skips it.
    let next = with_timer(&mut devs[2], ExpiryTimer::Min1);
    let d = &mut devs[2];
    assert_eq!(
        d.group.as_mut().unwrap().set_policy(&d.provider, &next).err(),
        Some(GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::PolicyNotAllowed))))
    );
    let commit = forged_commit(&mut devs, 2, &[], Some(&next));
    refused_by_all(&mut devs, 2, &commit, PolicyRule::PolicyNotAllowed);
    // The admin sets it; every member agrees.
    let next = with_timer(&mut devs[1], ExpiryTimer::Min1);
    let d = &mut devs[1];
    let out = d.group.as_mut().unwrap().set_policy(&d.provider, &next).unwrap();
    let sealed = commit_through(&mut devs, 1, &out);
    devs[1].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 1, &sealed);
    for dev in &mut devs {
        assert_eq!((dev.g().epoch(), dev.g().policy().unwrap().timer), (3, ExpiryTimer::Min1));
    }
    // A member added later reads the timer from the group context of its
    // Welcome.
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let mut joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let out = devs[0].commit(&[joiner.key_package()], &[], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);
    let (welcome, carried) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), 1, ReplicaCount::ONE, NOW).unwrap();
    let tree = devs[0].g().export_tree().unwrap();
    let snapshot = devs[0].g().snapshot(NOW).encode();
    joiner.join(&open_carried(&welcome, &carried[0], BundleKind::Welcome), &tree, &snapshot);
    assert_eq!(joiner.g().policy().unwrap().timer, ExpiryTimer::Min1);
}

/// Applies an ordered commit of `from` on every device: `from` merges its
/// own, the others read the pointer and the commit.
fn ordered(devs: &mut [Dev], from: usize, out: &HandshakeOut) {
    let sealed = commit_through(devs, from, out);
    devs[from].confirm_own_commit(NOW).unwrap();
    apply_all(devs, from, &sealed);
}

/// As [`forged_commit`], with `aad` as the commit's authenticated data.
fn forged_with_aad(devs: &mut [Dev], from: usize, leaves: &[u32], policy: Option<&Policy>, aad: Vec<u8>) -> Vec<u8> {
    let d = &mut devs[from];
    let g = d.group.as_mut().unwrap();
    g.group.set_aad(aad);
    let extensions = policy.map(|p| group_context_extensions(p.encode()).unwrap());
    let (commit, _) = g.group.commit_by_reference(&d.provider, &g.leaf, leaves, extensions).unwrap();
    g.group.clear_pending(&d.provider).unwrap();
    commit
}

fn rule(r: PolicyRule) -> GroupError {
    GroupError::Refused(Refusal::Policy(PolicyFault::Rule(r)))
}

#[test]
fn a_ban_removes_every_device_and_nobody_adds_the_banned_again() {
    let mut devs = community();
    let e = devs[4].member();
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    // The admin bans E: its device goes, the list is installed everywhere.
    let out = devs[1].with(|g, p| g.ban(p, &[e], TODAY)).unwrap();
    ordered(&mut devs, 1, &out);
    for dev in &mut devs[..4] {
        let g = dev.g();
        assert_eq!((g.devices(), g.bans().contains(&e), g.bans().matches(&g.policy().unwrap())), (4, true, true));
        assert!(g.admin_log().iter().any(|l| l.action == AdminAction::Banned { member: e }));
    }
    // E is removed and keeps nothing: no MLS state, no signing key.
    let gone = &devs[4];
    assert!(gone.group.as_ref().unwrap().is_removed());
    assert!(openmls::prelude::MlsGroup::load(gone.provider.storage(), &openmls::prelude::GroupId::from_slice(&group_id)).unwrap().is_none());
    let leaf = &gone.group.as_ref().unwrap().leaf;
    assert!(DeviceLeaf::restore(&gone.provider, leaf.signature_public(), leaf.identity().to_vec()).is_err());

    // Someone who asked to join, banned before being added: the admin's
    // client refuses to add it.
    let fresh = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let fresh_member = fresh.member();
    let out = devs[1].with(|g, p| g.ban(p, &[fresh_member], TODAY)).unwrap();
    ordered(&mut devs[..4], 1, &out);
    assert_eq!(devs[0].commit(&[fresh.key_package()], &[], TODAY).err(), Some(rule(PolicyRule::Banned)));
    // A modified admin client proposes it anyway: every member refuses.
    let kp = validate_key_package(&fresh.provider, &fresh.key_package(), Roster::Group, &group_id, TODAY).unwrap().0;
    let d = &mut devs[1];
    let g = d.group.as_mut().unwrap();
    let proposal = g.group.propose_add(&d.provider, &g.leaf, &kp).unwrap();
    g.group.clear_pending_proposals(&d.provider).unwrap();
    for i in [0, 2, 3] {
        let before = devs[i].g().drops().policy_rejected;
        assert_eq!(devs[i].apply_proposals(1, &encode_proposals(std::slice::from_ref(&proposal)).unwrap()), Err(rule(PolicyRule::Banned)));
        assert_eq!(devs[i].g().drops().policy_rejected, before + 1);
    }
    // Unbanned, it may come in.
    let out = devs[0].with(|g, p| g.unban(p, &[fresh_member], TODAY)).unwrap();
    ordered(&mut devs[..4], 0, &out);
    for dev in &mut devs[..4] {
        assert!(!dev.g().bans().contains(&fresh_member) && dev.g().bans().contains(&e));
    }
    assert!(devs[0].commit(&[fresh.key_package()], &[], TODAY).is_ok());
}

#[test]
fn a_ban_list_that_is_not_the_digest_is_refused() {
    let mut devs = community();
    let (c, e) = (devs[2].member(), devs[4].member());
    let e_leaf = devs_leaf(4);
    let policy = devs[1].g().policy().unwrap();
    let banned = BanList::default().apply(&[BanChange::Ban(e)]).unwrap();
    // A digest without the change that gives it.
    let commit = forged_with_aad(&mut devs, 1, &[e_leaf], Some(&banned.stamp(&policy)), Vec::new());
    refused_by_all(&mut devs, 1, &commit, PolicyRule::BansMismatch);
    // A change and another member's digest.
    let other = BanList::default().apply(&[BanChange::Ban(c)]).unwrap();
    let aad = bans::encode_changes(&[BanChange::Ban(e)]);
    let commit = forged_with_aad(&mut devs, 1, &[e_leaf], Some(&other.stamp(&policy)), aad.clone());
    for (i, dev) in devs.iter_mut().enumerate().filter(|(i, _)| *i != 1) {
        assert_eq!(dev.apply_commit(1, &commit, TODAY, NOW), Err(rule(PolicyRule::BansMismatch)), "device {i}");
        assert_eq!((dev.g().epoch(), dev.g().refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::BansMismatch)))), (2, 2));
    }
    // A ban that keeps the banned member in the group.
    let commit = forged_with_aad(&mut devs, 1, &[], Some(&banned.stamp(&policy)), aad.clone());
    refused_by_all(&mut devs, 1, &commit, PolicyRule::Banned);
    // A plain member bans.
    let commit = forged_with_aad(&mut devs, 3, &[], Some(&banned.stamp(&policy)), aad);
    refused_by_all(&mut devs, 3, &commit, PolicyRule::BansNotAllowed);
    // Nothing moved; the admin's real ban merges.
    let out = devs[1].with(|g, p| g.ban(p, &[e], TODAY)).unwrap();
    ordered(&mut devs, 1, &out);
    assert!(devs[..4].iter_mut().all(|d| d.g().bans().contains(&e) && d.g().epoch() == 3));
}

#[test]
fn a_joiner_checks_the_ban_list_against_the_digest() {
    let mut devs = community();
    let e = devs[4].member();
    let out = devs[0].with(|g, p| g.ban(p, &[e], TODAY)).unwrap();
    ordered(&mut devs, 0, &out);
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let mut joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let mut liar = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let out = devs[0].commit(&[joiner.key_package(), liar.key_package()], &[], TODAY).unwrap();
    ordered(&mut devs[..4], 0, &out);
    let (welcome, carried) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), 2, ReplicaCount::ONE, NOW).unwrap();
    let tree = devs[0].g().export_tree().unwrap();
    let snapshot = devs[0].g().snapshot(NOW).encode();
    // A snapshot that hides the ban: refused, and nothing of the group kept.
    let leaf = liar.leaf.take().unwrap();
    let lied = GroupDevice::join(&liar.provider, leaf, &open_carried(&welcome, &carried[1], BundleKind::Welcome), &tree, &GroupSnapshot::default().encode(), TODAY, LARGE);
    assert_eq!(lied.err(), Some(rule(PolicyRule::BansMismatch)));
    assert!(openmls::prelude::MlsGroup::load(liar.provider.storage(), &openmls::prelude::GroupId::from_slice(&group_id)).unwrap().is_none());
    joiner.join(&open_carried(&welcome, &carried[0], BundleKind::Welcome), &tree, &snapshot);
    assert!(joiner.g().bans().contains(&e));
}

#[test]
fn mutes_and_moderator_deletes_need_their_right() {
    let mut devs = community();
    let (b, c, d) = (devs[1].member(), devs[2].member(), devs[3].member());
    let out = devs[0].set_role(c, Some(GroupRole::Moderator)).unwrap();
    ordered(&mut devs, 0, &out);
    // A plain member's mute is refused and counted by every member.
    let forged = devs[3].encrypt(&AppContent::GroupEvent(Event::Mute { member: b, until_ms: NOW + 60_000 }), msg_id(), NOW).unwrap();
    for (i, dev) in devs.iter_mut().enumerate().filter(|(i, _)| *i != 3) {
        let before = dev.g().drops().policy_rejected;
        assert_eq!(dev.receive(&forged.label, &forged.envelope, TODAY), Err(rule(PolicyRule::ModerationNotAllowed)), "device {i}");
        assert_eq!(dev.g().drops().policy_rejected, before + 1);
    }
    assert_eq!(devs[3].with(|g, _| g.moderate_own(&Event::Mute { member: b, until_ms: NOW + 60_000 }, NOW, target())), Err(rule(PolicyRule::ModerationNotAllowed)));
    // The moderator mutes D for a minute; it may not mute the admin.
    assert_eq!(devs[2].with(|g, _| g.moderate_own(&Event::Mute { member: b, until_ms: NOW + 60_000 }, NOW, target())), Err(rule(PolicyRule::ModerationNotAllowed)));
    let mute = Event::Mute { member: d, until_ms: NOW + 60_000 };
    let by = msg_id();
    let muted = devs[2].g().message_id(c, by);
    devs[2].with(|g, _| g.moderate_own(&mute, NOW, muted)).unwrap();
    let sent = devs[2].encrypt(&AppContent::GroupEvent(mute.clone()), by, NOW).unwrap();
    // The moderator reads it back at its place.
    devs[2].g().own_mute_at(&muted, next_seq());
    for received in deliver(&mut devs, 2, &sent) {
        assert!(matches!(received, Received::Moderated { actor, ref event } if actor == c && *event == mute));
    }
    // D's own client refuses to write; a modified one writes anyway and
    // nobody shows it, until the minute is over.
    assert_eq!(devs[3].encrypt(&text("hello?"), msg_id(), NOW).err(), Some(rule(PolicyRule::Muted)));
    let id = msg_id();
    let (t, schema, body) = content::encode_content(&text("hello?"), MessageId::from_bytes([1; 16])).unwrap();
    let d_dev = &mut devs[3];
    let hidden = d_dev.group.as_mut().unwrap().seal(&d_dev.provider, (t, schema, body), None, id, NOW, at(&params())).unwrap();
    for received in deliver(&mut devs, 3, &hidden) {
        assert!(matches!(received, Received::Hidden { sender, rule: PolicyRule::Muted } if sender == d));
    }
    assert_eq!(devs[0].g().drops().hidden, 1);
    assert_eq!(devs[0].g().muted_until(d, NOW), Some(NOW + 60_000));
    assert_eq!(devs[0].g().muted_until(d, NOW + 60_000), None);
    // As the record keeps it: who is muted, until when, where the feed put
    // it and who did it.
    let mark = devs[0].g().mutes[&d];
    assert_eq!(mark, MuteMark { until_ms: NOW + 60_000, seq: mark.seq, by: Some(c) });
    let number = |n: u64| postcard::to_allocvec(&n).unwrap();
    let name = |m: MemberRef| [&[43], m.0.to_text().as_bytes()].concat();
    let stored = [vec![1], name(d), number(NOW + 60_000), number(mark.seq), vec![1], name(c), vec![0]].concat();
    let record = devs[0].g().export().unwrap();
    assert!(mark.seq > 0 && record.windows(stored.len()).any(|w| w == stored), "one mute, then no mute of its own");
    let restored = GroupDevice::restore(&devs[0].provider, &record).unwrap();
    assert_eq!(restored.mutes, devs[0].g().mutes);
    let later = devs[3].encrypt(&text("back"), msg_id(), NOW + 60_000).unwrap();
    let d_text = text("back");
    for dev in devs.iter_mut().enumerate().filter(|(i, _)| *i != 3).map(|(_, d)| d) {
        let got = dev.group.as_mut().unwrap().receive(&dev.provider, &later.label, &later.envelope, next_seq(), TODAY, NOW + 60_000).unwrap();
        assert!(matches!(got, Received::Content { ref content, .. } if *content == d_text));
    }
    // A moderator delete by the moderator passes; by a plain member, no.
    let delete = Event::ModeratorDelete { targets: vec![MessageId::from_bytes([7; 16])] };
    let by_b = devs[3].encrypt(&AppContent::GroupEvent(delete.clone()), msg_id(), NOW + 60_000).unwrap();
    assert_eq!(devs[0].receive(&by_b.label, &by_b.envelope, TODAY), Err(rule(PolicyRule::ModerationNotAllowed)));
    let by_c = devs[2].encrypt(&AppContent::GroupEvent(delete.clone()), msg_id(), NOW + 60_000).unwrap();
    assert!(matches!(devs[0].receive(&by_c.label, &by_c.envelope, TODAY), Ok(Received::Moderated { .. })));
    let log: Vec<AdminAction> = devs[0].g().admin_log().iter().map(|l| l.action.clone()).collect();
    assert!(log.contains(&AdminAction::RoleChanged { member: c, role: Some(GroupRole::Moderator) }));
    assert!(log.contains(&AdminAction::Muted { member: d, until_ms: NOW + 60_000 }));
    assert!(log.contains(&AdminAction::MessagesDeleted { count: 1 }));
    // Ban entries outside a commit are refused.
    let entry = devs[2].encrypt(&AppContent::GroupEvent(Event::BanEntry { member: d }), msg_id(), NOW + 60_000).unwrap();
    assert_eq!(devs[0].receive(&entry.label, &entry.envelope, TODAY), Err(rule(PolicyRule::BansMismatch)));
}

#[test]
fn the_lock_and_the_slow_mode_hide_plain_members_only() {
    let mut devs = community();
    let d = devs[3].member();
    let out = devs[1].with(|g, p| g.set_locked(p, true)).unwrap();
    ordered(&mut devs, 1, &out);
    assert_eq!(devs[3].encrypt(&text("hi"), msg_id(), NOW).err(), Some(rule(PolicyRule::ChatLocked)));
    let id = msg_id();
    let (t, schema, body) = content::encode_content(&text("hi"), MessageId::from_bytes([1; 16])).unwrap();
    let d_dev = &mut devs[3];
    let forced = d_dev.group.as_mut().unwrap().seal(&d_dev.provider, (t, schema, body), None, id, NOW, at(&params())).unwrap();
    for received in deliver(&mut devs, 3, &forced) {
        assert!(matches!(received, Received::Hidden { sender, rule: PolicyRule::ChatLocked } if sender == d));
    }
    // The admin still writes.
    let admin = devs[1].encrypt(&text("announcement"), msg_id(), NOW).unwrap();
    assert!(deliver(&mut devs, 1, &admin).iter().all(|r| matches!(r, Received::Content { .. })));
    // Open again with a 10 s slow mode: a second message within 10 s is
    // refused by D's client and hidden by the others.
    let mut next = devs[1].g().policy().unwrap();
    next.flags = next.flags.without(Flags::CHAT_LOCKED);
    next.slow_mode_s = 10;
    let out = devs[1].with(|g, p| g.set_policy(p, &next)).unwrap();
    ordered(&mut devs, 1, &out);
    let first = devs[3].encrypt(&text("one"), msg_id(), NOW).unwrap();
    assert!(deliver(&mut devs, 3, &first).iter().all(|r| matches!(r, Received::Content { .. })));
    assert_eq!(devs[3].encrypt(&text("two"), msg_id(), NOW + 5_000).err(), Some(rule(PolicyRule::SlowMode)));
    let id = msg_id();
    let (t, schema, body) = content::encode_content(&text("two"), MessageId::from_bytes([1; 16])).unwrap();
    let d_dev = &mut devs[3];
    let fast = d_dev.group.as_mut().unwrap().seal(&d_dev.provider, (t, schema, body), None, id, NOW + 5_000, at(&params())).unwrap();
    assert!(deliver(&mut devs, 3, &fast).iter().all(|r| matches!(r, Received::Hidden { rule: PolicyRule::SlowMode, .. })));
    let third = devs[3].encrypt(&text("three"), msg_id(), NOW + 10_000).unwrap();
    assert!(deliver(&mut devs, 3, &third).iter().all(|r| matches!(r, Received::Content { .. })));
    assert!(devs[0].g().admin_log().iter().filter(|l| l.action == AdminAction::SettingsChanged).count() == 2);
}

#[test]
fn with_calls_off_nobody_rings_the_group() {
    use crate::content::{CallControl, CallInvite};
    let mut devs = community();
    let d = devs[3].member();
    let ring = |epoch| {
        let media = crate::model::CallMedia { audio: true, video: false, screen: false };
        CallControl::Invite(CallInvite { nonce: crate::call::CallNonce([7; 32]), epoch, media, ring_ms: 30_000, waiting_room: false })
    };
    let call = |dev: &mut Dev, control: &CallControl| {
        let params = params();
        dev.with(|g, p| g.encrypt_call(p, control, msg_id(), NOW, at(&params)))
    };
    // A plain member may not turn the calls off.
    let mut off = devs[3].g().policy().unwrap();
    off.flags = off.flags.without(Flags::CALLS_ENABLED);
    assert!(devs[3].with(|g, p| g.set_policy(p, &off)).is_err());
    // The admin does; then nobody's client rings, the admin's included.
    let out = devs[1].with(|g, p| g.set_policy(p, &off)).unwrap();
    ordered(&mut devs, 1, &out);
    let epoch = devs[0].g().epoch();
    assert!(!devs[0].g().policy().unwrap().flags.contains(Flags::CALLS_ENABLED));
    assert_eq!(call(&mut devs[3], &ring(epoch)).err(), Some(rule(PolicyRule::CallsOff)));
    assert_eq!(call(&mut devs[1], &ring(epoch)).err(), Some(rule(PolicyRule::CallsOff)));
    assert_eq!(devs[1].with(|g, _| g.may_call()), Err(rule(PolicyRule::CallsOff)));
    // A modified client rings anyway: every member hides it and counts it.
    devs[3].g().ignore_own_checks();
    let forced = call(&mut devs[3], &ring(epoch)).unwrap();
    let before = devs[0].g().drops().hidden;
    for received in deliver(&mut devs, 3, &forced) {
        assert!(matches!(received, Received::Hidden { sender, rule: PolicyRule::CallsOff } if sender == d));
    }
    assert_eq!(devs[0].g().drops().hidden, before + 1);
    assert!(devs[0].g().admin_log().iter().any(|l| l.action == AdminAction::SettingsChanged));
    // On again: the ring goes through.
    let mut on = devs[1].g().policy().unwrap();
    on.flags = on.flags.with(Flags::CALLS_ENABLED);
    let out = devs[1].with(|g, p| g.set_policy(p, &on)).unwrap();
    ordered(&mut devs, 1, &out);
    let epoch = devs[0].g().epoch();
    assert_eq!(devs[2].with(|g, _| g.may_call()), Ok(()));
    let sent = call(&mut devs[2], &ring(epoch)).unwrap();
    assert!(deliver(&mut devs, 2, &sent).iter().all(|r| matches!(r, Received::Call { .. })));
}

#[test]
fn a_skipped_counter_is_a_gap_until_its_item_comes() {
    let (mut devs, _, _) = group_of(3);
    let first = devs[1].encrypt(&text("one"), msg_id(), NOW).unwrap();
    let second = devs[1].encrypt(&text("two"), msg_id(), NOW).unwrap();
    let third = devs[1].encrypt(&text("three"), msg_id(), NOW).unwrap();
    // Device 0 gets the second first: one gap; device 2 never gets the
    // first (withheld).
    for i in [0, 2] {
        assert!(matches!(devs[i].receive(&second.label, &second.envelope, TODAY), Ok(Received::Content { .. })));
        assert!(devs[i].watches(&first.label), "the skipped counter stays watched");
    }
    let delay = 600_000;
    assert_eq!(devs[0].g().due_gaps(NOW + delay - 1, delay), 0);
    assert!(matches!(devs[0].receive(&first.label, &first.envelope, TODAY), Ok(Received::Content { .. })));
    assert_eq!(devs[0].g().due_gaps(NOW + delay, delay), 0);
    assert!(matches!(devs[2].receive(&third.label, &third.envelope, TODAY), Ok(Received::Content { .. })));
    assert_eq!(devs[2].g().due_gaps(NOW + delay, delay), 1);
    // Counted once; it survives a restart.
    let (provider, record) = devs[2].snapshot();
    assert_eq!(devs[2].g().due_gaps(NOW + 2 * delay, delay), 0);
    let mut restored = GroupDevice::restore(&provider, &record).unwrap();
    assert_eq!(restored.due_gaps(NOW + 2 * delay, delay), 0);
    assert_eq!(restored.gaps.len(), 1);
}

#[test]
fn under_the_approval_rule_only_approvers_let_people_in() {
    let (mut devs, _, _) = group_of_kind(4, GroupKind::Classic);
    let mut next = devs[0].g().policy().unwrap();
    next.join = JoinRule::Approval;
    let out = devs[0].with(|g, p| g.set_policy(p, &next)).unwrap();
    ordered(&mut devs, 0, &out);
    // C may invite in a classic group but not approve: its client makes
    // only links that ask for a decision, and adds nobody itself.
    assert_eq!(devs[2].g().create_invite("Club", 0, false, 1, TODAY).err(), Some(rule_refusal(PolicyRule::ApprovalRequired)));
    assert!(devs[2].g().create_invite("Club", 0, true, 1, TODAY).is_ok());
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let kp = Dev::new(&IdentityKey::generate().unwrap(), group_id).key_package();
    assert_eq!(devs[2].commit(std::slice::from_ref(&kp), &[], TODAY).err(), Some(rule_refusal(PolicyRule::ApprovalRequired)));
    // A modified client adds anyway: every member refuses the proposals
    // and counts them, and stays in its epoch.
    devs[2].g().unchecked = true;
    assert!(devs[2].g().create_invite("Open door", 0, false, 1, TODAY).is_ok());
    let out = devs[2].commit(&[kp], &[], TODAY).unwrap();
    let d = &mut devs[2];
    let sealed = d.group.as_mut().unwrap().seal_commit(&d.provider, &out, msg_id(), ReplicaCount::STANDARD_MAX, NOW, at(&params())).unwrap().unwrap();
    let proposals = commit_proposals(&sealed);
    for (i, dev) in devs.iter_mut().enumerate().filter(|(i, _)| *i != 2) {
        assert_eq!(dev.apply_proposals(2, &proposals), Err(rule_refusal(PolicyRule::ApprovalRequired)), "device {i}");
        assert_eq!((dev.g().epoch(), dev.g().drops().policy_rejected), (2, 1), "device {i}");
    }
}

#[test]
fn mutes_and_the_slow_mode_follow_the_sender_date_on_every_reader() {
    let mut devs = community();
    let d = devs[3].member();
    let mute = Event::Mute { member: d, until_ms: NOW + 60_000 };
    devs[1].with(|g, _| g.moderate_own(&mute, NOW, target())).unwrap();
    let sent = devs[1].encrypt(&AppContent::GroupEvent(mute), msg_id(), NOW).unwrap();
    deliver(&mut devs, 1, &sent);
    devs[3].g().unchecked = true;
    // Written inside the mute: hidden, even by a reader whose clock is
    // past the mute when it reads the item.
    let inside = devs[3].encrypt(&text("still muted"), msg_id(), NOW + 30_000).unwrap();
    let late = &mut devs[0];
    let got = late.group.as_mut().unwrap().receive(&late.provider, &inside.label, &inside.envelope, next_seq(), TODAY, NOW + 3_600_000).unwrap();
    assert!(matches!(got, Received::Hidden { rule: PolicyRule::Muted, .. }));
    assert!(matches!(devs[2].receive(&inside.label, &inside.envelope, TODAY), Ok(Received::Hidden { rule: PolicyRule::Muted, .. })));
    // Dated past the mute but written now: hidden by whoever reads it
    // before that date comes.
    let ahead = devs[3].encrypt(&text("from the future"), msg_id(), NOW + MAX_CLOCK_LEAD_MS + 1).unwrap();
    for received in deliver(&mut devs, 3, &ahead) {
        assert!(matches!(received, Received::Hidden { rule: PolicyRule::FutureDated, .. }));
    }
    // The slow mode survives a restart of the reader.
    let mut next = devs[1].g().policy().unwrap();
    next.slow_mode_s = 10;
    let out = devs[1].with(|g, p| g.set_policy(p, &next)).unwrap();
    ordered(&mut devs, 1, &out);
    let first = devs[3].encrypt(&text("one"), msg_id(), NOW + 60_000).unwrap();
    assert!(deliver(&mut devs, 3, &first).iter().all(|r| matches!(r, Received::Content { .. })));
    let record = devs[0].g().export().unwrap();
    let restored = GroupDevice::restore(&devs[0].provider, &record).unwrap();
    assert_eq!(restored.export().unwrap(), record);
    devs[0].group = Some(restored);
    let fast = devs[3].encrypt(&text("two"), msg_id(), NOW + 65_000).unwrap();
    for received in deliver(&mut devs, 3, &fast) {
        assert!(matches!(received, Received::Hidden { rule: PolicyRule::SlowMode, .. }));
    }
    assert_eq!(devs[0].g().drops().hidden, 1);
}

#[test]
fn a_removed_device_key_never_comes_back_and_its_owner_adds_a_new_one() {
    // A creates the group with X (two devices) and M; X's second device
    // is stolen and X removes it.
    let group_id: [u8; 32] = kdf::random().unwrap();
    let (a, x, m) = (IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap());
    let mut devs: Vec<Dev> = [&a, &x, &m, &x].into_iter().map(|k| Dev::new(k, group_id)).collect();
    let (_, _, kps) = build_group(&mut devs, group_id, GroupKind::Classic);
    let (x_leaf, m_leaf, stolen_leaf) = (devs_leaf(1), devs_leaf(2), devs_leaf(3));
    let x_dev = &mut devs[1];
    let g = x_dev.group.as_mut().unwrap();
    let removal = g.group.remove(&x_dev.provider, &g.leaf, &[stolen_leaf]).unwrap();
    x_dev.confirm_own_commit(NOW).unwrap();
    for i in [0, 2, 3] {
        devs[i].apply_commit(x_leaf, &removal, TODAY, NOW).unwrap();
    }
    assert!(devs[3].g().is_removed());
    assert_eq!(devs[0].g().devices(), 3);

    // M, who may invite, adds the stolen device back by reference: with
    // the KeyPackage that first brought it in, and with a fresh one. Its
    // key was removed: every member refuses it, whoever proposes it.
    let fresh = GroupDevice::key_package(&devs[3].provider, &devs[3].group.as_ref().unwrap().leaf, "").unwrap();
    // X's new device: never removed, but X's and not M's to add.
    let new_x = Dev::new(&x, group_id);
    let new_kp = new_x.key_package();
    for (bytes, fault) in [(&kps[2], PolicyFault::RemovedDevice), (&fresh, PolicyFault::RemovedDevice), (&new_kp, PolicyFault::ForeignDevice)] {
        let kp = validate_key_package(&devs[2].provider, bytes, Roster::Group, &group_id, TODAY).unwrap().0;
        let m = &mut devs[2];
        let g = m.group.as_mut().unwrap();
        let proposal = g.group.propose_add(&m.provider, &g.leaf, &kp).unwrap();
        let (commit, _) = g.group.commit_by_reference(&m.provider, &g.leaf, &[], None).unwrap();
        g.group.clear_pending(&m.provider).unwrap();
        for i in [0, 1] {
            let dev = &mut devs[i];
            let refused = dev.apply_proposals(m_leaf, &encode_proposals(std::slice::from_ref(&proposal)).unwrap());
            assert_eq!(refused, Err(GroupError::Refused(Refusal::Policy(fault))));
            assert_eq!(dev.apply_commit(m_leaf, &commit, TODAY, NOW), Err(GroupError::Refused(Refusal::Policy(PolicyFault::MissingProposal))));
            assert_eq!((dev.g().epoch(), dev.g().devices()), (2, 3));
        }
        // An honest client does not build that commit.
        assert_eq!(devs[2].commit(std::slice::from_ref(bytes), &[], TODAY).err(), Some(GroupError::Refused(Refusal::Policy(fault))));
    }

    // Not even X brings the stolen key back; X adds its new device.
    assert_eq!(devs[1].commit(&[fresh], &[], TODAY).err(), Some(GroupError::Refused(Refusal::Policy(PolicyFault::RemovedDevice))));
    let out = devs[1].commit(&[new_kp], &[], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 1, &out);
    devs[1].confirm_own_commit(NOW).unwrap();
    for i in [0, 2] {
        let dev = &mut devs[i];
        dev.apply_proposals(x_leaf, &commit_proposals(&sealed)).unwrap();
        dev.apply_commit(x_leaf, &commit_bytes(&sealed), TODAY, NOW).unwrap();
        assert_eq!(dev.g().devices(), 4);
    }
}

/// C is stolen and A removes it with the commit at feed position 101.
/// C's two messages of epoch 1 reach B and A after that commit: the one
/// the feed put at 100 was written before the removal and is read; the
/// one at 102 is the thief's and is refused and counted.
#[test]
fn a_removed_device_is_read_late_only_if_ordered_before_its_removal() {
    let (mut devs, _, _) = group_of(3);
    let honest = devs[2].encrypt(&text("before the theft"), msg_id(), NOW).unwrap();
    let thief = devs[2].encrypt(&text("from the thief"), msg_id(), NOW).unwrap();
    let c = devs[2].member();
    let out = devs[0].commit(&[], &[c], TODAY).unwrap();
    let a = &mut devs[0];
    let sealed = a.group.as_mut().unwrap().seal_commit(&a.provider, &out, msg_id(), ReplicaCount::ONE, NOW, at(&params())).unwrap().unwrap();
    a.group.as_mut().unwrap().confirm_own_commit(&a.provider, Some(101), NOW).unwrap();
    let b = &mut devs[1];
    let g = b.group.as_mut().unwrap();
    assert!(matches!(g.receive(&b.provider, &sealed.pointer.label, &sealed.pointer.envelope, 101, TODAY, NOW).unwrap(), Received::Commit { committer_leaf: 0, .. }));
    g.apply_commit(&b.provider, 0, &commit_bytes(&sealed), 101, TODAY, NOW).unwrap();
    for i in [0, 1] {
        let dev = &mut devs[i];
        assert_eq!(dev.g().epoch(), 2);
        let g = dev.group.as_mut().unwrap();
        assert_eq!(g.receive(&dev.provider, &thief.label, &thief.envelope, 102, TODAY, NOW), Err(GroupError::Refused(Refusal::OlderEpoch)), "device {i}");
        assert_eq!(g.refused(Refusal::OlderEpoch), 1, "device {i}");
        let Received::Content { sender_leaf: 2, content, .. } = g.receive(&dev.provider, &honest.label, &honest.envelope, 100, TODAY, NOW).unwrap() else {
            panic!("device {i}: content of leaf 2 expected")
        };
        assert_eq!(content, text("before the theft"));
    }
}

/// C leaves a call and is removed in the commit that adds D, who takes its
/// leaf. A reads C's call message after that commit, though the feed put
/// it before: it is C's, not D's.
#[test]
fn a_late_call_message_is_named_from_its_own_epoch() {
    use crate::call::machine::Answer;
    use crate::content::CallControl;
    let (mut devs, _, _) = group_of(3);
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let hang_up = CallControl::Answer(Answer::Cancel, crate::model::CallId::from_bytes([7; 32]));
    let params = params();
    let late = devs[2].with(|g, p| g.encrypt_call(p, &hang_up, msg_id(), NOW, at(&params))).unwrap();
    let (c, seq) = (devs[2].member(), next_seq());
    let d = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    devs[0].commit(&[d.key_package()], &[c], TODAY).unwrap();
    devs[0].confirm_own_commit(NOW).unwrap();
    assert_eq!(devs[0].g().group.owners().into_iter().find(|(l, _)| *l == 2).map(|(_, o)| member_of(&o)), Some(d.member()), "D took C's leaf");
    let received = devs[0].with(|g, p| g.receive(p, &late.label, &late.envelope, seq, TODAY, NOW)).unwrap();
    let Received::Call { sender, .. } = received else { panic!("a call message expected: {received:?}") };
    assert_eq!(sender, c);
}

/// B restarts from its record after C was removed: C's KeyPackage is
/// still refused, and so is C's message ordered after the removal.
#[test]
fn a_restarted_member_still_refuses_a_removed_device() {
    let (mut devs, _, _) = group_of(3);
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let stolen_kp = GroupDevice::key_package(&devs[2].provider, &devs[2].group.as_ref().unwrap().leaf, "").unwrap();
    let stolen_kp = validate_key_package(&devs[2].provider, &stolen_kp, Roster::Group, &group_id, TODAY).unwrap().0;
    let thief = devs[2].encrypt(&text("from the thief"), msg_id(), NOW).unwrap();
    let c = devs[2].member();
    let out = devs[0].commit(&[], &[c], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    apply_all(&mut devs, 0, &sealed);

    let (provider, record) = devs[1].snapshot();
    devs[1].provider = provider;
    devs[1].group = Some(GroupDevice::restore(&devs[1].provider, &record).unwrap());
    let a = &mut devs[0];
    let g = a.group.as_mut().unwrap();
    let proposal = g.group.propose_add(&a.provider, &g.leaf, &stolen_kp).unwrap();
    g.group.clear_pending_proposals(&a.provider).unwrap();
    let removed_device = GroupError::Refused(Refusal::Policy(PolicyFault::RemovedDevice));
    let b = &mut devs[1];
    assert_eq!(b.apply_proposals(0, &encode_proposals(&[proposal]).unwrap()), Err(removed_device));
    assert_eq!(b.g().refused(Refusal::Policy(PolicyFault::RemovedDevice)), 1);
    assert_eq!(b.receive(&thief.label, &thief.envelope, TODAY), Err(GroupError::Refused(Refusal::OlderEpoch)));
    assert_eq!(b.g().refused(Refusal::OlderEpoch), 1);
}

/// A call key request (an X-Wing public key) and a key grant (a sealed
/// capability), at their largest, each fit one envelope with the leaf's
/// ML-DSA-44 signature, and every member reads them.
#[test]
fn call_key_messages_fit_one_envelope() {
    use crate::call::closed::{GRANT_LEN, REQUEST_KEY_LEN};
    use crate::content::{CallControl, CallKey};
    let (mut devs, _, _) = group_of(2);
    let call = crate::model::CallId::from_bytes([0xff; 32]);
    let request = CallControl::Key(CallKey::Request { key: Box::new([0xa5; REQUEST_KEY_LEN]), rotation: u64::MAX }, call);
    let grant = CallControl::Key(CallKey::Grant { request: [0x5a; 32], rotation: u64::MAX, sealed: vec![0xa5; GRANT_LEN] }, call);
    for (control, most) in [(request, 3_900), (grant, 3_900)] {
        let params = params();
        let deposit = devs[0].with(|g, p| g.encrypt_call(p, &control, msg_id(), NOW, at(&params))).unwrap();
        let g = devs[0].g();
        let keys = g.epochs.iter().find(|r| r.keys.epoch == g.group.epoch()).unwrap().keys.clone();
        let label = *deposit.label.as_bytes();
        let mls = open_envelope(&keys.envelope_key(&label).unwrap(), &label, &deposit.envelope).unwrap();
        // The envelope takes ENVELOPE_PAYLOAD_MAX (4 074) bytes.
        assert!(mls.len() <= most, "{} bytes", mls.len());
        let read = deliver(&mut devs, 0, &deposit);
        assert!(matches!(read.as_slice(), [Received::Call { control: c, .. }] if *c == control), "{read:?}");
    }
}

const KER_TEAM: u32 = 1 << 1;

struct KerFixture {
    devs: Vec<Dev>,
    ker: crate::ker::testkit::Builder,
    group_id: [u8; 32],
    /// The identity of each device.
    ids: Vec<IdentityKey>,
}

impl KerFixture {
    fn log(&self) -> std::sync::Arc<crate::ker::KerLog> {
        std::sync::Arc::new(self.ker.log().clone())
    }

    /// A newcomer with a certificate for role 1.
    fn newcomer(&self) -> (Dev, crate::ker::cert::MemberCert) {
        let dev = Dev::new(&IdentityKey::generate().unwrap(), self.group_id);
        let cert = crate::ker::cert::MemberCert::issue(self.ker.ker(), dev.member(), KER_TEAM, crate::ker::testkit::DAY_MS, self.ker.owner_key()).unwrap();
        (dev, cert)
    }
}

/// A listed Kêr room, pinned at size 6. Its initial members enter through
/// real owner-signed certificates in one certified Add+Welcome commit, and
/// hold role 1 in the authenticated table. Later entries end at 8, 10...
fn ker_fixture(n: usize, more: u64, everyone: Permissions, team: Permissions, overwrites: Vec<crate::ker::Overwrite>) -> KerFixture {
    use crate::ker::ops::{KerRole, KerRoomEntry, NONE, ROOM_TEXT};
    use crate::ker::testkit::{Builder, DAY_MS};
    use crate::ker::Op;
    let group_id: [u8; 32] = kdf::random().unwrap();
    let ids: Vec<IdentityKey> = (0..n).map(|_| IdentityKey::generate().unwrap()).collect();
    let mut devs: Vec<Dev> = ids.iter().map(|id| Dev::new(id, group_id)).collect();
    let mut ker = Builder::new();
    ker.ops(vec![
        Op::PutStaff { staff: ker.owner(), member: devs[0].member(), roles: 0 },
        Op::SetEveryone(everyone),
        Op::PutRole(KerRole { id: 1, name: "Team".into(), colour: 0x112233, perms: team, flags: 0 }),
        Op::PutRoom(Box::new(KerRoomEntry {
            group_id,
            kind: ROOM_TEXT,
            category: NONE,
            position: 0,
            name: "general".into(),
            topic: String::new(),
            request_public: [3; crate::household::pairing::XWING_PK_LEN],
            join_link: [4; 32],
            overwrites,
        })),
    ]);
    for seq in 0..more {
        ker.ops_wide(vec![Op::PutChannel([seq as u8 + 1; 32])]);
    }
    let log = std::sync::Arc::new(ker.log().clone());
    // A Kêr room needs its pin, not the ordinary group constructor.
    let refused = GroupDevice::create(&devs[0].provider, Dev::new(&IdentityKey::generate().unwrap(), group_id).leaf.unwrap(), group_id, GroupKind::KerRoom, "", LARGE);
    assert_eq!(refused.err(), Some(rule_refusal(PolicyRule::Malformed)));
    let pin = KerPin::of(&log, 6).unwrap();
    let leaf = devs[0].leaf.take().unwrap();
    devs[0].group = Some(GroupDevice::create_ker_room(&devs[0].provider, leaf, group_id, pin, log.clone(), "", LARGE).unwrap());
    let joins: Vec<(Vec<u8>, crate::ker::cert::MemberCert)> = devs[1..]
        .iter()
        .map(|dev| (dev.key_package(), crate::ker::cert::MemberCert::issue(ker.ker(), dev.member(), KER_TEAM, DAY_MS, ker.owner_key()).unwrap()))
        .collect();
    let out = devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, TODAY)).unwrap();
    let creator = &mut devs[0];
    assert!(creator.group.as_mut().unwrap().seal_commit(&creator.provider, &out, msg_id(), ReplicaCount::ONE, NOW, at(&params())).unwrap().is_none());
    creator.confirm_own_commit(NOW).unwrap();
    let tree = creator.group.as_ref().unwrap().export_tree().unwrap();
    let snapshot = creator.group.as_ref().unwrap().snapshot(NOW).encode();
    let (sealed, carried) = GroupDevice::seal_welcome(&out.welcome.unwrap(), out.joiners, ReplicaCount::STANDARD_MAX, NOW).unwrap();
    let (tree_sealed, tree_carried) = GroupDevice::seal_tree(&tree, out.joiners, ReplicaCount::STANDARD_MAX, NOW).unwrap();
    for (index, ((dev, carried), tree_carried)) in devs[1..].iter_mut().zip(carried).zip(tree_carried).enumerate() {
        let welcome = open_carried(&sealed, &carried, BundleKind::Welcome);
        let tree = open_carried(&tree_sealed, &tree_carried, BundleKind::RatchetTree);
        dev.group = Some(GroupDevice::join_ker(&dev.provider, dev.leaf.take().unwrap(), &welcome, &tree, &snapshot, log.clone(), Some(&joins[index].1), TODAY, LARGE).unwrap());
    }
    KerFixture { devs, ker, group_id, ids }
}

fn ker_room(n: usize, more: u64) -> (Vec<Dev>, std::sync::Arc<crate::ker::KerLog>) {
    let everyone = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits() | Permissions::START_CALLS.bits());
    let fixture = ker_fixture(n, more, everyone, Permissions::MUTE, Vec::new());
    let log = fixture.log();
    (fixture.devs, log)
}

/// A Kêr room of a client test: members with the right to write and vote
/// through role 1 only, each with its MLS storage.
pub(crate) struct KerRoomFixture {
    f: KerFixture,
    /// The feed item of the last commit.
    pub(crate) last_commit: ([u8; 32], Vec<u8>),
}

impl KerRoomFixture {
    pub(crate) fn new(n: usize) -> Self {
        let access = Permissions::from_bits_retain(Permissions::SEND.bits() | Permissions::POLLS.bits());
        Self::with(n, Permissions::VIEW, access)
    }

    /// The same where everyone may write, with or without a role.
    pub(crate) fn open(n: usize) -> Self {
        let everyone = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());
        Self::with(n, everyone, Permissions::POLLS)
    }

    /// One where role 1 moderates too.
    pub(crate) fn moderated(n: usize) -> Self {
        let team = [Permissions::SEND, Permissions::POLLS, Permissions::MUTE, Permissions::PIN, Permissions::DELETE_ANY];
        Self::with(n, Permissions::VIEW, Permissions::from_bits_retain(team.iter().map(|p| p.bits()).sum()))
    }

    fn with(n: usize, everyone: Permissions, team: Permissions) -> Self {
        Self { f: ker_fixture(n, 0, everyone, team, Vec::new()), last_commit: ([0; 32], Vec::new()) }
    }

    pub(crate) fn member(&self, i: usize) -> MemberRef {
        self.f.devs[i].member()
    }

    /// The label keys of the epoch the others are in.
    pub(crate) fn keys(&mut self) -> crate::label::EpochKeys {
        let g = self.f.devs[0].g();
        let epoch = g.epoch();
        g.watched_keys(NOW).into_iter().find(|k| k.epoch == epoch).unwrap()
    }

    pub(crate) fn epoch(&mut self) -> u64 {
        self.f.devs[0].g().epoch()
    }

    /// [`Self::log`] as an older version reads it, its last entry unknown.
    pub(crate) fn log_with_unknown_end(&self) -> crate::ker::KerLog {
        self.f.ker.log_with_unknown_end()
    }

    /// A stolen staff key stops every reader of the log.
    pub(crate) fn stop_by_stolen_key(&mut self) -> crate::channel::ModeratorId {
        let staff = self.f.ker.cert_staff(&crate::sig::MlDsa44Key::generate().unwrap());
        self.f.ker.unknown_by(staff);
        staff
    }

    /// The same, and a changed app pins the room past that entry, ordered
    /// at `seq`.
    pub(crate) fn pin_past_stolen_key(&mut self, seq: u64) -> (crate::channel::ModeratorId, Vec<u8>) {
        let staff = self.f.ker.cert_staff(&crate::sig::MlDsa44Key::generate().unwrap());
        let log = std::sync::Arc::new(self.f.ker.unknown_by(staff));
        (staff, self.pin_to(log, seq))
    }

    /// The owner revokes all that key wrote.
    pub(crate) fn revoke(&mut self, staff: crate::channel::ModeratorId) {
        self.f.ker.revoke(staff, 0);
    }

    /// The Kêr's log as it stands, for a device taken.
    pub(crate) fn log(&self) -> std::sync::Arc<crate::ker::KerLog> {
        self.f.log()
    }

    /// Hands the device of member `i` to a client.
    pub(crate) fn take(&mut self, i: usize) -> (Provider, GroupDevice) {
        let dev = &mut self.f.devs[i];
        (std::mem::take(&mut dev.provider), dev.group.take().unwrap())
    }

    /// The owner's commit, ordered at `seq`: a key update, or with
    /// `demoted` the pin that takes role 1 from that member. Returns the
    /// commit for the devices taken; the others applied it.
    pub(crate) fn commit(&mut self, demoted: Option<(MemberRef, &mut GroupDevice)>, seq: u64) -> Vec<u8> {
        let out = if let Some((member, taken)) = demoted {
            self.f.ker.ops(vec![crate::ker::Op::Reassign { member, at_ms: crate::ker::testkit::DAY_MS + 1, roles: 0, kicked: false }]);
            let log = self.f.log();
            taken.set_ker(log.clone());
            for dev in self.f.devs.iter_mut().filter(|d| d.group.is_some()) {
                dev.g().set_ker(log.clone());
            }
            self.f.devs[0].with(|g, p| g.commit_ker_pin(p, log, TODAY)).unwrap()
        } else {
            self.f.devs[0].with(|g, p| g.self_update(p)).unwrap()
        };
        self.order(&out, seq).1
    }

    /// The owner's Add of a newcomer, who joins as the last device, ordered
    /// at `seq`: the proposals, if any, and the commit.
    pub(crate) fn add(&mut self, seq: u64) -> (Option<Vec<u8>>, Vec<u8>) {
        let (mut joiner, cert) = self.f.newcomer();
        let joins = [(joiner.key_package(), cert)];
        let out = self.f.devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, TODAY)).unwrap();
        let ordered = self.order(&out, seq);
        let (welcome, carried) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), 1, ReplicaCount::ONE, NOW).unwrap();
        let welcome = open_carried(&welcome, &carried[0], BundleKind::Welcome);
        let owner = self.f.devs[0].g();
        let (tree, snapshot) = (owner.export_tree().unwrap(), owner.snapshot(NOW).encode());
        joiner.group = Some(GroupDevice::join_ker(&joiner.provider, joiner.leaf.take().unwrap(), &welcome, &tree, &snapshot, self.f.log(), Some(&joins[0].1), TODAY, LARGE).unwrap());
        self.f.devs.push(joiner);
        ordered
    }

    /// The Kêr's log moves on and the owner pins it, ordered at `seq`.
    pub(crate) fn move_pin(&mut self, seq: u64) -> Vec<u8> {
        self.f.ker.ops(vec![crate::ker::Op::Ban(MemberRef(ContactKeyId::from_bytes([0xEE; 32])))]);
        let log = self.f.log();
        self.pin_to(log, seq)
    }

    fn pin_to(&mut self, log: std::sync::Arc<crate::ker::KerLog>, seq: u64) -> Vec<u8> {
        for dev in self.f.devs.iter_mut().filter(|d| d.group.is_some()) {
            dev.g().set_ker(log.clone());
        }
        let out = self.f.devs[0].with(|g, p| g.commit_ker_pin(p, log, TODAY)).unwrap();
        self.order(&out, seq).1
    }

    /// The owner sets a slow mode, ordered at `seq`.
    pub(crate) fn slow_mode(&mut self, seconds: u16, seq: u64) -> Vec<u8> {
        let mut next = self.f.devs[0].g().policy().unwrap();
        next.slow_mode_s = seconds;
        let out = self.f.devs[0].with(|g, p| g.set_policy(p, &next)).unwrap();
        self.order(&out, seq).1
    }

    /// The pointer of a commit of the owner whose bundle is not to be had.
    pub(crate) fn pointer(&mut self) -> ([u8; 32], Vec<u8>) {
        let out = self.f.devs[0].with(|g, p| g.self_update(p)).unwrap();
        let params = params();
        let sealed = self.f.devs[0].with(|g, p| g.seal_commit(p, &out, msg_id(), ReplicaCount::STANDARD_MAX, NOW, at(&params))).unwrap().unwrap();
        (*sealed.pointer.label.as_bytes(), sealed.pointer.envelope.to_vec())
    }

    fn order(&mut self, out: &HandshakeOut, seq: u64) -> (Option<Vec<u8>>, Vec<u8>) {
        let params = params();
        let sealed = self.f.devs[0].with(|g, p| g.seal_commit(p, out, msg_id(), ReplicaCount::STANDARD_MAX, NOW, at(&params))).unwrap().unwrap();
        let commit = commit_bytes(&sealed);
        self.last_commit = (*sealed.pointer.label.as_bytes(), sealed.pointer.envelope.to_vec());
        let proposals = sealed.proposals.as_ref().map(|(b, _)| open_replica(b, &b.manifest, ReplicaIndex::new(0), BundleKind::Proposals));
        self.f.devs[0].with(|g, p| g.confirm_own_commit(p, Some(seq), NOW)).unwrap();
        for dev in self.f.devs[1..].iter_mut().filter(|d| d.group.is_some()) {
            if let Some(proposals) = &proposals {
                dev.apply_proposals(0, proposals).unwrap();
            }
            dev.with(|g, p| g.apply_commit(p, 0, &commit, seq, TODAY, NOW)).unwrap();
        }
        (proposals, commit)
    }

    /// What every device not taken reads of the item at `seq`: alike.
    pub(crate) fn read(&mut self, label: [u8; 32], envelope: &[u8], seq: u64) -> GroupResult<Received> {
        let label = Label::from_bytes(label);
        let mut all: Vec<GroupResult<Received>> =
            self.f.devs.iter_mut().filter(|d| d.group.is_some()).map(|dev| dev.with(|g, p| g.receive(p, &label, envelope, seq, TODAY, NOW))).collect();
        assert!(all.windows(2).all(|w| w[0] == w[1]), "{all:?}");
        all.remove(0)
    }

    /// The end of `member`'s mute as every device not taken knows it.
    pub(crate) fn muted(&mut self, member: MemberRef) -> Option<u64> {
        let all: Vec<_> = self.f.devs.iter().filter_map(|d| d.group.as_ref()).map(|g| g.muted_until(member, NOW)).collect();
        assert!(all.windows(2).all(|w| w[0] == w[1]), "{all:?}");
        all[0]
    }

    /// What member `i` alone reads.
    pub(crate) fn read_as(&mut self, i: usize, label: [u8; 32], envelope: &[u8], seq: u64) -> GroupResult<Received> {
        self.f.devs[i].with(|g, p| g.receive(p, &Label::from_bytes(label), envelope, seq, TODAY, NOW))
    }

    pub(crate) fn muted_as(&self, i: usize, member: MemberRef) -> Option<u64> {
        self.f.devs[i].group.as_ref().unwrap().muted_until(member, NOW)
    }

    /// The id made of `n` as member `i` sends it, and what it names.
    pub(crate) fn id(&mut self, i: usize, n: u8) -> (SentId, MessageId) {
        let sent = SentId::from_bytes([n; 16]);
        let author = self.member(i);
        (sent, self.f.devs[0].g().message_id(author, sent))
    }

    /// A text of member `i`.
    pub(crate) fn write(&mut self, i: usize, body: &str, id: SentId) -> ([u8; 32], Vec<u8>) {
        self.send(i, &text(body), id)
    }

    /// `content` of member `i`.
    pub(crate) fn send(&mut self, i: usize, content: &AppContent, id: SentId) -> ([u8; 32], Vec<u8>) {
        let deposit = self.f.devs[i].encrypt(content, id, NOW).unwrap();
        (*deposit.label.as_bytes(), deposit.envelope.to_vec())
    }

    pub(crate) const TODAY: u32 = TODAY;
    pub(crate) const NOW: u64 = NOW;
}

fn pinned_at(devs: &mut [Dev], from: usize, log: &crate::ker::KerLog, size: u64) -> Policy {
    let mut next = devs[from].g().policy().unwrap();
    next.ker = Some(KerPin::of(log, size).unwrap());
    devs[from].g().role_table().clone().stamp(&next)
}

#[test]
fn pin_rollback_is_refused() {
    let (mut devs, log) = ker_room(3, 3);
    // A plain member moves the pin forward: no right is needed, the
    // content is checked.
    let next = pinned_at(&mut devs, 2, &log, 10);
    let out = devs[2].with(|g, p| g.set_policy(p, &next)).unwrap();
    ordered(&mut devs, 2, &out);
    for dev in &mut devs {
        assert_eq!(dev.g().policy().unwrap().ker.unwrap().log_size, 10);
    }
    // Back to 8: refused by its own client, and by every member when a
    // modified client commits it.
    let back = pinned_at(&mut devs, 1, &log, 8);
    assert_eq!(devs[1].with(|g, p| g.set_policy(p, &back)).err(), Some(rule_refusal(PolicyRule::PinRollback)));
    let forged = forged_commit(&mut devs, 1, &[], Some(&back));
    refused_by_all(&mut devs, 1, &forged, PolicyRule::PinRollback);
}

#[test]
fn pin_to_a_root_this_device_did_not_verify_is_refused() {
    let (mut devs, log) = ker_room(3, 3);
    let mut forged_pin = pinned_at(&mut devs, 1, &log, 10);
    forged_pin.ker.as_mut().unwrap().log_root = [7; 32];
    let forged = forged_commit(&mut devs, 1, &[], Some(&forged_pin));
    refused_by_all(&mut devs, 1, &forged, PolicyRule::PinMismatch);
    // A device that has read the log only to 8 does not judge a move to
    // 10: it refuses for now, keeps its epoch, reads further and merges
    // the same commit.
    let short = std::sync::Arc::new(crate::ker::test_log(9, devs[0].member(), 1));
    assert_eq!(short.size(), 8);
    devs[2].g().set_ker(short);
    let next = pinned_at(&mut devs, 0, &log, 10);
    let out = devs[0].with(|g, p| g.set_policy(p, &next)).unwrap();
    let d = &mut devs[0];
    let sealed = d.group.as_mut().unwrap().seal_commit(&d.provider, &out, msg_id(), ReplicaCount::STANDARD_MAX, NOW, at(&params())).unwrap().unwrap();
    devs[0].confirm_own_commit(NOW).unwrap();
    assert!(sealed.proposals.is_none());
    let commit = open_replica(&sealed.commit, &sealed.commit.manifest, ReplicaIndex::new(0), BundleKind::Commit);
    devs[1].apply_commit(devs_leaf(0), &commit, TODAY, NOW).unwrap();
    let epoch = devs[2].g().epoch();
    assert_eq!(devs[2].apply_commit(devs_leaf(0), &commit, TODAY, NOW).err(), Some(rule(PolicyRule::PinUnread)));
    assert_eq!(devs[2].g().epoch(), epoch);
    devs[2].g().set_ker(log.clone());
    devs[2].apply_commit(devs_leaf(0), &commit, TODAY, NOW).unwrap();
    let authenticator = devs[0].g().group.epoch_authenticator();
    for dev in &mut devs {
        assert_eq!(dev.g().group.epoch_authenticator(), authenticator);
    }
}

#[test]
fn pin_inside_an_entry_is_refused() {
    let (mut devs, log) = ker_room(3, 3);
    let mut inside = pinned_at(&mut devs, 1, &log, 10);
    inside.ker.as_mut().unwrap().log_size = 9;
    let forged = forged_commit(&mut devs, 1, &[], Some(&inside));
    refused_by_all(&mut devs, 1, &forged, PolicyRule::PinMismatch);
}

#[test]
fn pin_to_another_ker_is_refused() {
    let (mut devs, _) = ker_room(3, 3);
    let other = crate::ker::test_log(8, devs[0].member(), 3);
    let foreign = pinned_at(&mut devs, 1, &other, 10);
    let forged = forged_commit(&mut devs, 1, &[], Some(&foreign));
    refused_by_all(&mut devs, 1, &forged, PolicyRule::PinMismatch);
    // A plain member adds nobody in slice 1a: the owner's persona alone
    // holds the right.
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let kp = Dev::new(&IdentityKey::generate().unwrap(), group_id).key_package();
    assert_eq!(devs[1].commit(&[kp], &[], TODAY).err(), Some(rule_refusal(PolicyRule::InviteNotAllowed)));
}

/// A modified member stages an Add by reference and commits it with the
/// supplied policy and authenticated data. The other members receive the
/// real proposal and commit bytes.
fn forged_ker_add(devs: &mut [Dev], from: usize, joiner: &Dev, policy: Option<&Policy>, aad: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let group_id: [u8; 32] = devs[from].g().id().try_into().unwrap();
    let kp = validate_key_package(&joiner.provider, &joiner.key_package(), Roster::Group, &group_id, TODAY).unwrap().0;
    let d = &mut devs[from];
    let g = d.group.as_mut().unwrap();
    let proposal = g.group.propose_add(&d.provider, &g.leaf, &kp).unwrap();
    g.group.set_aad(aad);
    let extensions = policy.map(|p| group_context_extensions(p.encode()).unwrap());
    let (commit, _) = g.group.commit_by_reference_with(&d.provider, &g.leaf, &[], extensions, false).unwrap();
    g.group.clear_pending(&d.provider).unwrap();
    g.group.clear_pending_proposals(&d.provider).unwrap();
    (encode_proposals(&[proposal]).unwrap(), commit)
}

#[test]
fn ker_grant_is_an_atomic_add_welcome_and_authenticated_table() {
    let (mut devs, log) = ker_room(3, 0);
    let owner = devs[0].member();
    for dev in &mut devs {
        let policy = dev.g().policy().unwrap();
        let pin = policy.ker.unwrap();
        assert_eq!((dev.g().epoch(), dev.g().devices(), dev.g().role_table().len()), (1, 3, 2));
        assert!(dev.g().role_table().matches(&pin.table_digest, pin.table_count));
        assert_ne!(pin.table_digest, [0; 32]);
        assert!(dev.g().role_table().get(owner).is_none());
        let member = dev.member();
        assert!(dev.g().member_perms(member).unwrap().contains(Permissions::VIEW));
    }
    // Restart: the versioned record restores exactly the authenticated
    // table, not an empty fail-open replacement.
    let (provider, record) = devs[1].snapshot();
    let mut restored = GroupDevice::restore(&provider, &record).unwrap();
    restored.set_ker(log);
    assert_eq!(restored.role_table(), devs[1].g().role_table());
    let member = devs[1].member();
    let expected = devs[1].g().member_perms(member).unwrap();
    assert_eq!(restored.member_perms(member).unwrap(), expected);
}

#[test]
fn add_without_a_certificate_is_refused_in_a_ker_room() {
    let (mut devs, _) = ker_room(3, 0);
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    // The honest client refuses locally.
    let kp = joiner.key_package();
    assert_eq!(devs[1].commit(&[kp], &[], TODAY).err(), Some(rule(PolicyRule::InviteNotAllowed)));
    // A modified client can queue an Add proposal, which carries no data;
    // every member refuses the commit that has no certificate.
    let (proposals, commit) = forged_ker_add(&mut devs, 1, &joiner, None, Vec::new());
    for i in [0, 2] {
        let epoch = devs[i].g().epoch();
        assert_eq!(devs[i].apply_proposals(1, &proposals), Ok(1));
        assert_eq!(devs[i].apply_commit(1, &commit, TODAY, NOW).err(), Some(rule(PolicyRule::InviteNotAllowed)), "device {i}");
        assert_eq!((devs[i].g().epoch(), devs[i].g().devices()), (epoch, 3));
        assert!(!devs[i].g().members().contains(&joiner.member()));
    }
}

#[test]
fn add_of_a_member_without_view_is_refused() {
    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());
    let mut f = ker_fixture(3, 0, access, access, Vec::new());
    f.ker.ops(vec![
        crate::ker::Op::SetEveryone(Permissions::empty()),
        crate::ker::Op::PutRole(crate::ker::KerRole { id: 2, name: "No access".into(), colour: 0, perms: Permissions::SEND, flags: 0 }),
    ]);
    let log = f.log();
    for dev in &mut f.devs {
        dev.g().set_ker(log.clone());
    }
    let out = f.devs[0].with(|g, p| g.commit_ker_pin(p, log.clone(), TODAY)).unwrap();
    ordered(&mut f.devs, 0, &out);
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), f.group_id);
    let cert = crate::ker::cert::MemberCert::issue(f.ker.ker(), joiner.member(), 1 << 2, crate::ker::testkit::DAY_MS, f.ker.owner_key()).unwrap();
    let joins = [(joiner.key_package(), cert)];
    let epoch = f.devs[0].g().epoch();
    assert_eq!(f.devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, TODAY)).err(), Some(rule(PolicyRule::InviteNotAllowed)));
    assert_eq!((f.devs[0].g().epoch(), f.devs[0].g().devices()), (epoch, 3));
}

#[test]
fn add_of_a_banned_member_is_refused_at_the_pin() {
    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());
    let mut f = ker_fixture(3, 0, access, access, Vec::new());
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), f.group_id);
    f.ker.ops(vec![crate::ker::Op::Ban(joiner.member())]);
    let log = f.log();
    for dev in &mut f.devs {
        dev.g().set_ker(log.clone());
    }
    let out = f.devs[0].with(|g, p| g.commit_ker_pin(p, log.clone(), TODAY)).unwrap();
    ordered(&mut f.devs, 0, &out);
    let cert = crate::ker::cert::MemberCert::issue(f.ker.ker(), joiner.member(), KER_TEAM, crate::ker::testkit::DAY_MS, f.ker.owner_key()).unwrap();
    let joins = [(joiner.key_package(), cert)];
    assert_eq!(
        f.devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, TODAY)).err(),
        Some(rule(PolicyRule::Cert(crate::ker::KerRule::Banned)))
    );
}

/// Banned in the log this device read, not yet at the room's pin: the
/// members would accept the Add, an honest adder does not make it.
#[test]
fn an_adder_judges_the_newcomer_at_its_own_log_head_too() {
    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());
    let mut f = ker_fixture(3, 0, access, access, Vec::new());
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), f.group_id);
    let cert = crate::ker::cert::MemberCert::issue(f.ker.ker(), joiner.member(), KER_TEAM, crate::ker::testkit::DAY_MS, f.ker.owner_key()).unwrap();
    f.ker.ops(vec![crate::ker::Op::Ban(joiner.member())]);
    let log = f.log();
    f.devs[1].g().set_ker(log);
    let joins = [(joiner.key_package(), cert)];
    assert_eq!(
        f.devs[1].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, TODAY)).err(),
        Some(rule(PolicyRule::Cert(crate::ker::KerRule::Banned)))
    );
}

#[test]
fn table_digest_not_matching_the_table_is_refused() {
    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());
    let mut f = ker_fixture(3, 0, access, Permissions::MUTE, Vec::new());
    let joiner = Dev::new(&IdentityKey::generate().unwrap(), f.group_id);
    let cert = crate::ker::cert::MemberCert::issue(f.ker.ker(), joiner.member(), KER_TEAM, crate::ker::testkit::DAY_MS, f.ker.owner_key()).unwrap();
    let state = f.ker.log().state_at(6).unwrap();
    let mut table = f.devs[1].g().role_table().clone();
    table.apply_certs(&state, &[cert], |_| true).unwrap();
    let mut wrong = table.stamp(&f.devs[1].g().policy().unwrap());
    wrong.ker.as_mut().unwrap().table_digest[0] ^= 1;
    let aad = roles::encode_commit_data(&[], &[cert]);
    let (proposals, commit) = forged_ker_add(&mut f.devs, 1, &joiner, Some(&wrong), aad);
    for i in [0, 2] {
        let before = f.devs[i].g().role_table().clone();
        let epoch = f.devs[i].g().epoch();
        assert_eq!(f.devs[i].apply_proposals(1, &proposals), Ok(1));
        assert_eq!(f.devs[i].apply_commit(1, &commit, TODAY, NOW).err(), Some(rule(PolicyRule::TableMismatch)), "device {i}");
        assert_eq!((f.devs[i].g().epoch(), f.devs[i].g().role_table()), (epoch, &before));
        assert!(!f.devs[i].g().members().contains(&joiner.member()));
    }
}

#[test]
fn demoted_member_is_removed_at_the_pin_and_old_keys_read_nothing_new() {
    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());
    let mut f = ker_fixture(3, 0, Permissions::empty(), access, Vec::new());
    let demoted = f.devs[1].member();
    let stolen = f.devs[1].snapshot();
    let old_epoch = f.devs[1].g().epoch();
    f.ker.ops(vec![crate::ker::Op::Reassign { member: demoted, at_ms: crate::ker::testkit::DAY_MS + 1, roles: 0, kicked: false }]);
    let log = f.log();
    // Every device fetched the urgent entry before judging the pin move.
    for dev in &mut f.devs {
        dev.g().set_ker(log.clone());
    }
    // Any remaining member may move the pin and evict who lost VIEW.
    let out = f.devs[2].with(|g, p| g.commit_ker_pin(p, log.clone(), TODAY)).unwrap();
    ordered(&mut f.devs, 2, &out);
    assert!(f.devs[1].g().is_removed());
    assert!(openmls::prelude::MlsGroup::load(f.devs[1].provider.storage(), &openmls::prelude::GroupId::from_slice(&f.group_id)).unwrap().is_none());
    for i in [0, 2] {
        let policy = f.devs[i].g().policy().unwrap();
        let pin = policy.ker.unwrap();
        assert_eq!(f.devs[i].g().epoch(), old_epoch + 1);
        assert_eq!(pin.log_size, log.size());
        assert!(f.devs[i].g().role_table().get(demoted).is_none());
        assert!(f.devs[i].g().role_table().matches(&pin.table_digest, pin.table_count));
        assert!(!f.devs[i].g().members().contains(&demoted));
    }
    // A post-revocation message reaches the remaining member only.
    let deposit = f.devs[0].encrypt(&text("new epoch only"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut f.devs, 0, &deposit).len(), 1);
    // A stolen backup still has the old epoch and table. It cannot open or
    // even watch the new epoch's subscription label.
    let mut stolen_device = GroupDevice::restore(&stolen.0, &stolen.1).unwrap();
    stolen_device.set_ker(log);
    assert_eq!(stolen_device.epoch(), old_epoch);
    assert!(!stolen_device.watches(&deposit.label, NOW));
    let before = stolen_device.drops().unknown_label;
    assert_eq!(stolen_device.receive(&stolen.0, &deposit.label, &deposit.envelope, next_seq(), TODAY, NOW), Err(GroupError::UnknownLabel));
    assert_eq!(stolen_device.drops().unknown_label, before + 1);
}

/// A role revoked while its holder has a send in flight: the message
/// delivered before the pin reads normally (revocation is not a
/// retroactive erase), the one still in flight is of an older epoch once
/// the pin lands — refused and counted on every remaining member, never
/// shown — and the demoted device cannot send at all.
#[test]
fn a_send_in_flight_when_the_role_is_revoked_is_refused_after_the_pin() {
    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());
    let mut f = ker_fixture(3, 0, Permissions::empty(), access, Vec::new());
    let demoted = f.devs[1].member();
    // Two sends of the future demoted member, both written before the
    // pin: one delivered in order, one still in flight when it lands.
    // (Each MLS message decrypts once, so each case needs its own.)
    let delivered = f.devs[1].encrypt(&text("delivered before the demotion"), msg_id(), NOW).unwrap();
    let in_flight = f.devs[1].encrypt(&text("in flight at the demotion"), msg_id(), NOW).unwrap();
    let reads = deliver(&mut f.devs, 1, &delivered);
    assert_eq!(reads.len(), 2);
    assert!(reads.iter().all(|r| matches!(r, Received::Content { content, .. } if *content == text("delivered before the demotion"))));
    f.ker.ops(vec![crate::ker::Op::Reassign { member: demoted, at_ms: crate::ker::testkit::DAY_MS + 1, roles: 0, kicked: false }]);
    let log = f.log();
    for dev in &mut f.devs {
        dev.g().set_ker(log.clone());
    }
    let out = f.devs[2].with(|g, p| g.commit_ker_pin(p, log.clone(), TODAY)).unwrap();
    ordered(&mut f.devs, 2, &out);
    assert!(f.devs[1].g().is_removed());
    // The demoted device cannot send at the new epoch.
    assert_eq!(f.devs[1].encrypt(&text("after the demotion"), msg_id(), NOW), Err(GroupError::Removed));
    // Ordered after the pin, its in-flight message is of an older epoch:
    // refused and counted on every remaining member.
    for i in [0, 2] {
        let dev = &mut f.devs[i];
        let before = dev.g().refused(Refusal::OlderEpoch);
        let g = dev.group.as_mut().unwrap();
        assert_eq!(
            g.receive(&dev.provider, &in_flight.label, &in_flight.envelope, next_seq(), TODAY, NOW),
            Err(GroupError::Refused(Refusal::OlderEpoch)),
            "device {i}"
        );
        assert_eq!(g.refused(Refusal::OlderEpoch), before + 1, "device {i}");
    }
    // The already-delivered plaintext is untouched by the revocation.
    let deposit = f.devs[0].encrypt(&text("after the pin"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut f.devs, 0, &deposit).len(), 1);
}

/// A Kêr room keeps no past epoch: a message is read when the feed put it
/// before the commit, whichever the device reads first, and refused by
/// every member when it came after; once the feed is settled past the
/// commit the secrets of the old epoch are gone.
#[test]
fn a_message_in_flight_during_a_commit_is_judged_by_its_feed_position() {
    let (mut devs, _) = ker_room(3, 0);
    let mut sent: Vec<OutgoingDeposit> = (0..4).map(|i| devs[1].encrypt(&text(&format!("m{i}")), msg_id(), NOW).unwrap()).collect();
    let out = devs[0].with(|g, p| g.self_update(p)).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    let commit = commit_bytes(&sealed);
    // The commit is at 1 000; devices 0 and 2 read it before anything sent
    // in the old epoch.
    devs[0].with(|g, p| g.confirm_own_commit(p, Some(1_000), NOW)).unwrap();
    for i in [1, 2] {
        devs[i].with(|g, p| g.apply_commit(p, 0, &commit, 1_000, TODAY, NOW)).unwrap();
    }
    let read = |dev: &mut Dev, d: &OutgoingDeposit, seq: u64| dev.with(|g, p| g.receive(p, &d.label, &d.envelope, seq, TODAY, NOW));
    let older = Err(GroupError::Refused(Refusal::OlderEpoch));
    let (in_time, late, again, stolen) = (sent.remove(0), sent.remove(0), sent.remove(0), sent.remove(0));
    for i in [0, 2] {
        assert_eq!(read(&mut devs[i], &late, 1_001), older, "device {i}");
        // Kept with the record: a restart decides as before.
        let (provider, record) = devs[i].snapshot();
        let log = devs[i].g().ker.clone().unwrap();
        devs[i].provider = provider;
        devs[i].group = Some(GroupDevice::restore(&devs[i].provider, &record).unwrap());
        devs[i].g().set_ker(log);
        assert!(matches!(read(&mut devs[i], &in_time, 999), Ok(Received::Content { content, .. }) if content == text("m0")), "device {i}");
        // Not settled past the commit yet: an earlier item may still come.
        devs[i].with(|g, p| g.settle(p, Some(1_000), NOW)).unwrap();
        assert!(read(&mut devs[i], &again, 998).is_ok(), "device {i}");
        devs[i].with(|g, p| g.settle(p, Some(1_001), NOW)).unwrap();
        assert_eq!(read(&mut devs[i], &stolen, 997), older, "device {i}");
        // MLS itself can no longer open it.
        let dev = &mut devs[i];
        let g = dev.group.as_mut().unwrap();
        let label = *stolen.label.as_bytes();
        let key = g.epochs.iter().find(|r| r.keys.matches(&label)).unwrap().keys.envelope_key(&label).unwrap();
        let mls = open_envelope(&key, &label, &stolen.envelope).unwrap();
        assert!(g.group.process_with(&dev.provider, &mls, Some(997), TODAY, &|_| Ok(())).is_err(), "device {i}");
    }
    // The sender reaches the same verdict.
    assert!(devs[1].g().is_late(1, 1_001) && !devs[1].g().is_late(1, 999));
}

/// Whatever keeps the feed from settling, the secrets of a past epoch are
/// gone a day after this device left it, by its own clock; the verdict on
/// a late message outlives them.
#[test]
fn past_secrets_are_erased_after_a_day_even_if_the_feed_never_settles() {
    let mut r = KerRoomFixture::new(3);
    let (first, second) = (r.write(1, "read in time", msg_id()), r.write(1, "never read", msg_id()));
    r.commit(None, 10);
    let dev = &mut r.f.devs[2];
    let due = NOW + OLD_EPOCH_TTL_MS;
    assert_eq!(dev.g().erase_due_at(), Some(due));
    assert_eq!(dev.with(|g, p| g.settle(p, None, due - 1)), Ok(Settled::default()));
    let read = |dev: &mut Dev, d: &([u8; 32], Vec<u8>)| dev.with(|g, p| g.receive(p, &Label::from_bytes(d.0), &d.1, 9, TODAY, NOW));
    assert!(matches!(read(dev, &first), Ok(Received::Content { .. })));
    assert_eq!(dev.with(|g, p| g.settle(p, Some(10), due)), Ok(Settled { changed: true, lost: true }));
    assert!(read(dev, &second).is_err());
    let (provider, record) = dev.snapshot();
    let mut g = GroupDevice::restore(&provider, &record).unwrap();
    assert_eq!((g.erase_due_at(), g.is_late(1, 9), g.is_late(1, 11)), (None, false, true));
    assert_eq!(g.settle(&provider, None, due + 1), Ok(Settled::default()), "once");
    assert_eq!(g.settle(&provider, Some(11), due + 1), Ok(Settled { changed: true, lost: false }));
}

/// Sent in time by a member demoted since: every device shows it, the one
/// that read the commit first too, and after a restart.
#[test]
fn a_message_in_time_is_judged_by_the_rights_of_its_epoch() {
    let mut r = KerRoomFixture::new(3);
    let (label, envelope) = r.write(1, "in time", msg_id());
    let member = r.f.devs[1].member();
    let (provider, mut device) = r.take(1);
    let commit = r.commit(Some((member, &mut device)), 10);
    device.apply_commit(&provider, 0, &commit, 10, TODAY, NOW).unwrap();
    assert!(!r.f.devs[2].g().member_perms(member).unwrap().contains(Permissions::SEND));
    let (provider, record) = r.f.devs[2].snapshot();
    let log = r.f.log();
    r.f.devs[2].provider = provider;
    r.f.devs[2].group = Some(GroupDevice::restore(&r.f.devs[2].provider, &record).unwrap());
    r.f.devs[2].g().set_ker(log);
    assert!(matches!(r.read(label, &envelope, 9), Ok(Received::Content { content, .. }) if content == text("in time")));
}

/// Banned in the log one device read, not yet at the pin: its vote and its
/// text count on every device or none.
#[test]
fn a_vote_is_judged_at_the_pin_and_not_at_each_reader_s_head() {
    let mut r = KerRoomFixture::new(3);
    let vote = r.send(1, &AppContent::PollVote(crate::model::PollVote { poll: target(), choices: 1 }), msg_id());
    let close = r.send(1, &AppContent::PollClose(crate::model::PollClose { poll: target() }), msg_id());
    let said = r.write(1, "hello", msg_id());
    let banned = r.f.devs[1].member();
    r.f.ker.ops(vec![crate::ker::Op::Ban(banned)]);
    let log = r.f.log();
    r.take(1);
    r.f.devs[2].g().set_ker(log);
    // `read` holds that both devices say the same.
    assert!(matches!(r.read(vote.0, &vote.1, 5), Ok(Received::Content { .. })));
    assert!(matches!(r.read(close.0, &close.1, 6), Ok(Received::Content { .. })));
    assert!(matches!(r.read(said.0, &said.1, 7), Ok(Received::Content { content, .. }) if content == text("hello")));
}

/// A file in a Kêr room takes the right to send media, on the sending side
/// and on every reader.
#[test]
fn a_file_in_a_ker_room_takes_the_right_to_send_media() {
    use crate::attachment::{AttachmentTtl, ClaimedMime, ExpiryHour, FileInfo, FileKind, ReplicaCount, Upload};
    let info = FileInfo { kind: FileKind::File, mime: ClaimedMime::parse("text/plain").unwrap(), name: None, media: None };
    let expiry = ExpiryHour::after(NOW, AttachmentTtl::DEFAULT).unwrap();
    let upload = Upload::prepare_file(&[7; 100], info, &[1, 2], ReplicaCount::new(1).unwrap(), expiry).unwrap();
    let body = content::attachment_body(upload.manifest(), None);
    let with_media = Permissions::from_bits_retain(Permissions::SEND.bits() | Permissions::SEND_MEDIA.bits());
    for (team, allowed) in [(Permissions::SEND, false), (with_media, true)] {
        let mut f = ker_fixture(3, 0, Permissions::VIEW, team, Vec::new());
        let refused = (!allowed).then(|| rule(PolicyRule::NoRight));
        let dev = &mut f.devs[1];
        assert_eq!(dev.g().may_post(NOW).err(), refused);
        // A modified client sends it anyway.
        dev.g().unchecked = true;
        let sent = dev.group.as_mut().unwrap().encrypt_attachment(&dev.provider, (1, body.clone()), None, msg_id(), NOW, at(&params())).unwrap();
        for received in deliver(&mut f.devs, 1, &sent) {
            match received {
                Received::Attachment { .. } => assert!(allowed),
                Received::Hidden { rule: PolicyRule::NoRight, .. } => assert!(!allowed),
                other => panic!("{other:?}"),
            }
        }
    }
}

/// A quiet log keeps the day of its last entry: the adder looks at today.
#[test]
fn a_certificate_past_its_last_day_is_not_added_in_a_quiet_ker() {
    let mut f = ker_fixture(3, 0, Permissions::VIEW, Permissions::SEND, Vec::new());
    let (joiner, cert) = f.newcomer();
    let joins = [(joiner.key_package(), cert)];
    let last = cert.not_after_day;
    let expired = Some(rule(PolicyRule::Cert(crate::ker::KerRule::CertExpired)));
    assert_eq!(f.devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, last + 1)).err(), expired);
    assert!(f.devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, last)).is_ok());
}

/// The adder refuses a certificate dated after its day.
#[test]
fn the_adder_refuses_a_certificate_of_the_future() {
    let mut f = ker_fixture(3, 0, Permissions::VIEW, Permissions::SEND, Vec::new());
    let (joiner, cert) = f.newcomer();
    let joins = [(joiner.key_package(), cert)];
    let issued = crate::ker::cert::day_of_ms(cert.issued_ms);
    let refused = f.devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, issued - 1)).err();
    assert_eq!(refused, Some(rule(PolicyRule::Cert(crate::ker::KerRule::FutureDated))));
    assert!(f.devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, issued)).is_ok());
}

/// Mutes name members, are bounded for each moderator and for the group,
/// and never make a snapshot newcomers cannot read.
#[test]
fn mutes_are_bounded_and_never_keep_a_newcomer_out() {
    let member = |i: usize| {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        MemberRef(ContactKeyId::from_bytes(id))
    };
    let mut devs = community();
    let invented = Event::Mute { member: member(1), until_ms: u64::MAX };
    let refused = devs[0].with(|g, _| g.moderate_own(&invented, NOW, target())).err();
    assert_eq!(refused, Some(rule(PolicyRule::ModerationNotAllowed)), "someone who is not a member");
    let g = devs[0].g();
    let mark = |by: usize, until_ms: u64, seq: usize| MuteMark { until_ms, seq: seq as u64, by: Some(member(by)) };
    let by = |g: &GroupDevice, i: usize| g.mutes.values().filter(|m| m.by == Some(member(i))).count();
    // An honest moderator, then one that mutes everybody for ever.
    g.mark_mute(member(5_000), mark(1, u64::MAX, 1), NOW);
    (2..2_000).for_each(|n| g.mark_mute(member(n), mark(2, u64::MAX, n), NOW));
    assert_eq!((by(g, 1), by(g, 2)), (1, MAX_MUTES_BY_ONE));
    assert!(g.mutes.contains_key(&member(1_999)) && !g.mutes.contains_key(&member(2)), "the oldest gave way");
    // Ten of them: the group holds what a snapshot does, and the honest
    // one's stays.
    (3..13).for_each(|m| (0..300).for_each(|n| g.mark_mute(member(m * 10_000 + n), mark(m, u64::MAX, m * 10_000 + n), NOW)));
    assert_eq!((g.mutes.len(), by(g, 1)), (MAX_MUTES, 1));
    assert!(GroupSnapshot::decode(&g.snapshot(NOW).encode()).is_ok());
    // Those that are over go first.
    g.mutes.clear();
    g.mark_mute(member(1), mark(1, u64::MAX, 1), NOW);
    (2..2_000).for_each(|n| g.mark_mute(member(n), mark(1, NOW + n as u64, n), NOW + n as u64));
    assert!(g.mutes.contains_key(&member(1)), "the one in force was given up for those that are over");
    // A state from before the bound.
    g.mutes.extend((0..MAX_MUTES + 1).map(|n| (member(n), mark(1, u64::MAX, n))));
    assert!(GroupSnapshot::decode(&g.snapshot(NOW).encode()).is_ok());
}

/// The plain commit judges a newcomer at our own log head as the certified
/// one does.
#[test]
fn a_plain_commit_judges_the_newcomer_at_our_own_log_head_too() {
    let mut f = ker_fixture(3, 0, Permissions::VIEW, Permissions::SEND, Vec::new());
    let second = Dev::new(&f.ids[1], f.group_id).key_package();
    let member = f.devs[1].member();
    f.ker.ops(vec![crate::ker::Op::Ban(member)]);
    let log = f.log();
    f.devs[1].g().set_ker(log);
    assert_eq!(f.devs[1].commit(&[second], &[], TODAY).err(), Some(rule(PolicyRule::Banned)));
}

/// The mutes of a snapshot are the word of the member who sent it.
#[test]
fn a_joiner_takes_no_mute_from_a_snapshot_of_a_ker_room() {
    let mut f = ker_fixture(2, 0, Permissions::VIEW, Permissions::SEND, Vec::new());
    let (mut joiner, cert) = f.newcomer();
    let joins = [(joiner.key_package(), cert)];
    let out = f.devs[0].with(|g, p| g.commit_certified(p, &joins, &[], TODAY, TODAY)).unwrap();
    ordered(&mut f.devs, 0, &out);
    let (welcome, carried) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), 1, ReplicaCount::ONE, NOW).unwrap();
    let tree = f.devs[0].g().export_tree().unwrap();
    let owner = f.devs[0].member();
    f.devs[1].g().mutes.insert(owner, MuteMark { until_ms: u64::MAX, seq: 1, by: None });
    let snapshot = f.devs[1].g().snapshot(NOW).encode();
    let welcome = open_carried(&welcome, &carried[0], BundleKind::Welcome);
    joiner.group = Some(GroupDevice::join_ker(&joiner.provider, joiner.leaf.take().unwrap(), &welcome, &tree, &snapshot, f.log(), Some(&cert), TODAY, LARGE).unwrap());
    assert_eq!(joiner.g().muted_until(owner, NOW), None);
    let said = f.devs[0].encrypt(&text("from the owner"), msg_id(), NOW).unwrap();
    assert!(matches!(joiner.receive(&said.label, &said.envelope, TODAY), Ok(Received::Content { .. })));
}

/// An ordinary group still reads a late message of a past epoch.
#[test]
fn a_community_still_reads_a_message_a_commit_overtook() {
    let mut devs = community();
    let late = devs[2].encrypt(&text("late"), msg_id(), NOW).unwrap();
    let out = devs[0].with(|g, p| g.self_update(p)).unwrap();
    ordered(&mut devs, 0, &out);
    devs[1].with(|g, p| g.settle(p, Some(u64::MAX), NOW)).unwrap();
    assert!(devs[1].receive(&late.label, &late.envelope, TODAY).is_ok());
}

/// A ban moves the pin, so it forces a new key path, and removes the
/// member; its message in flight is refused.
#[test]
fn a_ban_moves_the_pin_and_removes_the_member() {
    let mut f = ker_fixture(3, 0, Permissions::VIEW, Permissions::SEND, Vec::new());
    let banned = f.devs[1].member();
    let in_flight = f.devs[1].encrypt(&text("from the banned"), msg_id(), NOW).unwrap();
    let old = f.devs[0].g().policy().unwrap().ker.unwrap();
    f.ker.ops(vec![crate::ker::Op::Ban(banned)]);
    let log = f.log();
    for dev in &mut f.devs {
        dev.g().set_ker(log.clone());
    }
    let out = f.devs[2].with(|g, p| g.commit_ker_pin(p, log.clone(), TODAY)).unwrap();
    ordered(&mut f.devs, 2, &out);
    assert!(f.devs[1].g().is_removed());
    for i in [0, 2] {
        let pin = f.devs[i].g().policy().unwrap().ker.unwrap();
        assert_eq!((pin.log_size, pin.log_root), (log.size(), log.root_at(log.size()).unwrap()), "device {i}");
        assert!(pin.log_size > old.log_size && !f.devs[i].g().members().contains(&banned), "device {i}");
        assert_eq!(f.devs[i].receive(&in_flight.label, &in_flight.envelope, TODAY), Err(GroupError::Refused(Refusal::OlderEpoch)), "device {i}");
    }
}

#[test]
fn message_without_send_poll_pin_or_mention_everyone_is_hidden_and_counted() {
    let mut f = ker_fixture(3, 0, Permissions::VIEW, Permissions::VIEW, Vec::new());
    // The honest sender refuses locally.
    assert_eq!(f.devs[1].encrypt(&text("no SEND"), msg_id(), NOW).err(), Some(rule(PolicyRule::NoRight)));
    f.devs[1].g().ignore_own_checks();
    let poll = AppContent::PollCreate(PollCreate { question: "When?".into(), options: vec!["now".into(), "later".into()], multi: false, closes_at_day: None });
    let mention = match text("@everyone") {
        AppContent::Text(mut text) => {
            text.everyone = true;
            AppContent::Text(text)
        }
        _ => unreachable!(),
    };
    let pin = AppContent::Pin(crate::model::Pin { target: target(), pinned: true });
    for content in [text("no SEND"), poll, pin, mention] {
        let deposit = f.devs[1].encrypt(&content, msg_id(), NOW).unwrap();
        for i in [0, 2] {
            assert!(f.devs[i].watches(&deposit.label));
            let before = f.devs[i].g().drops().hidden;
            let received = f.devs[i].receive(&deposit.label, &deposit.envelope, TODAY).unwrap();
            assert_eq!(received, Received::Hidden { sender: f.devs[1].member(), rule: PolicyRule::NoRight }, "{content:?}");
            assert_eq!(f.devs[i].g().drops().hidden, before + 1);
        }
    }
    // Hostile content changes neither the epoch nor the member set.
    assert_eq!((f.devs[0].g().epoch(), f.devs[0].g().devices()), (1, 3));
}

#[test]
fn a_ban_takes_effect_at_the_pin_for_every_member_alike() {
    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits() | Permissions::START_CALLS.bits());
    let mut f = ker_fixture(3, 0, access, Permissions::MUTE, Vec::new());
    let banned = f.devs[1].member();
    let first = f.devs[1].encrypt(&text("before the ban"), msg_id(), NOW).unwrap();
    assert_eq!(deliver(&mut f.devs, 1, &first).len(), 2);
    f.ker.ops(vec![crate::ker::Op::Ban(banned)]);
    let log = f.log();
    // The pin stays at 6. Device 0 read the ban, device 2 did not.
    f.devs[0].g().set_ker(log.clone());
    let deletion = AppContent::Delete(crate::model::Delete { targets: vec![target()] });
    let edit = AppContent::Edit(crate::model::Edit { target: target(), body: "edited".into() });
    for content in [text("after the ban"), deletion, edit] {
        let deposit = f.devs[1].encrypt(&content, msg_id(), NOW).unwrap();
        let read = [0, 2].map(|i| f.devs[i].receive(&deposit.label, &deposit.envelope, TODAY).unwrap());
        assert!(matches!(&read[1], Received::Content { sender, .. } if *sender == banned));
        assert_eq!(read[0], read[1], "both keep the same");
    }
    // Once the banned member read it, its client sends nothing more.
    f.devs[1].g().set_ker(log.clone());
    assert_eq!(f.devs[1].encrypt(&text("still here"), msg_id(), NOW).err(), Some(rule(PolicyRule::Banned)));
    // The first member that read it ends it, at one position for all.
    let late = {
        f.devs[1].g().ignore_own_checks();
        f.devs[1].encrypt(&text("late"), msg_id(), NOW).unwrap()
    };
    f.devs[2].g().set_ker(log.clone());
    let out = f.devs[0].with(|g, p| g.commit_ker_pin(p, log, TODAY)).unwrap();
    ordered(&mut f.devs, 0, &out);
    for i in [0, 2] {
        assert!(f.devs[i].receive(&late.label, &late.envelope, TODAY).is_err());
    }
}

#[test]
fn joiner_refuses_a_snapshot_table_not_matching_the_digest() {
    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits() | Permissions::START_CALLS.bits());
    let mut f = ker_fixture(3, 0, access, Permissions::MUTE, Vec::new());
    let mut joiner = Dev::new(&IdentityKey::generate().unwrap(), f.group_id);
    let mut liar = Dev::new(&IdentityKey::generate().unwrap(), f.group_id);
    let joiner_cert = crate::ker::cert::MemberCert::issue(f.ker.ker(), joiner.member(), KER_TEAM, crate::ker::testkit::DAY_MS, f.ker.owner_key()).unwrap();
    let liar_cert = crate::ker::cert::MemberCert::issue(f.ker.ker(), liar.member(), KER_TEAM, crate::ker::testkit::DAY_MS, f.ker.owner_key()).unwrap();
    let requests = [(joiner.key_package(), joiner_cert), (liar.key_package(), liar_cert)];
    let out = f.devs[0].with(|g, p| g.commit_certified(p, &requests, &[], TODAY, TODAY)).unwrap();
    ordered(&mut f.devs, 0, &out);
    let (welcome, carried) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), 2, ReplicaCount::ONE, NOW).unwrap();
    let tree = f.devs[0].g().export_tree().unwrap();
    let snapshot = f.devs[0].g().snapshot(NOW).encode();
    // The bad snapshot hides every role: the authenticated digest refuses
    // it and no partially joined MLS group remains.
    let bad = GroupDevice::join_ker(
        &liar.provider,
        liar.leaf.take().unwrap(),
        &open_carried(&welcome, &carried[1], BundleKind::Welcome),
        &tree,
        &GroupSnapshot::default().encode(),
        f.log(),
        Some(&liar_cert),
        TODAY,
        LARGE,
    );
    assert_eq!(bad.err(), Some(rule(PolicyRule::TableMismatch)));
    assert!(openmls::prelude::MlsGroup::load(liar.provider.storage(), &openmls::prelude::GroupId::from_slice(&f.group_id)).unwrap().is_none());
    // The valid joiner gets the same table and rights.
    joiner.group = Some(
        GroupDevice::join_ker(
            &joiner.provider,
            joiner.leaf.take().unwrap(),
            &open_carried(&welcome, &carried[0], BundleKind::Welcome),
            &tree,
            &snapshot,
            f.log(),
            Some(&joiner_cert),
            TODAY,
            LARGE,
        )
        .unwrap(),
    );
    assert_eq!(joiner.g().role_table(), f.devs[0].g().role_table());
    let joiner_member = joiner.member();
    assert!(joiner.g().member_perms(joiner_member).unwrap().contains(Permissions::VIEW));
}

/// An image manifest as the group info carries it: one avatar object.
fn icon() -> Vec<u8> {
    use crate::attachment::{ClaimedMime, ExpiryHour, Upload};
    let mime = ClaimedMime::parse(content::AVATAR_MIME).unwrap();
    let expiry = ExpiryHour::from_hours(u32::try_from(NOW / 3_600_000).unwrap() + 168);
    let upload = Upload::prepare(&[7; 300], crate::model::FileKind::Avatar, mime, None, &[1, 2, 3], crate::attachment::ReplicaCount::ONE, expiry).unwrap();
    upload.manifest().encode().to_vec()
}

fn info_event(description: &str, icon: Option<Vec<u8>>) -> Event {
    Event::Metadata { title: String::new(), description: description.into(), icon }
}

/// The description and the image change only by a member who may manage
/// the policy; a plain member's change, honest client or modified, is
/// refused by everyone. A joiner gets them in the snapshot, a restart
/// keeps them.
#[test]
fn the_group_info_needs_the_right_to_manage_the_policy_and_reaches_joiners() {
    let mut devs = community();
    let forged = info_event("taken over", None);
    assert_eq!(devs[3].with(|g, _| g.moderate_own(&forged, NOW, target())), Err(rule(PolicyRule::PolicyNotAllowed)));
    let sent = devs[3].encrypt(&AppContent::GroupEvent(forged), msg_id(), NOW).unwrap();
    for (i, dev) in devs.iter_mut().enumerate().filter(|(i, _)| *i != 3) {
        assert_eq!(dev.receive(&sent.label, &sent.envelope, TODAY), Err(rule(PolicyRule::PolicyNotAllowed)), "device {i}");
        assert_eq!(*dev.g().info(), GroupInfo::default(), "device {i}");
    }
    // B, an admin, sets both.
    let set = info_event("Saturday climbs, bring a rope.", Some(icon()));
    devs[1].with(|g, _| g.moderate_own(&set, NOW, target())).unwrap();
    let sent = devs[1].encrypt(&AppContent::GroupEvent(set), msg_id(), NOW).unwrap();
    for received in deliver(&mut devs, 1, &sent) {
        assert!(matches!(received, Received::Moderated { .. }));
    }
    let expected = GroupInfo { description: "Saturday climbs, bring a rope.".into(), icon: Some(icon_of(&devs[1])) };
    for dev in &mut devs {
        assert_eq!(*dev.g().info(), expected);
    }
    // A joiner reads them from the snapshot.
    let group_id: [u8; 32] = devs[0].g().id().try_into().unwrap();
    let mut joiner = Dev::new(&IdentityKey::generate().unwrap(), group_id);
    let out = devs[0].commit(&[joiner.key_package()], &[], TODAY).unwrap();
    ordered(&mut devs, 0, &out);
    let (welcome, carried) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), 1, ReplicaCount::ONE, NOW).unwrap();
    let tree = devs[0].g().export_tree().unwrap();
    joiner.join(&open_carried(&welcome, &carried[0], BundleKind::Welcome), &tree, &devs[0].g().snapshot(NOW).encode());
    assert_eq!(*joiner.g().info(), expected);
    // A restart keeps them; the record is of version 3.
    let (provider, record) = devs[2].snapshot();
    assert_eq!(&record[..5], b"QXGR\x03");
    devs[2].provider = provider;
    devs[2].group = Some(GroupDevice::restore(&devs[2].provider, &record).unwrap());
    assert_eq!(*devs[2].g().info(), expected);
}

fn icon_of(dev: &Dev) -> Vec<u8> {
    dev.group.as_ref().unwrap().info().icon.clone().unwrap()
}

/// The layouts written before the first release are not read.
#[test]
fn records_and_snapshots_from_before_v1_are_refused() {
    let (mut devs, _, _) = group_of(2);
    let (provider, record) = devs[1].snapshot();
    let tail = |n: usize| record.len() - n;
    // Version 2 ended after the group info, version 1 before it.
    let after_info = 4; // no table, no pending table, no past epoch, no newcomer
    let info = postcard::to_allocvec(&GroupInfo::default()).unwrap().len();
    assert!(GroupDevice::restore(&provider, &record).is_ok());
    for (version, end) in [(1u8, tail(after_info + info)), (2, tail(after_info))] {
        let old = [b"QXGR".as_slice(), &[version], &record[5..end]].concat();
        assert_eq!(GroupDevice::restore(&provider, &old).err(), Some(GroupError::Core(crate::CoreError::Unsupported)), "record {version}");
    }
    let snapshot = devs[1].g().snapshot(NOW).encode();
    // No ban, no mute, no table; version 1 ended after `from_seq`.
    assert_eq!(snapshot[..10], [3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let v1 = [&[1], &snapshot[1..7], &snapshot[9..10]].concat();
    let v2 = [&[2], &snapshot[1..7], &snapshot[9..]].concat();
    for (version, old) in [(1, v1), (2, v2)] {
        assert!(GroupSnapshot::decode(&old).is_err(), "snapshot {version}");
    }
    assert!(GroupSnapshot::decode(&snapshot).is_ok());
}

/// An admin removed from the group cannot change the info afterwards: its
/// change of the old epoch, ordered after the removal, is refused.
#[test]
fn a_group_info_change_ordered_after_the_admins_removal_is_refused() {
    let mut devs = community();
    let b = devs[1].member();
    let late = devs[1].encrypt(&AppContent::GroupEvent(info_event("still mine", None)), msg_id(), NOW).unwrap();
    let out = devs[0].commit(&[], &[b], TODAY).unwrap();
    ordered(&mut devs, 0, &out);
    for (i, dev) in devs.iter_mut().enumerate().filter(|(i, _)| *i != 1) {
        assert_eq!(dev.receive(&late.label, &late.envelope, TODAY), Err(GroupError::Refused(Refusal::OlderEpoch)), "device {i}");
        assert_eq!(*dev.g().info(), GroupInfo::default(), "device {i}");
    }
}

#[test]
fn the_member_list_fingerprint_matches_only_on_the_same_member_set() {
    let (mut devs, _, _) = group_of(4);
    let first = devs[0].g().member_list_fingerprint();
    for dev in &mut devs[1..] {
        assert_eq!(dev.g().member_list_fingerprint(), first);
    }
    // Device 0 removes D; device 1 applies the commit, device 2 not yet:
    // their member sets diverge and so do their fingerprints.
    let d = devs[3].member();
    let out = devs[0].commit(&[], &[d], TODAY).unwrap();
    let sealed = commit_through(&mut devs, 0, &out);
    devs[0].confirm_own_commit(NOW).unwrap();
    let commit = commit_bytes(&sealed);
    devs[1].apply_commit(0, &commit, TODAY, NOW).unwrap();
    let after = devs[0].g().member_list_fingerprint();
    assert_ne!(after, first);
    assert_eq!(devs[1].g().member_list_fingerprint(), after);
    assert_eq!(devs[2].g().member_list_fingerprint(), first);
    devs[2].apply_commit(0, &commit, TODAY, NOW).unwrap();
    assert_eq!(devs[2].g().member_list_fingerprint(), after);
    // Another group is another fingerprint.
    let (mut other, _, _) = group_of(3);
    assert_ne!(other[0].g().member_list_fingerprint(), after);
}

#[test]
fn with_calls_for_admins_only_a_plain_member_rings_nobody() {
    use crate::content::{CallControl, CallInvite};
    let mut devs = community();
    let d = devs[3].member();
    let ring = |epoch| {
        let media = crate::model::CallMedia { audio: true, video: false, screen: false };
        CallControl::Invite(CallInvite { nonce: crate::call::CallNonce([7; 32]), epoch, media, ring_ms: 30_000, waiting_room: false })
    };
    let call = |dev: &mut Dev, control: &CallControl| {
        let params = params();
        dev.with(|g, p| g.encrypt_call(p, control, msg_id(), NOW, at(&params)))
    };
    let mut only = devs[3].g().policy().unwrap();
    only.flags = only.flags.with(Flags::CALLS_ADMINS_ONLY);
    // A plain member may not set it; the admin does.
    assert!(devs[3].with(|g, p| g.set_policy(p, &only)).is_err());
    let out = devs[1].with(|g, p| g.set_policy(p, &only)).unwrap();
    ordered(&mut devs, 1, &out);
    let epoch = devs[0].g().epoch();
    assert!(devs[2].g().policy().unwrap().flags.contains(Flags::CALLS_ADMINS_ONLY));
    // The plain member's client refuses to ring or open the room.
    assert_eq!(call(&mut devs[3], &ring(epoch)).err(), Some(rule(PolicyRule::CallsAdminsOnly)));
    assert_eq!(devs[3].with(|g, _| g.may_call()), Err(rule(PolicyRule::CallsAdminsOnly)));
    // A modified client rings anyway: every member hides it and counts it.
    devs[3].g().ignore_own_checks();
    let forced = call(&mut devs[3], &ring(epoch)).unwrap();
    let before = devs[0].g().drops().hidden;
    for received in deliver(&mut devs, 3, &forced) {
        assert!(matches!(received, Received::Hidden { sender, rule: PolicyRule::CallsAdminsOnly } if sender == d));
    }
    assert_eq!(devs[0].g().drops().hidden, before + 1);
    // The admin and the owner still ring, and the members see it.
    assert_eq!(devs[1].with(|g, _| g.may_call()), Ok(()));
    let sent = call(&mut devs[1], &ring(epoch)).unwrap();
    assert!(deliver(&mut devs, 1, &sent).iter().all(|r| matches!(r, Received::Call { .. })));
    assert_eq!(devs[0].with(|g, _| g.may_call()), Ok(()));
}

#[test]
fn a_gift_in_a_group_is_refused() {
    use crate::model::{BadgeGift, GiftCode, GiftItem};
    for mut devs in [group_of_kind(2, GroupKind::Classic).0, community()] {
        let gift = AppContent::BadgeGift(BadgeGift { items: vec![GiftItem { badge: "a".into(), code: Some(GiftCode([1; 16])) }], open: true });
        assert_eq!(devs[1].encrypt(&gift, msg_id(), NOW).err(), Some(GroupError::Content(Rejected::Body)));
        // A modified client seals it anyway.
        let (t, schema, body) = content::encode_content(&gift, MessageId::from_bytes([1; 16])).unwrap();
        let dev = &mut devs[1];
        let forced = dev.group.as_mut().unwrap().seal(&dev.provider, (t, schema, body), None, msg_id(), NOW, at(&params())).unwrap();
        let before = devs[0].g().drops().malformed;
        assert_eq!(devs[0].receive(&forced.label, &forced.envelope, TODAY), Err(GroupError::Content(Rejected::Body)));
        assert_eq!(devs[0].g().drops().malformed, before + 1);
    }
}

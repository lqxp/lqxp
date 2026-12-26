use super::cert::{member_credential, CertFault, DeviceConvCert, DeviceRole};
use super::enrol::{CertifyError, DeviceId, EnrolRefusal, Enrollee, GroupId, Issuer, KeyEntry, Payload, Pool, PoolEntry, Sponsor, POOL_SIZE};
use super::enrol_tests::{conversation_leaf, household, Device, TODAY};
use super::group::{validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, HouseholdError, LeafKey, PolicyFault, Refusal, Roster};
use super::restore::{contact_key_for, restored_leaf, Restorer};
use crate::mls::Provider;
use crate::sig::IdentityKey;
use crate::kdf;

fn device(ck: &IdentityKey, id: [u8; 32], role: DeviceRole) -> Device {
    Device { provider: Provider::default(), leaf: conversation_leaf(ck, id, role, TODAY) }
}

/// A conversation started by `leaf`, owned by `owner`'s contact key; a
/// group carries its policy.
fn start(provider: &Provider, leaf: &DeviceLeaf, roster: Roster, id: [u8; 32], owner: &[u8; 32]) -> DeviceGroup {
    match roster {
        Roster::Group => {
            let policy = crate::group::policy::Policy::new(crate::model::GroupKind::Classic, crate::group::member_of(owner));
            DeviceGroup::create_group(provider, leaf, id, policy.encode(), "").unwrap()
        }
        _ => DeviceGroup::create(provider, leaf, roster, id).unwrap(),
    }
}

fn add(group: &mut DeviceGroup, by: &Device, joining: &Device, roster: Roster, members: &mut [&mut (Device, DeviceGroup)]) -> DeviceGroup {
    let kp = joining.leaf.key_package_for(&joining.provider, roster).unwrap();
    let kp = validate_key_package(&by.provider, &kp, roster, &group.id(), TODAY).unwrap().0;
    let (commit, welcome) = group.add(&by.provider, &by.leaf, &[kp]).unwrap();
    group.merge_pending(&by.provider).unwrap();
    for (d, g) in members.iter_mut().map(|m| (&m.0, &mut m.1)) {
        assert!(matches!(g.process(&d.provider, &commit, TODAY).unwrap(), GroupEvent::CommitMerged { .. }));
    }
    DeviceGroup::join(&joining.provider, &welcome, roster, TODAY).unwrap()
}

fn says(group: &mut DeviceGroup, d: &Device, msg: &[u8]) -> Vec<u8> {
    match group.process(&d.provider, msg, TODAY).unwrap() {
        GroupEvent::Application { data, .. } => data,
        other => panic!("{other:?}"),
    }
}

/// Bytes of 16 shared by two byte strings (none expected between keys and
/// credentials of one device in two conversations).
fn shares_16(a: &[u8], b: &[u8]) -> bool {
    let windows: std::collections::HashSet<&[u8]> = a.windows(16).collect();
    b.windows(16).any(|w| windows.contains(w))
}

#[test]
fn group_conversations_admit_new_people_but_not_their_devices() {
    // In a group, who may remove whom is the group policy's (roles); the
    // contact-key rules below hold in a 1:1 conversation.
    let id: [u8; 32] = kdf::random().unwrap();
    let (ck_a, ck_b, ck_c) = (IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap());
    let alice = device(&ck_a, id, DeviceRole::Authority);
    let mut group = start(&alice.provider, &alice.leaf, Roster::OneToOne, id, &ck_a.public());
    let bob = device(&ck_b, id, DeviceRole::Authority);
    let mut bob_group = add(&mut group, &alice, &bob, Roster::OneToOne, &mut []);
    // Bob may not remove Alice's leaf.
    let remove = bob_group.remove(&bob.provider, &bob.leaf, &[group.own_leaf()]).unwrap();
    assert_eq!(group.process(&alice.provider, &remove, TODAY).err(), Some(HouseholdError::Refused(Refusal::Policy(PolicyFault::ForeignDevice))));
    bob_group.clear_pending(&bob.provider).unwrap();
    // Bob adding a device certified by Alice's contact key: refused.
    let planted = device(&ck_a, id, DeviceRole::Ordinary);
    let kp = validate_key_package(&bob.provider, &planted.leaf.key_package(&planted.provider).unwrap(), Roster::OneToOne, &id, TODAY).unwrap().0;
    let proposal = bob_group.propose_add(&bob.provider, &bob.leaf, &kp).unwrap();
    assert_eq!(group.process(&alice.provider, &proposal, TODAY).err(), Some(HouseholdError::Refused(Refusal::Policy(PolicyFault::ForeignDevice))));
    assert_eq!(group.refused(Refusal::Policy(PolicyFault::ForeignDevice)), 2);
    assert_eq!(group.leaves().len(), 2);

    // Bob invites Carol, a third person: fine in a group.
    let id: [u8; 32] = kdf::random().unwrap();
    let alice = device(&ck_a, id, DeviceRole::Authority);
    let mut group = start(&alice.provider, &alice.leaf, Roster::Group, id, &ck_a.public());
    let bob = device(&ck_b, id, DeviceRole::Authority);
    let mut bob_group = add(&mut group, &alice, &bob, Roster::Group, &mut []);
    let carol = device(&ck_c, id, DeviceRole::Authority);
    let kp = validate_key_package(&bob.provider, &carol.leaf.group_key_package(&carol.provider, "").unwrap(), Roster::Group, &id, TODAY).unwrap().0;
    let proposal = bob_group.propose_add(&bob.provider, &bob.leaf, &kp).unwrap();
    assert!(matches!(group.process(&alice.provider, &proposal, TODAY).unwrap(), GroupEvent::ProposalQueued { .. }));
}

#[test]
fn a_pool_lets_an_ordinary_device_start_a_conversation_alone() {
    let ik = IdentityKey::generate().unwrap();
    let h = household();
    let laptop_id = DeviceId::of_key(h.laptop.leaf.signature_public());
    let mut issuer = Issuer::new();
    let mut pool = Pool::new();
    let request = pool.request().unwrap().unwrap();
    let Payload::PoolRequest(keys) = &request else { panic!("pool request expected") };
    assert_eq!(keys.len(), POOL_SIZE);
    assert!(pool.request().unwrap().is_none(), "a full pool asks for nothing");
    let grant = issuer.fill_pool(&ik, laptop_id, &request, TODAY).unwrap();
    // The same keys again (a replayed request), and more than the pool holds.
    assert_eq!(issuer.fill_pool(&ik, laptop_id, &request, TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));
    let extra = Payload::PoolRequest(vec![LeafKey::generate().unwrap().public().to_vec()]);
    assert_eq!(issuer.fill_pool(&ik, laptop_id, &extra, TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::PoolFull)));

    // Hostile grants: a certificate moved under another secret, one for a
    // key the device never drew.
    let Payload::PoolGrant(entries) = &grant else { panic!("grant expected") };
    let moved = PoolEntry { secret: [9; 32], credential: entries[0].credential.clone() };
    let stranger_key = LeafKey::generate().unwrap();
    let ck = contact_key_for(&ik, &GroupId::from_bytes([1; 32])).unwrap();
    let stray = PoolEntry {
        secret: [1; 32],
        credential: member_credential(&ck.public(), &DeviceConvCert::issue(&ck, [1; 32], stranger_key.public(), DeviceRole::Ordinary, TODAY).unwrap()),
    };
    assert_eq!(pool.accept(&Payload::PoolGrant(vec![moved, stray]), TODAY), Ok(0));
    assert_eq!(pool.refusals().of(EnrolRefusal::BadCertificate(CertFault::WrongKey)), 2);
    assert_eq!(pool.accept(&grant, TODAY), Ok(POOL_SIZE));

    // The laptop starts a conversation with a contact, no authority online.
    let slot = pool.take().unwrap();
    assert_eq!(slot.group_id.as_bytes(), &crate::envelope::invite_keys(&slot.secret).unwrap().group_id);
    // A restore from the words finds the same contact key.
    assert_eq!(contact_key_for(&ik, &slot.group_id).unwrap().public(), slot.contact_key);
    let laptop = Device { provider: Provider::default(), leaf: slot.leaf };
    let mut group = DeviceGroup::create(&laptop.provider, &laptop.leaf, Roster::OneToOne, *slot.group_id.as_bytes()).unwrap();
    let contact = device(&IdentityKey::generate().unwrap(), *slot.group_id.as_bytes(), DeviceRole::Authority);
    let mut contact_group = add(&mut group, &laptop, &contact, Roster::OneToOne, &mut []);
    let msg = group.encrypt(&laptop.provider, &laptop.leaf, b"started from the pool").unwrap();
    assert_eq!(says(&mut contact_group, &contact, &msg), b"started from the pool");

    assert_eq!(issuer.pool_used(laptop_id, &Payload::PoolUsed(vec![slot.group_id, GroupId::from_bytes([5; 32])]), Roster::OneToOne), Ok(1));
    assert_eq!(issuer.refusals().of(EnrolRefusal::Unrequested), 1);
    // Used: the conversation is now offered to the next device enrolled.
    let offered = issuer.conversations();
    let Payload::Conversations(offered) = &offered[0] else { panic!("conversations expected") };
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].group_id, slot.group_id);

    // After a restart, the pool conversations come back from the records
    // and IK, with the kind the laptop reported.
    let mut restarted = Issuer::from_records(&issuer.records().unwrap()).unwrap();
    assert_eq!(restarted.hold_pool(&ik), Ok(POOL_SIZE));
    let Payload::Conversations(offered) = &restarted.conversations()[0] else { panic!("conversations expected") };
    assert_eq!((offered.len(), offered[0].group_id, offered[0].contact_key), (1, slot.group_id, slot.contact_key));

    // Removing the laptop drops the 31 unused slots and names its leaf in
    // the one it started.
    let revocation = issuer.revoke(laptop_id, TODAY);
    assert_eq!(revocation.unused_pool.len(), POOL_SIZE - 1);
    assert_eq!(revocation.leaves.len(), 1);
    assert_eq!(group.leaf_with_key_hash(&revocation.leaves[0].1), Some(group.own_leaf()));
    assert_eq!(issuer.fill_pool(&ik, laptop_id, &extra, TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::Revoked)));
}

/// Alice's phone and laptop in a 1:1 conversation and in a group with two
/// more people; the laptop enrolled through the issuer.
struct Spread {
    issuer: Issuer,
    laptop_id: DeviceId,
    h: super::enrol_tests::Household,
    convs: Vec<Conv>,
}

struct Conv {
    id: GroupId,
    phone: DeviceGroup,
    phone_leaf: DeviceLeaf,
    laptop: DeviceGroup,
    laptop_leaf: DeviceLeaf,
    others: Vec<(Device, DeviceGroup)>,
}

fn spread() -> Spread {
    let h = household();
    let laptop_id = DeviceId::of_key(h.laptop.leaf.signature_public());
    let mut issuer = Issuer::new();
    let mut built = Vec::new();
    for (roster, people) in [(Roster::OneToOne, 1), (Roster::Group, 2)] {
        let id: [u8; 32] = kdf::random().unwrap();
        let ck_alice = IdentityKey::generate().unwrap();
        let phone_leaf = conversation_leaf(&ck_alice, id, DeviceRole::Authority, TODAY);
        let mut phone = start(&h.phone.provider, &phone_leaf, roster, id, &ck_alice.public());
        // Everyone in one commit: a group takes later adds by reference only.
        let people: Vec<Device> = (0..people).map(|_| device(&IdentityKey::generate().unwrap(), id, DeviceRole::Authority)).collect();
        let kps: Vec<_> = people
            .iter()
            .map(|d| validate_key_package(&h.phone.provider, &d.leaf.key_package_for(&d.provider, roster).unwrap(), roster, &id, TODAY).unwrap().0)
            .collect();
        let (_, welcome) = phone.add(&h.phone.provider, &phone_leaf, &kps).unwrap();
        phone.merge_pending(&h.phone.provider).unwrap();
        let mut others: Vec<(Device, DeviceGroup)> = Vec::new();
        for d in people {
            let g = DeviceGroup::join(&d.provider, &welcome, roster, TODAY).unwrap();
            others.push((d, g));
        }
        issuer.hold(GroupId::from_bytes(id), roster, ck_alice);
        built.push((GroupId::from_bytes(id), phone, phone_leaf, others));
    }
    let (mut enrollee, requests) = Enrollee::request(&issuer.conversations()).unwrap();
    let certs = issuer.certify(laptop_id, &requests[0], TODAY).unwrap();
    enrollee.accept(&certs, TODAY).unwrap();
    let Payload::KeyPackages(kps) = &enrollee.key_packages(&h.laptop.provider).unwrap()[0] else { panic!() };
    let mut sponsor = Sponsor::new();
    let mut welcomes = Vec::new();
    for (id, phone, phone_leaf, others) in &mut built {
        let offer = kps.iter().find(|k| k.group_id == *id).unwrap();
        let identity = phone_identity(phone);
        let own = super::cert::verify_member_credential(&identity, phone_leaf.signature_public(), id.as_bytes(), TODAY).unwrap().contact_key;
        let kp = sponsor.check(&h.phone.provider, phone, &own, offer, TODAY).unwrap();
        let add = sponsor.add(&h.phone.provider, phone, phone_leaf, &kp).unwrap();
        for (d, g) in others.iter_mut() {
            g.process(&d.provider, &add.proposal, TODAY).unwrap();
            g.process(&d.provider, &add.commit, TODAY).unwrap();
        }
        phone.merge_pending(&h.phone.provider).unwrap();
        welcomes.push((*id, add.welcome));
    }
    let mut convs = Vec::new();
    for ((id, joined), (_, phone, phone_leaf, others)) in enrollee.join(&h.laptop.provider, &welcomes, TODAY).into_iter().zip(built) {
        let (laptop, laptop_leaf) = joined.unwrap();
        convs.push(Conv { id, phone, phone_leaf, laptop, laptop_leaf, others });
    }
    Spread { issuer, laptop_id, h, convs }
}

fn phone_identity(group: &DeviceGroup) -> Vec<u8> {
    let key = group.signature_key_at(group.own_leaf()).unwrap();
    group.leaf_material().into_iter().find(|(_, k)| *k == key).unwrap().0
}

#[test]
fn a_device_holds_unlinkable_leaves_in_two_conversations() {
    let s = spread();
    let leaf = |c: &Conv| {
        let key = c.laptop.signature_key_at(c.laptop.own_leaf()).unwrap();
        c.others[0].1.leaf_material().into_iter().find(|(_, k)| *k == key).unwrap()
    };
    let (a, b) = (leaf(&s.convs[0]), leaf(&s.convs[1]));
    // Members of both conversations compare what they see of the laptop:
    // credential (contact key, certificate) and signature key share nothing.
    let mut first = a.0.clone();
    first.extend_from_slice(&a.1);
    let mut second = b.0.clone();
    second.extend_from_slice(&b.1);
    assert!(!shares_16(&first, &second));
}

#[test]
fn removing_a_stolen_device_reaches_every_conversation() {
    let mut s = spread();
    let revocation = s.issuer.revoke(s.laptop_id, TODAY);
    assert_eq!(revocation.leaves.len(), 2);
    assert!(revocation.unused_pool.is_empty());

    for c in &mut s.convs {
        let (_, key_hash) = revocation.leaves.iter().find(|(g, _)| *g == c.id).unwrap();
        let target = c.phone.leaf_with_key_hash(key_hash).unwrap();
        assert_eq!(target, c.laptop.own_leaf());
        // Written by the laptop before the removal reached it.
        let late = c.laptop.encrypt(&s.h.laptop.provider, &c.laptop_leaf, b"from the thief").unwrap();
        // One Remove commit per conversation, never batched.
        let commit = c.phone.remove(&s.h.phone.provider, &c.phone_leaf, &[target]).unwrap();
        c.phone.merge_pending(&s.h.phone.provider).unwrap();
        for (d, g) in &mut c.others {
            assert!(matches!(g.process(&d.provider, &commit, TODAY).unwrap(), GroupEvent::CommitMerged { removed_self: false, .. }));
            // The thief's message of the old epoch no longer passes, in a
            // group too: without feed positions every late message of a
            // removed device counts as written after its removal.
            assert_eq!(g.process(&d.provider, &late, TODAY).err(), Some(HouseholdError::Refused(Refusal::OlderEpoch)));
            assert_eq!(g.refused(Refusal::OlderEpoch), 1);
        }
        assert!(matches!(c.laptop.process(&s.h.laptop.provider, &commit, TODAY).unwrap(), GroupEvent::CommitMerged { removed_self: true, .. }));
        assert!(!c.laptop.is_active());
        let (d, g) = &mut c.others[0];
        let after = g.encrypt(&d.provider, &d.leaf, b"after the removal").unwrap();
        assert!(c.laptop.process(&s.h.laptop.provider, &after, TODAY).is_err());
        assert_eq!(says(&mut c.phone, &s.h.phone, &after), b"after the removal");
        // The thief cannot compute the label keys of the new epoch.
        assert_ne!(c.laptop.epoch_keys(&s.h.laptop.provider, usize::MAX).ok(), Some(c.phone.epoch_keys(&s.h.phone.provider, usize::MAX).unwrap()));
    }

    // The issuer refuses the removed device from now on, also after a
    // restart from its persisted records.
    let fresh = KeyEntry { group_id: s.convs[0].id, device_key: LeafKey::generate().unwrap().public().to_vec() };
    let request = Payload::KeyRequest(vec![fresh]);
    assert_eq!(s.issuer.certify(s.laptop_id, &request, TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::Revoked)));
    let mut restarted = Issuer::from_records(&s.issuer.records().unwrap()).unwrap();
    let c = &s.convs[0];
    let ck = IdentityKey::generate().unwrap();
    restarted.hold(c.id, Roster::OneToOne, ck);
    assert_eq!(restarted.certify(s.laptop_id, &request, TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::Revoked)));
}

#[test]
fn replay_records_survive_a_restart() {
    let h = household();
    let laptop_id = DeviceId::of_key(h.laptop.leaf.signature_public());
    let id = GroupId::from_bytes(kdf::random().unwrap());
    let ck_bytes = IdentityKey::generate().unwrap().to_bytes();
    let mut issuer = Issuer::new();
    issuer.hold(id, Roster::OneToOne, IdentityKey::from_bytes(&ck_bytes).unwrap());
    let request = Payload::KeyRequest(vec![KeyEntry { group_id: id, device_key: LeafKey::generate().unwrap().public().to_vec() }]);
    issuer.certify(laptop_id, &request, TODAY).unwrap();
    let saved = issuer.records().unwrap();

    let mut restarted = Issuer::from_records(&saved).unwrap();
    restarted.hold(id, Roster::OneToOne, IdentityKey::from_bytes(&ck_bytes).unwrap());
    let again = Payload::KeyRequest(vec![KeyEntry { group_id: id, device_key: LeafKey::generate().unwrap().public().to_vec() }]);
    assert_eq!(restarted.certify(laptop_id, &again, TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::DailyBudget)));
    assert_eq!(restarted.certify(laptop_id, &request, TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));
    assert!(restarted.certify(laptop_id, &again, TODAY + 1).is_ok());

    let mut bad = saved.clone();
    bad[0] = 3;
    assert!(Issuer::from_records(&bad).is_err());
    assert!(Issuer::from_records(&[]).is_err());
    assert!(Issuer::from_records(&saved[..saved.len() - 1]).is_err());
}

#[test]
fn a_member_kept_behind_a_withheld_remove_is_refused_and_catches_up() {
    // A 1:1 conversation: a group keeps the labels of past epochs for late
    // messages, so only the newer-epoch half applies there.
    let mut s = spread();
    let c = &mut s.convs[0];
    let target = c.laptop.own_leaf();
    let commit = c.phone.remove(&s.h.phone.provider, &c.phone_leaf, &[target]).unwrap();
    c.phone.merge_pending(&s.h.phone.provider).unwrap();
    // The Poste withholds the commit from the other person.
    let (d1, g1, leaf1) = (&s.h.phone, &mut c.phone, &c.phone_leaf);
    let (d2, g2) = &mut c.others[0];
    // Unaware, it writes in the old epoch: the phone refuses it as older.
    let stale = g2.encrypt(&d2.provider, &d2.leaf, b"stale").unwrap();
    assert_eq!(g1.process(&d1.provider, &stale, TODAY).err(), Some(HouseholdError::Refused(Refusal::OlderEpoch)));
    assert_eq!(g1.refused(Refusal::OlderEpoch), 1);
    assert!(g1.is_member(g2.own_leaf()) && !g1.is_member(target));
    let newer = g1.encrypt(&d1.provider, leaf1, b"new epoch").unwrap();
    assert_eq!(g2.process(&d2.provider, &newer, TODAY).err(), Some(HouseholdError::Refused(Refusal::NewerEpoch)));
    assert_eq!(g2.refused(Refusal::NewerEpoch), 1);
    // The number alone proves nothing, so it still writes in its epoch,
    // where the others refuse it.
    let stale = g2.encrypt(&d2.provider, &d2.leaf, b"stale").unwrap();
    assert_eq!(g1.process(&d1.provider, &stale, TODAY).err(), Some(HouseholdError::Refused(Refusal::OlderEpoch)));
    // The commit shows up: it catches up, reads the message and writes.
    g2.process(&d2.provider, &commit, TODAY).unwrap();
    assert_eq!(g2.epoch(), g1.epoch());
    assert_eq!(says(g2, d2, &newer), b"new epoch");
    let reply = g2.encrypt(&d2.provider, &d2.leaf, b"caught up").unwrap();
    assert_eq!(says(g1, d1, &reply), b"caught up");
}

#[test]
fn a_restore_from_the_words_replaces_lost_devices_under_the_same_safety_number() {
    let ik = IdentityKey::generate().unwrap();
    let id = GroupId::from_bytes(kdf::random().unwrap());
    let ck = contact_key_for(&ik, &id).unwrap();
    // Alice's phone (authority) and laptop, Bob and Carol, in a group.
    let phone = device(&ck, *id.as_bytes(), DeviceRole::Authority);
    let laptop = device(&ck, *id.as_bytes(), DeviceRole::Ordinary);
    let mut alice = start(&phone.provider, &phone.leaf, Roster::Group, *id.as_bytes(), &ck.public());
    let bob = device(&IdentityKey::generate().unwrap(), *id.as_bytes(), DeviceRole::Authority);
    let carol = device(&IdentityKey::generate().unwrap(), *id.as_bytes(), DeviceRole::Authority);
    // Everyone in one commit: a group takes later adds by reference only.
    let kps: Vec<_> = [&bob, &carol, &laptop]
        .iter()
        .map(|d| validate_key_package(&phone.provider, &d.leaf.group_key_package(&d.provider, "").unwrap(), Roster::Group, id.as_bytes(), TODAY).unwrap().0)
        .collect();
    let (_, welcome) = alice.add(&phone.provider, &phone.leaf, &kps).unwrap();
    alice.merge_pending(&phone.provider).unwrap();
    let join = |d: &Device| DeviceGroup::join(&d.provider, &welcome, Roster::Group, TODAY).unwrap();
    let (bob_g, carol_g) = (join(&bob), join(&carol));
    let mut bob = (bob, bob_g);
    let mut carol = (carol, carol_g);
    assert_eq!(bob.1.leaves_of(&ck.public()).len(), 2);

    let mut restorer = Restorer::new();
    // An ordinary certificate (not from CK_c's holder acting as authority),
    // a stranger's key, and an old authority leaf replayed: refused.
    let ordinary = device(&ck, *id.as_bytes(), DeviceRole::Ordinary);
    let kp = ordinary.leaf.group_key_package(&ordinary.provider, "").unwrap();
    assert_eq!(restorer.check(&bob.0.provider, &bob.1, &kp, TODAY).err(), Some(EnrolRefusal::Refused(Refusal::Policy(PolicyFault::NotAuthority))));
    let stranger = device(&IdentityKey::generate().unwrap(), *id.as_bytes(), DeviceRole::Authority);
    let kp = stranger.leaf.group_key_package(&stranger.provider, "").unwrap();
    assert_eq!(restorer.check(&bob.0.provider, &bob.1, &kp, TODAY).err(), Some(EnrolRefusal::ForeignDevice));
    let kp = phone.leaf.group_key_package(&phone.provider, "").unwrap();
    assert_eq!(restorer.check(&bob.0.provider, &bob.1, &kp, TODAY).err(), Some(EnrolRefusal::AlreadyMember));
    // A leaf certified a day before the newest removed one: a member
    // replaying an old KeyPackage of Alice's cannot evict her devices.
    let older = Device { provider: Provider::default(), leaf: conversation_leaf(&ck, *id.as_bytes(), DeviceRole::Authority, TODAY - 1) };
    let kp = older.leaf.group_key_package(&older.provider, "").unwrap();
    let (kp, old) = restorer.check(&bob.0.provider, &bob.1, &kp, TODAY).unwrap();
    let replayed = restorer.replace(&bob.0.provider, &mut bob.1, &bob.0.leaf, kp, old).unwrap();
    // Not a restore, so a group Add carried in the commit.
    assert_eq!(carol.1.process(&carol.0.provider, &replayed.commit, TODAY).err(), Some(HouseholdError::Refused(Refusal::Policy(PolicyFault::AddByValue))));
    bob.1.clear_pending(&bob.0.provider).unwrap();

    // From the 24 words: same IK, so the same contact key.
    let (leaf, ck_pub) = restored_leaf(&ik, &id, None, TODAY).unwrap();
    assert_eq!(ck_pub, ck.public());
    let restored = Device { provider: Provider::default(), leaf };
    let kp = restored.leaf.group_key_package(&restored.provider, "").unwrap();
    let (kp, old) = restorer.check(&bob.0.provider, &bob.1, &kp, TODAY).unwrap();
    assert_eq!(old.len(), 2);
    let r = restorer.replace(&bob.0.provider, &mut bob.1, &bob.0.leaf, kp, old).unwrap();
    bob.1.merge_pending(&bob.0.provider).unwrap();
    assert!(matches!(carol.1.process(&carol.0.provider, &r.commit, TODAY).unwrap(), GroupEvent::CommitMerged { .. }));
    let mut back = DeviceGroup::join(&restored.provider, &r.welcome, Roster::Group, TODAY).unwrap();
    for g in [&bob.1, &carol.1] {
        assert_eq!(g.leaves_of(&ck.public()).len(), 1, "old leaves replaced");
        assert_eq!(g.leaves().len(), 3);
    }
    let msg = back.encrypt(&restored.provider, &restored.leaf, b"back from the words").unwrap();
    assert_eq!(says(&mut carol.1, &carol.0, &msg), b"back from the words");
    assert_eq!(restorer.refusals().total(), 3);
}

/// Run with `--nocapture` for the timings: one SLH-DSA-SHA2-128s
/// signature per conversation, spread over the cores (two per core here;
/// the 256-conversation figure is measured in release).
#[test]
fn certifying_conversations_uses_every_core() {
    let ck = IdentityKey::generate().unwrap();
    let ck_bytes = ck.to_bytes();
    let mut issuer = Issuer::new();
    let mut entries = Vec::new();
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let count = std::env::var("QXP_CERT_COUNT").ok().and_then(|v| v.parse().ok()).unwrap_or(2 * cores).min(super::enrol::MAX_BATCH);
    for i in 0..count {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let id = GroupId::from_bytes(id);
        issuer.hold(id, Roster::OneToOne, IdentityKey::from_bytes(&ck_bytes).unwrap());
        entries.push(KeyEntry { group_id: id, device_key: LeafKey::generate().unwrap().public().to_vec() });
    }
    let sample = 4;
    let started = std::time::Instant::now();
    for e in &entries[..sample] {
        DeviceConvCert::issue(&ck, *e.group_id.as_bytes(), &e.device_key, DeviceRole::Ordinary, TODAY).unwrap();
    }
    let one_ms = started.elapsed().as_millis() / sample as u128;
    let started = std::time::Instant::now();
    let Payload::Certificates(certs) = issuer.certify(DeviceId::of_key(&[1; 32]), &Payload::KeyRequest(entries.clone()), TODAY).unwrap() else {
        panic!("certificates expected")
    };
    let all_ms = started.elapsed().as_millis();
    for (c, e) in certs.iter().zip(&entries) {
        assert_eq!(c.group_id, e.group_id);
        super::cert::verify_member_credential(&c.credential, &e.device_key, e.group_id.as_bytes(), TODAY).unwrap();
    }
    println!("{} certificates: {all_ms} ms on {cores} threads; one alone {one_ms} ms (sequential estimate {} ms)", certs.len(), one_ms * certs.len() as u128);
}

/// Alice's tablet is stolen and removed, then Alice leaves the group: she
/// has no device left in it, so a KeyPackage of the tablet would read as
/// the invitation of a new person. The group remembers the removed key.
#[test]
fn a_removed_device_is_not_invited_back_once_its_owner_left() {
    let id: [u8; 32] = kdf::random().unwrap();
    let (ck_a, ck_b, ck_c) = (IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap());
    // Bob's group: Alice's phone and tablet, Carol, all in its first
    // commit (a group takes later adds by reference).
    let bob = device(&ck_b, id, DeviceRole::Authority);
    let mut g_bob = start(&bob.provider, &bob.leaf, Roster::Group, id, &ck_b.public());
    let phone = device(&ck_a, id, DeviceRole::Authority);
    let carol = device(&ck_c, id, DeviceRole::Authority);
    let tablet = device(&ck_a, id, DeviceRole::Ordinary);
    let kps: Vec<_> = [&phone, &carol, &tablet]
        .iter()
        .map(|d| validate_key_package(&bob.provider, &d.leaf.key_package_for(&d.provider, Roster::Group).unwrap(), Roster::Group, &id, TODAY).unwrap().0)
        .collect();
    let (_, welcome) = g_bob.add(&bob.provider, &bob.leaf, &kps).unwrap();
    g_bob.merge_pending(&bob.provider).unwrap();
    let mut g_carol = DeviceGroup::join(&carol.provider, &welcome, Roster::Group, TODAY).unwrap();
    let g_phone = DeviceGroup::join(&phone.provider, &welcome, Roster::Group, TODAY).unwrap();
    let g_tablet = DeviceGroup::join(&tablet.provider, &welcome, Roster::Group, TODAY).unwrap();

    // The tablet is stolen: it is removed, then Alice leaves (the group
    // has no leave of its own: its admin removes her last device).
    for leaf in [g_tablet.own_leaf(), g_phone.own_leaf()] {
        let remove = g_bob.remove(&bob.provider, &bob.leaf, &[leaf]).unwrap();
        g_bob.merge_pending(&bob.provider).unwrap();
        assert!(matches!(g_carol.process(&carol.provider, &remove, TODAY).unwrap(), GroupEvent::CommitMerged { .. }));
    }
    assert!(g_carol.leaves_of(&ck_a.public()).is_empty());
    let mut bob = (bob, g_bob);
    let mut carol = (carol, g_carol);

    // The thief hands Bob a fresh KeyPackage of the tablet's leaf: Carol
    // refuses it, inline or by reference.
    let stolen = validate_key_package(&bob.0.provider, &tablet.leaf.key_package_for(&tablet.provider, Roster::Group).unwrap(), Roster::Group, &id, TODAY).unwrap().0;
    let (commit, _) = bob.1.add(&bob.0.provider, &bob.0.leaf, std::slice::from_ref(&stolen)).unwrap();
    let refused = Some(HouseholdError::Refused(Refusal::Policy(PolicyFault::RemovedDevice)));
    assert_eq!(carol.1.process(&carol.0.provider, &commit, TODAY).err(), refused);
    bob.1.clear_pending(&bob.0.provider).unwrap();
    let proposal = bob.1.propose_add(&bob.0.provider, &bob.0.leaf, &stolen).unwrap();
    assert_eq!(carol.1.process(&carol.0.provider, &proposal, TODAY).err(), refused);
    assert_eq!(carol.1.refused(Refusal::Policy(PolicyFault::RemovedDevice)), 2);
}

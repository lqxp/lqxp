use super::cert::{member_credential, verify_member_credential, CertFault, DeviceConvCert, DeviceRole, CERT_VALIDITY_DAYS};
use super::enrol::{
    add_time, CertEntry, CertifyError, ConversationEntry, DeviceId, EnrolRefusal, Enrollee, GroupId, Issuer, KeyEntry, KeyPackageEntry,
    Payload, PoolEntry, Sponsor, Urgency, WelcomeEntry, ADD_JITTER_MS, MAX_BATCH, MAX_KEY_PACKAGE_LEN,
};
use super::group::{validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, LeafKey, PolicyFault, Refusal, Roster};
use crate::bundle::{self, Audience, BundleKind, Carried, ReplicaCount, ReplicaIndex};
use crate::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use crate::mls::Provider;
use crate::sig::IdentityKey;
use crate::{kdf, CoreError};

pub(super) const TODAY: u32 = 20_400;
const NOW_MS: u64 = TODAY as u64 * 86_400_000;

pub(super) struct Device {
    pub(super) provider: Provider,
    pub(super) leaf: DeviceLeaf,
}

pub(super) fn household_device(ik: &IdentityKey, role: u8) -> Device {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceCertificate::issue(ik, kdf::random().unwrap(), key.public(), role, TODAY, 1).unwrap();
    Device { provider: Provider::default(), leaf: key.certify(credential_identity(&ik.public(), &cert)) }
}

pub(super) fn conversation_leaf(ck: &IdentityKey, group_id: [u8; 32], role: DeviceRole, day: u32) -> DeviceLeaf {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceConvCert::issue(ck, group_id, key.public(), role, day).unwrap();
    key.certify(member_credential(&ck.public(), &cert))
}

/// One 1:1 conversation between Alice's phone (authority) and a contact.
struct Conversation {
    id: GroupId,
    ck_alice: IdentityKey,
    phone: DeviceGroup,
    phone_leaf: DeviceLeaf,
    contact: Device,
    contact_group: DeviceGroup,
}

fn conversation(phone: &Device) -> Conversation {
    let id: [u8; 32] = kdf::random().unwrap();
    let ck_alice = IdentityKey::generate().unwrap();
    let ck_contact = IdentityKey::generate().unwrap();
    let phone_leaf = conversation_leaf(&ck_alice, id, DeviceRole::Authority, TODAY);
    let contact = Device {
        provider: Provider::default(),
        leaf: conversation_leaf(&ck_contact, id, DeviceRole::Authority, TODAY),
    };
    let mut group = DeviceGroup::create(&phone.provider, &phone_leaf, Roster::OneToOne, id).unwrap();
    let kp_bytes = contact.leaf.key_package(&contact.provider).unwrap();
    let kp = validate_key_package(&phone.provider, &kp_bytes, Roster::OneToOne, &id, TODAY).unwrap().0;
    let (_, welcome) = group.add(&phone.provider, &phone_leaf, &[kp]).unwrap();
    group.merge_pending(&phone.provider).unwrap();
    let contact_group = DeviceGroup::join(&contact.provider, &welcome, Roster::OneToOne, TODAY).unwrap();
    Conversation { id: GroupId::from_bytes(id), ck_alice, phone: group, phone_leaf, contact, contact_group }
}

/// Alice's household: the phone (authority) and the new laptop, already
/// paired (pairing has its own tests).
pub(super) struct Household {
    pub(super) phone: Device,
    pub(super) phone_group: DeviceGroup,
    pub(super) laptop: Device,
    pub(super) laptop_group: DeviceGroup,
}

pub(super) fn household() -> Household {
    let ik = IdentityKey::generate().unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let phone = household_device(&ik, ROLE_AUTHORITY);
    let laptop = household_device(&ik, ROLE_ORDINARY);
    let mut phone_group = DeviceGroup::create(&phone.provider, &phone.leaf, roster, kdf::random().unwrap()).unwrap();
    let kp_bytes = laptop.leaf.key_package(&laptop.provider).unwrap();
    let kp = validate_key_package(&phone.provider, &kp_bytes, roster, &[], TODAY).unwrap().0;
    let (_, welcome) = phone_group.add(&phone.provider, &phone.leaf, &[kp]).unwrap();
    phone_group.merge_pending(&phone.provider).unwrap();
    let laptop_group = DeviceGroup::join(&laptop.provider, &welcome, roster, TODAY).unwrap();
    Household { phone, phone_group, laptop, laptop_group }
}

/// Sends `payload` from one household device to the other and decodes it
/// there, with the sender's leaf as MLS authenticated it.
fn carry(from: (&mut DeviceGroup, &Device), to: (&mut DeviceGroup, &Device), payload: &Payload) -> (u32, Payload) {
    let msg = from.0.encrypt(&from.1.provider, &from.1.leaf, &payload.encode().unwrap()).unwrap();
    match to.0.process(&to.1.provider, &msg, TODAY).unwrap() {
        GroupEvent::Application { sender_leaf, data, .. } => (sender_leaf, Payload::decode(&data).unwrap()),
        other => panic!("{other:?}"),
    }
}

fn welcome_entry(id: GroupId) -> WelcomeEntry {
    let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: 1 };
    let sealed = bundle::seal(BundleKind::Welcome, b"welcome", audience, NOW_MS).unwrap();
    WelcomeEntry { group_id: id, welcome: sealed.carried(ReplicaIndex::new(0)).unwrap() }
}

#[test]
fn a_paired_device_joins_each_conversation_through_the_household() {
    let mut h = household();
    let mut convs: Vec<Conversation> = (0..3).map(|_| conversation(&h.phone)).collect();
    let mut issuer = Issuer::new();
    for c in &convs {
        issuer.hold(c.id, Roster::OneToOne, IdentityKey::from_bytes(&c.ck_alice.to_bytes()).unwrap());
    }

    let offers = issuer.conversations();
    assert_eq!(offers.len(), 1);
    let (_, offer) = carry((&mut h.phone_group, &h.phone), (&mut h.laptop_group, &h.laptop), &offers[0]);
    let (mut laptop, requests) = Enrollee::request(&[offer]).unwrap();
    assert_eq!(laptop.waiting(), 3);
    let (requester, request) = carry((&mut h.laptop_group, &h.laptop), (&mut h.phone_group, &h.phone), &requests[0]);
    assert_eq!(requester, h.laptop_group.own_leaf());
    let certs = issuer.certify(DeviceId::at(&h.phone_group, requester).unwrap(), &request, TODAY).unwrap();
    let (_, certs) = carry((&mut h.phone_group, &h.phone), (&mut h.laptop_group, &h.laptop), &certs);
    assert_eq!(laptop.accept(&certs, TODAY), Ok(3));
    assert_eq!(laptop.waiting(), 0);

    let offers = laptop.key_packages(&h.laptop.provider).unwrap();
    let (_, Payload::KeyPackages(kps)) = carry((&mut h.laptop_group, &h.laptop), (&mut h.phone_group, &h.phone), &offers[0]) else {
        panic!("key packages expected")
    };
    let mut sponsor = Sponsor::new();
    let mut welcomes = Vec::new();
    for c in &mut convs {
        let offer = kps.iter().find(|k| k.group_id == c.id).unwrap();
        let kp = sponsor.check(&h.phone.provider, &c.phone, &c.ck_alice.public(), offer, TODAY).unwrap();
        let add = sponsor.add(&h.phone.provider, &mut c.phone, &c.phone_leaf, &kp).unwrap();
        assert!(matches!(
            c.contact_group.process(&c.contact.provider, &add.proposal, TODAY).unwrap(),
            GroupEvent::ProposalQueued { .. }
        ));
        assert!(matches!(
            c.contact_group.process(&c.contact.provider, &add.commit, TODAY).unwrap(),
            GroupEvent::CommitMerged { removed_self: false, .. }
        ));
        c.phone.merge_pending(&h.phone.provider).unwrap();
        welcomes.push((c.id, add.welcome));
    }
    assert_eq!(sponsor.refusals().total(), 0);

    let joined = laptop.join(&h.laptop.provider, &welcomes, TODAY);
    for ((id, group), c) in joined.into_iter().zip(&mut convs) {
        assert_eq!(id, c.id);
        let (mut group, leaf) = group.unwrap();
        assert_eq!(c.contact_group.leaves().len(), 3);
        let msg = group.encrypt(&h.laptop.provider, &leaf, b"from the laptop").unwrap();
        match c.contact_group.process(&c.contact.provider, &msg, TODAY).unwrap() {
            GroupEvent::Application { data, .. } => assert_eq!(data, b"from the laptop"),
            other => panic!("{other:?}"),
        }
        let reply = c.contact_group.encrypt(&c.contact.provider, &c.contact.leaf, b"hello laptop").unwrap();
        match group.process(&h.laptop.provider, &reply, TODAY).unwrap() {
            GroupEvent::Application { data, .. } => assert_eq!(data, b"hello laptop"),
            other => panic!("{other:?}"),
        }
        // The laptop's leaf names Alice's contact key of this conversation
        // only: a key drawn for this conversation, certified for it.
        assert_eq!(c.contact_group.leaves_of(&c.ck_alice.public()).len(), 2);
    }
    assert_eq!(laptop.refusals().total(), 0);
}

#[test]
fn replayed_unknown_and_excess_key_requests_are_refused_whole() {
    let h = household();
    let c = conversation(&h.phone);
    let mut issuer = Issuer::new();
    issuer.hold(c.id, Roster::OneToOne, IdentityKey::from_bytes(&c.ck_alice.to_bytes()).unwrap());
    let laptop_leaf = DeviceId::of_key(h.laptop.leaf.signature_public());
    let other = DeviceId::of_key(&[2; 32]);
    let (_, requests) = Enrollee::request(&issuer.conversations()).unwrap();
    issuer.certify(laptop_leaf, &requests[0], TODAY).unwrap();

    // The same request again (a member replaying it): refused.
    assert_eq!(issuer.certify(laptop_leaf, &requests[0], TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));
    // Fresh keys from the same device on the same day: refused.
    let (_, again) = Enrollee::request(&issuer.conversations()).unwrap();
    assert_eq!(issuer.certify(laptop_leaf, &again[0], TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::DailyBudget)));
    // The next day it may renew.
    assert!(issuer.certify(laptop_leaf, &again[0], TODAY + 1).is_ok());
    // Once its certificate can no longer be presented, a key is forgotten:
    // the record stays bounded.
    assert!(issuer.certify(laptop_leaf, &requests[0], TODAY + CERT_VALIDITY_DAYS + 1).is_ok());

    // A conversation this phone does not hold, alone or next to a good one.
    let key = LeafKey::generate().unwrap();
    let stranger = KeyEntry { group_id: GroupId::from_bytes([9; 32]), device_key: key.public().to_vec() };
    assert_eq!(issuer.certify(other, &Payload::KeyRequest(vec![stranger.clone()]), TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::UnknownConversation)));
    let good = KeyEntry { group_id: c.id, device_key: LeafKey::generate().unwrap().public().to_vec() };
    assert_eq!(
        issuer.certify(other, &Payload::KeyRequest(vec![good.clone(), stranger]), TODAY).err(),
        Some(CertifyError::Refused(EnrolRefusal::UnknownConversation))
    );
    let twice = KeyEntry { group_id: c.id, device_key: LeafKey::generate().unwrap().public().to_vec() };
    assert_eq!(
        issuer.certify(other, &Payload::KeyRequest(vec![good.clone(), twice]), TODAY).err(),
        Some(CertifyError::Refused(EnrolRefusal::DuplicateConversation))
    );
    // Nothing was certified by the refused requests: the good key still
    // passes on its own.
    assert!(issuer.certify(other, &Payload::KeyRequest(vec![good]), TODAY).is_ok());
    assert_eq!(issuer.certify(other, &Payload::KeyPackages(vec![]), TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::WrongStep)));

    let r = issuer.refusals();
    assert_eq!(
        (r.of(EnrolRefusal::ReplayedKey), r.of(EnrolRefusal::DailyBudget), r.of(EnrolRefusal::UnknownConversation)),
        (1, 1, 2)
    );
    assert_eq!((r.of(EnrolRefusal::DuplicateConversation), r.of(EnrolRefusal::WrongStep)), (1, 1));
}

/// After a rotation of the contact key, a sibling device asks for its
/// leaf key to be certified again under the new key: granted once per
/// rotation, for the device it was issued to; every other replay stays
/// refused, across a restart too.
#[test]
fn a_rotated_sibling_is_certified_again_under_the_current_key_once() {
    let h = household();
    let c = conversation(&h.phone);
    let mut issuer = Issuer::new();
    issuer.hold(c.id, Roster::OneToOne, IdentityKey::from_bytes(&c.ck_alice.to_bytes()).unwrap());
    let laptop = DeviceId::of_key(h.laptop.leaf.signature_public());
    let other = DeviceId::of_key(&[2; 32]);
    let (_, requests) = Enrollee::request(&issuer.conversations()).unwrap();
    issuer.certify(laptop, &requests[0], TODAY).unwrap();
    let Payload::KeyRequest(keys) = &requests[0] else { panic!("key request expected") };
    let again = Payload::Recertify(keys.clone());

    // Not rotated yet: the key already holds a certificate of this key.
    assert_eq!(issuer.recertify(laptop, &again, TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));

    let ck2 = IdentityKey::generate().unwrap();
    issuer.hold(c.id, Roster::OneToOne, IdentityKey::from_bytes(&ck2.to_bytes()).unwrap());
    // Another device, or a key never certified, gets nothing.
    assert_eq!(issuer.recertify(other, &again, TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::UnknownKey)));
    let fresh = Payload::Recertify(vec![KeyEntry { group_id: c.id, device_key: LeafKey::generate().unwrap().public().to_vec() }]);
    assert_eq!(issuer.recertify(laptop, &fresh, TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::UnknownKey)));
    // A key request, not a recertification, for the same key: a replay.
    assert_eq!(issuer.certify(laptop, &requests[0], TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));

    let Payload::Certificates(certs) = issuer.recertify(laptop, &again, TODAY + 1).unwrap() else { panic!("certificates expected") };
    let m = verify_member_credential(&certs[0].credential, &keys[0].device_key, c.id.as_bytes(), TODAY + 1).unwrap();
    assert_eq!((m.contact_key, m.role), (ck2.public(), DeviceRole::Ordinary));

    // The same request again, the next day, or after a restart.
    assert_eq!(issuer.recertify(laptop, &again, TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));
    assert_eq!(issuer.recertify(laptop, &again, TODAY + 2).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));
    let mut restarted = Issuer::from_records(&issuer.records().unwrap()).unwrap();
    restarted.hold(c.id, Roster::OneToOne, IdentityKey::from_bytes(&ck2.to_bytes()).unwrap());
    assert_eq!(restarted.recertify(laptop, &again, TODAY + 2).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));

    // A second rotation: once more.
    let ck3 = IdentityKey::generate().unwrap();
    restarted.hold(c.id, Roster::OneToOne, IdentityKey::from_bytes(&ck3.to_bytes()).unwrap());
    assert!(restarted.recertify(laptop, &again, TODAY + 2).is_ok());
    assert_eq!(restarted.recertify(laptop, &again, TODAY + 2).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));
    assert_eq!(restarted.recertify(laptop, &requests[0], TODAY + 2).err(), Some(CertifyError::Refused(EnrolRefusal::WrongStep)));
    assert_eq!(issuer.refusals().of(EnrolRefusal::UnknownKey), 2);
}

#[test]
fn the_new_device_keeps_only_certificates_it_asked_for() {
    let h = household();
    let a = conversation(&h.phone);
    let b = conversation(&h.phone);
    let mut issuer = Issuer::new();
    issuer.hold(a.id, Roster::OneToOne, IdentityKey::from_bytes(&a.ck_alice.to_bytes()).unwrap());
    issuer.hold(b.id, Roster::OneToOne, IdentityKey::from_bytes(&b.ck_alice.to_bytes()).unwrap());
    let (mut laptop, requests) = Enrollee::request(&issuer.conversations()).unwrap();
    let Payload::Certificates(good) = issuer.certify(DeviceId::of_key(&[1; 32]), &requests[0], TODAY).unwrap() else {
        panic!("certificates expected")
    };
    let for_a = good.iter().find(|c| c.group_id == a.id).unwrap().clone();
    let for_b = good.iter().find(|c| c.group_id == b.id).unwrap().clone();

    let Payload::KeyRequest(keys) = &requests[0] else { panic!("key request expected") };
    let key_a = keys.iter().find(|k| k.group_id == a.id).unwrap().device_key.clone();
    let thief = IdentityKey::generate().unwrap();
    let other_key = LeafKey::generate().unwrap();
    let cert = |ck: &IdentityKey, group: GroupId, key: &[u8], role: DeviceRole, day: u32| CertEntry {
        group_id: group,
        credential: member_credential(&ck.public(), &DeviceConvCert::issue(ck, *group.as_bytes(), key, role, day).unwrap()),
    };
    let hostile = vec![
        // For a conversation never offered.
        cert(&a.ck_alice, GroupId::from_bytes([3; 32]), other_key.public(), DeviceRole::Ordinary, TODAY),
        // A's certificate presented as B's.
        CertEntry { group_id: b.id, credential: for_a.credential.clone() },
        // Signed by another contact key than the one offered with A.
        cert(&thief, a.id, other_key.public(), DeviceRole::Ordinary, TODAY),
        // For another signature key than the one drawn.
        cert(&a.ck_alice, a.id, other_key.public(), DeviceRole::Ordinary, TODAY),
        // Expired by the time it arrives.
        cert(&a.ck_alice, a.id, &key_a, DeviceRole::Ordinary, TODAY - 91),
    ];
    assert_eq!(laptop.accept(&Payload::Certificates(hostile), TODAY), Ok(0));
    assert_eq!(laptop.waiting(), 2);
    let r = laptop.refusals();
    assert_eq!(r.of(EnrolRefusal::Unrequested), 1);
    assert_eq!(r.of(EnrolRefusal::BadCertificate(CertFault::WrongGroup)), 1);
    assert_eq!(r.of(EnrolRefusal::BadCertificate(CertFault::WrongKey)), 2);
    assert_eq!(r.of(EnrolRefusal::BadCertificate(CertFault::Expired)), 1);

    // An authority certificate for the drawn key: the role is the
    // household's to give, not the issuer's to slip in.
    let promoted = cert(&a.ck_alice, a.id, &key_a, DeviceRole::Authority, TODAY);
    let thief_signed = cert(&thief, a.id, &key_a, DeviceRole::Ordinary, TODAY);
    assert_eq!(laptop.accept(&Payload::Certificates(vec![promoted, thief_signed]), TODAY), Ok(0));
    assert_eq!(laptop.refusals().of(EnrolRefusal::BadCertificate(CertFault::ForeignIdentity)), 2);

    assert_eq!(laptop.accept(&Payload::Certificates(vec![for_a, for_b]), TODAY), Ok(2));
    assert_eq!(laptop.waiting(), 0);
    assert_eq!(laptop.accept(&Payload::Conversations(vec![]), TODAY), Err(EnrolRefusal::WrongStep));

    // A Welcome for a conversation it never asked to join.
    let stray = laptop.join(&h.laptop.provider, &[(GroupId::from_bytes([3; 32]), vec![1, 2, 3])], TODAY);
    assert_eq!(stray[0].1.as_ref().err(), Some(&EnrolRefusal::Unrequested));
    let junk = laptop.join(&h.laptop.provider, &[(a.id, vec![1, 2, 3])], TODAY);
    assert_eq!(junk[0].1.as_ref().err(), Some(&EnrolRefusal::Malformed));
}

#[test]
fn sponsors_refuse_stale_foreign_and_replayed_key_packages() {
    let h = household();
    let mut c = conversation(&h.phone);
    let own = c.ck_alice.public();
    let mut sponsor = Sponsor::new();
    let offer = |leaf: &DeviceLeaf, provider: &Provider, id: GroupId| KeyPackageEntry {
        group_id: id,
        key_package: leaf.key_package(provider).unwrap(),
    };
    let laptop = Provider::default();

    // Certificate expired since the KeyPackage was made.
    let old = conversation_leaf(&c.ck_alice, *c.id.as_bytes(), DeviceRole::Ordinary, TODAY - 100);
    assert_eq!(
        sponsor.check(&h.phone.provider, &c.phone, &own, &offer(&old, &laptop, c.id), TODAY).err(),
        Some(EnrolRefusal::Refused(Refusal::Cert(CertFault::Expired)))
    );
    // Made for another conversation, offered for this one.
    let elsewhere = conversation_leaf(&c.ck_alice, [5; 32], DeviceRole::Ordinary, TODAY);
    assert_eq!(
        sponsor.check(&h.phone.provider, &c.phone, &own, &offer(&elsewhere, &laptop, c.id), TODAY).err(),
        Some(EnrolRefusal::Refused(Refusal::Cert(CertFault::WrongGroup)))
    );
    // Labelled for another conversation than the sponsor's group.
    let fine = conversation_leaf(&c.ck_alice, *c.id.as_bytes(), DeviceRole::Ordinary, TODAY);
    assert_eq!(
        sponsor.check(&h.phone.provider, &c.phone, &own, &offer(&fine, &laptop, GroupId::from_bytes([5; 32])), TODAY).err(),
        Some(EnrolRefusal::Unrequested)
    );
    // A device of the contact, offered to Alice's sponsor.
    let ck_contact = IdentityKey::generate().unwrap();
    let theirs = conversation_leaf(&ck_contact, *c.id.as_bytes(), DeviceRole::Ordinary, TODAY);
    assert_eq!(
        sponsor.check(&h.phone.provider, &c.phone, &own, &offer(&theirs, &laptop, c.id), TODAY).err(),
        Some(EnrolRefusal::ForeignDevice)
    );
    let mut garbage = offer(&fine, &laptop, c.id);
    garbage.key_package.truncate(100);
    assert_eq!(sponsor.check(&h.phone.provider, &c.phone, &own, &garbage, TODAY).err(), Some(EnrolRefusal::Malformed));

    // The good one is added; offered again afterwards, it is stale.
    let good = offer(&fine, &laptop, c.id);
    let kp = sponsor.check(&h.phone.provider, &c.phone, &own, &good, TODAY).unwrap();
    let add = sponsor.add(&h.phone.provider, &mut c.phone, &c.phone_leaf, &kp).unwrap();
    c.contact_group.process(&c.contact.provider, &add.proposal, TODAY).unwrap();
    c.contact_group.process(&c.contact.provider, &add.commit, TODAY).unwrap();
    c.phone.merge_pending(&h.phone.provider).unwrap();
    assert_eq!(sponsor.check(&h.phone.provider, &c.phone, &own, &good, TODAY).err(), Some(EnrolRefusal::AlreadyMember));
    let r = sponsor.refusals();
    assert_eq!(r.total(), 6);
    assert_eq!(r.of(EnrolRefusal::AlreadyMember), 1);

    // The contact cannot add a device certified by Alice's contact key:
    // every member refuses the proposal.
    let planted = conversation_leaf(&c.ck_alice, *c.id.as_bytes(), DeviceRole::Ordinary, TODAY);
    let planted_kp = validate_key_package(&c.contact.provider, &planted.key_package(&laptop).unwrap(), Roster::OneToOne, c.id.as_bytes(), TODAY)
        .unwrap()
        .0;
    let proposal = c.contact_group.propose_add(&c.contact.provider, &c.contact.leaf, &planted_kp).unwrap();
    assert_eq!(
        c.phone.process(&h.phone.provider, &proposal, TODAY).err(),
        Some(super::group::HouseholdError::Refused(Refusal::Policy(PolicyFault::ForeignDevice)))
    );
}

#[test]
fn payloads_round_trip_and_hostile_bytes_are_refused() {
    let id = GroupId::from_bytes([1; 32]);
    let key = LeafKey::generate().unwrap();
    let ck = IdentityKey::generate().unwrap();
    let cert = DeviceConvCert::issue(&ck, *id.as_bytes(), key.public(), DeviceRole::Ordinary, TODAY).unwrap();
    let payloads = vec![
        Payload::Conversations(vec![ConversationEntry { group_id: id, contact_key: ck.public(), roster: Roster::Group }]),
        Payload::KeyRequest(vec![KeyEntry { group_id: id, device_key: key.public().to_vec() }]),
        Payload::Certificates(vec![CertEntry { group_id: id, credential: member_credential(&ck.public(), &cert) }]),
        Payload::KeyPackages(vec![KeyPackageEntry { group_id: id, key_package: vec![7; 100] }]),
        Payload::Welcomes(vec![welcome_entry(id)]),
        Payload::PoolRequest(vec![key.public().to_vec()]),
        Payload::PoolGrant(vec![PoolEntry { secret: [4; 32], credential: member_credential(&ck.public(), &cert) }]),
        Payload::PoolUsed(vec![id]),
        Payload::Recertify(vec![KeyEntry { group_id: id, device_key: key.public().to_vec() }]),
    ];
    for p in &payloads {
        let bytes = p.encode().unwrap();
        assert_eq!(&Payload::decode(&bytes).unwrap(), p);
        for cut in [0, 1, 3, 4, bytes.len() - 1] {
            assert_eq!(Payload::decode(&bytes[..cut]).err(), Some(CoreError::Invalid), "{cut} of {}", bytes.len());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(Payload::decode(&longer).err(), Some(CoreError::Invalid));
        let mut version = bytes.clone();
        version[0] = 2;
        assert_eq!(Payload::decode(&version).err(), Some(CoreError::Invalid));
        let mut zero = bytes.clone();
        zero[2..4].copy_from_slice(&[0, 0]);
        assert_eq!(Payload::decode(&zero).err(), Some(CoreError::Invalid));
        let mut many = bytes.clone();
        many[2..4].copy_from_slice(&u16::try_from(MAX_BATCH + 1).unwrap().to_be_bytes());
        assert_eq!(Payload::decode(&many).err(), Some(CoreError::Invalid));
    }
    for tag in [0u8, 10, 255] {
        let mut b = payloads[0].encode().unwrap();
        b[1] = tag;
        assert_eq!(Payload::decode(&b).err(), Some(CoreError::Invalid));
    }
    // An announced KeyPackage length past the bound, or zero.
    let mut b = payloads[3].encode().unwrap();
    b[36..40].copy_from_slice(&u32::try_from(MAX_KEY_PACKAGE_LEN + 1).unwrap().to_be_bytes());
    assert_eq!(Payload::decode(&b).err(), Some(CoreError::Invalid));
    b[36..40].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(Payload::decode(&b).err(), Some(CoreError::Invalid));
    // An inline Welcome is refused both ways.
    let inline = Payload::Welcomes(vec![WelcomeEntry { group_id: id, welcome: Carried::Inline(vec![1; 10]) }]);
    assert_eq!(inline.encode().err(), Some(CoreError::Invalid));
    let mut b = payloads[4].encode().unwrap();
    let carried = Carried::Inline(vec![1; 10]).encode();
    b.truncate(36);
    b.extend_from_slice(&u32::try_from(carried.len()).unwrap().to_be_bytes());
    b.extend_from_slice(&carried);
    assert_eq!(Payload::decode(&b).err(), Some(CoreError::Invalid));
    // Wrong fixed sizes are refused at encoding.
    assert!(Payload::KeyRequest(vec![KeyEntry { group_id: id, device_key: vec![1; 32] }]).encode().is_err());
    assert!(Payload::Certificates(vec![CertEntry { group_id: id, credential: vec![1; 32] }]).encode().is_err());
    assert!(Payload::KeyPackages(vec![]).encode().is_err());
    let full = Payload::Conversations(vec![ConversationEntry { group_id: id, contact_key: [0; 32], roster: Roster::OneToOne }; MAX_BATCH + 1]);
    assert!(full.encode().is_err());
    // A conversation of an unknown kind, or offered as a household.
    let mut b = payloads[0].encode().unwrap();
    let last = b.len() - 1;
    b[last] = 3;
    assert_eq!(Payload::decode(&b).err(), Some(CoreError::Invalid));
    let household = Payload::Conversations(vec![ConversationEntry { group_id: id, contact_key: [0; 32], roster: Roster::Household { identity_key: [0; 32] } }]);
    assert!(household.encode().is_err());
    assert!(Payload::PoolRequest(vec![vec![1; 32]]).encode().is_err());
    assert!(Payload::PoolGrant(vec![PoolEntry { secret: [0; 32], credential: vec![1; 32] }]).encode().is_err());
}

#[test]
fn spread_adds_fall_within_six_hours() {
    assert_eq!(add_time(NOW_MS, Urgency::Now).unwrap(), NOW_MS);
    let times: Vec<u64> = (0..2_000).map(|_| add_time(NOW_MS, Urgency::Spread).unwrap() - NOW_MS).collect();
    assert!(times.iter().all(|&t| t < ADD_JITTER_MS));
    // Uniform enough that a member cannot expect the add near the pairing:
    // about a quarter in each quarter (binomial, 2 000 draws).
    for q in 0..4 {
        let n = times.iter().filter(|&&t| t / (ADD_JITTER_MS / 4) == q).count();
        assert!((400..=600).contains(&n), "quarter {q}: {n}");
    }
}

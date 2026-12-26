use super::cert::{member_credential, CertFault, DeviceConvCert, DeviceRole, CERT_VALIDITY_DAYS};
use super::delegate::{
    delegated_contact_key, Acceptance, Capability, Delegate, Delegation, Delegator, QueueReason, UseEntry, CAPABILITY_DAYS, CAPABILITY_LEN,
    MAX_ACCEPTANCES,
};
use super::enrol::{CertifyError, DeviceId, EnrolRefusal, GroupId, Issuer, Payload};
use super::enrol_tests::{conversation_leaf, TODAY};
use super::group::{validate_key_package, DeviceGroup, GroupEvent, LeafKey, Roster};
use super::restore::{contact_key_for, restored_leaf, Restorer};
use crate::mls::Provider;
use crate::sig::IdentityKey;
use crate::ktmap::KtMap;
use crate::translog::{contact_key_revocation, verify_contact_key_revocation, KT_REVOKED};
use crate::{kdf, CoreError};

struct Household {
    ik: IdentityKey,
    laptop: DeviceId,
    authority: Delegator,
    delegate: Delegate,
}

fn household(uses: u8) -> Household {
    let ik = IdentityKey::generate().unwrap();
    let laptop = DeviceId::of_key(LeafKey::generate().unwrap().public());
    let mut authority = Delegator::new();
    let mut delegate = Delegate::new(laptop, ik.public());
    let grant = authority.grant(&ik, laptop, uses, TODAY).unwrap();
    delegate.take_grant(Delegation::decode(&grant.encode().unwrap()).unwrap(), TODAY).unwrap();
    Household { ik, laptop, authority, delegate }
}

fn minted(a: Acceptance) -> super::delegate::Minted {
    match a {
        Acceptance::Minted(m) => m,
        Acceptance::Queued(r) => panic!("queued: {r:?}"),
    }
}

fn reported(d: &mut Delegate) -> Delegation {
    let mut all = d.reports();
    assert_eq!(all.len(), 1);
    Delegation::decode(&all.remove(0).encode().unwrap()).unwrap()
}

fn group_id() -> GroupId {
    GroupId::from_bytes(kdf::random().unwrap())
}

#[test]
fn an_ordinary_device_accepts_an_invitation_with_no_authority_online() {
    let mut h = household(2);
    assert_eq!(h.delegate.left(TODAY), 2);

    // Bob created a 1:1 under an id derived from his invitation secret.
    let id: [u8; 32] = kdf::random().unwrap();
    let ck_bob = IdentityKey::generate().unwrap();
    let bob = Provider::default();
    let bob_leaf = conversation_leaf(&ck_bob, id, DeviceRole::Authority, TODAY);
    let mut bob_group = DeviceGroup::create(&bob, &bob_leaf, Roster::OneToOne, id).unwrap();

    let m = minted(h.delegate.accept(GroupId::from_bytes(id), Roster::OneToOne, TODAY).unwrap());
    assert_eq!(h.delegate.left(TODAY), 1);
    let laptop = Provider::default();
    let kp = validate_key_package(&bob, &m.leaf.key_package(&laptop).unwrap(), Roster::OneToOne, &id, TODAY).unwrap().0;
    let (_, welcome) = bob_group.add(&bob, &bob_leaf, &[kp]).unwrap();
    bob_group.merge_pending(&bob).unwrap();
    let mut laptop_group = DeviceGroup::join(&laptop, &welcome, Roster::OneToOne, TODAY).unwrap();
    let hello = laptop_group.encrypt(&laptop, &m.leaf, b"hello").unwrap();
    assert!(matches!(bob_group.process(&bob, &hello, TODAY).unwrap(), GroupEvent::Application { data, .. } if data == b"hello"));

    // The household learns of the use; the authority device derives the
    // same contact key, so it can bring the user's other devices in.
    let report = reported(&mut h.delegate);
    let outcome = h.authority.record_use(&h.ik, h.laptop, &report, TODAY + 3).unwrap();
    assert!(outcome.refused.is_empty());
    let [(g, roster, ck)] = &outcome.held[..] else { panic!("one conversation held") };
    assert_eq!((*g.as_bytes(), *roster, ck.public()), (id, Roster::OneToOne, m.contact_key));
    let Delegation::Used(entries) = &report else { panic!() };
    assert_eq!(delegated_contact_key(&h.ik, &entries[0].capability, 0).unwrap().public(), m.contact_key);
}

#[test]
fn a_restore_from_the_words_keeps_a_delegated_contact_key() {
    let mut h = household(1);
    let id: [u8; 32] = kdf::random().unwrap();
    let ck_bob = IdentityKey::generate().unwrap();
    let bob = Provider::default();
    let bob_leaf = conversation_leaf(&ck_bob, id, DeviceRole::Authority, TODAY);
    let mut bob_group = DeviceGroup::create(&bob, &bob_leaf, Roster::OneToOne, id).unwrap();
    let m = minted(h.delegate.accept(GroupId::from_bytes(id), Roster::OneToOne, TODAY).unwrap());
    let laptop = Provider::default();
    let kp = validate_key_package(&bob, &m.leaf.key_package(&laptop).unwrap(), Roster::OneToOne, &id, TODAY).unwrap().0;
    bob_group.add(&bob, &bob_leaf, &[kp]).unwrap();
    bob_group.merge_pending(&bob).unwrap();

    // The laptop is lost. The usual contact key of the conversation is a
    // stranger to Bob; the delegated one, kept in the backup, is not.
    let day = TODAY + 1;
    let gid = GroupId::from_bytes(id);
    let mut restorer = Restorer::new();
    let (usual, usual_ck) = restored_leaf(&h.ik, &gid, None, day).unwrap();
    assert_ne!(usual_ck, m.contact_key);
    let fresh = Provider::default();
    let kp = usual.key_package(&fresh).unwrap();
    assert_eq!(restorer.check(&bob, &bob_group, &kp, day).err(), Some(EnrolRefusal::ForeignDevice));

    let (leaf, ck) = restored_leaf(&h.ik, &gid, Some((m.capability, m.index)), day).unwrap();
    assert_eq!(ck, m.contact_key);
    let restored = Provider::default();
    let kp = leaf.key_package(&restored).unwrap();
    let (kp, old) = restorer.check(&bob, &bob_group, &kp, day).unwrap();
    assert_eq!(old, bob_group.leaves_of(&m.contact_key));
    let r = restorer.replace(&bob, &mut bob_group, &bob_leaf, kp, old).unwrap();
    bob_group.merge_pending(&bob).unwrap();
    let mut back = DeviceGroup::join(&restored, &r.welcome, Roster::OneToOne, day).unwrap();
    let msg = back.encrypt(&restored, &leaf, b"back").unwrap();
    assert!(matches!(bob_group.process(&bob, &msg, day).unwrap(), GroupEvent::Application { data, .. } if data == b"back"));
    assert_eq!(restorer.refusals().total(), 1);
}

#[test]
fn an_exhausted_capability_queues_until_an_authority_device_answers() {
    let mut h = household(1);
    minted(h.delegate.accept(group_id(), Roster::OneToOne, TODAY).unwrap());
    let report = reported(&mut h.delegate);

    let queued_id = group_id();
    assert!(matches!(h.delegate.accept(queued_id, Roster::Group, TODAY).unwrap(), Acceptance::Queued(QueueReason::Exhausted)));
    assert_eq!(h.delegate.queued(), 1);

    // A use past the capability's count is refused before any signature.
    let Delegation::Used(mut entries) = report else { panic!() };
    let used = entries.remove(0);
    let past = UseEntry { index: 1, group_id: queued_id, ..used.clone() };
    let past_key = kdf::sha256(&[past.device_key.as_slice()]);
    let outcome = h.authority.record_use(&h.ik, h.laptop, &Delegation::Used(vec![used, past]), TODAY).unwrap();
    assert_eq!(outcome.held.len(), 1);
    assert_eq!(outcome.refused, vec![(queued_id, past_key, EnrolRefusal::Exhausted)]);
    assert_eq!(h.authority.refusals().of(EnrolRefusal::Exhausted), 1);

    // The authority device comes online and serves the queue under the
    // conversation's usual contact key.
    let mut issuer = Issuer::new();
    let request = Delegation::decode(&h.delegate.queued_requests()[0].encode().unwrap()).unwrap();
    let certs = h.authority.serve_queued(&h.ik, &mut issuer, h.laptop, &request, TODAY + 1).unwrap();
    let Payload::Certificates(c) = &certs else { panic!("certificates expected") };
    assert_eq!(c[0].credential[..32], contact_key_for(&h.ik, &queued_id).unwrap().public());
    let ready = h.delegate.take_certificates(&certs, TODAY + 1).unwrap();
    let [(g, roster, leaf)] = &ready[..] else { panic!("one leaf") };
    assert_eq!((*g, *roster), (queued_id, Roster::Group));
    validate_key_package(&Provider::default(), &leaf.group_key_package(&Provider::default(), "").unwrap(), Roster::Group, queued_id.as_bytes(), TODAY + 1).unwrap();
    assert_eq!(h.delegate.queued(), 0);
    // The same queue served again: the issuer's replay check holds.
    assert_eq!(h.authority.serve_queued(&h.ik, &mut issuer, h.laptop, &request, TODAY + 1).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));
}

#[test]
fn an_expired_capability_queues_and_late_mints_are_refused() {
    let mut h = household(2);
    let expires = TODAY + CAPABILITY_DAYS;
    minted(h.delegate.accept(group_id(), Roster::OneToOne, expires).unwrap());
    assert_eq!(h.delegate.left(expires + 1), 0);
    assert!(matches!(h.delegate.accept(group_id(), Roster::OneToOne, expires + 1).unwrap(), Acceptance::Queued(QueueReason::Expired)));
    // Minted on the last day, reported later: accepted.
    let report = reported(&mut h.delegate);
    assert_eq!(h.authority.record_use(&h.ik, h.laptop, &report, expires + 5).unwrap().held.len(), 1);

    // A device with a clock set back mints after expiry anyway: the
    // certificate says when it was minted.
    let Delegation::Used(entries) = &report else { panic!() };
    let late = forge_use(&h.ik, entries[0].capability, 1, expires + 1);
    let outcome = h.authority.record_use(&h.ik, h.laptop, &Delegation::Used(vec![late]), expires + 1).unwrap();
    assert_eq!(outcome.refused[0].2, EnrolRefusal::CapabilityExpired);
    assert!(outcome.held.is_empty());

    // An expired capability is not taken at all.
    let mut fresh = Delegate::new(h.laptop, h.ik.public());
    let grant = h.authority.grant(&h.ik, h.laptop, 1, TODAY).unwrap();
    assert_eq!(fresh.take_grant(grant, expires + 1).err(), Some(EnrolRefusal::CapabilityExpired));
}

/// A use minted by whoever holds the delegated key `index`.
fn forge_use(ik: &IdentityKey, capability: super::delegate::CapabilityId, index: u8, day: u32) -> UseEntry {
    let ck = delegated_contact_key(ik, &capability, index).unwrap();
    let key = LeafKey::generate().unwrap();
    let g = group_id();
    let cert = DeviceConvCert::issue(&ck, *g.as_bytes(), key.public(), DeviceRole::Ordinary, day).unwrap();
    UseEntry { capability, index, group_id: g, roster: Roster::OneToOne, device_key: key.public().to_vec(), credential: member_credential(&ck.public(), &cert) }
}

#[test]
fn a_withdrawn_capability_or_a_removed_device_mints_nothing_accepted() {
    let mut h = household(3);
    let first = minted(h.delegate.accept(group_id(), Roster::OneToOne, TODAY).unwrap());
    let before = reported(&mut h.delegate);
    assert_eq!(h.authority.record_use(&h.ik, h.laptop, &before, TODAY).unwrap().held.len(), 1);

    // The device mints once more while offline, then the capability is
    // withdrawn: that use is refused and names the leaf it planted.
    let offline_id = group_id();
    let offline = minted(h.delegate.accept(offline_id, Roster::OneToOne, TODAY).unwrap());
    let late = reported(&mut h.delegate);
    let Delegation::Used(entries) = &before else { panic!() };
    let withdraw = h.authority.withdraw(entries[0].capability).unwrap();
    let outcome = h.authority.record_use(&h.ik, h.laptop, &late, TODAY).unwrap();
    assert_eq!(outcome.refused, vec![(offline_id, kdf::sha256(&[offline.leaf.signature_public()]), EnrolRefusal::Withdrawn)]);

    // Once told, the device queues.
    h.delegate.withdrawn(&Delegation::decode(&withdraw.encode().unwrap()).unwrap()).unwrap();
    assert!(matches!(h.delegate.accept(group_id(), Roster::OneToOne, TODAY).unwrap(), Acceptance::Queued(QueueReason::NoCapability)));

    // A stolen device: its accepted conversations are listed for removal
    // and it gets no new capability.
    let leaves = h.authority.revoke_device(h.laptop, TODAY);
    let Delegation::Used(e) = &before else { panic!() };
    assert_eq!(leaves, vec![(e[0].group_id, kdf::sha256(&[first.leaf.signature_public()]))]);
    assert_eq!(h.authority.grant(&h.ik, h.laptop, 1, TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::Revoked)));
    let mut issuer = Issuer::new();
    let queued = h.delegate.queued_requests().remove(0);
    assert_eq!(h.authority.serve_queued(&h.ik, &mut issuer, h.laptop, &queued, TODAY).err(), Some(CertifyError::Refused(EnrolRefusal::Revoked)));
}

/// A stolen device: the authority signs a revocation of each delegated
/// key of each of its capabilities, which a contact finds in the
/// key-transparency map under the key of a certificate the thief minted.
#[test]
fn a_removed_device_s_delegated_keys_are_revoked_in_the_map() {
    let mut h = household(2);
    let renewal = h.authority.grant(&h.ik, h.laptop, 3, TODAY).unwrap();
    let Delegation::Grant { capability: renewed, .. } = &renewal else { panic!("grant expected") };
    let tablet = DeviceId::of_key(LeafKey::generate().unwrap().public());
    let Delegation::Grant { capability: other, .. } = h.authority.grant(&h.ik, tablet, 1, TODAY).unwrap() else { panic!("grant expected") };
    let stolen = minted(h.delegate.accept(group_id(), Roster::OneToOne, TODAY).unwrap());
    assert!(h.authority.revocations(&h.ik, h.laptop).unwrap().is_empty(), "nothing before the device is revoked");

    h.authority.revoke_device(h.laptop, TODAY);
    let revocations = h.authority.revocations(&h.ik, h.laptop).unwrap();
    assert_eq!(revocations.len(), 2 + 3);
    let mut map = KtMap::default();
    for r in &revocations {
        map.insert(&verify_contact_key_revocation(&r.contact_key, &r.signature).unwrap(), &KT_REVOKED).unwrap();
    }
    assert!(revocations.iter().any(|r| r.contact_key == stolen.contact_key));
    for index in 0..3 {
        let key = delegated_contact_key(&h.ik, &renewed.id, index).unwrap().public();
        assert!(revocations.iter().any(|r| r.contact_key == key));
    }
    let untouched = delegated_contact_key(&h.ik, &other.id, 0).unwrap().public();
    assert!(revocations.iter().all(|r| r.contact_key != untouched));

    let root = map.root();
    let looked_up = |key: &[u8; 32]| {
        let label = contact_key_revocation(key);
        map.prove(&label).verify(&label, &root).unwrap()
    };
    assert_eq!(looked_up(&stolen.contact_key), Some(KT_REVOKED));
    assert_eq!(looked_up(&untouched), None);
}

/// The authority no longer derives the contact keys of the conversations
/// a removed device accepted: after a restart it holds only the others.
#[test]
fn a_removed_device_s_conversations_are_not_held_again() {
    let mut h = household(2);
    let tablet = DeviceId::of_key(LeafKey::generate().unwrap().public());
    let Delegation::Grant { capability: other, .. } = h.authority.grant(&h.ik, tablet, 1, TODAY).unwrap() else { panic!("grant expected") };
    minted(h.delegate.accept(group_id(), Roster::OneToOne, TODAY).unwrap());
    let report = reported(&mut h.delegate);
    assert_eq!(h.authority.record_use(&h.ik, h.laptop, &report, TODAY).unwrap().held.len(), 1);
    let kept = forge_use(&h.ik, other.id, 0, TODAY);
    let kept_group = kept.group_id;
    assert_eq!(h.authority.record_use(&h.ik, tablet, &Delegation::Used(vec![kept]), TODAY).unwrap().held.len(), 1);
    assert_eq!(h.authority.hold_all(&h.ik).unwrap().len(), 2);

    h.authority.revoke_device(h.laptop, TODAY);
    let restarted = Delegator::from_records(&h.authority.records().unwrap()).unwrap();
    let held = restarted.hold_all(&h.ik).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].0, kept_group);
    assert_eq!(held[0].2.public(), delegated_contact_key(&h.ik, &other.id, 0).unwrap().public());
}

#[test]
fn a_renewal_keeps_the_uses_made_offline_under_the_previous_capability() {
    let mut h = household(3);
    // The device mints offline; meanwhile the authority device renews.
    let offline_id = group_id();
    minted(h.delegate.accept(offline_id, Roster::OneToOne, TODAY).unwrap());
    let renewal = h.authority.grant(&h.ik, h.laptop, 2, TODAY + 1).unwrap();
    h.delegate.take_grant(Delegation::decode(&renewal.encode().unwrap()).unwrap(), TODAY + 1).unwrap();
    let old_use = reported(&mut h.delegate);
    let outcome = h.authority.record_use(&h.ik, h.laptop, &old_use, TODAY + 1).unwrap();
    assert!(outcome.refused.is_empty(), "{:?}", outcome.refused);
    assert_eq!(outcome.held.len(), 1);
    assert_eq!(outcome.held[0].0, offline_id);

    // A use under the new capability shows every older use was reported:
    // the old capability is closed then.
    minted(h.delegate.accept(group_id(), Roster::OneToOne, TODAY + 1).unwrap());
    let new_use = reported(&mut h.delegate);
    assert_eq!(h.authority.record_use(&h.ik, h.laptop, &new_use, TODAY + 1).unwrap().held.len(), 1);
    let Delegation::Used(entries) = &old_use else { panic!() };
    let stale = forge_use(&h.ik, entries[0].capability, 1, TODAY + 1);
    let outcome = h.authority.record_use(&h.ik, h.laptop, &Delegation::Used(vec![stale]), TODAY + 1).unwrap();
    assert_eq!(outcome.refused.len(), 1);
    assert_eq!(outcome.refused[0].2, EnrolRefusal::Withdrawn);
}

#[test]
fn forged_capabilities_and_uses_are_refused() {
    let h = household(1);
    let mut authority = h.authority;
    let ik = h.ik;
    let grant = authority.grant(&ik, h.laptop, 2, TODAY).unwrap();
    let Delegation::Grant { capability, .. } = &grant else { panic!() };
    let bytes = capability.encode();
    assert_eq!(bytes.len(), CAPABILITY_LEN);

    // Signed by another identity key.
    let thief = IdentityKey::generate().unwrap();
    let mut other = Delegator::new();
    let forged = other.grant(&thief, h.laptop, 2, TODAY).unwrap();
    let mut d = Delegate::new(h.laptop, ik.public());
    assert_eq!(d.take_grant(forged, TODAY).err(), Some(EnrolRefusal::BadCapability));
    // More uses, longer life, or another device than signed.
    for (at, value) in [(49usize, MAX_ACCEPTANCES), (55, 0xff), (20, 0x55)] {
        let mut mangled = bytes.clone();
        mangled[at] ^= value;
        let c = Capability::decode(&mangled).unwrap();
        assert_eq!(c.verify(&ik.public(), TODAY).err(), Some(EnrolRefusal::BadCapability), "byte {at}");
    }
    // A genuine capability of another device.
    let other_device = DeviceId::of_key(&[3; 32]);
    let theirs = authority.grant(&ik, other_device, 1, TODAY).unwrap();
    assert_eq!(d.take_grant(theirs, TODAY).err(), Some(EnrolRefusal::BadCapability));
    assert_eq!(d.refusals().of(EnrolRefusal::BadCapability), 2);
    assert!(Capability::decode(&bytes[..CAPABILITY_LEN - 1]).is_err());

    // Uses: a capability never granted, one granted to another device, a
    // certificate under a contact key that was not delegated.
    let id = capability.id;
    let unknown = forge_use(&thief, id, 0, TODAY);
    let mut never = unknown.clone();
    never.capability = Capability::decode(&{
        let mut b = bytes.clone();
        b[1] ^= 1;
        b
    })
    .unwrap()
    .id;
    let foreign_device = forge_use(&ik, id, 0, TODAY);
    let outcome = authority
        .record_use(&ik, h.laptop, &Delegation::Used(vec![never.clone(), unknown]), TODAY)
        .unwrap();
    let reasons: Vec<_> = outcome.refused.iter().map(|r| r.2).collect();
    assert_eq!(reasons, vec![EnrolRefusal::Unrequested, EnrolRefusal::BadCertificate(CertFault::ForeignIdentity)]);
    let outcome = authority.record_use(&ik, other_device, &Delegation::Used(vec![foreign_device]), TODAY).unwrap();
    assert_eq!(outcome.refused[0].2, EnrolRefusal::ForeignDevice);
    // A credential altered after minting.
    let mut altered = forge_use(&ik, id, 1, TODAY);
    let last = altered.credential.len() - 1;
    altered.credential[last] ^= 1;
    let outcome = authority.record_use(&ik, h.laptop, &Delegation::Used(vec![altered]), TODAY).unwrap();
    assert_eq!(outcome.refused[0].2, EnrolRefusal::BadCertificate(CertFault::BadSignature));
    assert!(outcome.held.is_empty());
}

#[test]
fn a_replayed_use_is_refused_even_after_a_restart() {
    let mut h = household(2);
    minted(h.delegate.accept(group_id(), Roster::Group, TODAY).unwrap());
    let report = reported(&mut h.delegate);
    assert_eq!(h.authority.record_use(&h.ik, h.laptop, &report, TODAY).unwrap().held.len(), 1);
    let again = h.authority.record_use(&h.ik, h.laptop, &report, TODAY).unwrap();
    assert_eq!((again.held.len(), again.refused[0].2), (0, EnrolRefusal::ReplayedUse));

    let saved = h.authority.records().unwrap();
    let mut restarted = Delegator::from_records(&saved).unwrap();
    assert_eq!(restarted.records().unwrap(), saved);
    let replay = restarted.record_use(&h.ik, h.laptop, &report, TODAY + 1).unwrap();
    assert_eq!(replay.refused[0].2, EnrolRefusal::ReplayedUse);
    let held = restarted.hold_all(&h.ik).unwrap();
    let Delegation::Used(e) = &report else { panic!() };
    assert_eq!((held.len(), held[0].0, held[0].1), (1, e[0].group_id, Roster::Group));
    assert_eq!(held[0].2.public(), e[0].credential[..32]);

    // Records stay bounded: gone once no certificate minted under them can
    // still be presented.
    let mut later = Delegator::from_records(&saved).unwrap();
    let late_day = TODAY + CAPABILITY_DAYS + CERT_VALIDITY_DAYS + 1;
    let gone = later.record_use(&h.ik, h.laptop, &report, late_day).unwrap();
    assert_eq!(gone.refused[0].2, EnrolRefusal::Unrequested);
    assert!(later.hold_all(&h.ik).unwrap().is_empty());

    assert!(Delegator::from_records(&[2]).is_err());
    assert!(Delegator::from_records(&[]).is_err());
    assert!(Delegator::from_records(&saved[..saved.len() - 1]).is_err());
}

#[test]
fn delegation_payloads_decode_strictly() {
    let mut h = household(1);
    minted(h.delegate.accept(group_id(), Roster::OneToOne, TODAY).unwrap());
    let used = h.delegate.reports().remove(0).encode().unwrap();
    assert!(matches!(h.delegate.accept(group_id(), Roster::OneToOne, TODAY).unwrap(), Acceptance::Queued(_)));
    let queued = h.delegate.queued_requests().remove(0).encode().unwrap();
    let grant = h.authority.grant(&h.ik, h.laptop, 1, TODAY).unwrap().encode().unwrap();
    for bytes in [&used, &queued, &grant] {
        Delegation::decode(bytes).unwrap();
        assert!(Delegation::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(Delegation::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
        let mut version = bytes.clone();
        version[0] = 2;
        assert!(Delegation::decode(&version).is_err());
    }
    let mut tag = used.clone();
    tag[1] = 3;
    assert!(Delegation::decode(&tag).is_err());
    // An enrolment payload is not a delegation one, and the reverse.
    assert!(Delegation::decode(&Payload::PoolUsed(vec![group_id()]).encode().unwrap()).is_err());
    assert!(Payload::decode(&used).is_err());
    assert_eq!(Delegation::decode(&[1, 18]).err(), Some(CoreError::Invalid));
}

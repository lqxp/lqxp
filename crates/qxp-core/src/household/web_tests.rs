use super::enrol::{EnrolRefusal, Issuer};
use super::enrol_tests::{household_device, Device, TODAY};
use super::group::{validate_key_package, DeviceGroup, GroupEvent, HouseholdError, LeafKey, PolicyFault, Refusal, Roster};
use super::web::{check_demotion, demote_request, is_demote_request, WebAuthority};
use crate::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use crate::mls::Provider;
use crate::sig::IdentityKey;
use crate::kdf;

fn device_with_id(ik: &IdentityKey, device_id: [u8; 16], role: u8) -> Device {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceCertificate::issue(ik, device_id, key.public(), role, TODAY, 1).unwrap();
    Device { provider: Provider::default(), leaf: key.certify(credential_identity(&ik.public(), &cert)) }
}

#[test]
fn a_web_authority_steps_down_when_a_native_authority_joins() {
    let ik = IdentityKey::generate().unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let web_id: [u8; 16] = kdf::random().unwrap();
    let web = device_with_id(&ik, web_id, ROLE_AUTHORITY);
    let mut web_group = DeviceGroup::create(&web.provider, &web.leaf, roster, kdf::random().unwrap()).unwrap();
    let mut authority = WebAuthority::new(IdentityKey::from_bytes(&ik.to_bytes()).unwrap(), Issuer::new(), web_id, 1);
    assert!(authority.holds_identity() && authority.identity().is_some());

    // The native phone joins as an authority device.
    let phone = household_device(&ik, ROLE_AUTHORITY);
    let kp = validate_key_package(&web.provider, &phone.leaf.key_package(&phone.provider).unwrap(), roster, &[], TODAY).unwrap().0;
    let (_, welcome) = web_group.add(&web.provider, &web.leaf, &[kp]).unwrap();
    web_group.merge_pending(&web.provider).unwrap();
    let mut phone_group = DeviceGroup::join(&phone.provider, &welcome, roster, TODAY).unwrap();

    // A request from the web device itself is not one.
    assert_eq!(
        authority.demote(&web.provider, &web_group, web_group.own_leaf(), TODAY).err(),
        Some(HouseholdError::Refused(Refusal::Policy(PolicyFault::NotAuthority)))
    );
    let ask = phone_group.encrypt(&phone.provider, &phone.leaf, &demote_request()).unwrap();
    let GroupEvent::Application { sender_leaf, data, .. } = web_group.process(&web.provider, &ask, TODAY).unwrap() else { panic!() };
    assert!(is_demote_request(&data));
    // The new leaf lives in its own storage: the old group's state, same
    // group id, stays until the commit removes it.
    let fresh = Provider::default();
    let demoted = authority.demote(&fresh, &web_group, sender_leaf, TODAY).unwrap();
    assert!(!authority.holds_identity() && authority.identity().is_none() && authority.issuer().is_none());
    assert!(authority.demote(&web.provider, &web_group, sender_leaf, TODAY).is_err(), "nothing left to demote");

    // The phone replaces the authority leaf by the ordinary one.
    let web_leaf = web_group.own_leaf();
    let kp = check_demotion(&phone.provider, &phone_group, web_leaf, &demoted.key_package, TODAY).unwrap();
    let (commit, welcome) = phone_group.replace(&phone.provider, &phone.leaf, &[web_leaf], kp).unwrap();
    phone_group.merge_pending(&phone.provider).unwrap();
    assert!(matches!(web_group.process(&web.provider, &commit, TODAY).unwrap(), GroupEvent::CommitMerged { removed_self: true, .. }));
    let mut new_group = DeviceGroup::join(&fresh, &welcome, roster, TODAY).unwrap();
    let hello = new_group.encrypt(&fresh, &demoted.leaf, b"ordinary now").unwrap();
    assert!(matches!(phone_group.process(&phone.provider, &hello, TODAY).unwrap(), GroupEvent::Application { .. }));

    // As an ordinary device it can no longer add a device.
    let laptop = household_device(&ik, ROLE_ORDINARY);
    let kp = validate_key_package(&fresh, &laptop.leaf.key_package(&laptop.provider).unwrap(), roster, &[], TODAY).unwrap().0;
    let (commit, _) = new_group.add(&fresh, &demoted.leaf, &[kp]).unwrap();
    assert_eq!(phone_group.process(&phone.provider, &commit, TODAY).err(), Some(HouseholdError::Refused(Refusal::Policy(PolicyFault::NotAuthority))));
    assert_eq!(phone_group.leaves().len(), 2);
}

#[test]
fn a_demotion_must_bring_an_ordinary_leaf_of_the_same_device() {
    let ik = IdentityKey::generate().unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let web_id: [u8; 16] = kdf::random().unwrap();
    let web = device_with_id(&ik, web_id, ROLE_AUTHORITY);
    let phone = household_device(&ik, ROLE_AUTHORITY);
    let mut group = DeviceGroup::create(&phone.provider, &phone.leaf, roster, kdf::random().unwrap()).unwrap();
    let kp = validate_key_package(&phone.provider, &web.leaf.key_package(&web.provider).unwrap(), roster, &[], TODAY).unwrap().0;
    group.add(&phone.provider, &phone.leaf, &[kp]).unwrap();
    group.merge_pending(&phone.provider).unwrap();
    let web_leaf = group.leaves().into_iter().find(|&l| l != group.own_leaf()).unwrap();

    let offer = |d: &Device| d.leaf.key_package(&d.provider).unwrap();
    // Another device posing as the web device's replacement.
    let stranger = device_with_id(&ik, kdf::random().unwrap(), ROLE_ORDINARY);
    assert_eq!(check_demotion(&phone.provider, &group, web_leaf, &offer(&stranger), TODAY).err(), Some(EnrolRefusal::ForeignDevice));
    // Still an authority leaf.
    let same_role = device_with_id(&ik, web_id, ROLE_AUTHORITY);
    assert_eq!(
        check_demotion(&phone.provider, &group, web_leaf, &offer(&same_role), TODAY).err(),
        Some(EnrolRefusal::Refused(Refusal::Policy(PolicyFault::NotAuthority)))
    );
    // Under another identity key.
    let foreign = device_with_id(&IdentityKey::generate().unwrap(), web_id, ROLE_ORDINARY);
    assert!(check_demotion(&phone.provider, &group, web_leaf, &offer(&foreign), TODAY).is_err());
    // The phone's own leaf is not a web authority to replace by an
    // ordinary one of another device id.
    let good = device_with_id(&ik, web_id, ROLE_ORDINARY);
    assert!(check_demotion(&phone.provider, &group, group.own_leaf(), &offer(&good), TODAY).is_err());
    check_demotion(&phone.provider, &group, web_leaf, &offer(&good), TODAY).unwrap();
}

//! The user's linked devices through the client calls the apps use: a
//! pairing ends with the device of the account adding the new one to its
//! own household group; both list the two devices; the device of the
//! account revokes the new one, after which the revoked device's household
//! messages are refused. A device that is not the account's own cannot
//! revoke anything.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{NativePlatform, Options, Planes};
use qxp_core::client::{open_state_blob, Client};
use qxp_core::household::group::{DeviceGroup, DeviceLeaf, GroupEvent, Roster};
use qxp_core::tokens::Context;
use qxp_core::CoreError;

async fn logged_in(planes: &Planes, login: &str) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    let today = qxp_planes::today();
    c.refill_tokens(Context::ObjectPut, today, 8).await.unwrap();
    c.refill_tokens(Context::ObjectGet, today, 8).await.unwrap();
    c
}

/// Pairs `new` to `phone` up to the end: `phone` adds it to the household.
async fn link(phone: &mut Client, new: &mut Client, name: &str) {
    let code = phone.household_pair_start("Pixel phone").unwrap();
    new.household_pair_scan(&code, name).await.unwrap();
    assert_eq!(phone.household_pair_codes().await.unwrap(), None);
    let sas = new.household_pair_code().await.unwrap().unwrap();
    let codes = phone.household_pair_codes().await.unwrap().unwrap();
    new.household_pair_confirm().unwrap();
    phone.household_pair_choose(codes.iter().position(|c| *c == sas).unwrap()).await.unwrap();
    assert!(!phone.household_link_finish("Pixel phone").await.unwrap(), "no KeyPackage yet");
    assert!(!new.household_link_joined(name).await.unwrap(), "KeyPackage written, no Welcome yet");
    assert!(phone.household_link_finish("Pixel phone").await.unwrap());
    assert!(new.household_link_joined(name).await.unwrap());
}

/// The household group and leaf a device saved, as it would load them.
fn seat_of(client: &mut Client) -> (qxp_core::mls::Provider, DeviceGroup, DeviceLeaf) {
    let (state, provider) = open_state_blob(&client.export_state().unwrap()).unwrap();
    let seat = state.ext.household_seat.expect("household seat");
    let roster = Roster::Household { identity_key: seat.identity_key };
    let removals = seat.removals.iter().map(|&(epoch, leaf, seq)| qxp_core::household::group::Removal { epoch, leaf, seq }).collect();
    let group = DeviceGroup::load(&provider, &seat.group_id, roster, seat.removed.clone(), removals).unwrap();
    let leaf = DeviceLeaf::restore(&provider, &seat.signature_public, seat.credential).unwrap();
    (provider, group, leaf)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linked_devices_are_listed_and_a_revoked_one_is_refused() {
    let planes = Planes::start(Options::default()).await;
    let mut phone = logged_in(&planes, "phone").await;
    let mut laptop = logged_in(&planes, "laptop").await;
    let today = qxp_planes::today();

    // Before any pairing, nothing to revoke.
    assert_eq!(phone.household_revoke("AAAA").await.unwrap_err(), CoreError::State("no household"));

    link(&mut phone, &mut laptop, "Laptop").await;

    let listed = phone.household_devices();
    assert_eq!(listed.len(), 2, "{listed:?}");
    let own = listed.iter().find(|d| d.this_device).unwrap();
    let other = listed.iter().find(|d| !d.this_device).unwrap();
    assert_eq!(own.name, "Pixel phone");
    assert_eq!(other.name, "Laptop");
    let on_laptop = laptop.household_devices();
    assert_eq!(on_laptop.len(), 2, "{on_laptop:?}");
    assert_eq!(on_laptop.iter().find(|d| d.this_device).unwrap().name, "Laptop");
    assert_eq!(on_laptop.iter().find(|d| !d.this_device).unwrap().name, "Pixel phone");
    assert_eq!(on_laptop.iter().find(|d| !d.this_device).unwrap().id, other_id_of(&listed, true), "same id for the phone on both");
    assert_eq!(on_laptop.iter().find(|d| d.this_device).unwrap().id, other.id);

    // Both sides kept the group across a restart: a laptop message reaches
    // the phone's group.
    let (lp, mut lgroup, lleaf) = seat_of(&mut laptop);
    let before = lgroup.encrypt(&lp, &lleaf, b"hello household").unwrap();
    let (pp, mut pgroup, _) = seat_of(&mut phone);
    assert!(matches!(pgroup.process(&pp, &before, today).unwrap(), GroupEvent::Application { data, .. } if data == b"hello household"));

    // Negative first: the laptop holds no identity key of the account,
    // so it cannot revoke; nobody revokes the device it runs on or an
    // unknown one.
    assert_eq!(laptop.household_revoke(&own.id).await.unwrap_err(), CoreError::ForeignIdentity);
    assert_eq!(phone.household_revoke(&own.id).await.unwrap_err(), CoreError::Invalid);
    assert_eq!(phone.household_revoke("not-a-device").await.unwrap_err(), CoreError::NotFound);

    phone.household_revoke(&other.id).await.unwrap();
    let listed = phone.household_devices();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].this_device);

    // The revoked laptop still holds its old epoch: what it writes there
    // is refused by the phone's saved group, and the phone's new epoch is
    // closed to it.
    let after = lgroup.encrypt(&lp, &lleaf, b"still here").unwrap();
    let (pp, mut pgroup, pleaf) = seat_of(&mut phone);
    assert!(pgroup.process(&pp, &after, today).is_err(), "a revoked device's message must be refused");
    let sealed = pgroup.encrypt(&pp, &pleaf, b"new epoch").unwrap();
    assert!(lgroup.process(&lp, &sealed, today).is_err(), "the revoked device must not read the new epoch");
    assert!(!pgroup.has_signature_key(lleaf.signature_public()));

    // The same id again: gone.
    assert_eq!(phone.household_revoke(&other.id).await.unwrap_err(), CoreError::NotFound);
    planes.cleanup().await;
}

fn other_id_of(list: &[qxp_core::model::HouseholdDeviceView], this_device: bool) -> String {
    list.iter().find(|d| d.this_device == this_device).unwrap().id.clone()
}

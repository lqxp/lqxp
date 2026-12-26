//! Pairing a second device through the real Poste objects:
//! short-code mode, write-once
//! objects, and what the server stores.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{NativePlatform, Options, Planes};
use qxp_core::bundle::Carried;
use qxp_core::client::Client;
use qxp_core::envelope::{open_invite_object, seal_object_with, ObjectKeys};
use qxp_core::household::group::{DeviceGroup, LeafKey, Roster};
use qxp_core::household::pairing::{Displayer, Invitation, Scanner, Side, Step};
use qxp_core::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use qxp_core::mls::Provider;
use qxp_core::model::{ObjectId, ReadCap};
use qxp_core::seams::Poste;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use qxp_core::{kdf, CoreError};
use qxp_wire::body::ErrorCode;
use sqlx::Row;

async fn logged_in(planes: &Planes, login: &str) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    let today = qxp_planes::today();
    c.refill_tokens(Context::ObjectPut, today, 8).await.unwrap();
    c.refill_tokens(Context::ObjectGet, today, 8).await.unwrap();
    c
}

/// Writes one pairing object (10 minutes, one read) and returns what the
/// Poste stored for it.
async fn put(planes: &Planes, client: &mut Client, keys: &ObjectKeys, payload: &[u8]) -> Vec<u8> {
    Poste::object_put(client, &seal_object_with(keys, payload).unwrap(), 0, 1).await.unwrap();
    let mut db = planes.poste_db().await;
    sqlx::query("SELECT content FROM objects WHERE id = $1")
        .bind(&keys.id[..])
        .fetch_one(&mut db)
        .await
        .unwrap()
        .get("content")
}

async fn get(client: &mut Client, keys: &ObjectKeys) -> Vec<u8> {
    let (class, content) = Poste::object_get(client, ObjectId::from_bytes(keys.id), ReadCap::from_bytes(keys.read_cap))
        .await
        .unwrap();
    open_invite_object(keys, class, &content).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_code_pairing_through_the_poste_enrolls_the_device() {
    let planes = Planes::start(Options::default()).await;
    // The new device would get its first tokens from the authority device
    // (object O0); here it has an account of its own.
    let mut phone = logged_in(&planes, "phone").await;
    let mut laptop = logged_in(&planes, "laptop").await;
    let today = qxp_planes::today();
    let window = qxp_core::invitecode::window(qxp_planes::now_ms());

    let ik = IdentityKey::generate().unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let e_provider = Provider::default();
    let e_key = LeafKey::generate().unwrap();
    let e_cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), e_key.public(), ROLE_AUTHORITY, today, 1).unwrap();
    let e_leaf = e_key.certify(credential_identity(&ik.public(), &e_cert));
    let mut household = DeviceGroup::create(&e_provider, &e_leaf, roster, kdf::random().unwrap()).unwrap();

    let n_key = LeafKey::generate().unwrap();
    let n_pub = n_key.public().to_vec();
    let (displayer, code) = Displayer::with_code("Pixel phone", window).unwrap();
    let invitation = Invitation::from_code(&code, window).unwrap();
    let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(&n_pub), "Work laptop").unwrap();

    let mut stored = vec![put(&planes, &mut laptop, &scanner.object(Step::Commit).unwrap(), &o1).await];
    // A second attempt under the same code finds the object taken.
    let (_, rival_o1) = Scanner::scan(&invitation, Side::New, Some(&n_pub), "Work laptop").unwrap();
    let rival = seal_object_with(&scanner.object(Step::Commit).unwrap(), &rival_o1).unwrap();
    assert_eq!(Poste::object_put(&mut laptop, &rival, 0, 1).await.err(), Some(CoreError::Remote(ErrorCode::Conflict as u16)));

    let o1 = get(&mut phone, &displayer.object(Step::Commit).unwrap()).await;
    let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
    stored.push(put(&planes, &mut phone, &waiting.object(Step::DisplayerReveal).unwrap(), &o2).await);
    let o2 = get(&mut laptop, &scanner.object(Step::DisplayerReveal).unwrap()).await;
    let (n_confirming, o3) = scanner.receive_reveal(&o2).unwrap();
    stored.push(put(&planes, &mut laptop, &waiting.object(Step::ScannerReveal).unwrap(), &o3).await);
    let o3 = get(&mut phone, &waiting.object(Step::ScannerReveal).unwrap()).await;
    let e_confirming = waiting.receive_reveal(&o3).unwrap();
    assert_eq!(e_confirming.sas(), n_confirming.sas());
    let (pe, pn) = (e_confirming.confirm(), n_confirming.confirm());

    let n_cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), &n_pub, ROLE_ORDINARY, today, 1).unwrap();
    let o4 = pe.seal_grant(&ik.public(), &n_cert).unwrap();
    stored.push(put(&planes, &mut phone, pe.object(Step::Grant).unwrap(), &o4).await);
    let o4 = get(&mut laptop, pn.object(Step::Grant).unwrap()).await;
    let (ik_pub, n_cert) = pn.open_grant(&n_pub, &o4).unwrap();
    let n_provider = Provider::default();
    let n_leaf = n_key.certify(credential_identity(&ik_pub, &n_cert));
    let o5 = pn.seal(Step::KeyPackage, &n_leaf.key_package(&n_provider).unwrap()).unwrap();
    stored.push(put(&planes, &mut laptop, pn.object(Step::KeyPackage).unwrap(), &o5).await);
    let o5 = get(&mut phone, pe.object(Step::KeyPackage).unwrap()).await;
    let kp = pe.open_key_package(&e_provider, &ik.public(), &o5).unwrap();
    let (_, welcome) = household.add(&e_provider, &e_leaf, &[kp]).unwrap();
    household.merge_pending(&e_provider).unwrap();
    let (o6, chunks) = pe.seal_welcome(&welcome, qxp_planes::now_ms()).unwrap();
    assert!(chunks.is_none(), "a two-device Welcome fits O6");
    stored.push(put(&planes, &mut phone, pe.object(Step::Welcome).unwrap(), &o6).await);
    let o6 = get(&mut laptop, pn.object(Step::Welcome).unwrap()).await;
    let Carried::Inline(welcome) = pn.open_welcome(&o6).unwrap() else {
        panic!("inline Welcome expected")
    };
    let mut joined = DeviceGroup::join(&n_provider, &welcome, Roster::Household { identity_key: ik_pub }, today).unwrap();

    let msg = joined.encrypt(&n_provider, &n_leaf, b"Work laptop joined").unwrap();
    assert!(matches!(
        household.process(&e_provider, &msg, today).unwrap(),
        qxp_core::household::group::GroupEvent::Application { .. }
    ));

    // What the Poste held: fixed-size objects, no identity key, no names.
    assert_eq!(stored.len(), 6);
    for content in &stored {
        assert!(content.len() == qxp_wire::body::OBJECT_SMALL_LEN || content.len() == qxp_wire::body::OBJECT_LARGE_LEN);
        for clear in [&ik.public()[..], b"Work laptop", b"Pixel phone"] {
            assert!(!content.windows(clear.len()).any(|w| w == clear));
        }
    }
    // Read once, then gone.
    let mut db = planes.poste_db().await;
    let left: i64 = sqlx::query("SELECT count(*) AS n FROM objects").fetch_one(&mut db).await.unwrap().get("n");
    assert_eq!(left, 0);
    planes.cleanup().await;
}

/// The same pairing driven through the client calls the web client and
/// the app use: the phone shows the code, the laptop types it, the phone
/// offers three codes and the user picks the laptop's; the phone certifies
/// the laptop's household key under its identity key, adds the laptop to
/// the household group, and the laptop joins it (and keeps it across a
/// restart). A second pairing where the user picks a wrong code gives the
/// laptop nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_pairs_through_the_client_calls() {
    let planes = Planes::start(Options::default()).await;
    let mut phone = logged_in(&planes, "phone").await;
    let mut laptop = logged_in(&planes, "laptop").await;
    let today = qxp_planes::today();

    let code = phone.household_pair_start("Pixel phone").unwrap();
    assert_eq!(phone.household_pair_codes().await.unwrap(), None, "nothing written yet");
    laptop.household_pair_scan(&code, "laptop").await.unwrap();
    assert_eq!(laptop.household_pair_code().await.unwrap(), None, "the phone has not answered");
    assert_eq!(phone.household_pair_codes().await.unwrap(), None, "the laptop has not revealed yet");
    let sas = laptop.household_pair_code().await.unwrap().unwrap();
    let codes = phone.household_pair_codes().await.unwrap().unwrap();
    assert_eq!(codes.iter().filter(|c| **c == sas).count(), 1);
    laptop.household_pair_confirm().unwrap();
    phone.household_pair_choose(codes.iter().position(|c| *c == sas).unwrap()).await.unwrap();
    assert!(!laptop.household_pair_join().await.unwrap(), "no Welcome yet");
    let kp = phone.household_pair_key_package().await.unwrap().unwrap();

    // The phone's household group (the client holds no household group of
    // its own yet): its leaf certified by the phone's identity key.
    let (state, _) = qxp_core::client::open_state_blob(&phone.export_state().unwrap()).unwrap();
    let ik = IdentityKey::from_bytes(&state.device.as_ref().unwrap().identity_secret).unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let provider = Provider::default();
    let key = LeafKey::generate().unwrap();
    let cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), key.public(), ROLE_AUTHORITY, today, 1).unwrap();
    let leaf = key.certify(credential_identity(&ik.public(), &cert));
    let mut household = DeviceGroup::create(&provider, &leaf, roster, kdf::random().unwrap()).unwrap();
    let kp = qxp_core::household::group::validate_key_package(&provider, &kp, roster, &[], today).unwrap().0;
    let (_, welcome) = household.add(&provider, &leaf, &[kp]).unwrap();
    household.merge_pending(&provider).unwrap();
    phone.household_pair_welcome(&welcome).await.unwrap();
    assert!(laptop.household_pair_join().await.unwrap());
    assert_eq!(laptop.household_identity(), Some(ik.public()));
    let laptop = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&laptop.export_state().unwrap())).unwrap();
    assert_eq!(laptop.household_identity(), Some(ik.public()));

    // A wrong pick: refused, and the new device never gets a grant.
    let mut tablet = logged_in(&planes, "tablet").await;
    let code = phone.household_pair_start("Pixel phone").unwrap();
    tablet.household_pair_scan(&code, "tablet").await.unwrap();
    assert_eq!(phone.household_pair_codes().await.unwrap(), None);
    let sas = tablet.household_pair_code().await.unwrap().unwrap();
    let codes = phone.household_pair_codes().await.unwrap().unwrap();
    tablet.household_pair_confirm().unwrap();
    let wrong = (codes.iter().position(|c| *c == sas).unwrap() + 1) % codes.len();
    assert_eq!(phone.household_pair_choose(wrong).await.err(), Some(CoreError::AuthFailed));
    assert!(!tablet.household_pair_join().await.unwrap());
    assert_eq!(tablet.household_identity(), None);
    planes.cleanup().await;
}

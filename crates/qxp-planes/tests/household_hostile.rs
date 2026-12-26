//! Multi-device against a hostile server, through the real planes:
//!
//! - A feed relay withholds a Remove commit from one member. Labels
//!   rotate with the epoch, so that member sees nothing of the newer
//!   epoch; the first message it writes in the old one is spotted by the
//!   others as a stale member and refused, and the committer posts the
//!   commit again so it catches up and reads what it missed.
//! - Alice's two devices in two conversations, as the members of each
//!   see them after fetching their Welcome from the Poste: nothing in
//!   common between the conversations.
//! - Pairing objects raced by someone who learnt the code, or altered
//!   or swapped in the Poste's database: no device is added.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::hostile::FeedRelay;
use common::household::{contains, conv_leaf, post, receive_marked, receive_one, shares_16, Device, Seat};
use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::bundle::{BundleKind, Carried};
use qxp_core::client::Client;
use qxp_core::envelope::{open_invite_object, seal_object_with, ObjectKeys};
use qxp_core::household::cert::DeviceRole;
use qxp_core::household::enrol::{DeviceId, GroupId, Issuer, KeyEntry, KeyPackageEntry, Payload, Sponsor};
use qxp_core::household::group::{validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, HouseholdError, LeafKey, Refusal, Roster};
use qxp_core::household::pairing::{Displayer, Invitation, Scanner, Side, Step};
use qxp_core::household::restore::contact_key_for;
use qxp_core::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use qxp_core::mls::Provider;
use qxp_core::model::{ObjectId, ReadCap};
use qxp_core::seams::Poste;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use qxp_core::{kdf, CoreError};
use qxp_wire::body::ErrorCode;
use sqlx::Row;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_kept_behind_a_withheld_remove_is_spotted_and_caught_up() {
    let planes = Planes::start(Options::default()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let today = qxp_planes::today();
    let mut phone = Device::new(&planes, "phone").await;
    let mut laptop = Device::new(&planes, "laptop").await;
    let mut member = Device::with_feed(&planes, "member", Some(&relay.url)).await;
    let mut other = Device::new(&planes, "other").await;

    // A 1:1 conversation: Alice's phone and laptop, and two devices of
    // the other person (a group keeps the labels of past epochs for late
    // messages, so it would read the stale one).
    let id = GroupId::from_bytes(kdf::random().unwrap());
    let ck_alice = IdentityKey::generate().unwrap();
    let phone_leaf = conv_leaf(&ck_alice, &id, DeviceRole::Authority);
    let mut group = DeviceGroup::create(&phone.provider, &phone_leaf, Roster::OneToOne, *id.as_bytes()).unwrap();
    let laptop_leaf = conv_leaf(&ck_alice, &id, DeviceRole::Ordinary);
    let ck_member = IdentityKey::generate().unwrap();
    let member_leaf = conv_leaf(&ck_member, &id, DeviceRole::Authority);
    let other_leaf = conv_leaf(&ck_member, &id, DeviceRole::Ordinary);
    let kps: Vec<_> = [(&laptop, &laptop_leaf), (&member, &member_leaf), (&other, &other_leaf)]
        .iter()
        .map(|(d, l)| validate_key_package(&phone.provider, &l.key_package(&d.provider).unwrap(), Roster::OneToOne, id.as_bytes(), today).unwrap().0)
        .collect();
    let (_, welcome) = group.add(&phone.provider, &phone_leaf, &kps).unwrap();
    group.merge_pending(&phone.provider).unwrap();
    let join = |d: &Device, leaf: DeviceLeaf| Seat::new(leaf, DeviceGroup::join(&d.provider, &welcome, Roster::OneToOne, today).unwrap());
    let mut laptop_s = join(&laptop, laptop_leaf);
    let mut member_s = join(&member, member_leaf);
    let mut other_s = join(&other, other_leaf);
    let mut phone_s = Seat::new(phone_leaf, group);

    let hello = phone_s.group.encrypt(&phone.provider, &phone_s.leaf, b"hello").unwrap();
    post(&mut phone, &mut phone_s, &hello).await;
    for (d, s) in [(&mut laptop, &mut laptop_s), (&mut member, &mut member_s), (&mut other, &mut other_s)] {
        assert!(matches!(receive_one(d, s, "hello").await, GroupEvent::Application { .. }));
    }

    // The laptop is stolen; the relay hides its Remove from the member.
    relay.withhold_next_item();
    let target = laptop_s.group.own_leaf();
    let commit = phone_s.group.remove(&phone.provider, &phone_s.leaf, &[target]).unwrap();
    let commit_parcel = post(&mut phone, &mut phone_s, &commit).await;
    phone_s.group.merge_pending(&phone.provider).unwrap();
    assert!(matches!(receive_one(&mut other, &mut other_s, "removal").await, GroupEvent::CommitMerged { removed_self: false, .. }));
    sync_until(&mut member.client, &mut member.feed, "commit withheld", |_| relay.tampered() > 0).await;
    assert_eq!(member.client.parcels_waiting(), 0);
    let stale_epoch = member_s.group.epoch();
    assert!(stale_epoch < other_s.group.epoch());

    // The others write in the new epoch, where the member does not look.
    let reply = other_s.group.encrypt(&other.provider, &other_s.leaf, b"new epoch").unwrap();
    let reply_keys = post(&mut other, &mut other_s, &reply).await.keys;
    assert_ne!(reply_keys, member_s.group.epoch_keys(&member.provider, usize::MAX).unwrap());

    // Unaware, the member writes in the old epoch: spotted and refused.
    let stale = member_s.group.encrypt(&member.provider, &member_s.leaf, b"stale").unwrap();
    post(&mut member, &mut member_s, &stale).await;
    let mut seen = Vec::new();
    while seen.is_empty() {
        for (who, verdict) in receive_marked(&mut other, &mut other_s, "stale message").await {
            assert_eq!(verdict.err(), Some(HouseholdError::Refused(Refusal::OlderEpoch)));
            seen.push(who);
        }
    }
    assert_eq!(seen, vec![Some(member_s.group.own_leaf())]);
    assert_eq!(other_s.group.refused(Refusal::OlderEpoch), 1);

    // The committer posts the same commit again; the member catches up and
    // reads what is written after.
    phone.client.post_parcel(&commit_parcel).await.unwrap();
    assert!(matches!(receive_one(&mut member, &mut member_s, "commit again").await, GroupEvent::CommitMerged { removed_self: false, .. }));
    assert_eq!(member_s.group.epoch(), other_s.group.epoch());
    let after = other_s.group.encrypt(&other.provider, &other_s.leaf, b"after the repair").unwrap();
    post(&mut other, &mut other_s, &after).await;
    // It also reads what was written in the new epoch while it was behind.
    let mut read = Vec::new();
    while !read.iter().any(|d: &Vec<u8>| d == b"after the repair") {
        for (stale, verdict) in receive_marked(&mut member, &mut member_s, "after the repair").await {
            assert_eq!(stale, None);
            let GroupEvent::Application { data, .. } = verdict.unwrap() else { panic!("application expected") };
            read.push(data);
        }
    }
    read.sort();
    assert_eq!(read, vec![b"after the repair".to_vec(), b"new epoch".to_vec()]);
    for d in [phone, laptop, member, other] {
        d.feed.close().await;
    }
    planes.cleanup().await;
}

/// Alice's leaves in one conversation as a member sees them: credential
/// and signature key of every leaf certified by `ck`.
fn alice_material(group: &DeviceGroup, ck: &IdentityKey) -> Vec<u8> {
    let mut out = Vec::new();
    for (identity, key) in group.leaf_material() {
        if identity.starts_with(&ck.public()) {
            out.extend_from_slice(&identity);
            out.extend_from_slice(&key);
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_conversations_show_nothing_in_common_of_alices_devices() {
    let planes = Planes::start(Options::default()).await;
    let today = qxp_planes::today();
    let mut phone = Device::new(&planes, "phone").await;
    let laptop = Device::new(&planes, "laptop").await;
    let mut bob = Device::new(&planes, "bob").await;
    let mut carol = Device::new(&planes, "carol").await;
    let ik = IdentityKey::generate().unwrap();
    let laptop_id = DeviceId::of_key(LeafKey::generate().unwrap().public());
    let mut issuer = Issuer::new();
    let mut sponsor = Sponsor::new();

    let mut seen = Vec::new();
    for contact in [&mut bob, &mut carol] {
        let id = GroupId::from_bytes(kdf::random().unwrap());
        let ck = contact_key_for(&ik, &id).unwrap();
        issuer.hold(id, Roster::OneToOne, contact_key_for(&ik, &id).unwrap());
        let phone_leaf = conv_leaf(&ck, &id, DeviceRole::Authority);
        let mut group = DeviceGroup::create(&phone.provider, &phone_leaf, Roster::OneToOne, *id.as_bytes()).unwrap();
        let contact_leaf = conv_leaf(&IdentityKey::generate().unwrap(), &id, DeviceRole::Authority);
        let laptop_key = LeafKey::generate().unwrap();
        let request = Payload::KeyRequest(vec![KeyEntry { group_id: id, device_key: laptop_key.public().to_vec() }]);
        let Payload::Certificates(certs) = issuer.certify(laptop_id, &request, today).unwrap() else { panic!() };
        let laptop_leaf = laptop_key.certify(certs[0].credential.clone());
        let offer = KeyPackageEntry { group_id: id, key_package: laptop_leaf.key_package(&laptop.provider).unwrap() };
        let laptop_kp = sponsor.check(&phone.provider, &group, &ck.public(), &offer, today).unwrap();
        let contact_kp = validate_key_package(&phone.provider, &contact_leaf.key_package(&contact.provider).unwrap(), Roster::OneToOne, id.as_bytes(), today)
            .unwrap()
            .0;
        let (_, welcome) = group.add(&phone.provider, &phone_leaf, &[contact_kp, laptop_kp]).unwrap();
        group.merge_pending(&phone.provider).unwrap();
        // The contact fetches the Welcome (and the tree in it) from the Poste.
        let carried = phone.upload(BundleKind::Welcome, &welcome).await;
        let fetched = contact.fetch(&carried, BundleKind::Welcome).await;
        let contact_group = DeviceGroup::join(&contact.provider, &fetched, Roster::OneToOne, today).unwrap();
        assert_eq!(contact_group.leaves_of(&ck.public()).len(), 2, "the contact sees two devices of Alice");
        let material = alice_material(&contact_group, &ck);
        seen.push((ck, material, carried));
    }
    // Bob and Carol compare notes: contact keys, certificates and leaf
    // keys of Alice's devices share no 16 bytes.
    assert_ne!(seen[0].0.public(), seen[1].0.public());
    assert!(!seen[0].1.is_empty() && !seen[1].1.is_empty());
    assert!(!shares_16(&seen[0].1, &seen[1].1));
    // Nor does any of it reach the Poste in clear.
    let mut db = planes.poste_db().await;
    let rows = sqlx::query("SELECT content FROM objects").fetch_all(&mut db).await.unwrap();
    assert!(!rows.is_empty());
    for r in rows {
        let content: Vec<u8> = r.get("content");
        for (ck, material, _) in &seen {
            assert!(!contains(&content, &ck.public()));
            assert!(!shares_16(&content, material));
        }
    }
    assert!(matches!(seen[1].2, Carried::Chunked { .. }));
    planes.cleanup().await;
}

async fn put(client: &mut Client, keys: &ObjectKeys, payload: &[u8]) -> Result<(), CoreError> {
    Poste::object_put(client, &seal_object_with(keys, payload).unwrap(), 0, 1).await
}

async fn get(client: &mut Client, keys: &ObjectKeys) -> Vec<u8> {
    let (class, content) = Poste::object_get(client, ObjectId::from_bytes(keys.id), ReadCap::from_bytes(keys.read_cap))
        .await
        .unwrap();
    open_invite_object(keys, class, &content).unwrap()
}

/// What the operator writes over a stored object.
async fn overwrite(planes: &Planes, keys: &ObjectKeys, content: &[u8]) {
    let mut db = planes.poste_db().await;
    let done = sqlx::query("UPDATE objects SET content = $1 WHERE id = $2")
        .bind(content)
        .bind(&keys.id[..])
        .execute(&mut db)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 1);
}

async fn stored(planes: &Planes, keys: &ObjectKeys) -> Vec<u8> {
    let mut db = planes.poste_db().await;
    sqlx::query("SELECT content FROM objects WHERE id = $1").bind(&keys.id[..]).fetch_one(&mut db).await.unwrap().get("content")
}

async fn logged_in(planes: &Planes, login: &str) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    let today = qxp_planes::today();
    c.refill_tokens(Context::ObjectPut, today, 16).await.unwrap();
    c.refill_tokens(Context::ObjectGet, today, 16).await.unwrap();
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_objects_raced_altered_or_swapped_by_the_server_add_no_device() {
    let planes = Planes::start(Options::default()).await;
    let mut phone = logged_in(&planes, "phone").await;
    let mut laptop = logged_in(&planes, "laptop").await;
    let mut operator = logged_in(&planes, "operator").await;
    let today = qxp_planes::today();
    let window = qxp_core::invitecode::window(qxp_planes::now_ms());
    let ik = IdentityKey::generate().unwrap();

    // 1. The operator learnt the short code and writes O1 first.
    let (displayer, code) = Displayer::with_code("Pixel phone", window).unwrap();
    let invitation = Invitation::from_code(&code, window).unwrap();
    let n_pub = LeafKey::generate().unwrap().public().to_vec();
    let rogue_pub = LeafKey::generate().unwrap().public().to_vec();
    let (rogue, rogue_o1) = Scanner::scan(&invitation, Side::New, Some(&rogue_pub), "Work laptop").unwrap();
    put(&mut operator, &rogue.object(Step::Commit).unwrap(), &rogue_o1).await.unwrap();
    let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(&n_pub), "Work laptop").unwrap();
    assert_eq!(put(&mut laptop, &scanner.object(Step::Commit).unwrap(), &o1).await.err(), Some(CoreError::Remote(ErrorCode::Conflict as u16)));
    // The phone answers whoever wrote O1; its reveal is sealed to the
    // operator's key, so the real laptop cannot open it, and it names
    // nobody: the identity key travels only after both confirmations.
    let o1 = get(&mut phone, &displayer.object(Step::Commit).unwrap()).await;
    let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
    put(&mut phone, &waiting.object(Step::DisplayerReveal).unwrap(), &o2).await.unwrap();
    assert!(!contains(&stored(&planes, &waiting.object(Step::DisplayerReveal).unwrap()).await, &ik.public()));
    let o2_read = get(&mut operator, &rogue.object(Step::DisplayerReveal).unwrap()).await;
    assert!(scanner.receive_reveal(&o2_read).is_err(), "the laptop cannot open a reveal sealed to the operator");
    let (rogue_confirming, o3) = rogue.receive_reveal(&o2_read).unwrap();
    put(&mut operator, &waiting.object(Step::ScannerReveal).unwrap(), &o3).await.unwrap();
    let o3 = get(&mut phone, &waiting.object(Step::ScannerReveal).unwrap()).await;
    let phone_confirming = waiting.receive_reveal(&o3).unwrap();
    // The phone shows a code the real laptop never shows: the user does
    // not confirm, and nothing is granted.
    assert_eq!(phone_confirming.sas(), rogue_confirming.sas());

    // 2. A fresh pairing in QR mode; the operator alters O2 in its
    // database, then swaps O5 for the KeyPackage of another pairing.
    let e_provider = Provider::default();
    let e_key = LeafKey::generate().unwrap();
    let e_cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), e_key.public(), ROLE_AUTHORITY, today, 1).unwrap();
    let e_leaf = e_key.certify(credential_identity(&ik.public(), &e_cert));
    let mut household = DeviceGroup::create(&e_provider, &e_leaf, Roster::Household { identity_key: ik.public() }, kdf::random().unwrap()).unwrap();
    let pair = || {
        let (displayer, invitation) = Displayer::new(Side::Authority, None, "Pixel phone").unwrap();
        let invitation = Invitation::from_qr(&invitation.to_qr().unwrap()).unwrap();
        let n_key = LeafKey::generate().unwrap();
        let n_pub = n_key.public().to_vec();
        let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(&n_pub), "Work laptop").unwrap();
        (displayer, scanner, o1, n_key)
    };
    let (displayer, scanner, o1, _) = pair();
    put(&mut laptop, &scanner.object(Step::Commit).unwrap(), &o1).await.unwrap();
    let o1 = get(&mut phone, &displayer.object(Step::Commit).unwrap()).await;
    let (_, o2) = displayer.receive_commit(&o1).unwrap();
    let o2_keys = scanner.object(Step::DisplayerReveal).unwrap();
    put(&mut phone, &o2_keys, &o2).await.unwrap();
    let mut altered = stored(&planes, &o2_keys).await;
    let mid = altered.len() / 2;
    altered[mid] ^= 1;
    overwrite(&planes, &o2_keys, &altered).await;
    let (class, content) = Poste::object_get(&mut laptop, ObjectId::from_bytes(o2_keys.id), ReadCap::from_bytes(o2_keys.read_cap)).await.unwrap();
    assert!(open_invite_object(&o2_keys, class, &content).is_err(), "an altered object does not open");

    // Two complete pairings up to O5; the operator serves the second's O5
    // under the first's id.
    let run = async |phone: &mut Client, laptop: &mut Client| {
        let (displayer, scanner, o1, n_key) = pair();
        put(laptop, &scanner.object(Step::Commit).unwrap(), &o1).await.unwrap();
        let o1 = get(phone, &displayer.object(Step::Commit).unwrap()).await;
        let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
        put(phone, &waiting.object(Step::DisplayerReveal).unwrap(), &o2).await.unwrap();
        let o2 = get(laptop, &scanner.object(Step::DisplayerReveal).unwrap()).await;
        let (n_confirming, o3) = scanner.receive_reveal(&o2).unwrap();
        put(laptop, &waiting.object(Step::ScannerReveal).unwrap(), &o3).await.unwrap();
        let o3 = get(phone, &waiting.object(Step::ScannerReveal).unwrap()).await;
        let e_confirming = waiting.receive_reveal(&o3).unwrap();
        let (pe, pn) = (e_confirming.confirm(), n_confirming.confirm());
        let n_pub = n_key.public().to_vec();
        let n_cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), &n_pub, ROLE_ORDINARY, today, 1).unwrap();
        put(phone, pe.object(Step::Grant).unwrap(), &pe.seal_grant(&ik.public(), &n_cert).unwrap()).await.unwrap();
        let o4 = get(laptop, pn.object(Step::Grant).unwrap()).await;
        let (ik_pub, n_cert) = pn.open_grant(&n_pub, &o4).unwrap();
        let n_leaf = n_key.certify(credential_identity(&ik_pub, &n_cert));
        let o5 = pn.seal(Step::KeyPackage, &n_leaf.key_package(&Provider::default()).unwrap()).unwrap();
        put(laptop, pn.object(Step::KeyPackage).unwrap(), &o5).await.unwrap();
        pe
    };
    let first = run(&mut phone, &mut laptop).await;
    let second = run(&mut phone, &mut laptop).await;
    let swapped = stored(&planes, second.object(Step::KeyPackage).unwrap()).await;
    overwrite(&planes, first.object(Step::KeyPackage).unwrap(), &swapped).await;
    let keys = first.object(Step::KeyPackage).unwrap();
    let (class, content) = Poste::object_get(&mut phone, ObjectId::from_bytes(keys.id), ReadCap::from_bytes(keys.read_cap)).await.unwrap();
    let opened = open_invite_object(keys, class, &content);
    let refused = match opened {
        Err(_) => true,
        Ok(o5) => first.open_key_package(&e_provider, &ik.public(), &o5).is_err(),
    };
    assert!(refused, "a KeyPackage of another pairing is refused");
    assert_eq!(household.leaves().len(), 1, "no device added");
    // The genuine second pairing still goes through.
    let o5 = get(&mut phone, second.object(Step::KeyPackage).unwrap()).await;
    let kp = second.open_key_package(&e_provider, &ik.public(), &o5).unwrap();
    household.add(&e_provider, &e_leaf, &[kp]).unwrap();
    household.merge_pending(&e_provider).unwrap();
    assert_eq!(household.leaves().len(), 2);
    planes.cleanup().await;
}

//! A stolen device removed from Alice's conversation and household, then
//! Alice coming back from the 24 words on a fresh device, through the real
//! Poste.
//! Every group message rides a feed deposit under a label of its group
//! ([`Mailbox`]); Welcomes and KeyPackages ride as bundles whose pointer
//! is in the deposit.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::bundle::{self, Audience, BundleKind, Carried, ReplicaCount, ReplicaIndex};
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::parcel::ReceivedParcel;
use qxp_core::client::Client;
use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
use qxp_core::household::enrol::{DeviceId, EnrolRefusal, GroupId, Issuer, KeyEntry, Payload, Sponsor};
use qxp_core::household::group::{validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, HouseholdResult, LeafKey, Roster};
use qxp_core::household::post::{Mailbox, Parcel};
use qxp_core::label::EpochKeys;
use qxp_core::household::restore::{contact_key_for, reply_drop, request_drop, restored_leaf, Restorer};
use qxp_core::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use qxp_core::kdf;
use qxp_core::mls::Provider;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use sqlx::Row;

fn now() -> u64 {
    qxp_planes::now_ms()
}

/// One device: its connection to the planes and its MLS provider.
struct Device {
    client: Client,
    feed: FeedConn,
    provider: Provider,
}

impl Device {
    async fn new(planes: &Planes, login: &str) -> Self {
        let mut client = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
        client.register(login, "a long enough password", login).await.unwrap();
        let today = qxp_planes::today();
        for ctx in [Context::Deposit, Context::ObjectPut, Context::ObjectGet] {
            client.refill_tokens(ctx, today, 64).await.unwrap();
        }
        let feed = client.connect_feed().await.unwrap();
        Self { client, feed, provider: Provider::default() }
    }

    async fn upload(&mut self, kind: BundleKind, content: &[u8]) -> Carried {
        let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: 24 };
        let sealed = bundle::seal(kind, content, audience, now()).unwrap();
        bundle::upload(&mut self.client, &sealed).await.unwrap();
        sealed.carried(ReplicaIndex::new(0)).unwrap()
    }

    /// Waits for the next parcel under the labels watched.
    async fn next_parcels(&mut self, what: &str) -> Vec<ReceivedParcel> {
        sync_until(&mut self.client, &mut self.feed, what, |c| c.parcels_waiting() > 0).await;
        self.client.take_parcels()
    }
}

/// One device's seat in one group.
struct Seat {
    leaf: DeviceLeaf,
    group: DeviceGroup,
    mailbox: Mailbox,
}

impl Seat {
    fn new(leaf: DeviceLeaf, group: DeviceGroup) -> Self {
        Self { leaf, group, mailbox: Mailbox::new() }
    }
}

/// Deposits one MLS message of `seat`'s group; returns the label keys it
/// went under.
async fn post(d: &mut Device, seat: &mut Seat, mls: &[u8]) -> EpochKeys {
    let parcel = seat.mailbox.wrap(&mut d.client, &seat.group, &d.provider, mls, now()).await.unwrap();
    d.client.post_parcel(&parcel).await.unwrap();
    parcel.keys
}

/// Watches the group's labels, waits for parcels and processes each.
async fn receive(d: &mut Device, seat: &mut Seat, what: &str) -> Vec<HouseholdResult<GroupEvent>> {
    let today = qxp_planes::today();
    let watch = seat.mailbox.watch(&seat.group, &d.provider).unwrap();
    d.client.watch_parcels(&watch).unwrap();
    let mut out = Vec::new();
    for p in d.next_parcels(what).await {
        match seat.mailbox.unwrap(&mut d.client, &p.label, &p.payload, now()).await {
            Ok((_, mls)) => out.push(seat.group.process(&d.provider, &mls, today)),
            Err(e) => out.push(Err(e.into())),
        }
    }
    out
}

async fn receive_one(d: &mut Device, seat: &mut Seat, what: &str) -> GroupEvent {
    let mut events = receive(d, seat, what).await;
    assert_eq!(events.len(), 1, "{what}");
    events.remove(0).unwrap()
}

/// Every object and feed item the Poste stores.
async fn stored(planes: &Planes) -> Vec<Vec<u8>> {
    let mut db = planes.poste_db().await;
    let mut all: Vec<Vec<u8>> = Vec::new();
    for r in sqlx::query("SELECT content FROM objects").fetch_all(&mut db).await.unwrap() {
        all.push(r.get("content"));
    }
    for r in sqlx::query("SELECT label, envelope FROM feed_items").fetch_all(&mut db).await.unwrap() {
        all.push(r.get("label"));
        all.push(r.get("envelope"));
    }
    all
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn conv_leaf(ck: &IdentityKey, id: &GroupId, role: DeviceRole) -> DeviceLeaf {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceConvCert::issue(ck, *id.as_bytes(), key.public(), role, qxp_planes::today()).unwrap();
    key.certify(member_credential(&ck.public(), &cert))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stolen_laptop_is_removed_and_alice_comes_back_from_her_words() {
    let planes = Planes::start(Options::default()).await;
    let today = qxp_planes::today();
    let mut phone = Device::new(&planes, "phone").await;
    let mut laptop = Device::new(&planes, "laptop").await;
    let mut contact = Device::new(&planes, "contact").await;
    let mut fresh = Device::new(&planes, "fresh").await;

    // Alice's household: the phone (authority) and the laptop.
    let ik = IdentityKey::generate().unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let household_leaf = |role: u8| {
        let key = LeafKey::generate().unwrap();
        let cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), key.public(), role, today, 1).unwrap();
        key.certify(credential_identity(&ik.public(), &cert))
    };
    let household_id: [u8; 32] = kdf::random().unwrap();
    let phone_hh_leaf = household_leaf(ROLE_AUTHORITY);
    let laptop_hh_leaf = household_leaf(ROLE_ORDINARY);
    let group = DeviceGroup::create(&phone.provider, &phone_hh_leaf, roster, household_id).unwrap();
    let mut phone_hh = Seat::new(phone_hh_leaf, group);
    let kp = validate_key_package(&phone.provider, &laptop_hh_leaf.key_package(&laptop.provider).unwrap(), roster, &[], today).unwrap().0;
    let (_, welcome) = phone_hh.group.add(&phone.provider, &phone_hh.leaf, &[kp]).unwrap();
    phone_hh.group.merge_pending(&phone.provider).unwrap();
    let mut laptop_hh = Seat::new(laptop_hh_leaf, DeviceGroup::join(&laptop.provider, &welcome, roster, today).unwrap());

    // A 1:1 conversation; Alice's contact key derives from IK.
    let id = GroupId::from_bytes(kdf::random().unwrap());
    let ck = contact_key_for(&ik, &id).unwrap();
    let ck_contact = IdentityKey::generate().unwrap();
    let phone_leaf = conv_leaf(&ck, &id, DeviceRole::Authority);
    let group = DeviceGroup::create(&phone.provider, &phone_leaf, Roster::OneToOne, *id.as_bytes()).unwrap();
    let mut phone_c = Seat::new(phone_leaf, group);
    let contact_leaf = conv_leaf(&ck_contact, &id, DeviceRole::Authority);
    let kp = validate_key_package(&phone.provider, &contact_leaf.key_package(&contact.provider).unwrap(), Roster::OneToOne, id.as_bytes(), today).unwrap().0;
    let (_, welcome) = phone_c.group.add(&phone.provider, &phone_c.leaf, &[kp]).unwrap();
    phone_c.group.merge_pending(&phone.provider).unwrap();
    let mut contact_c = Seat::new(contact_leaf, DeviceGroup::join(&contact.provider, &welcome, Roster::OneToOne, today).unwrap());

    // The laptop is certified by the phone and added: the commit through
    // the feed, the Welcome through its bundle.
    let laptop_id = DeviceId::at(&phone_hh.group, laptop_hh.group.own_leaf()).unwrap();
    let mut issuer = Issuer::new();
    issuer.hold(id, Roster::OneToOne, contact_key_for(&ik, &id).unwrap());
    let laptop_key = LeafKey::generate().unwrap();
    let request = Payload::KeyRequest(vec![KeyEntry { group_id: id, device_key: laptop_key.public().to_vec() }]);
    let Payload::Certificates(certs) = issuer.certify(laptop_id, &request, today).unwrap() else { panic!("certificates expected") };
    let laptop_leaf = laptop_key.certify(certs[0].credential.clone());
    let offer = qxp_core::household::enrol::KeyPackageEntry { group_id: id, key_package: laptop_leaf.key_package(&laptop.provider).unwrap() };
    let mut sponsor = Sponsor::new();
    let kp = sponsor.check(&phone.provider, &phone_c.group, &ck.public(), &offer, today).unwrap();
    let (commit, welcome) = phone_c.group.add(&phone.provider, &phone_c.leaf, &[kp]).unwrap();
    post(&mut phone, &mut phone_c, &commit).await;
    phone_c.group.merge_pending(&phone.provider).unwrap();
    assert!(matches!(receive_one(&mut contact, &mut contact_c, "laptop added").await, GroupEvent::CommitMerged { .. }));
    let welcome = phone.upload(BundleKind::Welcome, &welcome).await;
    let welcome = bundle::receive(&mut laptop.client, &welcome, BundleKind::Welcome, now()).await.unwrap();
    let mut laptop_c = Seat::new(laptop_leaf, DeviceGroup::join(&laptop.provider, &welcome, Roster::OneToOne, today).unwrap());
    // The contact sees a second device under the same contact key.
    assert_eq!(contact_c.group.leaves_of(&ck.public()).len(), 2);

    let msg = laptop_c.group.encrypt(&laptop.provider, &laptop_c.leaf, b"from the laptop").unwrap();
    post(&mut laptop, &mut laptop_c, &msg).await;
    let GroupEvent::Application { data, .. } = receive_one(&mut contact, &mut contact_c, "laptop message").await else { panic!() };
    assert_eq!(data, b"from the laptop");
    let GroupEvent::Application { .. } = receive_one(&mut phone, &mut phone_c, "laptop message on the phone").await else { panic!() };

    // The laptop is stolen. The phone revokes it, removes it from the
    // conversation (one commit) and from the household.
    // The thief prepares a message with the state it holds now.
    let thief_msg = laptop_c.group.encrypt(&laptop.provider, &laptop_c.leaf, b"from the thief").unwrap();
    let thief_parcel = laptop_c.mailbox.wrap(&mut laptop.client, &laptop_c.group, &laptop.provider, &thief_msg, now()).await.unwrap();
    let revocation = issuer.revoke(laptop_id, today);
    assert_eq!(revocation.leaves.len(), 1);
    let target = phone_c.group.leaf_with_key_hash(&revocation.leaves[0].1).unwrap();
    let commit = phone_c.group.remove(&phone.provider, &phone_c.leaf, &[target]).unwrap();
    post(&mut phone, &mut phone_c, &commit).await;
    phone_c.group.merge_pending(&phone.provider).unwrap();
    let hh_commit = phone_hh.group.remove(&phone.provider, &phone_hh.leaf, &[laptop_hh.group.own_leaf()]).unwrap();
    post(&mut phone, &mut phone_hh, &hh_commit).await;
    phone_hh.group.merge_pending(&phone.provider).unwrap();
    assert!(matches!(receive_one(&mut contact, &mut contact_c, "removal").await, GroupEvent::CommitMerged { removed_self: false, .. }));
    assert!(matches!(receive_one(&mut laptop, &mut laptop_c, "removal on the laptop").await, GroupEvent::CommitMerged { removed_self: true, .. }));
    assert!(matches!(receive_one(&mut laptop, &mut laptop_hh, "household removal").await, GroupEvent::CommitMerged { removed_self: true, .. }));

    // The thief posts it after the removal, then the phone writes: the
    // contact takes only the phone's message.
    laptop.client.post_parcel(&thief_parcel).await.unwrap();
    let thief_keys = thief_parcel.keys.clone();
    let after = phone_c.group.encrypt(&phone.provider, &phone_c.leaf, b"after the removal").unwrap();
    let after_keys = post(&mut phone, &mut phone_c, &after).await;
    let mut taken = Vec::new();
    let mut refused = 0;
    while !taken.iter().any(|(_, data): &(u32, Vec<u8>)| data == b"after the removal") {
        for event in receive(&mut contact, &mut contact_c, "message after the removal").await {
            match event {
                Ok(GroupEvent::Application { sender_leaf, data, .. }) => taken.push((sender_leaf, data)),
                Ok(other) => panic!("{other:?}"),
                // The thief's epoch was watched before it changed: its
                // parcel arrives and the group refuses it.
                Err(_) => refused += 1,
            }
        }
    }
    assert!(!taken.iter().any(|(_, d)| d == b"from the thief"));
    assert!(refused <= 1, "only the thief's parcel is refused");
    // The laptop does not know where the phone writes now.
    let thief_watch = laptop_c.mailbox.watch(&laptop_c.group, &laptop.provider).unwrap_or_default();
    assert!(!thief_watch.contains(&after_keys));
    assert_ne!(thief_keys, after_keys);
    // The issuer refuses the laptop from now on.
    let again = Payload::KeyRequest(vec![KeyEntry { group_id: id, device_key: LeafKey::generate().unwrap().public().to_vec() }]);
    assert!(issuer.certify(laptop_id, &again, today + 1).is_err());
    assert_eq!(issuer.refusals().of(EnrolRefusal::Revoked), 1);

    // Nothing the Poste stores names a key, a group or a device.
    let secrets: Vec<Vec<u8>> = vec![
        ik.public().to_vec(),
        ck.public().to_vec(),
        ck_contact.public().to_vec(),
        id.as_bytes().to_vec(),
        household_id.to_vec(),
        phone_c.leaf.signature_public().to_vec(),
        laptop_c.leaf.signature_public().to_vec(),
        phone_hh.leaf.signature_public().to_vec(),
        laptop_id_bytes(&laptop_hh),
    ];
    for content in stored(&planes).await {
        for s in &secrets {
            assert!(!contains(&content, s), "a key, group id or device id reached the Poste");
        }
    }
    {
        let mut db = planes.poste_db().await;
        let columns: Vec<String> = sqlx::query("SELECT table_name || '.' || column_name AS c FROM information_schema.columns WHERE table_schema = current_schema() ORDER BY 1")
            .fetch_all(&mut db)
            .await
            .unwrap()
            .iter()
            .map(|r| r.get("c"))
            .collect();
        for c in &columns {
            assert!(!c.contains("device") && !c.contains("account"), "column {c} on the Poste");
        }
    }

    // The phone is lost too. A fresh device restores IK from the 24
    // words (the backup itself has its own tests) and asks to be added
    // back, with the same contact key.
    let (fresh_leaf, ck_pub) = restored_leaf(&ik, &id, None, today).unwrap();
    assert_eq!(ck_pub, ck.public(), "same safety number");
    let kp_bytes = fresh_leaf.key_package(&fresh.provider).unwrap();
    let carried = fresh.upload(BundleKind::KeyPackage, &kp_bytes).await;
    fresh.client.post_parcel(&Parcel { keys: request_drop(&id, today).unwrap(), payload: carried.encode() }).await.unwrap();
    let reply = reply_drop(&id, &kp_bytes).unwrap();
    fresh.client.watch_parcels(std::slice::from_ref(&reply)).unwrap();

    contact.client.watch_parcels(&[request_drop(&id, today).unwrap(), request_drop(&id, today - 1).unwrap()]).unwrap();
    let asked = contact.next_parcels("restore request").await;
    assert_eq!(asked.len(), 1);
    let carried = Carried::decode(&asked[0].payload).unwrap();
    let kp = bundle::receive(&mut contact.client, &carried, BundleKind::KeyPackage, now()).await.unwrap();
    let mut restorer = Restorer::new();
    let (kp, old) = restorer.check(&contact.provider, &contact_c.group, &kp, today).unwrap();
    assert_eq!(old.len(), 1, "the lost phone's leaf");
    let r = restorer.replace(&contact.provider, &mut contact_c.group, &contact_c.leaf, kp, old).unwrap();
    post(&mut contact, &mut contact_c, &r.commit).await;
    contact_c.group.merge_pending(&contact.provider).unwrap();
    let welcome = contact.upload(BundleKind::Welcome, &r.welcome).await;
    contact.client.post_parcel(&Parcel { keys: reply, payload: welcome.encode() }).await.unwrap();

    let answer = fresh.next_parcels("restore answer").await;
    let welcome = Carried::decode(&answer[0].payload).unwrap();
    let welcome = bundle::receive(&mut fresh.client, &welcome, BundleKind::Welcome, now()).await.unwrap();
    let mut fresh_c = Seat::new(fresh_leaf, DeviceGroup::join(&fresh.provider, &welcome, Roster::OneToOne, today).unwrap());
    assert_eq!(contact_c.group.leaves_of(&ck.public()).len(), 1);
    assert_eq!(contact_c.group.leaves().len(), 2);

    let msg = fresh_c.group.encrypt(&fresh.provider, &fresh_c.leaf, b"back from my words").unwrap();
    post(&mut fresh, &mut fresh_c, &msg).await;
    let GroupEvent::Application { data, .. } = receive_one(&mut contact, &mut contact_c, "restored device message").await else { panic!() };
    assert_eq!(data, b"back from my words");
    let reply = contact_c.group.encrypt(&contact.provider, &contact_c.leaf, b"welcome back").unwrap();
    post(&mut contact, &mut contact_c, &reply).await;
    let GroupEvent::Application { data, .. } = receive_one(&mut fresh, &mut fresh_c, "reply to the restored device").await else { panic!() };
    assert_eq!(data, b"welcome back");
    assert_eq!(restorer.refusals().total() + sponsor.refusals().total(), 0);

    planes.cleanup().await;
}

fn laptop_id_bytes(seat: &Seat) -> Vec<u8> {
    kdf::sha256(&[seat.leaf.signature_public()]).to_vec()
}

//! A conversation an ordinary device accepted under a delegated capability
//! comes back from the 24 words alone: the authority device keeps it in
//! the account backup with the capability id and index its contact key
//! derives from; a fresh device restores the backup, derives the same
//! contact key and is added back by the contact, through the real Poste.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::household::{conv_leaf, now, post, receive_one, Device, Seat};
use common::{NativePlatform, Options, Planes};
use qxp_core::backup::BackupContact;
use qxp_core::bundle::{self, BundleKind, Carried};
use qxp_core::client::backup::Freshness;
use qxp_core::client::Client;
use qxp_core::household::cert::DeviceRole;
use qxp_core::household::delegate::{Acceptance, Delegate, Delegation, Delegator};
use qxp_core::household::enrol::{DeviceId, GroupId};
use qxp_core::household::group::{validate_key_package, DeviceGroup, GroupEvent, LeafKey, Roster};
use qxp_core::household::post::Parcel;
use qxp_core::household::restore::{reply_drop, request_drop, Restorer};
use qxp_core::kdf;
use qxp_core::mls::Provider;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use qxp_core::CoreError;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegated_conversation_comes_back_from_the_words() {
    let planes = Planes::start(Options::default()).await;
    let today = qxp_planes::today();
    let mut phone = Device::new(&planes, "phone").await;
    let mut laptop = Device::new(&planes, "laptop").await;
    let mut contact = Device::new(&planes, "contact").await;

    // The phone holds IK and the recovery words; it grants the laptop a
    // capability (household messages, passed directly here).
    let setup = phone.client.recovery_generate().unwrap();
    let answers: Vec<String> = setup.confirm.iter().map(|p| setup.words[usize::from(*p)].clone()).collect();
    phone.client.recovery_confirm("a long enough password", &answers).await.unwrap();
    let words = setup.words.join(" ");
    let ik_pub = phone.client.identity_public().unwrap();
    let laptop_id = DeviceId::of_key(LeafKey::generate().unwrap().public());
    let mut delegator = Delegator::new();
    let mut delegate = Delegate::new(laptop_id, ik_pub);
    let grant = phone.client.grant_capability(&mut delegator, laptop_id, 4, today).unwrap();
    delegate.take_grant(Delegation::decode(&grant.encode().unwrap()).unwrap(), today).unwrap();

    // The contact invites; the laptop accepts with no authority online.
    let id = GroupId::from_bytes(kdf::random().unwrap());
    let ck_contact = IdentityKey::generate().unwrap();
    let contact_leaf = conv_leaf(&ck_contact, &id, DeviceRole::Authority);
    let group = DeviceGroup::create(&contact.provider, &contact_leaf, Roster::OneToOne, *id.as_bytes()).unwrap();
    let mut contact_c = Seat::new(contact_leaf, group);
    let Acceptance::Minted(m) = delegate.accept(id, Roster::OneToOne, today).unwrap() else { panic!("queued") };
    let kp = m.leaf.key_package(&laptop.provider).unwrap();
    let kp = validate_key_package(&contact.provider, &kp, Roster::OneToOne, id.as_bytes(), today).unwrap().0;
    let (_, welcome) = contact_c.group.add(&contact.provider, &contact_c.leaf, &[kp]).unwrap();
    contact_c.group.merge_pending(&contact.provider).unwrap();
    let mut laptop_c = Seat::new(m.leaf, DeviceGroup::join(&laptop.provider, &welcome, Roster::OneToOne, today).unwrap());
    let msg = laptop_c.group.encrypt(&laptop.provider, &laptop_c.leaf, b"accepted from the laptop").unwrap();
    post(&mut laptop, &mut laptop_c, &msg).await;
    let GroupEvent::Application { data, .. } = receive_one(&mut contact, &mut contact_c, "laptop message").await else { panic!() };
    assert_eq!(data, b"accepted from the laptop");

    // The use is reported; the phone keeps the conversation in its backup.
    let mut reports = delegate.reports();
    assert_eq!(reports.len(), 1);
    let report = Delegation::decode(&reports.remove(0).encode().unwrap()).unwrap();
    let outcome = phone.client.record_capability_use(&mut delegator, laptop_id, &report, today).unwrap();
    assert_eq!(outcome.held.len(), 1);
    let Delegation::Used(entries) = &report else { panic!() };
    assert_eq!((entries[0].group_id, entries[0].capability, entries[0].index), (id, m.capability, m.index));
    phone
        .client
        .keep_household_conversation(BackupContact {
            display_name: "Contact".into(),
            peer_key: ck_contact.public(),
            verified: false,
            conversation: Some(id),
            delegated: Some((entries[0].capability, entries[0].index)),
            kt: None,
        })
        .unwrap();
    assert_eq!(phone.client.backup_now().await.unwrap(), 1);

    // Phone and laptop are lost. A fresh device logs in with the words and
    // restores the backup: IK, and the conversation with its capability.
    let mut client = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    client.recover("phone", &words, "phone new password").await.unwrap();
    let restored = client.restore_backup(&words).await.unwrap();
    assert!(restored.identity_restored);
    assert_eq!(restored.freshness, Freshness::Logged);
    assert_eq!(client.identity_public().unwrap(), ik_pub);
    assert_eq!(client.household_conversations().len(), 1);
    assert_eq!(client.household_conversations()[0].delegated, Some((m.capability, m.index)));
    assert!(client.state().ext.restored_contacts.is_empty());
    for ctx in [Context::Deposit, Context::ObjectPut, Context::ObjectGet] {
        client.refill_tokens(ctx, today, 64).await.unwrap();
    }
    let feed = client.connect_feed().await.unwrap();
    let mut fresh = Device { client, feed, provider: Provider::default() };

    // Same contact key as the laptop's (same safety number), not the usual
    // one of the conversation.
    let (fresh_leaf, ck) = fresh.client.restored_household_leaf(&id, today).unwrap();
    assert_eq!(ck, m.contact_key);
    assert_ne!(ck, fresh.client.household_contact_key(&id).unwrap());

    let kp_bytes = fresh_leaf.key_package(&fresh.provider).unwrap();
    let carried = fresh.upload(BundleKind::KeyPackage, &kp_bytes).await;
    let keys = request_drop(&id, today).unwrap();
    fresh.client.post_parcel(&Parcel { keys, payload: carried.encode() }).await.unwrap();
    let reply = reply_drop(&id, &kp_bytes).unwrap();
    fresh.client.watch_parcels(std::slice::from_ref(&reply)).unwrap();

    contact.client.watch_parcels(&[request_drop(&id, today).unwrap(), request_drop(&id, today - 1).unwrap()]).unwrap();
    let asked = contact.next_parcels("restore request").await;
    assert_eq!(asked.len(), 1);
    let kp = contact.fetch(&Carried::decode(&asked[0].payload).unwrap(), BundleKind::KeyPackage).await;
    let mut restorer = Restorer::new();
    let (kp, old) = restorer.check(&contact.provider, &contact_c.group, &kp, today).unwrap();
    assert_eq!(old.len(), 1, "the lost laptop's leaf");
    let r = restorer.replace(&contact.provider, &mut contact_c.group, &contact_c.leaf, kp, old).unwrap();
    post(&mut contact, &mut contact_c, &r.commit).await;
    contact_c.group.merge_pending(&contact.provider).unwrap();
    let welcome = contact.upload(BundleKind::Welcome, &r.welcome).await;
    contact.client.post_parcel(&Parcel { keys: reply, payload: welcome.encode() }).await.unwrap();

    let answer = fresh.next_parcels("restore answer").await;
    let welcome = bundle::receive(&mut fresh.client, &Carried::decode(&answer[0].payload).unwrap(), BundleKind::Welcome, now()).await.unwrap();
    let mut fresh_c = Seat::new(fresh_leaf, DeviceGroup::join(&fresh.provider, &welcome, Roster::OneToOne, today).unwrap());
    assert_eq!(contact_c.group.leaves_of(&m.contact_key).len(), 1);

    let msg = fresh_c.group.encrypt(&fresh.provider, &fresh_c.leaf, b"back from my words").unwrap();
    post(&mut fresh, &mut fresh_c, &msg).await;
    let GroupEvent::Application { data, .. } = receive_one(&mut contact, &mut contact_c, "restored device message").await else { panic!() };
    assert_eq!(data, b"back from my words");
    let reply = contact_c.group.encrypt(&contact.provider, &contact_c.leaf, b"welcome back").unwrap();
    post(&mut contact, &mut contact_c, &reply).await;
    let GroupEvent::Application { data, .. } = receive_one(&mut fresh, &mut fresh_c, "reply to the restored device").await else { panic!() };
    assert_eq!(data, b"welcome back");
    assert_eq!(restorer.refusals().total(), 0);

    // The restored device backs the conversation up again unchanged.
    assert_eq!(fresh.client.backup_now().await.unwrap(), 2);
    let mut again = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    again.recover("phone", &words, "phone third password").await.unwrap();
    again.restore_backup(&words).await.unwrap();
    assert_eq!(again.household_conversations(), fresh.client.household_conversations());

    // A device that already has its own identity key keeps it: the
    // conversation comes back, but no leaf the contact would refuse is
    // signed; the error says why.
    let mut busy = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    busy.recover("phone", &words, "phone fourth password").await.unwrap();
    busy.create_invite().await.unwrap();
    let restored = busy.restore_backup(&words).await.unwrap();
    assert!(!restored.identity_restored);
    assert_ne!(busy.identity_public().unwrap(), ik_pub);
    assert_eq!(busy.household_conversations().len(), 1);
    assert!(matches!(busy.restored_household_leaf(&id, today), Err(CoreError::ForeignIdentity)));

    planes.cleanup().await;
}

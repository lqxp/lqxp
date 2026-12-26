//! A second device of Alice joins her 1:1 and group conversations through
//! the real Poste: pairing with
//! the short code and the code picked among three, then the enrolment
//! payloads as household messages in feed deposits (inline, or pointing to
//! a household bundle) and the conversation Welcomes as chunked objects. A
//! wrong code, an old pairing object served again by the Poste and a
//! household message delivered twice add nothing, nor do a stale or
//! foreign KeyPackage and an Add proposed by the contact. Run with
//! `--nocapture` to read the sizes and timings.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::Instant;

use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::bundle::{self, Audience, BundleKind, Carried, ReplicaCount, ReplicaIndex, SealedBundle, CHUNK_LEN};
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::Client;
use qxp_core::envelope::{open_invite_object, seal_object_with, ObjectKeys};
use qxp_core::household::cert::{member_credential, CertFault, DeviceConvCert, DeviceRole, CERT_VALIDITY_DAYS};
use qxp_core::household::enrol::{DeviceId, EnrolRefusal, Enrollee, GroupId, Issuer, KeyPackageEntry, Payload, Sponsor, WelcomeEntry};
use qxp_core::household::group::{
    validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, HouseholdError, LeafKey, PolicyFault, Refusal, Roster,
};
use qxp_core::household::pairing::{Attempts, Displayer, Invitation, PairingRefusal, Scanner, Side, Step};
use qxp_core::household::post::Mailbox;
use qxp_core::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use qxp_core::mls::Provider;
use qxp_core::model::{ObjectId, ReadCap};
use qxp_core::seams::Poste;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use qxp_core::{kdf, CoreError};
use qxp_wire::body::ErrorCode;
use sqlx::Row;

/// Two 1:1 conversations and one group of three people.
const CONVERSATIONS: usize = 3;

async fn logged_in(planes: &Planes, login: &str) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    let today = qxp_planes::today();
    c.refill_tokens(Context::ObjectPut, today, 64).await.unwrap();
    c.refill_tokens(Context::ObjectGet, today, 64).await.unwrap();
    c.refill_tokens(Context::Deposit, today, 64).await.unwrap();
    c
}

fn now() -> u64 {
    qxp_planes::now_ms()
}

/// Every object and feed item the Poste holds, as stored.
async fn stored_objects(planes: &Planes) -> Vec<Vec<u8>> {
    let mut db = planes.poste_db().await;
    let mut all: Vec<Vec<u8>> = sqlx::query("SELECT content FROM objects")
        .fetch_all(&mut db)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("content"))
        .collect();
    for r in sqlx::query("SELECT label, envelope FROM feed_items").fetch_all(&mut db).await.unwrap() {
        all.push(r.get("label"));
        all.push(r.get("envelope"));
    }
    all
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn put(client: &mut Client, keys: &ObjectKeys, payload: &[u8]) {
    Poste::object_put(client, &seal_object_with(keys, payload).unwrap(), 0, 1).await.unwrap();
}

async fn get(client: &mut Client, keys: &ObjectKeys) -> Result<Vec<u8>, CoreError> {
    let (class, content) = Poste::object_get(client, ObjectId::from_bytes(keys.id), ReadCap::from_bytes(keys.read_cap)).await?;
    open_invite_object(keys, class, &content)
}

/// Bytes moved for one bundle: `(chunks, uploaded, downloaded by one
/// reader)`, counted as whole objects.
#[derive(Default, Clone, Copy, Debug)]
struct Moved {
    chunks: usize,
    up: usize,
    down: usize,
}

impl std::ops::AddAssign for Moved {
    fn add_assign(&mut self, o: Self) {
        self.chunks += o.chunks;
        self.up += o.up;
        self.down += o.down;
    }
}

/// Uploads `content` as a one-reader bundle of `kind` and returns the
/// pointer the recipient gets.
async fn send(from: &mut Client, kind: BundleKind, content: &[u8]) -> (Carried, SealedBundle) {
    let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: 24 };
    let sealed = bundle::seal(kind, content, audience, now()).unwrap();
    bundle::upload(from, &sealed).await.unwrap();
    (sealed.carried(ReplicaIndex::new(0)).unwrap(), sealed)
}

async fn fetch(to: &mut Client, carried: &Carried, kind: BundleKind) -> (Vec<u8>, Moved) {
    let chunks = match carried {
        Carried::Chunked { manifest, .. } => usize::from(manifest.chunks.get()),
        Carried::Inline(_) => 0,
    };
    let bytes = bundle::receive(to, carried, kind, now()).await.unwrap().to_vec();
    (bytes, Moved { chunks, up: chunks * CHUNK_LEN, down: chunks * CHUNK_LEN })
}

struct Device {
    provider: Provider,
    leaf: DeviceLeaf,
}

/// One device's connection: RPC client, feed connection and household
/// counters.
struct Net {
    client: Client,
    feed: FeedConn,
    mailbox: Mailbox,
}

impl Net {
    async fn new(planes: &Planes, login: &str) -> Self {
        let mut client = logged_in(planes, login).await;
        let feed = client.connect_feed().await.unwrap();
        Self { client, feed, mailbox: Mailbox::new() }
    }
}

/// One household MLS message through the Poste: encrypted by `from`,
/// wrapped by its mailbox (inline, or a household bundle and its pointer)
/// into a feed deposit, received on `to`'s feed connection under a label
/// it watches, then processed by `to`.
async fn household_send(
    planes: &Planes,
    from: (&mut Net, &mut DeviceGroup, &Device),
    to: (&mut Net, &mut DeviceGroup, &Device),
    payload: &Payload,
    secrets: &[&[u8]],
) -> (u32, Payload, Vec<u8>, Moved) {
    let today = qxp_planes::today();
    let plain = payload.encode().unwrap();
    let mls = from.1.encrypt(&from.2.provider, &from.2.leaf, &plain).unwrap();
    let watch = to.0.mailbox.watch(to.1, &to.2.provider).unwrap();
    to.0.client.watch_parcels(&watch).unwrap();
    let parcel = from.0.mailbox.wrap(&mut from.0.client, from.1, &from.2.provider, &mls, now()).await.unwrap();
    // The sender's leaf (4 bytes), then the message or its bundle.
    let chunks = match Carried::decode(&parcel.payload[4..]).unwrap() {
        Carried::Chunked { manifest, .. } => usize::from(manifest.chunks.get()),
        Carried::Inline(_) => 0,
    };
    from.0.client.post_parcel(&parcel).await.unwrap();
    for content in stored_objects(planes).await {
        for s in secrets {
            assert!(!contains(&content, s), "a household secret reached the Poste in clear");
        }
    }
    sync_until(&mut to.0.client, &mut to.0.feed, "household parcel", |c| c.parcels_waiting() > 0).await;
    let parcels = to.0.client.take_parcels();
    assert_eq!(parcels.len(), 1);
    assert!(parcel.keys.matches(&parcels[0].label));
    let (leaf, bytes) = to.0.mailbox.unwrap(&mut to.0.client, &parcels[0].label, &parcels[0].payload, now()).await.unwrap();
    assert_eq!(bytes, mls);
    let GroupEvent::Application { sender_leaf, data, .. } = to.1.process(&to.2.provider, &bytes, today).unwrap() else {
        panic!("household application message expected")
    };
    assert_eq!(sender_leaf, leaf, "the parcel names the sender MLS authenticated");
    (sender_leaf, Payload::decode(&data).unwrap(), mls, Moved { chunks, up: chunks * CHUNK_LEN, down: chunks * CHUNK_LEN })
}

/// Alice's phone and a contact in one 1:1 conversation.
struct Conversation {
    id: GroupId,
    ck_alice: IdentityKey,
    phone: DeviceGroup,
    phone_leaf: DeviceLeaf,
    contact: Device,
    contact_group: DeviceGroup,
    /// The third person of a group conversation.
    third: Option<(Device, DeviceGroup)>,
}

fn conversation(phone: &Provider, roster: Roster) -> Conversation {
    let today = qxp_planes::today();
    let id: [u8; 32] = kdf::random().unwrap();
    let ck_alice = IdentityKey::generate().unwrap();
    let ck_contact = IdentityKey::generate().unwrap();
    let leaf = |ck: &IdentityKey| {
        let key = LeafKey::generate().unwrap();
        let cert = DeviceConvCert::issue(ck, id, key.public(), DeviceRole::Authority, today).unwrap();
        key.certify(member_credential(&ck.public(), &cert))
    };
    let phone_leaf = leaf(&ck_alice);
    let contact = Device { provider: Provider::default(), leaf: leaf(&ck_contact) };
    let mut group = match roster {
        Roster::Group => {
            let policy = qxp_core::group::policy::Policy::new(qxp_core::model::GroupKind::Classic, qxp_core::group::member_of(&ck_alice.public()));
            DeviceGroup::create_group(phone, &phone_leaf, id, policy.encode(), "").unwrap()
        }
        _ => DeviceGroup::create(phone, &phone_leaf, roster, id).unwrap(),
    };
    // A group's third person comes in the same commit: later adds go by
    // reference only.
    let third = (roster == Roster::Group).then(|| Device { provider: Provider::default(), leaf: leaf(&IdentityKey::generate().unwrap()) });
    let kps: Vec<_> = std::iter::once(&contact)
        .chain(third.as_ref())
        .map(|d| validate_key_package(phone, &d.leaf.key_package_for(&d.provider, roster).unwrap(), roster, &id, today).unwrap().0)
        .collect();
    let (_, welcome) = group.add(phone, &phone_leaf, &kps).unwrap();
    group.merge_pending(phone).unwrap();
    let contact_group = DeviceGroup::join(&contact.provider, &welcome, roster, today).unwrap();
    let third = third.map(|d| {
        let g = DeviceGroup::join(&d.provider, &welcome, roster, today).unwrap();
        (d, g)
    });
    Conversation { id: GroupId::from_bytes(id), ck_alice, phone: group, phone_leaf, contact, contact_group, third }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paired_laptop_joins_alices_conversations_through_the_poste() {
    let planes = Planes::start(Options::default()).await;
    let mut phone_net = Net::new(&planes, "phone").await;
    let mut laptop_net = Net::new(&planes, "laptop").await;
    let today = qxp_planes::today();
    let window = qxp_core::invitecode::window(now());

    let ik = IdentityKey::generate().unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let phone_key = LeafKey::generate().unwrap();
    let phone_cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), phone_key.public(), ROLE_AUTHORITY, today, 1).unwrap();
    let phone = Device { provider: Provider::default(), leaf: phone_key.certify(credential_identity(&ik.public(), &phone_cert)) };
    let mut phone_household = DeviceGroup::create(&phone.provider, &phone.leaf, roster, kdf::random().unwrap()).unwrap();
    let mut attempts = Attempts::default();
    let laptop_key = LeafKey::generate().unwrap();
    let laptop_pub = laptop_key.public().to_vec();

    // A mistyped code: the laptop writes where nobody reads, the phone
    // finds nothing.
    attempts.start(now()).unwrap();
    let (displayer, code) = Displayer::with_code("Pixel phone", window).unwrap();
    let wrong = format!("{}{}", &code[..code.len() - 1], if code.ends_with('0') { '1' } else { '0' });
    let (scanner, o1) = Scanner::scan(&Invitation::from_code(&wrong, window).unwrap(), Side::New, Some(&laptop_pub), "laptop").unwrap();
    put(&mut laptop_net.client, &scanner.object(Step::Commit).unwrap(), &o1).await;
    assert_eq!(
        get(&mut phone_net.client, &displayer.object(Step::Commit).unwrap()).await.err(),
        Some(CoreError::Remote(ErrorCode::NotFound as u16))
    );

    // The Poste serves an object of an earlier pairing in place of O1: it
    // was sealed for another object, so it does not open.
    attempts.start(now()).unwrap();
    let (old_displayer, old_code) = Displayer::with_code("Pixel phone", window).unwrap();
    let (old_scanner, old_o1) =
        Scanner::scan(&Invitation::from_code(&old_code, window).unwrap(), Side::New, Some(&laptop_pub), "laptop").unwrap();
    put(&mut laptop_net.client, &old_scanner.object(Step::Commit).unwrap(), &old_o1).await;
    let (displayer, _) = Displayer::with_code("Pixel phone", window).unwrap();
    {
        let mut db = planes.poste_db().await;
        let moved = sqlx::query("UPDATE objects SET id = $1, read_cap_hash = $2 WHERE id = $3")
            .bind(&displayer.object(Step::Commit).unwrap().id[..])
            .bind(&qxp_core::envelope::cap_hash(&displayer.object(Step::Commit).unwrap().read_cap)[..])
            .bind(&old_displayer.object(Step::Commit).unwrap().id[..])
            .execute(&mut db)
            .await
            .unwrap();
        assert_eq!(moved.rows_affected(), 1);
    }
    assert_eq!(get(&mut phone_net.client, &displayer.object(Step::Commit).unwrap()).await.err(), Some(CoreError::AuthFailed));

    // Third try, the honest one; a fourth start in the window is refused.
    let deadline = attempts.start(now()).unwrap();
    assert_eq!(attempts.start(now()).err(), Some(PairingRefusal::TooManyAttempts));
    let (displayer, code) = Displayer::with_code("Pixel phone", window).unwrap();
    let (scanner, o1) = Scanner::scan(&Invitation::from_code(&code, window).unwrap(), Side::New, Some(&laptop_pub), "laptop").unwrap();
    put(&mut laptop_net.client, &scanner.object(Step::Commit).unwrap(), &o1).await;
    let o1 = get(&mut phone_net.client, &displayer.object(Step::Commit).unwrap()).await.unwrap();
    let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
    put(&mut phone_net.client, &waiting.object(Step::DisplayerReveal).unwrap(), &o2).await;
    let o2 = get(&mut laptop_net.client, &scanner.object(Step::DisplayerReveal).unwrap()).await.unwrap();
    let (laptop_confirming, o3) = scanner.receive_reveal(&o2).unwrap();
    put(&mut laptop_net.client, &waiting.object(Step::ScannerReveal).unwrap(), &o3).await;
    let o3 = get(&mut phone_net.client, &waiting.object(Step::ScannerReveal).unwrap()).await.unwrap();
    let choosing = waiting.receive_reveal(&o3).unwrap().offer_codes(deadline).unwrap();
    let pick = choosing.codes().iter().position(|c| c == laptop_confirming.sas()).unwrap();
    let pe = choosing.choose(pick, now()).unwrap();
    let pn = laptop_confirming.confirm();

    let laptop_cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), &laptop_pub, ROLE_ORDINARY, today, 1).unwrap();
    put(&mut phone_net.client, pe.object(Step::Grant).unwrap(), &pe.seal_grant(&ik.public(), &laptop_cert).unwrap()).await;
    let o4 = get(&mut laptop_net.client, pn.object(Step::Grant).unwrap()).await.unwrap();
    let (ik_pub, laptop_cert) = pn.open_grant(&laptop_pub, &o4).unwrap();
    let laptop = Device { provider: Provider::default(), leaf: laptop_key.certify(credential_identity(&ik_pub, &laptop_cert)) };
    put(&mut laptop_net.client, pn.object(Step::KeyPackage).unwrap(), &pn.seal(Step::KeyPackage, &laptop.leaf.key_package(&laptop.provider).unwrap()).unwrap()).await;
    let o5 = get(&mut phone_net.client, pe.object(Step::KeyPackage).unwrap()).await.unwrap();
    let kp = pe.open_key_package(&phone.provider, &ik.public(), &o5).unwrap();
    let (_, welcome) = phone_household.add(&phone.provider, &phone.leaf, &[kp]).unwrap();
    phone_household.merge_pending(&phone.provider).unwrap();
    let (o6, chunks) = pe.seal_welcome(&welcome, now()).unwrap();
    assert!(chunks.is_none(), "a two-device household Welcome fits O6");
    put(&mut phone_net.client, pe.object(Step::Welcome).unwrap(), &o6).await;
    let o6 = get(&mut laptop_net.client, pn.object(Step::Welcome).unwrap()).await.unwrap();
    let Carried::Inline(welcome) = pn.open_welcome(&o6).unwrap() else {
        panic!("inline household Welcome expected")
    };
    let mut laptop_household = DeviceGroup::join(&laptop.provider, &welcome, Roster::Household { identity_key: ik_pub }, today).unwrap();

    // Alice's conversations, all on the phone so far.
    let mut convs: Vec<Conversation> =
        [Roster::OneToOne, Roster::OneToOne, Roster::Group].into_iter().map(|r| conversation(&phone.provider, r)).collect();
    let mut issuer = Issuer::new();
    for c in &convs {
        issuer.hold(c.id, c.contact_group.roster(), IdentityKey::from_bytes(&c.ck_alice.to_bytes()).unwrap());
    }
    let mut secrets: Vec<Vec<u8>> = vec![ik.public().to_vec(), laptop_pub.clone()];
    for c in &convs {
        secrets.push(c.id.as_bytes().to_vec());
        secrets.push(c.ck_alice.public().to_vec());
    }
    let secrets: Vec<&[u8]> = secrets.iter().map(Vec::as_slice).collect();

    let offers = issuer.conversations();
    let (_, offer, _, moved_offer) = household_send(
        &planes,
        (&mut phone_net, &mut phone_household, &phone),
        (&mut laptop_net, &mut laptop_household, &laptop),
        &offers[0],
        &secrets,
    )
    .await;
    let (mut enrollee, requests) = Enrollee::request(&[offer]).unwrap();
    let (requester, request, request_mls, moved_request) = household_send(
        &planes,
        (&mut laptop_net, &mut laptop_household, &laptop),
        (&mut phone_net, &mut phone_household, &phone),
        &requests[0],
        &secrets,
    )
    .await;
    // The same household message delivered again: MLS refuses it before
    // the issuer sees it.
    assert!(phone_household.process(&phone.provider, &request_mls, today).is_err());

    let started = Instant::now();
    let certs = issuer.certify(DeviceId::at(&phone_household, requester).unwrap(), &request, today).unwrap();
    let sign_ms = started.elapsed().as_millis();
    let (_, certs, _, moved_certs) = household_send(
        &planes,
        (&mut phone_net, &mut phone_household, &phone),
        (&mut laptop_net, &mut laptop_household, &laptop),
        &certs,
        &secrets,
    )
    .await;
    assert_eq!(enrollee.accept(&certs, today), Ok(CONVERSATIONS));

    let kps = enrollee.key_packages(&laptop.provider).unwrap();
    let Payload::KeyPackages(kp_entries) = &kps[0] else { panic!("key packages expected") };
    let kp_len = kp_entries[0].key_package.len();
    let (_, kps, _, moved_kps) = household_send(
        &planes,
        (&mut laptop_net, &mut laptop_household, &laptop),
        (&mut phone_net, &mut phone_household, &phone),
        &kps[0],
        &secrets,
    )
    .await;
    let Payload::KeyPackages(kps) = kps else { panic!("key packages expected") };

    // The phone sponsors each Add; the contact processes the proposal and
    // the commit; the Welcome goes up as a bundle.
    let mut sponsor = Sponsor::new();
    let mut entries = Vec::new();
    let mut sizes = (0, 0, 0);
    let mut welcome_moved = Moved::default();
    for c in &mut convs {
        let offer = kps.iter().find(|k| k.group_id == c.id).unwrap();
        let kp = sponsor.check(&phone.provider, &c.phone, &c.ck_alice.public(), offer, today).unwrap();
        let add = sponsor.add(&phone.provider, &mut c.phone, &c.phone_leaf, &kp).unwrap();
        assert!(matches!(c.contact_group.process(&c.contact.provider, &add.proposal, today).unwrap(), GroupEvent::ProposalQueued { .. }));
        assert!(matches!(c.contact_group.process(&c.contact.provider, &add.commit, today).unwrap(), GroupEvent::CommitMerged { .. }));
        if let Some((d, g)) = &mut c.third {
            assert!(matches!(g.process(&d.provider, &add.proposal, today).unwrap(), GroupEvent::ProposalQueued { .. }));
            assert!(matches!(g.process(&d.provider, &add.commit, today).unwrap(), GroupEvent::CommitMerged { .. }));
        }
        c.phone.merge_pending(&phone.provider).unwrap();
        sizes = (add.proposal.len(), add.commit.len(), add.welcome.len());
        let (carried, sealed) = send(&mut phone_net.client, BundleKind::Welcome, &add.welcome).await;
        let chunks = sealed.chunks.len();
        welcome_moved += Moved { chunks, up: chunks * CHUNK_LEN, down: 0 };
        entries.push(WelcomeEntry { group_id: c.id, welcome: carried });
    }
    let (_, welcomes, _, moved_welcomes) = household_send(
        &planes,
        (&mut phone_net, &mut phone_household, &phone),
        (&mut laptop_net, &mut laptop_household, &laptop),
        &Payload::Welcomes(entries),
        &secrets,
    )
    .await;
    let Payload::Welcomes(welcomes) = welcomes else { panic!("welcomes expected") };
    let mut fetched = Vec::new();
    for w in &welcomes {
        let (bytes, moved) = fetch(&mut laptop_net.client, &w.welcome, BundleKind::Welcome).await;
        welcome_moved.down += moved.down;
        fetched.push((w.group_id, bytes));
    }
    let joined = enrollee.join(&laptop.provider, &fetched, today);

    for (id, group) in joined {
        let (mut group, leaf) = group.unwrap();
        let c = convs.iter_mut().find(|c| c.id == id).unwrap();
        let msg = group.encrypt(&laptop.provider, &leaf, b"hello from the laptop").unwrap();
        let GroupEvent::Application { data, .. } = c.contact_group.process(&c.contact.provider, &msg, today).unwrap() else {
            panic!("message expected")
        };
        assert_eq!(data, b"hello from the laptop");
        let reply = c.contact_group.encrypt(&c.contact.provider, &c.contact.leaf, b"hi laptop").unwrap();
        let GroupEvent::Application { data, .. } = group.process(&laptop.provider, &reply, today).unwrap() else {
            panic!("message expected")
        };
        assert_eq!(data, b"hi laptop");
        assert_eq!(c.contact_group.leaves_of(&c.ck_alice.public()).len(), 2);
        if let Some((d, g)) = &mut c.third {
            let GroupEvent::Application { data, .. } = g.process(&d.provider, &msg, today).unwrap() else { panic!("message expected") };
            assert_eq!(data, b"hello from the laptop");
            assert_eq!(group.roster(), Roster::Group);
        }
    }
    assert_eq!(issuer.refusals().total() + enrollee.refusals().total() + sponsor.refusals().total(), 0);

    // The KeyPackages that came through the Poste, offered again: the leaf
    // is already in the conversation; 91 days later its certificate has
    // expired as well.
    let c = &convs[0];
    let stale = kps.iter().find(|k| k.group_id == c.id).unwrap();
    assert_eq!(sponsor.check(&phone.provider, &c.phone, &c.ck_alice.public(), stale, today).err(), Some(EnrolRefusal::AlreadyMember));
    assert_eq!(
        sponsor.check(&phone.provider, &c.phone, &c.ck_alice.public(), stale, today + CERT_VALIDITY_DAYS + 1).err(),
        Some(EnrolRefusal::Refused(Refusal::Cert(CertFault::Expired)))
    );
    // A device certified by someone else's contact key, offered as Alice's.
    let thief = IdentityKey::generate().unwrap();
    let foreign_key = LeafKey::generate().unwrap();
    let foreign_cert = DeviceConvCert::issue(&thief, *c.id.as_bytes(), foreign_key.public(), DeviceRole::Ordinary, today).unwrap();
    let foreign = foreign_key.certify(member_credential(&thief.public(), &foreign_cert));
    let foreign_offer = KeyPackageEntry { group_id: c.id, key_package: foreign.key_package(&laptop.provider).unwrap() };
    assert_eq!(
        sponsor.check(&phone.provider, &c.phone, &c.ck_alice.public(), &foreign_offer, today).err(),
        Some(EnrolRefusal::ForeignDevice)
    );
    assert_eq!(sponsor.refusals().total(), 3);

    // The contact tries to add a device that carries Alice's contact key
    // (a certificate it should never hold): the proposal goes through the
    // Poste and Alice's phone refuses it.
    let c = &mut convs[1];
    let planted_key = LeafKey::generate().unwrap();
    let planted_cert = DeviceConvCert::issue(&c.ck_alice, *c.id.as_bytes(), planted_key.public(), DeviceRole::Ordinary, today).unwrap();
    let planted = planted_key.certify(member_credential(&c.ck_alice.public(), &planted_cert));
    let planted_kp = planted.key_package(&c.contact.provider).unwrap();
    let planted_kp = validate_key_package(&c.contact.provider, &planted_kp, Roster::OneToOne, c.id.as_bytes(), today).unwrap().0;
    let proposal = c.contact_group.propose_add(&c.contact.provider, &c.contact.leaf, &planted_kp).unwrap();
    let mut contact_net = logged_in(&planes, "contact").await;
    let (carried, _) = send(&mut contact_net, BundleKind::Commit, &proposal).await;
    let (bytes, _) = fetch(&mut phone_net.client, &carried, BundleKind::Commit).await;
    assert_eq!(
        c.phone.process(&phone.provider, &bytes, today).err(),
        Some(HouseholdError::Refused(Refusal::Policy(PolicyFault::ForeignDevice)))
    );
    assert_eq!(c.phone.refused(Refusal::Policy(PolicyFault::ForeignDevice)), 1);
    assert_eq!(c.phone.leaves_of(&c.ck_alice.public()).len(), 2);

    let n = CONVERSATIONS;
    let household = [moved_offer, moved_request, moved_certs, moved_kps, moved_welcomes];
    let mut total = welcome_moved;
    for m in household {
        total += m;
    }
    println!("enrolment of one device into {n} conversations, two 1:1 and a group of three (PQ suite, this machine)");
    println!("  KeyPackage {kp_len} B; Add proposal {} B, commit by reference {} B, Welcome {} B (group, 4 leaves)", sizes.0, sizes.1, sizes.2);
    println!("  certificates: {n} SLH-DSA-SHA2-128s signatures in {sign_ms} ms");
    for (name, m) in ["Conversations", "KeyRequest", "Certificates", "KeyPackages", "Welcomes"].iter().zip(household) {
        println!("  household {name}: {} chunk(s)", m.chunks);
    }
    println!("  Welcome bundles: {} chunk(s)", welcome_moved.chunks);
    println!("  objects written {} B, read {} B ({} B per conversation)", total.up, total.down, (total.up + total.down) / n);

    planes.cleanup().await;
}

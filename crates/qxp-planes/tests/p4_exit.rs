//! Several devices of one account:
//! each criterion through the real planes, PostgreSQL and native clients.
//! Every group message rides a feed deposit under a label of its group;
//! pairing objects, KeyPackages and Welcomes ride as Poste objects.
//!
//! - pairing of a second and a third device, QR bytes injected and code
//!   chosen among three; a photographed QR, a wrong pick and a fourth
//!   attempt add nothing;
//! - both devices enrolled into a 1:1 and a group through household
//!   messages; contacts see three leaves under one contact key (same
//!   safety number); removal of one device: it reads nothing new anywhere
//!   and the Guichet refuses the household session it kept;
//! - a new device receives the address book, the settings and the last 7
//!   days of history, marked imported, through the household; the Poste
//!   holds only ciphertext of it;
//! - delegated acceptance: uses reported, exhausted capability
//!   queued and served, withdrawal, revocation removing the delegated
//!   leaves through the contacts;
//! - wipe of every device and restore from the 24 words: the 1:1, the
//!   group and a delegated conversation come back under the same contact
//!   keys, the other members see the old leaves replaced and get a restore
//!   notice;
//! - key transparency map with a witness, contact-key
//!   rotation and device certificates, substitutions caught.
//!
//! - anonymous badges: a proof shown in one conversation verifies
//!   there, and is refused copied into another profile or conversation.
//!
//! Named addresses are out of scope.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::Ordering;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::household::{conv_leaf, now, post, receive_marked, Device, Seat};
use common::{pair, pair_keeping_link, received, send, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::backup::BackupContact;
use qxp_core::bundle::{self, BundleKind, Carried};
use qxp_core::client::backup::Freshness;
use qxp_core::client::state::KtState;
use qxp_core::client::{decode_invite, Client, ClientEvent};
use qxp_core::envelope::{invite_keys, open_invite_object, seal_object_with, ObjectKeys};
use qxp_core::household::cert::DeviceRole;
use qxp_core::household::delegate::{Acceptance, Delegate, Delegation, Delegator, QueueReason};
use qxp_core::household::enrol::{CertifyError, DeviceId, EnrolRefusal, Enrollee, GroupId, Issuer, Payload, Sponsor, Urgency, WelcomeEntry};
use qxp_core::household::group::{validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, LeafKey, Roster};
use qxp_core::household::pairing::{Attempts, Displayer, Invitation, PairingRefusal, Scanner, Side, Step, PAIRING_TTL_MS};
use qxp_core::household::post::Parcel;
use qxp_core::household::restore::{contact_key_for, reply_drop, request_drop, restored_leaf, Restorer};
use qxp_core::identity::{credential_identity, safety_number, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use qxp_core::kdf;
use qxp_core::model::{ContactKeyId, ObjectId, PrivacyProfile, Profile, ReadCap, StoredContent};
use qxp_core::seams::Poste;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use qxp_core::translog::{kt_commitment, kt_device_label, kt_label, kt_put_label, KtChain, KtRole};
use qxp_core::{badge, proto, CoreError};
use qxp_planes::witness::{self, Witness};
use qxp_wire::body::ErrorCode;

fn today() -> u32 {
    qxp_planes::today()
}

/// One device's seat in one group.
struct Member {
    dev: usize,
    seat: Seat,
}

/// Posts `msgs` from member `from`; every other member takes them, in
/// order. Returns each member's events (none for the sender).
async fn deliver(devs: &mut [Device], group: &mut [Member], from: usize, msgs: &[Vec<u8>], what: &str) -> Vec<Vec<GroupEvent>> {
    let d = group[from].dev;
    for m in msgs {
        post(&mut devs[d], &mut group[from].seat, m).await;
    }
    let mut out = Vec::new();
    for (i, member) in group.iter_mut().enumerate() {
        let mut events = Vec::new();
        while i != from && events.len() < msgs.len() {
            for (stale, e) in receive_marked(&mut devs[member.dev], &mut member.seat, what).await {
                assert_eq!(stale, None, "{what}");
                events.push(e.unwrap());
            }
        }
        out.push(events);
    }
    out
}

/// Member `from` writes `text`; every other member reads it.
async fn say(devs: &mut [Device], group: &mut [Member], from: usize, text: &str) {
    let d = group[from].dev;
    let seat = &mut group[from].seat;
    let mls = seat.group.encrypt(&devs[d].provider, &seat.leaf, text.as_bytes()).unwrap();
    for (i, events) in deliver(devs, group, from, &[mls], text).await.into_iter().enumerate() {
        if i != from {
            assert!(matches!(&events[..], [GroupEvent::Application { data, .. }] if data == text.as_bytes()), "{text}: {events:?}");
        }
    }
}

/// A household message from `from`; returns the sender's leaf and the
/// bytes as the member at `to` read them.
async fn household(devs: &mut [Device], hh: &mut [Member], from: usize, to: usize, bytes: &[u8]) -> (u32, Vec<u8>) {
    let d = hh[from].dev;
    let seat = &mut hh[from].seat;
    let mls = seat.group.encrypt(&devs[d].provider, &seat.leaf, bytes).unwrap();
    let mut events = deliver(devs, hh, from, &[mls], "household message").await;
    let Some(GroupEvent::Application { sender_leaf, data, .. }) = events[to].pop() else { panic!("household message expected") };
    (sender_leaf, data)
}

/// Commits `commit` from member `from`, has everyone take it, merges.
/// Returns how many members were removed by it.
async fn commit(devs: &mut [Device], group: &mut [Member], from: usize, commit: Vec<u8>, what: &str) -> usize {
    let mut removed = 0;
    for (i, events) in deliver(devs, group, from, &[commit], what).await.into_iter().enumerate() {
        if i != from {
            let [GroupEvent::CommitMerged { removed_self, .. }] = &events[..] else { panic!("{what}: {events:?}") };
            removed += usize::from(*removed_self);
        }
    }
    let d = group[from].dev;
    group[from].seat.group.merge_pending(&devs[d].provider).unwrap();
    removed
}

/// A few feed reads: nothing arrives under the labels `d` still watches.
async fn reads_nothing(d: &mut Device) {
    for _ in 0..3 {
        d.client.sync_feed(&mut d.feed, 100).await.unwrap();
    }
    assert_eq!(d.client.parcels_waiting(), 0, "a removed device received a parcel");
}

async fn topup(d: &mut Device) {
    for ctx in [Context::Deposit, Context::ObjectPut, Context::ObjectGet] {
        d.client.refill_tokens(ctx, today(), 64).await.unwrap();
    }
}

async fn put(client: &mut Client, keys: &ObjectKeys, payload: &[u8]) -> Result<(), CoreError> {
    Poste::object_put(client, &seal_object_with(keys, payload).unwrap(), 0, 1).await
}

async fn get(client: &mut Client, keys: &ObjectKeys) -> Result<Vec<u8>, CoreError> {
    let (class, content) = Poste::object_get(client, ObjectId::from_bytes(keys.id), ReadCap::from_bytes(keys.read_cap)).await?;
    open_invite_object(keys, class, &content)
}

/// How the user answers the three codes on the phone.
#[derive(Clone, Copy, PartialEq)]
enum Pick {
    Right,
    Wrong,
}

/// Pairs device `new` with the phone (`hh[0]`) through the Poste objects:
/// QR bytes injected, or the short code; the user picks among three codes.
/// The household Add goes to the devices already in it.
#[allow(clippy::too_many_arguments)]
async fn pair_device(devs: &mut [Device], hh: &mut Vec<Member>, ik: &IdentityKey, new: usize, qr: bool, pick: Pick, deadline_at: u64, attempts: &mut Attempts) -> bool {
    let deadline = attempts.start(deadline_at).unwrap();
    let window = qxp_core::invitecode::window(now());
    let key = LeafKey::generate().unwrap();
    let key_pub = key.public().to_vec();
    let (displayer, invitation) = if qr {
        let (displayer, invitation) = Displayer::new(Side::Authority, None, "Pixel phone").unwrap();
        // What the camera of the new device reads.
        (displayer, Invitation::from_qr(&invitation.to_qr().unwrap()).unwrap())
    } else {
        let (displayer, code) = Displayer::with_code("Pixel phone", window).unwrap();
        (displayer, Invitation::from_code(&code, window).unwrap())
    };
    let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(&key_pub), "tablet").unwrap();
    let phone = hh[0].dev;
    put(&mut devs[new].client, &scanner.object(Step::Commit).unwrap(), &o1).await.unwrap();
    let o1 = get(&mut devs[phone].client, &displayer.object(Step::Commit).unwrap()).await.unwrap();
    let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
    put(&mut devs[phone].client, &waiting.object(Step::DisplayerReveal).unwrap(), &o2).await.unwrap();
    let o2 = get(&mut devs[new].client, &scanner.object(Step::DisplayerReveal).unwrap()).await.unwrap();
    let (n_confirming, o3) = scanner.receive_reveal(&o2).unwrap();
    put(&mut devs[new].client, &waiting.object(Step::ScannerReveal).unwrap(), &o3).await.unwrap();
    let o3 = get(&mut devs[phone].client, &waiting.object(Step::ScannerReveal).unwrap()).await.unwrap();
    let choosing = waiting.receive_reveal(&o3).unwrap().offer_codes(deadline).unwrap();
    let right = choosing.codes().iter().position(|c| c == n_confirming.sas()).unwrap();
    let index = if pick == Pick::Right { right } else { (right + 1) % choosing.codes().len() };
    let pe = match choosing.choose(index, now()) {
        Ok(pe) => pe,
        Err(e) => {
            assert_eq!(e, PairingRefusal::WrongCode);
            return false;
        }
    };
    let pn = n_confirming.confirm();

    let cert = DeviceCertificate::issue(ik, kdf::random().unwrap(), &key_pub, ROLE_ORDINARY, today(), 1).unwrap();
    put(&mut devs[phone].client, pe.object(Step::Grant).unwrap(), &pe.seal_grant(&ik.public(), &cert).unwrap()).await.unwrap();
    let o4 = get(&mut devs[new].client, pn.object(Step::Grant).unwrap()).await.unwrap();
    let (ik_pub, cert) = pn.open_grant(&key_pub, &o4).unwrap();
    let leaf = key.certify(credential_identity(&ik_pub, &cert));
    let o5 = pn.seal(Step::KeyPackage, &leaf.key_package(&devs[new].provider).unwrap()).unwrap();
    put(&mut devs[new].client, pn.object(Step::KeyPackage).unwrap(), &o5).await.unwrap();
    let o5 = get(&mut devs[phone].client, pe.object(Step::KeyPackage).unwrap()).await.unwrap();
    let kp = pe.open_key_package(&devs[phone].provider, &ik.public(), &o5).unwrap();
    let (add, welcome) = { let s = &mut hh[0].seat; s.group.add(&devs[phone].provider, &s.leaf, &[kp]).unwrap() };
    commit(devs, hh, 0, add, "household add").await;
    let (o6, chunks) = pe.seal_welcome(&welcome, now()).unwrap();
    if let Some(sealed) = chunks {
        bundle::upload(&mut devs[phone].client, &sealed).await.unwrap();
    }
    put(&mut devs[phone].client, pe.object(Step::Welcome).unwrap(), &o6).await.unwrap();
    let o6 = get(&mut devs[new].client, pn.object(Step::Welcome).unwrap()).await.unwrap();
    let welcome = match pn.open_welcome(&o6).unwrap() {
        Carried::Inline(w) => w,
        chunked => devs[new].fetch(&chunked, BundleKind::Welcome).await,
    };
    let group = DeviceGroup::join(&devs[new].provider, &welcome, Roster::Household { identity_key: ik_pub }, today()).unwrap();
    hh.push(Member { dev: new, seat: Seat::new(leaf, group) });
    true
}

/// One of Alice's conversations: its contact key and its members, Alice's
/// phone first.
struct Conv {
    id: GroupId,
    ck: IdentityKey,
    members: Vec<Member>,
}

/// Alice's phone creates the conversation and adds `others` (setup, not a
/// criterion: the Welcomes are handed over directly).
fn conversation(devs: &[Device], phone: usize, ck: IdentityKey, others: &[(usize, IdentityKey)], roster: Roster) -> Conv {
    let id = GroupId::from_bytes(kdf::random().unwrap());
    let leaf = conv_leaf(&ck, &id, DeviceRole::Authority);
    let group = create(&devs[phone].provider, &leaf, &ck.public(), roster, &id);
    let mut members = vec![Member { dev: phone, seat: Seat::new(leaf, group) }];
    // Everyone comes in the first commit: a group takes later adds by
    // reference only.
    let leaves: Vec<_> = others.iter().map(|(dev, their_ck)| (*dev, conv_leaf(their_ck, &id, DeviceRole::Authority))).collect();
    let kps: Vec<_> = leaves
        .iter()
        .map(|(dev, leaf)| {
            let kp = leaf.key_package_for(&devs[*dev].provider, roster).unwrap();
            validate_key_package(&devs[phone].provider, &kp, roster, id.as_bytes(), today()).unwrap().0
        })
        .collect();
    let (_, welcome) = { let s = &mut members[0].seat; s.group.add(&devs[phone].provider, &s.leaf, &kps).unwrap() };
    members[0].seat.group.merge_pending(&devs[phone].provider).unwrap();
    for (dev, leaf) in leaves {
        let group = DeviceGroup::join(&devs[dev].provider, &welcome, roster, today()).unwrap();
        members.push(Member { dev, seat: Seat::new(leaf, group) });
    }
    Conv { id, ck, members }
}

/// A conversation of `roster` created by `leaf`; a group's policy makes
/// the person of contact key `ck` its creator.
fn create(provider: &qxp_core::mls::Provider, leaf: &DeviceLeaf, ck: &[u8; 32], roster: Roster, id: &GroupId) -> DeviceGroup {
    match roster {
        Roster::Group => {
            let policy = qxp_core::group::policy::Policy::new(qxp_core::model::GroupKind::Classic, qxp_core::group::member_of(ck));
            DeviceGroup::create_group(provider, leaf, *id.as_bytes(), policy.encode(), "").unwrap()
        }
        _ => DeviceGroup::create(provider, leaf, roster, *id.as_bytes()).unwrap(),
    }
}

/// Enrols device `hh[n]` into every conversation the issuer holds, as
/// household messages between it and the phone (`hh[0]`).
async fn enrol(devs: &mut [Device], hh: &mut [Member], n: usize, convs: &mut [Conv], issuer: &mut Issuer, sponsor: &mut Sponsor) {
    let new = hh[n].dev;
    let offers = issuer.conversations();
    assert_eq!(offers.len(), 1);
    let (_, offer) = household(devs, hh, 0, n, &offers[0].encode().unwrap()).await;
    let (mut enrollee, requests) = Enrollee::request(&[Payload::decode(&offer).unwrap()]).unwrap();
    let (requester, request) = household(devs, hh, n, 0, &requests[0].encode().unwrap()).await;
    let device = DeviceId::at(&hh[0].seat.group, requester).unwrap();
    let certs = issuer.certify(device, &Payload::decode(&request).unwrap(), today()).unwrap();
    let (_, certs) = household(devs, hh, 0, n, &certs.encode().unwrap()).await;
    assert_eq!(enrollee.accept(&Payload::decode(&certs).unwrap(), today()), Ok(convs.len()));
    let kps = enrollee.key_packages(&devs[new].provider).unwrap();
    let (_, kps) = household(devs, hh, n, 0, &kps[0].encode().unwrap()).await;
    let Payload::KeyPackages(kps) = Payload::decode(&kps).unwrap() else { panic!("key packages expected") };

    let phone = hh[0].dev;
    let mut entries = Vec::new();
    for c in convs.iter_mut() {
        let offer = kps.iter().find(|k| k.group_id == c.id).unwrap();
        let seat = &mut c.members[0].seat;
        let kp = sponsor.check(&devs[phone].provider, &seat.group, &c.ck.public(), offer, today()).unwrap();
        let add = sponsor.add(&devs[phone].provider, &mut seat.group, &seat.leaf, &kp).unwrap();
        for (i, events) in deliver(devs, &mut c.members, 0, &[add.proposal, add.commit], "sponsored add").await.into_iter().enumerate() {
            if i != 0 {
                assert!(matches!(&events[..], [GroupEvent::ProposalQueued { .. }, GroupEvent::CommitMerged { removed_self: false, .. }]));
            }
        }
        c.members[0].seat.group.merge_pending(&devs[phone].provider).unwrap();
        let welcome = devs[phone].upload(BundleKind::Welcome, &add.welcome).await;
        entries.push(WelcomeEntry { group_id: c.id, welcome });
    }
    let (_, welcomes) = household(devs, hh, 0, n, &Payload::Welcomes(entries).encode().unwrap()).await;
    let Payload::Welcomes(welcomes) = Payload::decode(&welcomes).unwrap() else { panic!("welcomes expected") };
    let mut fetched = Vec::new();
    for w in &welcomes {
        fetched.push((w.group_id, devs[new].fetch(&w.welcome, BundleKind::Welcome).await));
    }
    for (id, joined) in enrollee.join(&devs[new].provider, &fetched, today()) {
        let (group, leaf) = joined.unwrap();
        convs.iter_mut().find(|c| c.id == id).unwrap().members.push(Member { dev: new, seat: Seat::new(leaf, group) });
    }
}

/// Device `newcomer` comes into `conv` with `leaf` (a restored or
/// revoking authority leaf under a contact key already there): the request
/// through the day's drop, the replacement committed by `conv[member]`,
/// the Welcome through the reply drop. Returns how many old leaves were
/// replaced and how many members saw themselves removed.
async fn replace_leaves(devs: &mut [Device], conv: &mut Vec<Member>, id: &GroupId, newcomer: usize, leaf: DeviceLeaf, member: usize) -> (usize, usize) {
    let day = today();
    let roster = conv[member].seat.group.roster();
    let kp_bytes = leaf.key_package_for(&devs[newcomer].provider, roster).unwrap();
    let carried = devs[newcomer].upload(BundleKind::KeyPackage, &kp_bytes).await;
    devs[newcomer].client.post_parcel(&Parcel { keys: request_drop(id, day).unwrap(), payload: carried.encode() }).await.unwrap();
    let reply = reply_drop(id, &kp_bytes).unwrap();
    devs[newcomer].client.watch_parcels(std::slice::from_ref(&reply)).unwrap();

    let m = conv[member].dev;
    devs[m].client.watch_parcels(&[request_drop(id, day).unwrap(), request_drop(id, day - 1).unwrap()]).unwrap();
    let asked = devs[m].next_parcels("restore request").await;
    assert_eq!(asked.len(), 1);
    let kp = devs[m].fetch(&Carried::decode(&asked[0].payload).unwrap(), BundleKind::KeyPackage).await;
    let mut restorer = Restorer::new();
    let (kp, old) = restorer.check(&devs[m].provider, &conv[member].seat.group, &kp, day).unwrap();
    let r = {
        let (d, s) = (&mut devs[m], &mut conv[member].seat);
        d.client.commit_restore(&mut restorer, &d.provider, &mut s.group, &s.leaf, kp, old).unwrap()
    };
    let removed = commit(devs, conv, member, r.commit, "replacement").await;
    let welcome = devs[m].upload(BundleKind::Welcome, &r.welcome).await;
    devs[m].client.post_parcel(&Parcel { keys: reply, payload: welcome.encode() }).await.unwrap();

    let answer = devs[newcomer].next_parcels("restore answer").await;
    let welcome = devs[newcomer].fetch(&Carried::decode(&answer[0].payload).unwrap(), BundleKind::Welcome).await;
    let group = DeviceGroup::join(&devs[newcomer].provider, &welcome, roster, day).unwrap();
    conv.push(Member { dev: newcomer, seat: Seat::new(leaf, group) });
    assert_eq!(restorer.refusals().total(), 0);
    (r.removed.len(), removed)
}

/// Alice's household with her phone alone: the phone's seat.
fn household_of_phone(devs: &[Device], ik: &IdentityKey) -> Vec<Member> {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceCertificate::issue(ik, kdf::random().unwrap(), key.public(), ROLE_AUTHORITY, today(), 1).unwrap();
    let leaf = key.certify(credential_identity(&ik.public(), &cert));
    let roster = Roster::Household { identity_key: ik.public() };
    let group = DeviceGroup::create(&devs[0].provider, &leaf, roster, kdf::random().unwrap()).unwrap();
    vec![Member { dev: 0, seat: Seat::new(leaf, group) }]
}

/// Sessions the Guichet holds for the account `login`.
async fn sessions_of(planes: &Planes, login: &str) -> i64 {
    let mut g = planes.guichet_db().await;
    sqlx::query_scalar("SELECT count(*) FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE a.login_key = $1")
        .bind(&planes.guichet.login_key(login)[..])
        .fetch_one(&mut g)
        .await
        .unwrap()
}

/// Whether any Poste object or feed item holds `needle` in clear.
async fn poste_holds(planes: &Planes, needle: &[u8]) -> bool {
    let mut p = planes.poste_db().await;
    let mut blobs: Vec<Vec<u8>> = sqlx::query_scalar("SELECT content FROM objects").fetch_all(&mut p).await.unwrap();
    blobs.extend(sqlx::query_scalar::<_, Vec<u8>>("SELECT envelope FROM feed_items").fetch_all(&mut p).await.unwrap());
    blobs.iter().any(|b| common::household::contains(b, needle))
}

const PHONE: usize = 0;
const LAPTOP: usize = 1;
const TABLET: usize = 2;
const CONTACT: usize = 3;
const THIRD: usize = 4;

/// Criteria: pair a second and third device (QR injected, code among
/// three), photographed QR and hostile picks add nothing; both devices
/// in a 1:1 and a group, contacts see one contact key (same safety
/// number); a removed device reads nothing new anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_pairing_enrolment_and_removal() {
    let planes = Planes::start(Options::default()).await;
    let mut devs = Vec::new();
    for login in ["phone", "laptop", "tablet", "contact", "third", "rogue"] {
        devs.push(Device::new(&planes, login).await);
    }
    let ik = IdentityKey::generate().unwrap();
    let mut hh = household_of_phone(&devs, &ik);
    let mut attempts = Attempts::default();

    // The laptop reads the phone's QR code.
    assert!(pair_device(&mut devs, &mut hh, &ik, LAPTOP, true, Pick::Right, now(), &mut attempts).await);

    // Someone photographed the next QR code and scans it first: the
    // tablet's commit object is refused, the reveal is sealed to the
    // photographer, and the code the phone expects is the photographer's,
    // never shown on the tablet: the user's pick fails.
    let deadline = attempts.start(now()).unwrap();
    let (displayer, invitation) = Displayer::new(Side::Authority, None, "Pixel phone").unwrap();
    let invitation = Invitation::from_qr(&invitation.to_qr().unwrap()).unwrap();
    let rogue_pub = LeafKey::generate().unwrap().public().to_vec();
    let (rogue, rogue_o1) = Scanner::scan(&invitation, Side::New, Some(&rogue_pub), "tablet").unwrap();
    put(&mut devs[5].client, &rogue.object(Step::Commit).unwrap(), &rogue_o1).await.unwrap();
    let tablet_pub = LeafKey::generate().unwrap().public().to_vec();
    let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(&tablet_pub), "tablet").unwrap();
    let raced = put(&mut devs[TABLET].client, &scanner.object(Step::Commit).unwrap(), &o1).await;
    assert_eq!(raced.err(), Some(CoreError::Remote(ErrorCode::Conflict as u16)));
    let o1 = get(&mut devs[PHONE].client, &displayer.object(Step::Commit).unwrap()).await.unwrap();
    let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
    put(&mut devs[PHONE].client, &waiting.object(Step::DisplayerReveal).unwrap(), &o2).await.unwrap();
    let o2 = get(&mut devs[5].client, &rogue.object(Step::DisplayerReveal).unwrap()).await.unwrap();
    assert!(scanner.receive_reveal(&o2).is_err(), "the tablet cannot open a reveal sealed to the photographer");
    let (rogue_confirming, o3) = rogue.receive_reveal(&o2).unwrap();
    put(&mut devs[5].client, &waiting.object(Step::ScannerReveal).unwrap(), &o3).await.unwrap();
    let o3 = get(&mut devs[PHONE].client, &waiting.object(Step::ScannerReveal).unwrap()).await.unwrap();
    let choosing = waiting.receive_reveal(&o3).unwrap().offer_codes(deadline).unwrap();
    let rogue_at = choosing.codes().iter().position(|c| c == rogue_confirming.sas()).unwrap();
    assert_eq!(choosing.choose((rogue_at + 1) % 3, now()).err(), Some(PairingRefusal::WrongCode));

    // The tablet, short code; the user first picks a code it does not
    // show. A fourth pairing within ten minutes is refused.
    assert!(!pair_device(&mut devs, &mut hh, &ik, TABLET, false, Pick::Wrong, now(), &mut attempts).await);
    assert_eq!(attempts.clone().start(now()).err(), Some(PairingRefusal::TooManyAttempts));
    assert_eq!(hh[0].seat.group.leaves().len(), 2, "no device added by the photographer or the wrong pick");
    assert!(pair_device(&mut devs, &mut hh, &ik, TABLET, false, Pick::Right, now() + PAIRING_TTL_MS, &mut attempts).await);
    assert_eq!(hh.len(), 3);
    for m in &hh {
        assert_eq!(m.seat.group.leaves().len(), 3);
    }
    say(&mut devs, &mut hh, 2, "the tablet is in").await;

    // The devices share the phone's Guichet session through the household:
    // the Guichet keeps one session for the account, whatever the number of
    // devices behind it.
    let share = devs[PHONE].client.household_session().unwrap();
    for to in [1, 2] {
        let (_, bytes) = household(&mut devs, &mut hh, 0, to, &share).await;
        let d = hh[to].dev;
        devs[d].client.adopt_household_session(&bytes).await.unwrap();
        devs[d].client.refill_tokens(Context::Deposit, today(), 4).await.unwrap();
    }
    assert_eq!(sessions_of(&planes, "phone").await, 1);

    // The phone's "my devices" list, by household signature key.
    let names = [(0, "Pixel phone"), (1, "laptop"), (2, "tablet")];
    for (i, name) in names {
        let key = hh[i].seat.group.signature_key_at(hh[i].seat.group.own_leaf()).unwrap();
        devs[PHONE].client.note_household_device(&key, name, i == 0).unwrap();
    }
    let listed = devs[PHONE].client.household_devices();
    assert_eq!(listed.iter().map(|d| (d.name.as_str(), d.this_device)).collect::<Vec<_>>(), [("Pixel phone", true), ("laptop", false), ("tablet", false)]);
    assert!(listed.iter().all(|d| d.added_day.0 == today()));
    let tablet_key = hh[2].seat.group.signature_key_at(hh[2].seat.group.own_leaf()).unwrap();

    // Alice's 1:1 and group, on the phone.
    let ck_contact = IdentityKey::generate().unwrap();
    let ck_third = IdentityKey::generate().unwrap();
    let one = conversation(&devs, PHONE, IdentityKey::generate().unwrap(), &[(CONTACT, IdentityKey::from_bytes(&ck_contact.to_bytes()).unwrap())], Roster::OneToOne);
    let mut convs = vec![one];
    let group = conversation(
        &devs,
        PHONE,
        IdentityKey::generate().unwrap(),
        &[(CONTACT, IdentityKey::from_bytes(&ck_contact.to_bytes()).unwrap()), (THIRD, ck_third)],
        Roster::Group,
    );
    convs.push(group);
    let numbers: Vec<String> = convs.iter().map(|c| safety_number(&c.ck.public(), &ck_contact.public())).collect();
    let mut issuer = Issuer::new();
    for c in &convs {
        issuer.hold(c.id, c.members[0].seat.group.roster(), IdentityKey::from_bytes(&c.ck.to_bytes()).unwrap());
    }
    let mut sponsor = Sponsor::new();
    for d in [LAPTOP, TABLET] {
        topup(&mut devs[PHONE]).await;
        let n = hh.iter().position(|m| m.dev == d).unwrap();
        enrol(&mut devs, &mut hh, n, &mut convs, &mut issuer, &mut sponsor).await;
    }
    assert_eq!(issuer.refusals().total() + sponsor.refusals().total(), 0);

    for (c, number) in convs.iter_mut().zip(&numbers) {
        // Every member sees Alice's three devices under one contact key:
        // the safety number over the two contact keys does not change.
        let others = c.members.len() - 3;
        for m in &c.members {
            assert_eq!(m.seat.group.leaves_of(&c.ck.public()).len(), 3);
            assert_eq!(m.seat.group.leaves().len(), 3 + others);
        }
        assert_eq!(&safety_number(&c.ck.public(), &ck_contact.public()), number);
        for i in 0..c.members.len() {
            say(&mut devs, &mut c.members, i, &format!("hello from member {i}")).await;
        }
    }

    // The tablet is stolen: revoked, then removed from each conversation
    // (one commit each) and from the household.
    let tablet_id = DeviceId::at(&hh[0].seat.group, hh[2].seat.group.own_leaf()).unwrap();
    let revocation = issuer.revoke(tablet_id, today());
    assert_eq!(revocation.leaves.len(), 2);
    for (id, hash) in &revocation.leaves {
        let c = convs.iter_mut().find(|c| c.id == *id).unwrap();
        let target = c.members[0].seat.group.leaf_with_key_hash(hash).unwrap();
        let rm = { let s = &mut c.members[0].seat; s.group.remove(&devs[PHONE].provider, &s.leaf, &[target]).unwrap() };
        assert_eq!(commit(&mut devs, &mut c.members, 0, rm, "tablet removed").await, 1);
        c.members.retain(|m| m.dev != TABLET);
    }
    let target = hh[2].seat.group.own_leaf();
    let rm = { let s = &mut hh[0].seat; s.group.remove(&devs[PHONE].provider, &s.leaf, &[target]).unwrap() };
    assert_eq!(commit(&mut devs, &mut hh, 0, rm, "tablet out of the household").await, 1);
    hh.retain(|m| m.dev != TABLET);
    for c in &mut convs {
        say(&mut devs, &mut c.members, 0, "after the removal").await;
        assert_eq!(c.members[1].seat.group.leaves_of(&c.ck.public()).len(), 2);
    }
    say(&mut devs, &mut hh, 0, "household after the removal").await;
    reads_nothing(&mut devs[TABLET]).await;

    // A new household session, given to the laptop only: the Guichet
    // refuses the tablet's copy, for tokens and for a rotation of its own.
    let stale = devs[TABLET].client.household_session().unwrap();
    let rotated = devs[PHONE].client.rotate_household_session().await.unwrap();
    let (_, bytes) = household(&mut devs, &mut hh, 0, 1, &rotated).await;
    devs[LAPTOP].client.adopt_household_session(&bytes).await.unwrap();
    devs[LAPTOP].client.refill_tokens(Context::Deposit, today(), 4).await.unwrap();
    devs[PHONE].client.refill_tokens(Context::Deposit, today(), 4).await.unwrap();
    assert_eq!(devs[TABLET].client.refill_tokens(Context::Deposit, today(), 4).await.err(), Some(CoreError::NotLoggedIn));
    devs[TABLET].client.adopt_household_session(&stale).await.unwrap();
    assert_eq!(devs[TABLET].client.rotate_household_session().await.err(), Some(CoreError::NotLoggedIn));
    assert_eq!(sessions_of(&planes, "phone").await, 1);
    devs[PHONE].client.forget_household_device(&tablet_key);
    assert_eq!(devs[PHONE].client.household_devices().len(), 2);
    assert!(issuer.certify(tablet_id, &Payload::KeyRequest(Vec::new()), today()).is_err());
    planes.cleanup().await;
}

/// Criterion: a new device receives the address book, the settings and
/// the last 7 days of history marked imported, end to end encrypted
/// between the two devices: the Poste stores only ciphertext of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_new_device_receives_history_address_book_and_settings() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    let mine = "sent from the phone, kept for the laptop";
    let theirs = "an answer from Bob, kept for the laptop";
    send(&mut alice.client, &alice.contact, mine).await;
    sync_until(&mut bob.client, &mut bob.feed, "bob reads", |c| received(c, &c.contacts()[0].id, mine)).await;
    send(&mut bob.client, &bob.contact, theirs).await;
    sync_until(&mut alice.client, &mut alice.feed, "alice reads", |c| received(c, &c.contacts()[0].id, theirs)).await;
    let settings = alice.client.apply_privacy_profile(PrivacyProfile::Maximum);
    alice.client.set_profile(Profile { display_name: "Alice".into(), bio: Some("on the phone".into()), ..Profile::default() }).unwrap();
    let bob_contact = alice.client.contacts()[0].clone();

    let mut devs = vec![Device { client: alice.client, feed: alice.feed, provider: Default::default() }, Device::new(&planes, "laptop").await];
    let ik = IdentityKey::generate().unwrap();
    let mut hh = household_of_phone(&devs, &ik);
    topup(&mut devs[PHONE]).await;
    assert!(pair_device(&mut devs, &mut hh, &ik, LAPTOP, true, Pick::Right, now(), &mut Attempts::default()).await);

    let message = devs[PHONE].client.household_transfer("Pixel phone", Urgency::Now).await.unwrap();
    for text in [mine, theirs] {
        assert!(!poste_holds(&planes, text.as_bytes()).await, "the Poste reads the transfer");
    }
    let (_, message) = household(&mut devs, &mut hh, 0, 1, &message).await;
    let laptop = &mut devs[LAPTOP].client;
    // A paired device has no name of its own (the harness registered this
    // one as an account of its own): the transfer brings it.
    laptop.set_display_name("");
    let imported = laptop.household_import(&message).await.unwrap();
    assert_eq!(laptop.profile(), Profile { display_name: "Alice".into(), bio: Some("on the phone".into()), ..Profile::default() });
    assert_eq!((imported.source.as_str(), imported.contacts, imported.messages), ("Pixel phone", 1, 2));

    let book = &laptop.state().ext.restored_contacts;
    assert_eq!(book.len(), 1);
    assert_eq!((book[0].display_name.as_str(), book[0].peer_key, book[0].verified), (bob_contact.display_name.as_str(), bob_contact.peer_ik, bob_contact.verified));
    assert_eq!(laptop.settings(), settings);
    let history = laptop.imported_history(&bob_contact.peer_ik).unwrap();
    assert_eq!(history.source, "Pixel phone");
    let texts: Vec<(bool, &str)> = history
        .messages
        .iter()
        .map(|m| match &m.content {
            StoredContent::Text { body, .. } => (m.from_me(), body.as_str()),
            other => panic!("unexpected content {other:?}"),
        })
        .collect();
    assert_eq!(texts, [(true, mine), (false, theirs)]);
    // The same transfer applied twice adds nothing.
    laptop.household_import(&message).await.unwrap();
    assert_eq!(laptop.imported_history(&bob_contact.peer_ik).unwrap().messages.len(), 2);
    assert_eq!(laptop.state().ext.restored_contacts.len(), 1);
    planes.cleanup().await;
}

/// An ordinary device accepts invitations under a
/// capability while no authority is online; uses are reported, an
/// exhausted or withdrawn capability queues, revocation takes the
/// delegated leaves out through the contacts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_delegated_acceptance_and_revocation() {
    let planes = Planes::start(Options::default()).await;
    let mut devs = Vec::new();
    for login in ["phone", "laptop", "contact"] {
        devs.push(Device::new(&planes, login).await);
    }
    let contact = 2;
    let ik = IdentityKey::generate().unwrap();
    let mut hh = household_of_phone(&devs, &ik);
    let mut attempts = Attempts::default();
    assert!(pair_device(&mut devs, &mut hh, &ik, LAPTOP, true, Pick::Right, now(), &mut attempts).await);
    let laptop_id = DeviceId::at(&hh[0].seat.group, hh[1].seat.group.own_leaf()).unwrap();
    let mut delegator = Delegator::new();
    let mut delegate = Delegate::new(laptop_id, ik.public());
    let grant = delegator.grant(&ik, laptop_id, 2, today()).unwrap();
    let (_, grant) = household(&mut devs, &mut hh, 0, 1, &grant.encode().unwrap()).await;
    delegate.take_grant(Delegation::decode(&grant).unwrap(), today()).unwrap();

    // Three invitations from the contact; the laptop is alone online.
    let mut convs: Vec<(GroupId, Vec<Member>)> = Vec::new();
    let mut minted = Vec::new();
    for _ in 0..3 {
        let id = GroupId::from_bytes(kdf::random().unwrap());
        let leaf = conv_leaf(&IdentityKey::generate().unwrap(), &id, DeviceRole::Authority);
        let group = DeviceGroup::create(&devs[contact].provider, &leaf, Roster::OneToOne, *id.as_bytes()).unwrap();
        convs.push((id, vec![Member { dev: contact, seat: Seat::new(leaf, group) }]));
        match delegate.accept(id, Roster::OneToOne, today()).unwrap() {
            Acceptance::Minted(m) => minted.push(m),
            Acceptance::Queued(r) => assert_eq!((minted.len(), r), (2, QueueReason::Exhausted)),
        }
    }
    let join = async |devs: &mut [Device], members: &mut Vec<Member>, id: &GroupId, leaf: DeviceLeaf| {
        let kp = leaf.key_package(&devs[LAPTOP].provider).unwrap();
        let kp = validate_key_package(&devs[contact].provider, &kp, Roster::OneToOne, id.as_bytes(), today()).unwrap().0;
        let (_, welcome) = { let s = &mut members[0].seat; s.group.add(&devs[contact].provider, &s.leaf, &[kp]).unwrap() };
        members[0].seat.group.merge_pending(&devs[contact].provider).unwrap();
        let carried = devs[contact].upload(BundleKind::Welcome, &welcome).await;
        let welcome = devs[LAPTOP].fetch(&carried, BundleKind::Welcome).await;
        let group = DeviceGroup::join(&devs[LAPTOP].provider, &welcome, Roster::OneToOne, today()).unwrap();
        members.push(Member { dev: LAPTOP, seat: Seat::new(leaf, group) });
        say(devs, members, 1, "accepted on the laptop").await;
        say(devs, members, 0, "hello laptop").await;
    };
    let mut delegated = Vec::new();
    for (m, (id, members)) in minted.into_iter().zip(&mut convs) {
        delegated.push((m.capability, m.index, m.contact_key));
        join(&mut devs, members, id, m.leaf).await;
    }

    // The uses go to the phone, which accepts them once.
    let reports = delegate.reports();
    let (requester, used) = household(&mut devs, &mut hh, 1, 0, &reports[0].encode().unwrap()).await;
    let requester = DeviceId::at(&hh[0].seat.group, requester).unwrap();
    let used = Delegation::decode(&used).unwrap();
    let outcome = delegator.record_use(&ik, requester, &used, today()).unwrap();
    assert_eq!((outcome.held.len(), outcome.refused.len()), (2, 0));
    let again = delegator.record_use(&ik, requester, &used, today()).unwrap();
    assert!(again.refused.iter().all(|(_, _, r)| *r == EnrolRefusal::ReplayedUse) && again.refused.len() == 2);

    // The third, queued, is served once the phone is online: an ordinary
    // certificate under the conversation's usual contact key.
    let queued = delegate.queued_requests();
    let (_, queued) = household(&mut devs, &mut hh, 1, 0, &queued[0].encode().unwrap()).await;
    let mut issuer = Issuer::new();
    let certs = delegator.serve_queued(&ik, &mut issuer, requester, &Delegation::decode(&queued).unwrap(), today()).unwrap();
    let (_, certs) = household(&mut devs, &mut hh, 0, 1, &certs.encode().unwrap()).await;
    let mut ready = delegate.take_certificates(&Payload::decode(&certs).unwrap(), today()).unwrap();
    assert_eq!(ready.len(), 1);
    let (id3, _, leaf3) = ready.remove(0);
    assert_eq!(id3, convs[2].0);
    join(&mut devs, &mut convs[2].1, &id3, leaf3).await;

    // A new capability, withdrawn at once: the next acceptance waits.
    let grant = delegator.grant(&ik, laptop_id, 1, today()).unwrap();
    let Delegation::Grant { capability, .. } = &grant else { panic!() };
    let withdrawn = delegator.withdraw(capability.id).unwrap();
    for msg in [grant, withdrawn] {
        let (_, bytes) = household(&mut devs, &mut hh, 0, 1, &msg.encode().unwrap()).await;
        let msg = Delegation::decode(&bytes).unwrap();
        match msg {
            Delegation::Grant { .. } => delegate.take_grant(msg, today()).unwrap(),
            _ => delegate.withdrawn(&msg).unwrap(),
        }
    }
    let id4 = GroupId::from_bytes(kdf::random().unwrap());
    assert!(matches!(delegate.accept(id4, Roster::OneToOne, today()).unwrap(), Acceptance::Queued(QueueReason::NoCapability)));

    // The laptop is stolen. The phone revokes it; for each conversation
    // it accepted, the phone comes in under the same contact key and the
    // contact replaces the laptop's leaf.
    let mut leaves = delegator.revoke_device(laptop_id, today());
    leaves.extend(issuer.revoke(laptop_id, today()).leaves);
    assert_eq!(leaves.len(), 3);
    for (i, (id, members)) in convs.iter_mut().enumerate() {
        let (_, hash) = leaves.iter().find(|(g, _)| g == id).unwrap();
        assert!(members[0].seat.group.leaf_with_key_hash(hash).is_some());
        let (leaf, ck) = restored_leaf(&ik, id, delegated.get(i).map(|(c, x, _)| (*c, *x)), today()).unwrap();
        match delegated.get(i) {
            Some((_, _, key)) => assert_eq!(&ck, key, "same contact key as the laptop's"),
            None => assert_eq!(ck, contact_key_for(&ik, id).unwrap().public()),
        }
        topup(&mut devs[PHONE]).await;
        assert_eq!(replace_leaves(&mut devs, members, id, PHONE, leaf, 0).await, (1, 1));
        members.retain(|m| m.dev != LAPTOP);
        assert!(members[0].seat.group.leaf_with_key_hash(hash).is_none());
        say(&mut devs, members, 0, "the laptop is gone").await;
        say(&mut devs, members, 1, "the phone took over").await;
    }
    let target = hh[1].seat.group.own_leaf();
    let rm = { let s = &mut hh[0].seat; s.group.remove(&devs[PHONE].provider, &s.leaf, &[target]).unwrap() };
    assert_eq!(commit(&mut devs, &mut hh, 0, rm, "laptop out of the household").await, 1);
    reads_nothing(&mut devs[LAPTOP]).await;
    assert_eq!(delegator.grant(&ik, laptop_id, 1, today()).err(), Some(CertifyError::Refused(EnrolRefusal::Revoked)));
    planes.cleanup().await;
}

/// Criterion: wipe every device, restore from the 24 words: the 1:1, the
/// group and a delegated conversation come back under the same contact
/// keys (same safety numbers); the other members see the old leaves
/// replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_wipe_and_restore_from_the_words() {
    let planes = Planes::start(Options::default()).await;
    let mut devs = Vec::new();
    for login in ["phone", "laptop", "contact", "third"] {
        devs.push(Device::new(&planes, login).await);
    }
    let (contact, third) = (2, 3);
    let setup = devs[PHONE].client.recovery_generate().unwrap();
    let answers: Vec<String> = setup.confirm.iter().map(|p| setup.words[usize::from(*p)].clone()).collect();
    devs[PHONE].client.recovery_confirm("a long enough password", &answers).await.unwrap();
    let words = setup.words.join(" ");
    let ik_pub = devs[PHONE].client.identity_public().unwrap();

    // A 1:1 and a group started on the phone, under contact keys derived
    // from IK; a 1:1 the laptop accepted under a capability.
    let ck_contact = IdentityKey::generate().unwrap();
    let mut convs: Vec<(GroupId, [u8; 32], Vec<Member>)> = Vec::new();
    for roster in [Roster::OneToOne, Roster::Group] {
        let id = GroupId::from_bytes(kdf::random().unwrap());
        devs[PHONE]
            .client
            .keep_household_conversation(BackupContact {
                display_name: "Contact".into(),
                peer_key: ck_contact.public(),
                verified: true,
                conversation: Some(id),
                delegated: None,
                kt: None,
            })
            .unwrap();
        let (leaf, ck) = devs[PHONE].client.restored_household_leaf(&id, today()).unwrap();
        assert_eq!(ck, devs[PHONE].client.household_contact_key(&id).unwrap());
        let group = create(&devs[PHONE].provider, &leaf, &ck, roster, &id);
        let mut members = vec![Member { dev: PHONE, seat: Seat::new(leaf, group) }];
        let mut others = vec![(contact, IdentityKey::from_bytes(&ck_contact.to_bytes()).unwrap())];
        if roster == Roster::Group {
            others.push((third, IdentityKey::generate().unwrap()));
        }
        // One commit adds everyone (a group takes later adds by reference).
        let leaves: Vec<_> = others.iter().map(|(dev, their_ck)| (*dev, conv_leaf(their_ck, &id, DeviceRole::Authority))).collect();
        let kps: Vec<_> = leaves
            .iter()
            .map(|(dev, leaf)| {
                let kp = leaf.key_package_for(&devs[*dev].provider, roster).unwrap();
                validate_key_package(&devs[PHONE].provider, &kp, roster, id.as_bytes(), today()).unwrap().0
            })
            .collect();
        let (add, welcome) = { let s = &mut members[0].seat; s.group.add(&devs[PHONE].provider, &s.leaf, &kps).unwrap() };
        commit(&mut devs, &mut members, 0, add, "members added").await;
        let carried = devs[PHONE].upload(BundleKind::Welcome, &welcome).await;
        for (dev, leaf) in leaves {
            let welcome = devs[dev].fetch(&carried, BundleKind::Welcome).await;
            let group = DeviceGroup::join(&devs[dev].provider, &welcome, roster, today()).unwrap();
            members.push(Member { dev, seat: Seat::new(leaf, group) });
        }
        say(&mut devs, &mut members, 0, "before the wipe").await;
        convs.push((id, ck, members));
    }
    let laptop_id = DeviceId::of_key(LeafKey::generate().unwrap().public());
    let mut delegator = Delegator::new();
    let mut delegate = Delegate::new(laptop_id, ik_pub);
    let grant = devs[PHONE].client.grant_capability(&mut delegator, laptop_id, 2, today()).unwrap();
    delegate.take_grant(grant, today()).unwrap();
    let id = GroupId::from_bytes(kdf::random().unwrap());
    let contact_leaf = conv_leaf(&ck_contact, &id, DeviceRole::Authority);
    let group = DeviceGroup::create(&devs[contact].provider, &contact_leaf, Roster::OneToOne, *id.as_bytes()).unwrap();
    let mut members = vec![Member { dev: contact, seat: Seat::new(contact_leaf, group) }];
    let Acceptance::Minted(m) = delegate.accept(id, Roster::OneToOne, today()).unwrap() else { panic!("queued") };
    let kp = m.leaf.key_package(&devs[LAPTOP].provider).unwrap();
    let kp = validate_key_package(&devs[contact].provider, &kp, Roster::OneToOne, id.as_bytes(), today()).unwrap().0;
    let (_, welcome) = { let s = &mut members[0].seat; s.group.add(&devs[contact].provider, &s.leaf, &[kp]).unwrap() };
    members[0].seat.group.merge_pending(&devs[contact].provider).unwrap();
    let carried = devs[contact].upload(BundleKind::Welcome, &welcome).await;
    let welcome = devs[LAPTOP].fetch(&carried, BundleKind::Welcome).await;
    let group = DeviceGroup::join(&devs[LAPTOP].provider, &welcome, Roster::OneToOne, today()).unwrap();
    members.push(Member { dev: LAPTOP, seat: Seat::new(m.leaf, group) });
    say(&mut devs, &mut members, 1, "accepted on the laptop").await;
    let report = delegate.reports().remove(0);
    let outcome = devs[PHONE].client.record_capability_use(&mut delegator, laptop_id, &report, today()).unwrap();
    assert_eq!(outcome.held.len(), 1);
    devs[PHONE]
        .client
        .keep_household_conversation(BackupContact {
            display_name: "Contact".into(),
            peer_key: ck_contact.public(),
            verified: true,
            conversation: Some(id),
            delegated: Some((m.capability, m.index)),
            kt: None,
        })
        .unwrap();
    convs.push((id, m.contact_key, members));
    let numbers: Vec<String> = convs.iter().map(|(_, ck, _)| safety_number(ck, &ck_contact.public())).collect();
    assert_eq!(devs[PHONE].client.backup_now().await.unwrap(), 1);

    // Every device of Alice is wiped. A fresh one logs in with the words.
    for (_, _, members) in &mut convs {
        members.retain(|m| m.dev != PHONE && m.dev != LAPTOP);
    }
    let mut client = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    client.recover("phone", &words, "phone new password").await.unwrap();
    let restored = client.restore_backup(&words).await.unwrap();
    assert!(restored.identity_restored);
    assert_eq!(restored.freshness, Freshness::Logged);
    assert_eq!(client.identity_public().unwrap(), ik_pub);
    assert_eq!(client.household_conversations().len(), 3);
    let feed = client.connect_feed().await.unwrap();
    devs.push(Device { client, feed, provider: Default::default() });
    let fresh = devs.len() - 1;

    for ((id, ck, members), number) in convs.iter_mut().zip(&numbers) {
        topup(&mut devs[fresh]).await;
        let (leaf, restored_ck) = devs[fresh].client.restored_household_leaf(id, today()).unwrap();
        assert_eq!(&restored_ck, ck, "same contact key");
        assert_eq!(&safety_number(&restored_ck, &ck_contact.public()), number, "same safety number");
        // Every other member takes the replacement: the lost leaf goes,
        // the new one comes under the same contact key.
        assert_eq!(replace_leaves(&mut devs, members, id, fresh, leaf, 0).await, (1, 0));
        for m in members.iter() {
            assert_eq!(m.seat.group.leaves_of(ck).len(), 1);
        }
        // Beyond the commit, every other member's client tells the user
        // that this contact came back from its words.
        let notice = ContactKeyId::from_bytes(kdf::sha256(&[ck.as_slice()])).to_text();
        for m in members.iter().filter(|m| m.dev != fresh) {
            let events = devs[m.dev].client.drain_events();
            let seen = events.iter().filter(|e| matches!(e, ClientEvent::ContactRestored { contact_key } if *contact_key == notice)).count();
            assert_eq!(seen, 1, "restore notice on device {}", m.dev);
        }
        let last = members.len() - 1;
        say(&mut devs, members, last, "back from my words").await;
        say(&mut devs, members, 0, "welcome back").await;
    }
    planes.cleanup().await;
}

fn alarms(c: &mut Client, kind: &str) -> usize {
    c.drain_events().iter().filter(|e| matches!(e, ClientEvent::Alarm { kind: k } if k == kind)).count()
}

/// Rotates Alice's contact key (her `n`-th rotation) and runs both sides
/// until each holds the new key.
async fn rotate(alice: &mut Peer, bob: &mut Peer, n: u64) {
    let before = bob.client.contacts()[0].peer_ik;
    alice.client.rotate_contact_key(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "rotation merged", |c| c.diagnostics().kt.rotations == n).await;
    sync_until(&mut bob.client, &mut bob.feed, "rotation read", |c| c.contacts()[0].peer_ik != before).await;
}

/// Closes a key-transparency epoch and waits until both independent
/// witnesses cosigned the head that logs it: clients trust nothing before.
async fn close_witnessed_epoch(planes: &Planes) {
    planes.vitrine.close_kt_epoch().await.unwrap();
    let size = planes.vitrine.head().await.tree_size;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while planes.vitrine.head_json(2).await.unwrap().is_none_or(|h| h.tree_size < size) {
        assert!(std::time::Instant::now() < deadline, "head {size} not cosigned by both witnesses");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Contact keys proven through the map under a
/// witness, a rotation proven as the next generation, device certificates
/// logged, and substitutions by whoever read the link caught by both sides;
/// the witness refuses a map an operator changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_key_transparency_with_a_witness() {
    let dir = std::env::temp_dir().join(format!("qxp-p4exit-{}", B64.encode(kdf::random::<6>().unwrap()).replace(['/', '+'], "_")));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("w.key");
    let key = witness::load_key(&key_path, true).unwrap();
    // Clients require both independent witnesses (2 of 2): both
    // cosign every new head in the background, as deployed. The steps
    // below replay the map with the first one's key, on states of their
    // own.
    let other_path = dir.join("v.key");
    let other = witness::load_key(&other_path, true).unwrap();
    let planes = Planes::start(Options { witnesses: vec![B64.encode(key.public()), B64.encode(other.public())], ..Options::default() }).await;
    let witness = |state: &str| Witness::new(witness::load_key(&key_path, false).unwrap(), planes.vitrine.log_key().to_vec(), &planes.vitrine_base, dir.join(state)).unwrap();
    let mut pulls = Vec::new();
    for (path, state) in [(&key_path, "w-run.json"), (&other_path, "v-run.json")] {
        let running = Witness::new(witness::load_key(path, false).unwrap(), planes.vitrine.log_key().to_vec(), &planes.vitrine_base, dir.join(state)).unwrap();
        pulls.push(tokio::spawn(async move { running.run(std::time::Duration::from_millis(200), None).await }));
    }
    let (mut alice, mut bob, link) = pair_keeping_link(&planes).await;
    let kt_key = invite_keys(&decode_invite(&link).unwrap()).unwrap().kt_key;

    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Pending);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Pending);
    close_witnessed_epoch(&planes).await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Proven);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);
    assert!(matches!(witness("w1.json").step().await.unwrap(), witness::Step::Cosigned(_)));

    // A rotation is a new safety number on both sides and the next
    // generation in the map.
    let number = alice.client.safety_number(&alice.contact).unwrap();
    bob.client.drain_events();
    rotate(&mut alice, &mut bob, 1).await;
    assert_eq!(alarms(&mut bob.client, "contact-key-changed"), 1);
    let after = alice.client.safety_number(&alice.contact).unwrap();
    assert_ne!(after, number);
    assert_eq!(bob.client.safety_number(&bob.contact).unwrap(), after);
    // The "key changed, not verified again" mark is kept with the state,
    // so a reload still shows it, until the user verifies again.
    assert!(bob.client.key_changed(&bob.contact));
    let saved = bob.client.export_state().unwrap();
    let reloaded = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    assert!(reloaded.key_changed(&bob.contact));
    assert!(!alice.client.key_changed(&alice.contact));
    send(&mut alice.client, &alice.contact, "after the rotation").await;
    sync_until(&mut bob.client, &mut bob.feed, "message after rotation", |c| received(c, &c.contacts()[0].id, "after the rotation")).await;
    alice.client.kt_check_now(&alice.contact).await.unwrap();
    close_witnessed_epoch(&planes).await;
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Proven);

    // The household logs the certificates of its devices; one more logged
    // by whoever read the link raises the alarm.
    for credential in [b"laptop credential".as_slice(), b"tablet credential"] {
        alice.client.kt_log_device_cert(&alice.contact, credential).await.unwrap();
    }
    close_witnessed_epoch(&planes).await;
    assert_eq!(alice.client.kt_check_device_certs(&alice.contact).await.unwrap(), KtChain::Proven);
    let rogue = kt_device_label(&kt_key, KtRole::Inviter, 2).unwrap();
    planes.vitrine.put_contact_key(&kt_put_label(&rogue), &kt_commitment(&kt_key, &rogue, &kdf::sha256(&[b"rogue"])).unwrap()).await.unwrap();
    close_witnessed_epoch(&planes).await;
    assert_eq!(alice.client.kt_check_device_certs(&alice.contact).await.unwrap(), KtChain::Ahead);
    assert_eq!(alarms(&mut alice.client, "device-cert-unknown"), 1);

    // Substitution: generation 2 of Alice's key logged first by whoever
    // read the link. Her rotation finds the slot taken, Bob finds a key
    // that is not the one MLS gave him: both alarm.
    let next = kt_label(&kt_key, KtRole::Inviter, 2).unwrap();
    planes.vitrine.put_contact_key(&kt_put_label(&next), &kt_commitment(&kt_key, &next, &[0x66; 32]).unwrap()).await.unwrap();
    close_witnessed_epoch(&planes).await;
    rotate(&mut alice, &mut bob, 2).await;
    assert_eq!(alice.client.kt_check_now(&alice.contact).await.unwrap(), KtState::Mismatch);
    assert_eq!(alarms(&mut alice.client, "contact-key-conflict"), 1);
    assert_eq!(bob.client.kt_check_now(&bob.contact).await.unwrap(), KtState::Mismatch);
    assert_eq!(alarms(&mut bob.client, "contact-key-mismatch"), 1);
    assert!(!bob.client.contacts()[0].verified);
    assert!(bob.client.key_changed(&bob.contact));
    common::verify(&mut bob.client, &bob.contact);
    assert!(!bob.client.key_changed(&bob.contact));
    assert!(planes.vitrine.kt_log.epochs.load(Ordering::Relaxed) >= 5);

    // The witness replays every epoch and cosigns; after the operator
    // changes a committed entry, a witness replaying the map refuses.
    assert!(matches!(witness("w2.json").step().await.unwrap(), witness::Step::Cosigned(_)));
    let mut vitrine = planes.database.connect(qxp_planes::db::Schema::Vitrine).await;
    let changed = sqlx::query("UPDATE kt_entries SET commitment = $1 WHERE label = $2")
        .bind(&[0x77u8; 32][..])
        .bind(&kt_put_label(&next)[..])
        .execute(&mut vitrine)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    let refused = witness("w3.json").step().await;
    assert!(matches!(refused, Err(qxp_planes::witness::WitnessError::Remote("kt map mismatch"))), "{refused:?}");
    for pull in pulls {
        pull.abort();
    }
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A badge proof copied to another profile is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_a_copied_badge_proof_is_refused() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    {
        let mut g = planes.guichet_db().await;
        let key = planes.guichet.login_key("alice");
        sqlx::query("INSERT INTO badge_catalog (badge, kind) VALUES ('early', 2)").execute(&mut g).await.unwrap();
        sqlx::query("INSERT INTO account_badges (account_id, badge) SELECT id, $2 FROM accounts WHERE login_key = $1")
            .bind(&key[..])
            .bind("early")
            .execute(&mut g)
            .await
            .unwrap();
        planes.guichet.ensure_issuer_keys().await.unwrap();
    }
    alice.client.login("alice", "alice long password").await.unwrap();
    alice.client.show_badge(&alice.contact, "early").await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "bob receives the profile", |c| !c.state().ext.peer_badges.is_empty()).await;
    bob.client.maintenance().await.unwrap();
    assert_eq!(bob.client.contact_badges(&bob.contact), ["early"]);

    // Bob shows Alice's proof as his own: bound to her contact key, refused.
    let copied = alice.client.state().ext.shown_badges[0].proof.clone();
    let profile = proto::encode(&proto::ProfileBody { display_name: "Bob".into(), badges: vec![copied.clone()], ..Default::default() });
    bob.client.send_content(&bob.contact, 10, 1, profile).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "alice refuses the copy", |c| c.diagnostics().drops.badge_proofs_refused == 1).await;
    assert!(alice.client.contact_badges(&alice.contact).is_empty());
    // Nor does it verify in another conversation.
    let contact = &bob.client.contacts()[0];
    let mut other = contact.group_id.clone();
    other[0] ^= 1;
    let view = &bob.client.state().ext.log;
    let max = bob.client.state().ext.witnessed_size;
    assert!(badge::verify(view, max, &copied, &contact.group_id, &contact.peer_ik, today()).is_ok());
    assert_eq!(badge::verify(view, max, &copied, &other, &contact.peer_ik, today()).unwrap_err(), CoreError::BadToken);
    planes.cleanup().await;
}

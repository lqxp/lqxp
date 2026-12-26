
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{KeyPackage, KeyPackageIn, ProtocolVersion};
use openmls_traits::OpenMlsProvider;

use super::cert::{member_credential, CertFault, DeviceConvCert, DeviceRole};
use super::group::{
    validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, HouseholdError, LeafKey, PolicyFault, Refusal, Roster,
};
use super::pairing::{
    Attempts, Confirming, Displayer, Invitation, PairingRefusal, Paired, Scanner, Side, Step, CODE_CHOICES,
    INLINE_WELCOME_MAX, PAIRING_TTL_MS,
};
use crate::bundle::{self, BundleError, BundleKind, Carried, CHUNK_CLASS};
use crate::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use crate::mls::Provider;
use crate::sig::IdentityKey;
use crate::{kdf, CoreError};

const TODAY: u32 = 20_400;
const NOW_MS: u64 = TODAY as u64 * 86_400_000;

struct Device {
    provider: Provider,
    leaf: DeviceLeaf,
}

fn household_device(ik: &IdentityKey, role: u8) -> Device {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceCertificate::issue(ik, kdf::random().unwrap(), key.public(), role, TODAY, 1).unwrap();
    Device {
        provider: Provider::default(),
        leaf: key.certify(credential_identity(&ik.public(), &cert)),
    }
}

fn conversation_device(ck: &IdentityKey, group_id: [u8; 32], role: DeviceRole, day: u32) -> Device {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceConvCert::issue(ck, group_id, key.public(), role, day).unwrap();
    Device {
        provider: Provider::default(),
        leaf: key.certify(member_credential(&ck.public(), &cert)),
    }
}

fn key_package(by: &Device, of: &Device, roster: Roster, group_id: &[u8]) -> KeyPackage {
    let bytes = of.leaf.key_package(&of.provider).unwrap();
    validate_key_package(&by.provider, &bytes, roster, group_id, TODAY).unwrap().0
}

/// A KeyPackage that passed only OpenMLS's own checks: what a malicious
/// member or a substituting server would commit.
fn raw_key_package(of: &Device) -> KeyPackage {
    let bytes = of.leaf.key_package(&of.provider).unwrap();
    KeyPackageIn::tls_deserialize_exact(bytes.as_slice())
        .unwrap()
        .validate(of.provider.crypto(), ProtocolVersion::Mls10)
        .unwrap()
}

fn policy(f: PolicyFault) -> HouseholdError {
    HouseholdError::Refused(Refusal::Policy(f))
}

fn cert(f: CertFault) -> HouseholdError {
    HouseholdError::Refused(Refusal::Cert(f))
}

/// Alice's first device and Bob's device in a fresh 1:1 conversation.
struct OneToOne {
    group_id: [u8; 32],
    ck_a: IdentityKey,
    ck_b: IdentityKey,
    a1: Device,
    g_a1: DeviceGroup,
    b1: Device,
    g_b1: DeviceGroup,
}

fn one_to_one() -> OneToOne {
    let group_id: [u8; 32] = kdf::random().unwrap();
    let ck_a = IdentityKey::generate().unwrap();
    let ck_b = IdentityKey::generate().unwrap();
    let a1 = conversation_device(&ck_a, group_id, DeviceRole::Authority, TODAY);
    let b1 = conversation_device(&ck_b, group_id, DeviceRole::Authority, TODAY);
    let mut g_a1 = DeviceGroup::create(&a1.provider, &a1.leaf, Roster::OneToOne, group_id).unwrap();
    let kp = key_package(&a1, &b1, Roster::OneToOne, &group_id);
    let (_, welcome) = g_a1.add(&a1.provider, &a1.leaf, &[kp]).unwrap();
    g_a1.merge_pending(&a1.provider).unwrap();
    let g_b1 = DeviceGroup::join(&b1.provider, &welcome, Roster::OneToOne, TODAY).unwrap();
    OneToOne {
        group_id,
        ck_a,
        ck_b,
        a1,
        g_a1,
        b1,
        g_b1,
    }
}

fn deliver(msg: &[u8], to: &mut DeviceGroup, d: &Device, text: &[u8]) {
    deliver_on(msg, to, d, text, TODAY);
}

fn deliver_on(msg: &[u8], to: &mut DeviceGroup, d: &Device, text: &[u8], day: u32) {
    match to.process(&d.provider, msg, day).unwrap() {
        GroupEvent::Application { data, .. } => assert_eq!(data, text),
        other => panic!("{other:?}"),
    }
}

/// Alice's second device, added to the conversation by reference.
fn add_second_device(c: &mut OneToOne, role: DeviceRole) -> (Device, DeviceGroup) {
    let a2 = conversation_device(&c.ck_a, c.group_id, role, TODAY);
    let kp = key_package(&c.a1, &a2, Roster::OneToOne, &c.group_id);
    let proposal = c.g_a1.propose_add(&c.a1.provider, &c.a1.leaf, &kp).unwrap();
    let (commit, welcome) = c.g_a1.commit_proposals(&c.a1.provider, &c.a1.leaf).unwrap();
    assert!(matches!(c.g_b1.process(&c.b1.provider, &proposal, TODAY).unwrap(), GroupEvent::ProposalQueued { .. }));
    assert!(matches!(
        c.g_b1.process(&c.b1.provider, &commit, TODAY).unwrap(),
        GroupEvent::CommitMerged { removed_self: false, .. }
    ));
    c.g_a1.merge_pending(&c.a1.provider).unwrap();
    let g_a2 = DeviceGroup::join(&a2.provider, &welcome.unwrap(), Roster::OneToOne, TODAY).unwrap();
    (a2, g_a2)
}

/// Label keys of the group's current epoch on `d`, if it can export them.
fn keys(g: &DeviceGroup, d: &Device) -> Option<crate::label::EpochKeys> {
    g.epoch_keys(&d.provider, usize::MAX).ok()
}

#[test]
fn household_admits_only_its_devices_under_authority_rules() {
    let ik = IdentityKey::generate().unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let e = household_device(&ik, ROLE_AUTHORITY);
    let n = household_device(&ik, ROLE_ORDINARY);
    let mut g_e = DeviceGroup::create(&e.provider, &e.leaf, roster, kdf::random().unwrap()).unwrap();
    let (_, welcome) = g_e.add(&e.provider, &e.leaf, &[key_package(&e, &n, roster, &[])]).unwrap();
    g_e.merge_pending(&e.provider).unwrap();
    let mut g_n = DeviceGroup::join(&n.provider, &welcome, roster, TODAY).unwrap();
    let msg = g_n.encrypt(&n.provider, &n.leaf, b"laptop added").unwrap();
    deliver(&msg, &mut g_e, &e, b"laptop added");

    // An ordinary device can neither add a device nor remove the authority.
    let o = household_device(&ik, ROLE_ORDINARY);
    let (commit, _) = g_n.add(&n.provider, &n.leaf, &[key_package(&n, &o, roster, &[])]).unwrap();
    let epoch = g_e.epoch();
    assert_eq!(g_e.process(&e.provider, &commit, TODAY), Err(policy(PolicyFault::NotAuthority)));
    g_n.clear_pending(&n.provider).unwrap();
    let commit = g_n.remove(&n.provider, &n.leaf, &[g_e.own_leaf()]).unwrap();
    assert_eq!(g_e.process(&e.provider, &commit, TODAY), Err(policy(PolicyFault::NotAuthority)));
    g_n.clear_pending(&n.provider).unwrap();
    assert_eq!(g_e.epoch(), epoch, "nothing merged");
    assert_eq!(g_e.refused(Refusal::Policy(PolicyFault::NotAuthority)), 2);

    // A device certified by another identity: refused at the KeyPackage,
    // and by every other device if an authority commits it anyway.
    let foreign = household_device(&IdentityKey::generate().unwrap(), ROLE_ORDINARY);
    let bytes = foreign.leaf.key_package(&foreign.provider).unwrap();
    assert_eq!(
        validate_key_package(&e.provider, &bytes, roster, &[], TODAY).unwrap_err(),
        cert(CertFault::ForeignIdentity)
    );
    let (commit, _) = g_e.add(&e.provider, &e.leaf, &[raw_key_package(&foreign)]).unwrap();
    assert_eq!(g_n.process(&n.provider, &commit, TODAY), Err(cert(CertFault::ForeignIdentity)));
    assert_eq!(g_n.refused(Refusal::Cert(CertFault::ForeignIdentity)), 1);
    g_e.clear_pending(&e.provider).unwrap();

    // A fourth authority device is refused.
    for _ in 0..2 {
        let a = household_device(&ik, ROLE_AUTHORITY);
        let (commit, _) = g_e.add(&e.provider, &e.leaf, &[key_package(&e, &a, roster, &[])]).unwrap();
        assert!(matches!(g_n.process(&n.provider, &commit, TODAY).unwrap(), GroupEvent::CommitMerged { .. }));
        g_e.merge_pending(&e.provider).unwrap();
    }
    let fourth = household_device(&ik, ROLE_AUTHORITY);
    let (commit, _) = g_e.add(&e.provider, &e.leaf, &[key_package(&e, &fourth, roster, &[])]).unwrap();
    assert_eq!(g_n.process(&n.provider, &commit, TODAY), Err(policy(PolicyFault::TooManyAuthorities)));
}

/// Runs O1-O3 between a displaying and a scanning device.
fn exchange(displayer: Displayer, invitation: &Invitation, scanner_side: Side, device_key: Option<&[u8]>) -> (Confirming, Confirming, Vec<Vec<u8>>) {
    let (scanner, o1) = Scanner::scan(invitation, scanner_side, device_key, "scanner").unwrap();
    let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
    let (scanner_done, o3) = scanner.receive_reveal(&o2).unwrap();
    let displayer_done = waiting.receive_reveal(&o3).unwrap();
    (displayer_done, scanner_done, vec![o1, o2, o3])
}

/// O4-O6: certificate, KeyPackage, household Welcome.
fn enroll(e: &Device, g_e: &mut DeviceGroup, ik: &IdentityKey, pe: &Paired, n_key: LeafKey, pn: &Paired) -> (Device, DeviceGroup) {
    let device_key = pe.peer().device_key.clone().unwrap();
    let cert = DeviceCertificate::issue(ik, kdf::random().unwrap(), &device_key, ROLE_ORDINARY, TODAY, 1).unwrap();
    let o4 = pe.seal_grant(&ik.public(), &cert).unwrap();

    let (ik_pub, cert) = pn.open_grant(n_key.public(), &o4).unwrap();
    assert_eq!(ik_pub, ik.public());
    let n = Device {
        provider: Provider::default(),
        leaf: n_key.certify(credential_identity(&ik_pub, &cert)),
    };
    let o5 = pn.seal(Step::KeyPackage, &n.leaf.key_package(&n.provider).unwrap()).unwrap();

    let kp = pe.open_key_package(&e.provider, &ik.public(), &o5).unwrap();
    let (_, welcome) = g_e.add(&e.provider, &e.leaf, &[kp]).unwrap();
    g_e.merge_pending(&e.provider).unwrap();
    let (o6, chunks) = pe.seal_welcome(&welcome, NOW_MS).unwrap();
    assert!(chunks.is_none(), "a two-device Welcome fits O6");

    let Carried::Inline(welcome) = pn.open_welcome(&o6).unwrap() else {
        panic!("inline Welcome expected")
    };
    let g_n = DeviceGroup::join(&n.provider, &welcome, Roster::Household { identity_key: ik_pub }, TODAY).unwrap();
    (n, g_n)
}

#[test]
fn qr_pairing_in_both_directions_enrolls_the_new_device() {
    for new_displays in [true, false] {
        let ik = IdentityKey::generate().unwrap();
        let roster = Roster::Household { identity_key: ik.public() };
        let e = household_device(&ik, ROLE_AUTHORITY);
        let mut g_e = DeviceGroup::create(&e.provider, &e.leaf, roster, kdf::random().unwrap()).unwrap();
        let n_key = LeafKey::generate().unwrap();
        let n_pub = n_key.public().to_vec();

        let (pe, pn, objects) = if new_displays {
            let (displayer, invitation) = Displayer::new(Side::New, Some(&n_pub), "laptop").unwrap();
            let qr = invitation.to_qr().unwrap();
            let (dn, se, objects) = exchange(displayer, &Invitation::from_qr(&qr).unwrap(), Side::Authority, None);
            assert_eq!(dn.sas(), se.sas());
            (se.confirm(), dn.confirm(), objects)
        } else {
            let (displayer, invitation) = Displayer::new(Side::Authority, None, "phone").unwrap();
            let qr = invitation.to_qr().unwrap();
            let (de, sn, objects) = exchange(displayer, &Invitation::from_qr(&qr).unwrap(), Side::New, Some(&n_pub));
            assert_eq!(de.sas(), sn.sas());
            (de.confirm(), sn.confirm(), objects)
        };
        assert_eq!(pe.peer().device_key.as_deref(), Some(&n_pub[..]));
        for o in &objects {
            assert!(!o.windows(32).any(|w| w == ik.public()), "IK_pub before confirmation");
        }

        let (n, mut g_n) = enroll(&e, &mut g_e, &ik, &pe, n_key, &pn);
        let msg = g_n.encrypt(&n.provider, &n.leaf, b"hello household").unwrap();
        deliver(&msg, &mut g_e, &e, b"hello household");
        assert_eq!(g_e.leaves_of(&ik.public()).len(), 2);
    }
}

#[test]
fn code_pairing_hides_the_identity_and_a_relay_changes_the_code() {
    let window = 4_242;
    let n_key = LeafKey::generate().unwrap();
    let n_pub = n_key.public().to_vec();

    // Honest run.
    let (displayer, code) = Displayer::with_code("phone", window).unwrap();
    let (de, sn, _) = exchange(displayer, &Invitation::from_code(&code, window).unwrap(), Side::New, Some(&n_pub));
    assert_eq!(de.sas(), sn.sas());
    assert_eq!(de.sas().len(), 6);

    // The server knows the code (2^40 Argon2id guesses, or it watched it
    // typed) and relays with its own keys toward each side.
    let (displayer, code) = Displayer::with_code("phone", window).unwrap();
    let stolen = Invitation::from_code(&code, window).unwrap();
    let (new_scanner, o1_n) = Scanner::scan(&stolen, Side::New, Some(&n_pub), "laptop").unwrap();
    let (relay_scanner, o1_relay) = Scanner::scan(&stolen, Side::New, Some(&n_pub), "laptop").unwrap();
    let (e_waiting, o2_e) = displayer.receive_commit(&o1_relay).unwrap();
    let (relay_to_e, o3_relay) = relay_scanner.receive_reveal(&o2_e).unwrap();
    let e_done = e_waiting.receive_reveal(&o3_relay).unwrap();
    // What the relay read from the authority device: an ephemeral key and a
    // name, no identity key, no certificate.
    let seen_by_relay = relay_to_e.confirm();
    assert_eq!(seen_by_relay.peer().device_key, None);
    assert_eq!(seen_by_relay.peer().name, "phone");

    // Toward the new device, the relay answers under the same code with a
    // statement of its own.
    let relay_displayer = Displayer::impersonating(&stolen, Side::Authority, None, "phone").unwrap();
    let (relay_waiting, o2_relay) = relay_displayer.receive_commit(&o1_n).unwrap();
    let (n_done, o3_n) = new_scanner.receive_reveal(&o2_relay).unwrap();
    let _relay_to_n = relay_waiting.receive_reveal(&o3_n).unwrap();
    assert_ne!(e_done.sas(), n_done.sas(), "relay undetected (probability 1e-6)");
}

#[test]
fn the_authority_picks_the_code_among_three_within_ten_minutes_and_three_tries() {
    let n_key = LeafKey::generate().unwrap();
    let n_pub = n_key.public().to_vec();
    let mut attempts = Attempts::default();
    let start = NOW_MS;

    let run = |deadline| {
        let (displayer, invitation) = Displayer::new(Side::Authority, None, "phone").unwrap();
        let (de, sn, _) = exchange(displayer, &invitation, Side::New, Some(&n_pub));
        let shown = sn.sas().to_owned();
        let choosing = de.offer_codes(deadline).unwrap();
        let codes = choosing.codes().to_vec();
        assert_eq!(codes.len(), CODE_CHOICES);
        assert_eq!(codes.iter().filter(|c| **c == shown).count(), 1);
        assert!(codes.iter().all(|c| c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit())));
        let right = codes.iter().position(|c| *c == shown).unwrap();
        (choosing, right)
    };

    let deadline = attempts.start(start).unwrap();
    let (choosing, right) = run(deadline);
    assert!(choosing.choose(right, start + PAIRING_TTL_MS - 1).is_ok());

    // A pick made without looking: a wrong code ends the pairing.
    let deadline = attempts.start(start + 1).unwrap();
    let (choosing, right) = run(deadline);
    assert_eq!(choosing.choose((right + 1) % CODE_CHOICES, start + 2).err(), Some(PairingRefusal::WrongCode));

    // The right code, too late.
    let deadline = attempts.start(start + 2).unwrap();
    let (choosing, right) = run(deadline);
    assert_eq!(choosing.choose(right, start + 2 + PAIRING_TTL_MS).err(), Some(PairingRefusal::Expired));

    // A fourth pairing within ten minutes of the first is refused; once
    // the first falls out of the window, one more is allowed.
    assert_eq!(attempts.start(start + PAIRING_TTL_MS - 1).err(), Some(PairingRefusal::TooManyAttempts));
    assert!(attempts.start(start + PAIRING_TTL_MS).is_ok());
    assert_eq!(attempts.start(start + PAIRING_TTL_MS).err(), Some(PairingRefusal::TooManyAttempts));
    // A clock set back does not free the budget.
    assert_eq!(attempts.start(start).err(), Some(PairingRefusal::TooManyAttempts));
}

#[test]
fn tampered_replayed_and_misdirected_pairing_objects_are_refused() {
    let n_key = LeafKey::generate().unwrap();
    let n_pub = n_key.public().to_vec();

    // QR mode: a substituted O2 fails h_A even if its sender knows ps (a
    // photographed QR).
    let (displayer, invitation) = Displayer::new(Side::Authority, None, "phone").unwrap();
    let invitation = Invitation::from_qr(&invitation.to_qr().unwrap()).unwrap();
    let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(&n_pub), "laptop").unwrap();
    let impostor = Displayer::impersonating(&invitation, Side::Authority, None, "phone").unwrap();
    let (_, forged_o2) = impostor.receive_commit(&o1).unwrap();
    assert_eq!(scanner.receive_reveal(&forged_o2).err(), Some(CoreError::AuthFailed));

    // Bit flips in O2 and in O3, a truncated O1.
    let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(&n_pub), "laptop").unwrap();
    assert_eq!(Displayer::impersonating(&invitation, Side::Authority, None, "phone").unwrap().receive_commit(&o1[..100]).err(), Some(CoreError::Invalid));
    let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
    let mut bad = o2.clone();
    bad[2_000] ^= 1;
    assert_eq!(Scanner::scan(&invitation, Side::New, Some(&n_pub), "laptop").unwrap().0.receive_reveal(&bad).err(), Some(CoreError::AuthFailed));
    let (_, mut o3) = scanner.receive_reveal(&o2).unwrap();
    o3[1_500] ^= 1;
    assert_eq!(waiting.receive_reveal(&o3).err(), Some(CoreError::AuthFailed));

    // A full first session, then replays of its objects into a second one.
    let (d1, inv1) = Displayer::new(Side::Authority, None, "phone").unwrap();
    let (c1e, c1n, first) = exchange(d1, &Invitation::from_qr(&inv1.to_qr().unwrap()).unwrap(), Side::New, Some(&n_pub));
    let (p1e, p1n) = (c1e.confirm(), c1n.confirm());
    let ik = IdentityKey::generate().unwrap();
    let cert = DeviceCertificate::issue(&ik, [1; 16], &n_pub, ROLE_ORDINARY, TODAY, 1).unwrap();
    let old_o4 = p1e.seal_grant(&ik.public(), &cert).unwrap();
    p1n.open_grant(&n_pub, &old_o4).unwrap();

    let (d2, inv2) = Displayer::new(Side::Authority, None, "phone").unwrap();
    let inv2 = Invitation::from_qr(&inv2.to_qr().unwrap()).unwrap();
    let (s2, o1_2) = Scanner::scan(&inv2, Side::New, Some(&n_pub), "laptop").unwrap();
    let (w2, o2_2) = d2.receive_commit(&o1_2).unwrap();
    assert_eq!(Scanner::scan(&inv2, Side::New, Some(&n_pub), "laptop").unwrap().0.receive_reveal(&first[1]).err(), Some(CoreError::AuthFailed));
    let (c2n, o3_2) = s2.receive_reveal(&o2_2).unwrap();
    assert_eq!(
        Displayer::new(Side::Authority, None, "phone").unwrap().0.receive_commit(&o1_2).unwrap().0.receive_reveal(&first[2]).err(),
        Some(CoreError::AuthFailed)
    );
    let c2e = w2.receive_reveal(&o3_2).unwrap();
    let (p2e, p2n) = (c2e.confirm(), c2n.confirm());
    assert_eq!(p2n.open_grant(&n_pub, &old_o4).err(), Some(CoreError::AuthFailed), "grant of another session");

    // A grant for another key than the one the new device stated.
    let other = LeafKey::generate().unwrap();
    let wrong = DeviceCertificate::issue(&ik, [1; 16], other.public(), ROLE_ORDINARY, TODAY, 1).unwrap();
    assert_eq!(p2e.seal_grant(&ik.public(), &wrong).err(), Some(CoreError::UntrustedKey));
    // Each step is sealed by one side only.
    assert!(matches!(p2n.seal(Step::Grant, b"x"), Err(CoreError::State(_))));
    assert!(matches!(p2e.open(Step::Grant, b"x"), Err(CoreError::State(_))));
    assert!(matches!(p2n.seal_welcome(b"x", NOW_MS), Err(CoreError::State(_))));
    // The Welcome has one path, so a raw Welcome in O6 cannot be read as a
    // manifest or the reverse.
    assert!(matches!(p2e.seal(Step::Welcome, b"x"), Err(CoreError::State(_))));
    assert!(matches!(p2n.open(Step::Welcome, b"x"), Err(CoreError::State(_))));
    // A KeyPackage for another key than the stated one.
    let stranger = household_device(&ik, ROLE_ORDINARY);
    let o5 = p2n.seal(Step::KeyPackage, &stranger.leaf.key_package(&stranger.provider).unwrap()).unwrap();
    assert_eq!(
        p2e.open_key_package(&stranger.provider, &ik.public(), &o5).err(),
        Some(HouseholdError::Core(CoreError::UntrustedKey))
    );
}

#[test]
fn a_welcome_too_large_for_o6_travels_as_chunks() {
    let n_key = LeafKey::generate().unwrap();
    let (displayer, invitation) = Displayer::new(Side::Authority, None, "phone").unwrap();
    let (de, sn, _) = exchange(displayer, &invitation, Side::New, Some(n_key.public()));
    let (pe, pn) = (de.confirm(), sn.confirm());

    // Only the length decides; the join is covered through the Poste in
    // qxp-planes/tests/bundles.rs.
    let welcome: Vec<u8> = (0..INLINE_WELCOME_MAX + 1).map(|i| i as u8).collect();
    let (o6, sealed) = pe.seal_welcome(&welcome, NOW_MS).unwrap();
    let sealed = sealed.unwrap();
    let Carried::Chunked { replica, manifest } = pn.open_welcome(&o6).unwrap() else {
        panic!("chunked Welcome expected")
    };
    assert_eq!((manifest.replicas.get(), manifest.chunks.get(), sealed.chunks.len()), (1, 1, 1));
    assert!(sealed.chunks.iter().all(|c| c.max_reads == 2));
    let parts: Vec<(u8, &[u8])> = sealed.chunks.iter().map(|c| (CHUNK_CLASS, c.content.as_slice())).collect();
    assert_eq!(&bundle::open(&manifest, BundleKind::Welcome, replica, &parts, NOW_MS).unwrap()[..], &welcome[..]);

    let (o6, _) = pe.seal_welcome(&welcome[..INLINE_WELCOME_MAX], NOW_MS).unwrap();
    assert_eq!(pn.open_welcome(&o6).unwrap(), Carried::Inline(welcome[..INLINE_WELCOME_MAX].to_vec()));
    assert_eq!(o6.len(), crate::envelope::OBJECT_PAYLOAD_MAX, "the largest inline O6 fills one object");

    // The authority device cannot point the new device at a commit.
    let commit = bundle::seal(
        BundleKind::Commit,
        &welcome,
        bundle::Audience { recipients: 1, max_replicas: bundle::ReplicaCount::ONE, ttl_hours: 1 },
        NOW_MS,
    )
    .unwrap();
    let carried = commit.carried(bundle::ReplicaIndex::new(0)).unwrap().encode();
    let forged = pe.seal_step(Step::Welcome, &carried).unwrap();
    assert_eq!(pn.open_welcome(&forged).err(), Some(CoreError::from(BundleError::WrongKind)));
    let forged = pe.seal_step(Step::Welcome, &[9, 9, 9]).unwrap();
    assert_eq!(pn.open_welcome(&forged).err(), Some(CoreError::Invalid));
}

#[test]
fn second_device_joins_by_reference_and_a_stolen_one_is_cut_off() {
    let mut c = one_to_one();
    let (a2, mut g_a2) = add_second_device(&mut c, DeviceRole::Ordinary);
    assert_eq!(c.g_b1.leaves_of(&c.ck_a.public()).len(), 2, "Bob sees Alice's two devices");
    assert_eq!(c.g_b1.leaves_of(&c.ck_b.public()).len(), 1);

    let msg = g_a2.encrypt(&a2.provider, &a2.leaf, b"from the laptop").unwrap();
    deliver(&msg, &mut c.g_b1, &c.b1, b"from the laptop");
    deliver(&msg, &mut c.g_a1, &c.a1, b"from the laptop");
    let msg = c.g_b1.encrypt(&c.b1.provider, &c.b1.leaf, b"hi both").unwrap();
    deliver(&msg, &mut c.g_a1, &c.a1, b"hi both");
    deliver(&msg, &mut g_a2, &a2, b"hi both");

    // The laptop is stolen: one Remove commit from the phone.
    let stolen_leaf = g_a2.own_leaf();
    let remove = c.g_a1.remove(&c.a1.provider, &c.a1.leaf, &[stolen_leaf]).unwrap();
    assert!(matches!(c.g_b1.process(&c.b1.provider, &remove, TODAY).unwrap(), GroupEvent::CommitMerged { .. }));
    c.g_a1.merge_pending(&c.a1.provider).unwrap();
    assert_eq!(c.g_b1.leaves_of(&c.ck_a.public()).len(), 1);

    let fresh = keys(&c.g_a1, &c.a1).unwrap();
    assert_eq!(Some(&fresh), keys(&c.g_b1, &c.b1).as_ref());
    // The thief withholds the commit: the stale state labels nothing new.
    assert_ne!(keys(&g_a2, &a2), Some(fresh.clone()));
    let after = c.g_b1.encrypt(&c.b1.provider, &c.b1.leaf, b"after removal").unwrap();
    // Of an epoch it never reached: refused before any decryption.
    assert_eq!(g_a2.process(&a2.provider, &after, TODAY).err(), Some(HouseholdError::Refused(Refusal::NewerEpoch)));

    // Or processes it: removed, and still nothing of the new epoch.
    assert!(matches!(
        g_a2.process(&a2.provider, &remove, TODAY).unwrap(),
        GroupEvent::CommitMerged { removed_self: true, .. }
    ));
    assert!(!g_a2.is_active());
    assert_ne!(keys(&g_a2, &a2), Some(fresh));
    assert!(g_a2.process(&a2.provider, &after, TODAY).is_err());
    deliver(&after, &mut c.g_a1, &c.a1, b"after removal");
}

#[test]
fn conversation_refuses_forged_expired_misbound_and_foreign_devices() {
    let mut c = one_to_one();
    let epoch = c.g_b1.epoch();
    let thief = IdentityKey::generate().unwrap();
    let cases: Vec<(Device, HouseholdError)> = vec![
        // Alice's contact key in front of a certificate signed by a thief.
        (
            {
                let key = LeafKey::generate().unwrap();
                let forged = DeviceConvCert::issue(&thief, c.group_id, key.public(), DeviceRole::Authority, TODAY).unwrap();
                Device {
                    provider: Provider::default(),
                    leaf: key.certify(member_credential(&c.ck_a.public(), &forged)),
                }
            },
            cert(CertFault::BadSignature),
        ),
        (conversation_device(&c.ck_a, c.group_id, DeviceRole::Ordinary, TODAY - 91), cert(CertFault::Expired)),
        (conversation_device(&c.ck_a, [9; 32], DeviceRole::Ordinary, TODAY), cert(CertFault::WrongGroup)),
        // A valid device of a third person.
        (conversation_device(&thief, c.group_id, DeviceRole::Ordinary, TODAY), policy(PolicyFault::ForeignDevice)),
    ];
    for (device, expected) in cases {
        let (commit, _) = c.g_a1.add(&c.a1.provider, &c.a1.leaf, &[raw_key_package(&device)]).unwrap();
        assert_eq!(c.g_b1.process(&c.b1.provider, &commit, TODAY), Err(expected));
        c.g_a1.clear_pending(&c.a1.provider).unwrap();
    }
    assert_eq!(c.g_b1.epoch(), epoch);
    assert_eq!(c.g_b1.refused(Refusal::Cert(CertFault::Expired)), 1);
    assert_eq!(c.g_b1.refused(Refusal::Policy(PolicyFault::ForeignDevice)), 1);

    // By reference too: the proposal itself is refused, never queued.
    let foreign = conversation_device(&thief, c.group_id, DeviceRole::Ordinary, TODAY);
    let proposal = c.g_a1.propose_add(&c.a1.provider, &c.a1.leaf, &raw_key_package(&foreign)).unwrap();
    assert_eq!(c.g_b1.process(&c.b1.provider, &proposal, TODAY), Err(policy(PolicyFault::ForeignDevice)));
    let (commit, _) = c.g_a1.commit_proposals(&c.a1.provider, &c.a1.leaf).unwrap();
    assert!(c.g_b1.process(&c.b1.provider, &commit, TODAY).is_err());
    c.g_a1.clear_pending(&c.a1.provider).unwrap();
    // OpenMLS kept the refused proposal in Alice's store; a fresh state is
    // simpler than pruning it for the rest of the test.
    let mut c = one_to_one();

    // Bob cannot remove Alice's device; an ordinary device of Alice cannot
    // remove its authority sibling.
    let (a2, mut g_a2) = add_second_device(&mut c, DeviceRole::Ordinary);
    let commit = c.g_b1.remove(&c.b1.provider, &c.b1.leaf, &[g_a2.own_leaf()]).unwrap();
    assert_eq!(c.g_a1.process(&c.a1.provider, &commit, TODAY), Err(policy(PolicyFault::ForeignDevice)));
    c.g_b1.clear_pending(&c.b1.provider).unwrap();
    let commit = g_a2.remove(&a2.provider, &a2.leaf, &[c.g_a1.own_leaf()]).unwrap();
    assert_eq!(c.g_b1.process(&c.b1.provider, &commit, TODAY), Err(policy(PolicyFault::NotAuthority)));
    g_a2.clear_pending(&a2.provider).unwrap();

    // The group still works after the refusals.
    let msg = g_a2.encrypt(&a2.provider, &a2.leaf, b"still here").unwrap();
    deliver(&msg, &mut c.g_b1, &c.b1, b"still here");

    // A Welcome into a "1:1" with a third person is refused.
    let group_id: [u8; 32] = kdf::random().unwrap();
    let a = conversation_device(&c.ck_a, group_id, DeviceRole::Authority, TODAY);
    let b = conversation_device(&c.ck_b, group_id, DeviceRole::Authority, TODAY);
    let t = conversation_device(&thief, group_id, DeviceRole::Authority, TODAY);
    let mut g = DeviceGroup::create(&a.provider, &a.leaf, Roster::OneToOne, group_id).unwrap();
    let (_, welcome) = g.add(&a.provider, &a.leaf, &[raw_key_package(&b), raw_key_package(&t)]).unwrap();
    assert_eq!(
        DeviceGroup::join(&b.provider, &welcome, Roster::OneToOne, TODAY).err(),
        Some(policy(PolicyFault::TooManyPeople))
    );
}

#[test]
fn renewal_keeps_the_leaf_and_an_expired_device_cannot_commit() {
    let mut c = one_to_one();
    let (mut a2, mut g_a2) = add_second_device(&mut c, DeviceRole::Ordinary);
    let day = TODAY + 80;
    let renewed = DeviceConvCert::issue(&c.ck_a, c.group_id, a2.leaf.signature_public(), DeviceRole::Ordinary, day).unwrap();
    a2.leaf.recertify(member_credential(&c.ck_a.public(), &renewed));
    let commit = g_a2.self_update(&a2.provider, &a2.leaf).unwrap();
    assert!(matches!(c.g_b1.process(&c.b1.provider, &commit, day).unwrap(), GroupEvent::CommitMerged { .. }));
    assert!(matches!(c.g_a1.process(&c.a1.provider, &commit, day).unwrap(), GroupEvent::CommitMerged { .. }));
    g_a2.merge_pending(&a2.provider).unwrap();

    // Promotion by renewal is refused (role changes need the household).
    let promoted = DeviceConvCert::issue(&c.ck_a, c.group_id, a2.leaf.signature_public(), DeviceRole::Authority, day).unwrap();
    a2.leaf.recertify(member_credential(&c.ck_a.public(), &promoted));
    let commit = g_a2.self_update(&a2.provider, &a2.leaf).unwrap();
    assert_eq!(c.g_b1.process(&c.b1.provider, &commit, day), Err(policy(PolicyFault::LeafChanged)));
    g_a2.clear_pending(&a2.provider).unwrap();

    // The phone's certificate (issued on TODAY) expired at TODAY + 90:
    // neither its commits nor its messages are accepted.
    let commit = c.g_a1.self_update(&c.a1.provider, &c.a1.leaf).unwrap();
    assert_eq!(c.g_b1.process(&c.b1.provider, &commit, TODAY + 91), Err(cert(CertFault::Expired)));
    c.g_a1.clear_pending(&c.a1.provider).unwrap();
    let msg = c.g_a1.encrypt(&c.a1.provider, &c.a1.leaf, b"after expiry").unwrap();
    assert_eq!(c.g_b1.process(&c.b1.provider, &msg, TODAY + 91), Err(cert(CertFault::Expired)));
    assert_eq!(c.g_b1.refused(Refusal::Cert(CertFault::Expired)), 2);
    // The renewed tablet still talks on that day.
    let msg = g_a2.encrypt(&a2.provider, &a2.leaf, b"renewed").unwrap();
    deliver_on(&msg, &mut c.g_b1, &c.b1, b"renewed", TODAY + 91);
}

/// Sizes of one leaf per device with the PQ suite.
/// Run with `--nocapture` to read the table.
#[test]
fn measured_sizes_with_the_pq_suite() {
    const LARGEST_TIER: usize = 61_440;
    for k in [2usize, 3, 10] {
        // Household of k devices.
        let ik = IdentityKey::generate().unwrap();
        let roster = Roster::Household { identity_key: ik.public() };
        let e = household_device(&ik, ROLE_AUTHORITY);
        let mut g = DeviceGroup::create(&e.provider, &e.leaf, roster, kdf::random().unwrap()).unwrap();
        let (mut kp_len, mut add_len, mut welcome_len) = (0, 0, 0);
        for _ in 1..k {
            let d = household_device(&ik, ROLE_ORDINARY);
            let bytes = d.leaf.key_package(&d.provider).unwrap();
            kp_len = bytes.len();
            let kp = validate_key_package(&e.provider, &bytes, roster, &[], TODAY).unwrap().0;
            let (commit, welcome) = g.add(&e.provider, &e.leaf, &[kp]).unwrap();
            g.merge_pending(&e.provider).unwrap();
            (add_len, welcome_len) = (commit.len(), welcome.len());
        }
        let update_len = g.self_update(&e.provider, &e.leaf).unwrap().len();
        g.merge_pending(&e.provider).unwrap();
        let tree_len = g.ratchet_tree_len().unwrap();
        let last = *g.leaves().last().unwrap();
        let remove_len = g.remove(&e.provider, &e.leaf, &[last]).unwrap().len();
        eprintln!(
            "household k={k}: key_package={kp_len} add_commit={add_len} welcome={welcome_len} update_commit={update_len} remove_commit={remove_len} tree={tree_len}"
        );
        for len in [add_len, update_len, remove_len] {
            assert!(len <= LARGEST_TIER, "{len}");
        }

        // 1:1 with Bob, Alice on k devices added by reference.
        let mut c = one_to_one();
        let (mut kp_len, mut proposal_len, mut commit_len, mut welcome_len) = (0, 0, 0, 0);
        for _ in 1..k {
            let d = conversation_device(&c.ck_a, c.group_id, DeviceRole::Ordinary, TODAY);
            let bytes = d.leaf.key_package(&d.provider).unwrap();
            kp_len = bytes.len();
            let kp = validate_key_package(&c.a1.provider, &bytes, Roster::OneToOne, &c.group_id, TODAY).unwrap().0;
            let proposal = c.g_a1.propose_add(&c.a1.provider, &c.a1.leaf, &kp).unwrap();
            let (commit, welcome) = c.g_a1.commit_proposals(&c.a1.provider, &c.a1.leaf).unwrap();
            c.g_b1.process(&c.b1.provider, &proposal, TODAY).unwrap();
            c.g_b1.process(&c.b1.provider, &commit, TODAY).unwrap();
            c.g_a1.merge_pending(&c.a1.provider).unwrap();
            (proposal_len, commit_len, welcome_len) = (proposal.len(), commit.len(), welcome.unwrap().len());
        }
        let tree_len = c.g_a1.ratchet_tree_len().unwrap();
        let last = *c.g_a1.leaves().last().unwrap();
        let remove_len = c.g_a1.remove(&c.a1.provider, &c.a1.leaf, &[last]).unwrap().len();
        eprintln!(
            "1:1 alice k={k} + bob: key_package={kp_len} add_proposal={proposal_len} add_commit={commit_len} welcome={welcome_len} remove_commit={remove_len} tree={tree_len}"
        );
        for len in [proposal_len, commit_len, remove_len] {
            assert!(len <= LARGEST_TIER, "{len}");
        }
    }
}

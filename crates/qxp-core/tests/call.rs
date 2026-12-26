//! Call keys and frame authentication against the RFC 9605 vectors, real
//! MLS groups, hostile members and a hostile relay: every refusal is a
//! typed error or alarm and is counted.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use proptest::prelude::*;
use qxp_core::call::{
    parse_header, BaseKey, CallAlarm, CallError, CallRef, DigestList, EntryNonce, FrameCheck, FrameSigner,
    FrameVerifier, Kid, LayerId, ReceiverKeys, SenderEntry, SignedAnnouncement, StatementBundle, VerifyState,
    ANNOUNCEMENT_LEN, MAX_CTR, REPLAY_WINDOW, SFRAME_SUITE, STATEMENT_TIMEOUT_MS,
};
use qxp_core::mls::{validate_key_package, CheckedWelcome, Device, Group, Incoming, Members, Provider};
use serde_json::Value;
use sframe::frame::{EncryptedFrameView, MediaFrameView, SingleUseCounter};
use sframe::header::SframeHeader;
use sframe::key::{DecryptionKey, EncryptionKey};
use sframe::CipherSuite;

const DAY: u32 = 20_400;
const RFC9605: &str = include_str!("data/p5/rfc9605-test-vectors.json");
const AUDIO: LayerId = LayerId { track: 0, layer: 0 };
const VIDEO_LOW: LayerId = LayerId { track: 1, layer: 0 };
const VIDEO_HIGH: LayerId = LayerId { track: 1, layer: 1 };

struct Member {
    p: Provider,
    d: Device,
    g: Group,
}

/// Alice, Bob and Carol in one group, every member at the same epoch.
fn trio() -> (Member, Member, Member) {
    let pa = Provider::default();
    let a = Device::create(&pa, DAY).unwrap();
    let mut ga = Group::create(&pa, &a).unwrap();
    let pb = Provider::default();
    let b = Device::create(&pb, DAY).unwrap();
    let (kp, _) = validate_key_package(&pa, &b.key_package(&pb).unwrap()).unwrap();
    let (_, welcome) = ga.add(&pa, &a, kp).unwrap();
    ga.merge_pending(&pa).unwrap();
    let mut gb = CheckedWelcome::new(&pb, &welcome, DAY).unwrap().join(&pb).unwrap();
    let pc = Provider::default();
    let c = Device::create(&pc, DAY).unwrap();
    let (kp, _) = validate_key_package(&pa, &c.key_package(&pc).unwrap()).unwrap();
    let (commit, welcome) = ga.add(&pa, &a, kp).unwrap();
    ga.merge_pending(&pa).unwrap();
    assert!(matches!(gb.process(&pb, &commit, Members::Certified).unwrap(), Incoming::CommitMerged { .. }));
    let gc = CheckedWelcome::new(&pc, &welcome, DAY).unwrap().join(&pc).unwrap();
    assert_eq!(ga.epoch(), gb.epoch());
    assert_eq!(ga.epoch(), gc.epoch());
    (Member { p: pa, d: a, g: ga }, Member { p: pb, d: b, g: gb }, Member { p: pc, d: c, g: gc })
}

/// Alice commits a self update; `others` process it.
fn new_epoch(alice: &mut Member, others: &mut [&mut Member]) {
    let commit = alice.g.self_update(&alice.p, &alice.d).unwrap();
    alice.g.merge_pending(&alice.p).unwrap();
    for m in others {
        assert!(matches!(m.g.process(&m.p, &commit, Members::Certified).unwrap(), Incoming::CommitMerged { .. }));
    }
}

fn call() -> CallRef {
    CallRef([7; 32])
}

fn hex_field(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

fn suite(id: u64) -> CipherSuite {
    match id {
        1 => CipherSuite::AesCtr128HmacSha256_80,
        2 => CipherSuite::AesCtr128HmacSha256_64,
        3 => CipherSuite::AesCtr128HmacSha256_32,
        4 => CipherSuite::AesGcm128Sha256,
        5 => CipherSuite::AesGcm256Sha512,
        _ => panic!("suite {id}"),
    }
}

#[test]
fn rfc9605_header_vectors() {
    let v: Value = serde_json::from_str(RFC9605).unwrap();
    let cases = v["header"].as_array().unwrap();
    assert_eq!(cases.len(), 289);
    for case in cases {
        let (kid, ctr) = (case["kid"].as_u64().unwrap(), case["ctr"].as_u64().unwrap());
        let encoded = hex_field(case, "encoded");
        assert_eq!(parse_header(&encoded), Ok((Kid(kid), ctr, encoded.len())), "kid {kid} ctr {ctr}");
        let header = SframeHeader::new(kid, ctr);
        let mut out = vec![0u8; header.len()];
        header.serialize(&mut out).unwrap();
        assert_eq!(out, encoded);
    }
}

#[test]
fn rfc9605_sframe_vectors() {
    let v: Value = serde_json::from_str(RFC9605).unwrap();
    let cases = v["sframe"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        let suite = suite(case["cipher_suite"].as_u64().unwrap());
        let (kid, ctr) = (case["kid"].as_u64().unwrap(), case["ctr"].as_u64().unwrap());
        let (base, meta, pt, ct) =
            (hex_field(case, "base_key"), hex_field(case, "metadata"), hex_field(case, "pt"), hex_field(case, "ct"));
        let enc = EncryptionKey::derive_from(suite, kid, &base).unwrap();
        let frame = MediaFrameView::try_with_meta_data(&mut SingleUseCounter::new(ctr), &pt, &meta).unwrap();
        let encrypted = frame.encrypt(&enc).unwrap();
        assert_eq!(encrypted.sframe_cipher_text(), ct.as_slice(), "suite {suite}");
        let dec = DecryptionKey::derive_from(suite, kid, &base).unwrap();
        let view = EncryptedFrameView::try_with_meta_data(&ct, &meta).unwrap();
        assert_eq!(view.decrypt(&dec).unwrap().payload(), pt.as_slice());
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(EncryptedFrameView::try_with_meta_data(&bad, &meta).unwrap().decrypt(&dec).is_err());
    }
}

#[test]
fn header_refuses_non_minimal_and_short_encodings() {
    // KID 5 on one extension byte, KID 8 on two, CTR 3 on one.
    for bytes in [&[0x80, 0x05][..], &[0x90, 0x00, 0x08], &[0x08, 0x03], &[0x88], &[]] {
        assert_eq!(parse_header(bytes), Err(CallError::Malformed), "{bytes:02x?}");
    }
    assert_eq!(parse_header(&[0x80, 0x08, 0xAA]), Ok((Kid(8), 0, 2)));
}

#[test]
fn entry_keys_decrypt_across_members_and_carry_no_leaf() {
    let (alice, bob, _) = trio();
    let mut entry = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    assert_eq!(u64::from(entry.kid().epoch_bits()), alice.g.epoch() % 4);
    let (announcement, _) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
    let wire = announcement.encode();
    assert_eq!(wire.len(), ANNOUNCEMENT_LEN);
    let verified = SignedAnnouncement::decode(&wire).unwrap().verify(&bob.g, &bob.p, &call()).unwrap();
    assert_eq!(verified.leaf, alice.g.own_leaf());
    assert_eq!(verified.base.kid(), entry.kid());

    let mut keys = ReceiverKeys::new();
    keys.install(&verified.base, verified.leaf).unwrap();
    for i in 0..20u8 {
        let payload = vec![i; 60];
        let (frame, ctr) = entry.encrypt(&payload).unwrap();
        assert_eq!(ctr, u64::from(i));
        let got = keys.decrypt(&frame, 0).unwrap();
        assert_eq!((got.kid, got.leaf, got.ctr, got.payload), (entry.kid(), 0, ctr, payload));
    }
    assert_eq!(keys.diagnostics(), Default::default());
}

#[test]
fn ten_thousand_entries_never_share_a_key_or_kid() {
    let (alice, bob, _) = trio();
    let calls = [CallRef([1; 32]), CallRef([2; 32])];
    let mut secrets = HashSet::new();
    let mut kids = HashSet::new();
    // Two devices, two calls, and per (device, call) 2 500 joins: two tabs,
    // crash and rejoin all draw a fresh nonce.
    for m in [&alice, &bob] {
        for c in &calls {
            for _ in 0..2_500 {
                let nonce = EntryNonce::random().unwrap();
                let base = BaseKey::derive(&m.g, &m.p, c, m.g.own_leaf(), &nonce).unwrap();
                assert!(secrets.insert(*base.secret()));
                assert!(kids.insert(base.kid()));
            }
        }
    }
    assert_eq!(secrets.len(), 10_000);

    // Same nonce: leaf, call and epoch each change the key.
    let nonce = EntryNonce([9; 16]);
    let derive = |m: &Member, c: &CallRef, leaf: u32| *BaseKey::derive(&m.g, &m.p, c, leaf, &nonce).unwrap().secret();
    let k = derive(&alice, &calls[0], 0);
    assert_eq!(k, derive(&bob, &calls[0], 0), "members agree");
    assert_ne!(k, derive(&alice, &calls[0], 1));
    assert_ne!(k, derive(&alice, &calls[1], 0));
}

#[test]
fn two_tabs_with_one_device_never_reuse_a_nonce() {
    let (alice, bob, _) = trio();
    let mut tab1 = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    let mut tab2 = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    assert_ne!(tab1.kid(), tab2.kid());
    let mut keys = ReceiverKeys::new();
    for tab in [&tab1, &tab2] {
        let (a, _) = SignedAnnouncement::sign(tab, &alice.d).unwrap();
        let v = a.verify(&bob.g, &bob.p, &call()).unwrap();
        keys.install(&v.base, v.leaf).unwrap();
    }
    let payload = [0x55u8; 200];
    let (f1, c1) = tab1.encrypt(&payload).unwrap();
    let (f2, c2) = tab2.encrypt(&payload).unwrap();
    assert_eq!((c1, c2), (0, 0));
    let (h1, h2) = (parse_header(&f1).unwrap().2, parse_header(&f2).unwrap().2);
    // Same plaintext, same CTR: a shared keystream would give equal bodies.
    assert_ne!(f1[h1..], f2[h2..]);
    assert_eq!(keys.decrypt(&f1, 0).unwrap().payload, payload);
    assert_eq!(keys.decrypt(&f2, 0).unwrap().payload, payload);
}

#[test]
fn new_epoch_changes_kid_keeps_old_key_ten_seconds() {
    let (mut alice, mut bob, mut carol) = trio();
    let mut entry = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    let (a, _) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
    let v = a.verify(&bob.g, &bob.p, &call()).unwrap();
    let mut keys = ReceiverKeys::new();
    keys.install(&v.base, v.leaf).unwrap();
    let (late, _) = entry.encrypt(b"in flight").unwrap();
    let old_kid = entry.kid();

    new_epoch(&mut alice, &mut [&mut bob, &mut carol]);
    assert_eq!(a.verify(&bob.g, &bob.p, &call()).err(), Some(CallError::EpochMismatch));
    entry.rekey(&alice.g, &alice.p).unwrap();
    assert_ne!(entry.kid(), old_kid);
    let (fresh, ctr) = entry.encrypt(b"new epoch").unwrap();
    assert_eq!(ctr, 0);
    let (a2, _) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
    let v2 = a2.verify(&bob.g, &bob.p, &call()).unwrap();
    keys.install(&v2.base, v2.leaf).unwrap();
    keys.retire_before(bob.g.epoch(), 1_000);

    assert_eq!(keys.decrypt(&late, 10_999).unwrap().payload, b"in flight");
    assert_eq!(keys.decrypt(&fresh, 10_999).unwrap().payload, b"new epoch");
    assert_eq!(keys.decrypt(&late, 11_000), Err(CallError::UnknownKid));
    assert_eq!(keys.len(), 1);
    let d = keys.diagnostics();
    assert_eq!((d.expired_keys, d.unknown_kid), (1, 1));
}

#[test]
fn removed_member_cannot_follow_the_next_epoch() {
    let (mut alice, mut bob, carol) = trio();
    let mut entry = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    let (a, _) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
    let v = a.verify(&carol.g, &carol.p, &call()).unwrap();
    let mut carol_keys = ReceiverKeys::new();
    carol_keys.install(&v.base, v.leaf).unwrap();

    let commit = alice.g.remove(&alice.p, &alice.d, &[carol.g.own_leaf()]).unwrap();
    alice.g.merge_pending(&alice.p).unwrap();
    bob.g.process(&bob.p, &commit, Members::Certified).unwrap();
    entry.rekey(&alice.g, &alice.p).unwrap();
    let (a2, _) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
    assert_eq!(a2.verify(&carol.g, &carol.p, &call()).err(), Some(CallError::EpochMismatch));
    let (frame, _) = entry.encrypt(b"after removal").unwrap();
    assert_eq!(carol_keys.decrypt(&frame, 0), Err(CallError::UnknownKid));
    // Even with the old key forced under the new KID, AEAD refuses.
    let forced = DecryptionKey::derive_from(SFRAME_SUITE, entry.kid().0, v.base.secret()).unwrap();
    assert!(EncryptedFrameView::try_new(&frame).unwrap().decrypt(&forced).is_err());
}

#[test]
fn receiver_refuses_replays_tampering_and_swapped_kids() {
    let (alice, bob, carol) = trio();
    let mut ea = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    let ec = SenderEntry::join(&carol.g, &carol.p, call()).unwrap();
    let mut keys = ReceiverKeys::new();
    for (e, d) in [(&ea, &alice.d), (&ec, &carol.d)] {
        let (a, _) = SignedAnnouncement::sign(e, d).unwrap();
        let v = a.verify(&bob.g, &bob.p, &call()).unwrap();
        keys.install(&v.base, v.leaf).unwrap();
    }
    let frames: Vec<Vec<u8>> = (0..REPLAY_WINDOW + 10).map(|i| ea.encrypt(&[i as u8; 40]).unwrap().0).collect();
    keys.decrypt(&frames[0], 0).unwrap();
    assert_eq!(keys.decrypt(&frames[0], 0), Err(CallError::Replayed), "a replay before verification");
    keys.authenticated(ea.kid(), 0);
    assert_eq!(keys.decrypt(&frames[0], 0), Err(CallError::Replayed));
    let last = keys.decrypt(frames.last().unwrap(), 0).unwrap();
    keys.authenticated(ea.kid(), last.ctr);
    assert_eq!(keys.decrypt(&frames[1], 0), Err(CallError::Replayed), "out of window");
    keys.decrypt(&frames[frames.len() - 2], 0).unwrap();

    let mut tampered = frames[frames.len() - 3].clone();
    *tampered.last_mut().unwrap() ^= 0x80;
    assert_eq!(keys.decrypt(&tampered, 0), Err(CallError::AuthFailed));
    // The tampered frame did not move the window: the real one still passes.
    keys.decrypt(&frames[frames.len() - 3], 0).unwrap();

    // Alice's frame relabelled with Carol's KID.
    let (_, ctr, h) = parse_header(&frames[frames.len() - 4]).unwrap();
    let header = SframeHeader::new(ec.kid().0, ctr);
    let mut swapped = vec![0u8; header.len()];
    header.serialize(&mut swapped).unwrap();
    swapped.extend_from_slice(&frames[frames.len() - 4][h..]);
    assert_eq!(keys.decrypt(&swapped, 0), Err(CallError::AuthFailed));
    assert_eq!(keys.decrypt(&[0x80, 0x05, 1, 2], 0), Err(CallError::Malformed));
    assert_eq!(keys.decrypt(&[0x07, 1, 2], 0), Err(CallError::UnknownKid));

    let d = keys.diagnostics();
    assert_eq!((d.replayed, d.auth_failed, d.malformed, d.unknown_kid), (3, 2, 1, 1));
}

#[test]
fn hostile_announcements_are_refused() {
    let (mut alice, mut bob, mut carol) = trio();
    let entry = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    let (a, _) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
    let wire = a.encode();
    let verify = |bytes: &[u8], bob: &Member| {
        SignedAnnouncement::decode(bytes).and_then(|a| a.verify(&bob.g, &bob.p, &call())).err()
    };

    // Byte offsets: version 0, call_ref 1, leaf 33, epoch 37, nonce 45, kid 61, key 69, signature 1381.
    let mut claims_bob = wire.clone();
    claims_bob[36] = bob.g.own_leaf() as u8;
    assert_eq!(verify(&claims_bob, &bob), Some(CallError::BadSignature));
    let mut no_leaf = wire.clone();
    no_leaf[36] = 99;
    assert_eq!(verify(&no_leaf, &bob), Some(CallError::NotMember));
    for offset in [50, 64, 100, 2000] {
        let mut flipped = wire.clone();
        flipped[offset] ^= 1;
        assert_eq!(verify(&flipped, &bob), Some(CallError::BadSignature), "offset {offset}");
    }
    assert_eq!(a.verify(&bob.g, &bob.p, &CallRef([8; 32])).err(), Some(CallError::Inconsistent));
    assert_eq!(verify(&wire[..wire.len() - 1], &bob), Some(CallError::Malformed));
    assert_eq!(verify(&[wire.as_slice(), &[0]].concat(), &bob), Some(CallError::Malformed));
    let mut v2 = wire.clone();
    v2[0] = 2;
    assert_eq!(verify(&v2, &bob), Some(CallError::UnknownVersion));

    // Carol signs an announcement for her own leaf that reuses Alice's KID.
    let ec = SenderEntry::join(&carol.g, &carol.p, call()).unwrap();
    let (ac, _) = SignedAnnouncement::sign(&ec, &carol.d).unwrap();
    let vc = ac.verify(&bob.g, &bob.p, &call()).unwrap();
    let va = a.verify(&bob.g, &bob.p, &call()).unwrap();
    let mut keys = ReceiverKeys::new();
    keys.install(&va.base, va.leaf).unwrap();
    keys.install(&va.base, va.leaf).unwrap();
    keys.install(&vc.base, vc.leaf).unwrap();
    assert_eq!(keys.install(&va.base, vc.leaf), Err(CallError::KidCollision));
    assert_eq!(keys.diagnostics().refused_keys, 1);

    new_epoch(&mut alice, &mut [&mut bob, &mut carol]);
    assert_eq!(verify(&wire, &bob), Some(CallError::EpochMismatch));
}

/// Alice's entry seen by Bob: Bob's key store, verifier and Alice's signer.
struct Stream {
    entry: SenderEntry,
    signer: FrameSigner,
    keys: ReceiverKeys,
    verifier: FrameVerifier,
}

fn stream(alice: &Member, bob: &Member) -> Stream {
    let entry = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    let (a, signer) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
    let v = a.verify(&bob.g, &bob.p, &call()).unwrap();
    let mut keys = ReceiverKeys::new();
    keys.install(&v.base, v.leaf).unwrap();
    let verifier = FrameVerifier::new(&v);
    Stream { entry, signer, keys, verifier }
}

impl Stream {
    fn send(&mut self, layer: LayerId, payload: &[u8]) -> (Vec<u8>, u64) {
        let (frame, ctr) = self.entry.encrypt(payload).unwrap();
        self.signer.record(layer, ctr, &frame).unwrap();
        (frame, ctr)
    }

    fn receive(&mut self, frame: &[u8], now: u64) -> Result<FrameCheck, CallAlarm> {
        let got = self.keys.decrypt(frame, now).unwrap();
        let check = self.verifier.on_frame(got.ctr, frame, now)?;
        if check == FrameCheck::Verified {
            self.keys.authenticated(got.kid, got.ctr);
        }
        Ok(check)
    }

    fn seal_and_apply(&mut self) -> Result<(), CallAlarm> {
        let bytes = self.signer.seal().unwrap().encode();
        self.bundle(&bytes)
    }

    fn bundle(&mut self, bytes: &[u8]) -> Result<(), CallAlarm> {
        for ctr in self.verifier.on_bundle(bytes)? {
            self.keys.authenticated(self.entry.kid(), ctr);
        }
        Ok(())
    }
}

#[test]
fn frames_verify_under_packet_loss_and_layer_selection() {
    let (alice, bob, _) = trio();
    let mut s = stream(&alice, &bob);
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let mut kept = 0;
    for second in 0..5u64 {
        let mut received = Vec::new();
        for i in 0..50u64 {
            let audio = s.send(AUDIO, &[i as u8; 60]);
            received.push(audio);
            if i % 5 == 0 {
                received.push(s.send(VIDEO_LOW, &[1; 900]));
                s.send(VIDEO_HIGH, &[2; 3000]);
            }
        }
        let bundle = s.signer.seal().unwrap().for_layers(&[AUDIO, VIDEO_LOW]);
        for (frame, _) in &received {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            if rng % 10 < 3 {
                continue;
            }
            kept += 1;
            assert_eq!(s.receive(frame, second * 1_000).unwrap(), FrameCheck::Pending);
        }
        // Lists of layers Bob does not take stay at the relay.
        assert_eq!(bundle.lists.len(), 2);
        s.bundle(&bundle.encode()).unwrap();
        s.verifier.poll(second * 1_000 + 900).unwrap();
    }
    assert_eq!(s.verifier.state(), VerifyState::Verified);
    let d = s.verifier.diagnostics();
    assert_eq!((d.verified_frames, d.statements, d.alarms), (kept, 5, 0));
    assert!(kept > 150 && kept < 260, "{kept}");
}

#[test]
fn frame_arriving_after_its_statement_verifies_at_once() {
    let (alice, bob, _) = trio();
    let mut s = stream(&alice, &bob);
    let (frame, _) = s.send(AUDIO, b"late frame");
    s.seal_and_apply().unwrap();
    assert_eq!(s.receive(&frame, 0), Ok(FrameCheck::Verified));
}

/// A member forges one frame under Alice's KID with a CTR near
/// `MAX_CTR`. It decrypts, as every member holds the key, but it is far
/// beyond what any signed statement can cover, so it raises `FrameForged`
/// at once. Only verified frames move the replay window: Alice's genuine
/// frames are still not replays.
#[test]
fn a_forged_frame_far_ahead_does_not_make_genuine_frames_replays() {
    let (alice, bob, carol) = trio();
    let mut s = stream(&alice, &bob);
    let (a, _) = SignedAnnouncement::sign(&s.entry, &alice.d).unwrap();
    let base = a.verify(&carol.g, &carol.p, &call()).unwrap().base;
    let key = EncryptionKey::derive_from(SFRAME_SUITE, base.kid().0, base.secret()).unwrap();
    let (f0, _) = s.send(AUDIO, b"alice 0");
    assert_eq!(s.receive(&f0, 0), Ok(FrameCheck::Pending));
    s.seal_and_apply().unwrap();
    let kid = s.entry.kid();
    let forged = MediaFrameView::try_new(&mut SingleUseCounter::new(MAX_CTR - 1), b"carol").unwrap().encrypt(&key).unwrap();
    assert_eq!(s.receive(forged.as_ref(), 10), Err(CallAlarm::FrameForged { kid }));
    assert_eq!(s.verifier.state(), VerifyState::Stopped(CallAlarm::FrameForged { kid }));
    assert_eq!(s.verifier.diagnostics().far_ahead_frames, 1);
    // Not later a missing statement.
    assert_eq!(s.verifier.poll(10 + STATEMENT_TIMEOUT_MS), Err(CallAlarm::FrameForged { kid }));
    // The forgery did not move the replay window.
    let (f1, _) = s.send(AUDIO, b"alice 1");
    assert!(s.keys.decrypt(&f1, 20).is_ok());
    assert_eq!(s.keys.diagnostics().replayed, 0);
}

#[test]
fn member_forging_frames_under_another_kid_is_caught() {
    let (alice, bob, carol) = trio();
    let mut s = stream(&alice, &bob);
    // Carol derives Alice's key from the announcement, as any member can.
    let (a, _) = SignedAnnouncement::sign(&s.entry, &alice.d).unwrap();
    let alice_base = a.verify(&carol.g, &carol.p, &call()).unwrap().base;
    let forge = |ctr: u64, payload: &[u8]| {
        let key = EncryptionKey::derive_from(SFRAME_SUITE, alice_base.kid().0, alice_base.secret()).unwrap();
        let frame = MediaFrameView::try_new(&mut SingleUseCounter::new(ctr), payload).unwrap();
        frame.encrypt(&key).unwrap().as_ref().to_vec()
    };

    // A frame with a CTR Alice is about to use arrives first.
    let forged = forge(1, b"carol speaking as alice");
    assert_eq!(s.receive(&forged, 0), Ok(FrameCheck::Pending));
    let (real0, _) = s.send(AUDIO, b"alice 0");
    let (real1, _) = s.send(AUDIO, b"alice 1");
    assert_eq!(s.receive(&real0, 10), Ok(FrameCheck::Pending));
    assert_eq!(s.keys.decrypt(&real1, 10), Err(CallError::Replayed), "CTR 1 already taken by the forgery");
    let kid = s.entry.kid();
    assert_eq!(s.seal_and_apply(), Err(CallAlarm::FrameForged { kid }));
    assert_eq!(s.verifier.state(), VerifyState::Stopped(CallAlarm::FrameForged { kid }));
    assert_eq!(s.verifier.on_frame(0, &real0, 20), Err(CallAlarm::FrameForged { kid }));

    // Inside an already covered range the forgery is caught at once.
    let mut s = stream(&alice, &bob);
    let (a, _) = SignedAnnouncement::sign(&s.entry, &alice.d).unwrap();
    let base = a.verify(&carol.g, &carol.p, &call()).unwrap().base;
    let (_, ctr) = s.send(AUDIO, b"alice");
    s.seal_and_apply().unwrap();
    let key = EncryptionKey::derive_from(SFRAME_SUITE, base.kid().0, base.secret()).unwrap();
    let forged = MediaFrameView::try_new(&mut SingleUseCounter::new(ctr), b"not alice").unwrap().encrypt(&key).unwrap();
    let kid = s.entry.kid();
    assert_eq!(s.receive(forged.as_ref(), 0), Err(CallAlarm::FrameForged { kid }));
    assert_eq!(s.verifier.diagnostics().alarms, 1);
}

#[test]
fn missing_statement_stops_the_stream_after_the_timeout() {
    let (alice, bob, _) = trio();
    let mut s = stream(&alice, &bob);
    let (f, _) = s.send(AUDIO, b"one");
    assert_eq!(s.verifier.state(), VerifyState::Verifying);
    s.receive(&f, 5_000).unwrap();
    s.verifier.poll(5_000 + STATEMENT_TIMEOUT_MS - 1).unwrap();
    let kid = s.entry.kid();
    assert_eq!(s.verifier.poll(5_000 + STATEMENT_TIMEOUT_MS), Err(CallAlarm::StatementMissing { kid }));

    // A dropped statement between two delivered ones leaves its frames uncovered.
    let mut s = stream(&alice, &bob);
    let (f0, _) = s.send(AUDIO, b"a");
    let first = s.signer.seal().unwrap();
    let (f1, _) = s.send(AUDIO, b"b");
    let _dropped = s.signer.seal().unwrap();
    let (f2, _) = s.send(AUDIO, b"c");
    let third = s.signer.seal().unwrap();
    for f in [&f0, &f1, &f2] {
        s.receive(f, 0).unwrap();
    }
    s.bundle(&first.encode()).unwrap();
    s.bundle(&third.encode()).unwrap();
    s.verifier.poll(STATEMENT_TIMEOUT_MS - 1).unwrap();
    assert_eq!(s.verifier.poll(STATEMENT_TIMEOUT_MS), Err(CallAlarm::StatementMissing { kid: s.entry.kid() }));
}

#[test]
fn hostile_relay_statements_are_refused_or_counted() {
    let (alice, bob, carol) = trio();
    let tamper = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut s = stream(&alice, &bob);
        s.send(AUDIO, b"x");
        let mut bytes = s.signer.seal().unwrap().encode();
        edit(&mut bytes);
        let kid = s.entry.kid();
        (s.bundle(&bytes), kid)
    };
    // Statement field, signature byte, list digest, truncation, trailing byte.
    for (name, edit) in [
        ("ctr_end", &(|b: &mut Vec<u8>| b[2 + 1 + 8 * 4 + 7] ^= 1) as &dyn Fn(&mut Vec<u8>)),
        ("signature", &|b: &mut Vec<u8>| b[100] ^= 1),
        ("digest", &|b: &mut Vec<u8>| *b.last_mut().unwrap() ^= 1),
        ("truncated", &|b: &mut Vec<u8>| b.truncate(b.len() - 1)),
        ("trailing", &|b: &mut Vec<u8>| b.push(0)),
    ] {
        let (got, kid) = tamper(edit);
        assert_eq!(got, Err(CallAlarm::BadStatement { kid }), "{name}");
    }

    // Another entry's statement relayed as Alice's.
    let mut s = stream(&alice, &bob);
    let mut other = stream(&carol, &bob);
    other.send(AUDIO, b"carol");
    let kid = s.entry.kid();
    assert_eq!(s.bundle(&other.signer.seal().unwrap().encode()), Err(CallAlarm::BadStatement { kid }));

    // Replayed and reordered statements are counted and ignored.
    let mut s = stream(&alice, &bob);
    s.send(AUDIO, b"0");
    let b0 = s.signer.seal().unwrap().encode();
    s.send(AUDIO, b"1");
    let b1 = s.signer.seal().unwrap().encode();
    s.bundle(&b1).unwrap();
    s.bundle(&b1).unwrap();
    s.bundle(&b0).unwrap();
    assert_eq!(s.verifier.diagnostics().replayed_statements, 2);
    assert_eq!(s.verifier.state(), VerifyState::Verified);
}

#[test]
fn audio_bundle_size_matches_the_estimate() {
    let (alice, bob, _) = trio();
    let mut s = stream(&alice, &bob);
    for i in 0..50u8 {
        s.send(AUDIO, &[i; 60]);
    }
    let bytes = s.signer.seal().unwrap().encode();
    // 2 + 42 statement + 34 layer + 2 420 signature + 1 + 2 + list (4 + 50 deltas + 800 digests).
    assert_eq!(bytes.len(), 2 + 42 + 34 + 2_420 + 1 + 2 + 4 + 50 + 800);
    s.bundle(&bytes).unwrap();
}

#[test]
fn digest_list_decoder_is_strict() {
    let list = DigestList { layer: AUDIO, frames: vec![(5, [1; 16]), (7, [2; 16])] };
    let bytes = list.encode();
    assert_eq!(DigestList::decode(&bytes).unwrap(), list);
    let mut zero_delta = bytes.clone();
    zero_delta[4 + 1 + 16] = 0;
    assert_eq!(DigestList::decode(&zero_delta), Err(CallError::CounterOrder));
    let mut padded = bytes[..4].to_vec();
    padded.extend_from_slice(&[0x85, 0x00]);
    padded.extend_from_slice(&bytes[5..]);
    assert_eq!(DigestList::decode(&padded), Err(CallError::Malformed), "non-minimal varint");
    assert_eq!(DigestList::decode(&[bytes.as_slice(), &[0]].concat()), Err(CallError::Malformed));
    assert_eq!(DigestList::decode(&[0, 0, 0x01, 0x00]), Err(CallError::Full));
    let overflow = [&[0, 0, 0, 2][..], &[0xFF; 9], &[0x01], &[0; 16], &[0x01], &[0; 16]].concat();
    assert_eq!(DigestList::decode(&overflow), Err(CallError::CounterOrder));
}

proptest! {
    #[test]
    fn digest_lists_round_trip(start in 0u64..u64::MAX / 2, deltas in proptest::collection::vec(1u64..100_000, 0..240), seed: u8) {
        let mut ctr = start;
        let mut frames = Vec::new();
        for (i, d) in deltas.iter().enumerate() {
            if i > 0 {
                ctr += d;
            }
            frames.push((ctr, [seed.wrapping_add(i as u8); 16]));
        }
        let list = DigestList { layer: LayerId { track: seed, layer: 1 }, frames };
        prop_assert_eq!(DigestList::decode(&list.encode()).unwrap(), list);
    }

    #[test]
    fn decoders_re_encode_what_they_accept(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(list) = DigestList::decode(&bytes) {
            prop_assert_eq!(list.encode(), bytes.clone());
        }
        if let Ok(bundle) = StatementBundle::decode(&bytes) {
            prop_assert_eq!(bundle.encode(), bytes.clone());
        }
        if let Ok((kid, ctr, len)) = parse_header(&bytes) {
            let header = SframeHeader::new(kid.0, ctr);
            let mut out = vec![0u8; header.len()];
            header.serialize(&mut out).unwrap();
            prop_assert_eq!(&out[..], &bytes[..len]);
        }
    }

    #[test]
    fn headers_round_trip(kid: u64, ctr: u64) {
        let header = SframeHeader::new(kid, ctr);
        let mut out = vec![0u8; header.len()];
        header.serialize(&mut out).unwrap();
        prop_assert_eq!(parse_header(&out), Ok((Kid(kid), ctr, out.len())));
    }
}

#[test]
fn room_call_refs_change_every_epoch_and_every_day() {
    use qxp_core::call::CallCap;
    let (mut alice, mut bob, mut carol) = trio();
    let ra = CallCap::room(&alice.g, &alice.p, DAY).unwrap().call_ref();
    assert_eq!(ra, CallCap::room(&bob.g, &bob.p, DAY).unwrap().call_ref());
    assert_eq!(ra, CallCap::room(&carol.g, &carol.p, DAY).unwrap().call_ref());
    let next_day = CallCap::room(&alice.g, &alice.p, DAY + 1).unwrap().call_ref();
    assert_ne!(ra, next_day);
    new_epoch(&mut alice, &mut [&mut bob, &mut carol]);
    let next_epoch = CallCap::room(&alice.g, &alice.p, DAY).unwrap().call_ref();
    assert_ne!(ra, next_epoch);
    assert_ne!(next_day, next_epoch);
    assert_eq!(next_epoch, CallCap::room(&carol.g, &carol.p, DAY).unwrap().call_ref());
    // A member removed in the next epoch cannot compute the new reference.
    let commit = alice.g.remove(&alice.p, &alice.d, &[carol.g.own_leaf()]).unwrap();
    alice.g.merge_pending(&alice.p).unwrap();
    assert!(matches!(bob.g.process(&bob.p, &commit, Members::Certified).unwrap(), Incoming::CommitMerged { .. }));
    let after = CallCap::room(&alice.g, &alice.p, DAY).unwrap().call_ref();
    assert_eq!(after, CallCap::room(&bob.g, &bob.p, DAY).unwrap().call_ref());
    assert_ne!(after, CallCap::room(&carol.g, &carol.p, DAY).unwrap().call_ref());
}

#[test]
fn a_relayed_announcement_cannot_claim_another_peer_number() {
    let (alice, bob, carol) = trio();
    let entry = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
    let (announcement, signer) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
    let binding = signer.sign_peer(&call(), 41).unwrap();
    let verified = announcement.verify(&bob.g, &bob.p, &call()).unwrap();
    verified.verify_peer(&call(), 41, &binding).unwrap();
    // The Studio gives Carol number 42: she relays Alice's announcement
    // with Alice's binding, or with one from her own entry.
    assert_eq!(verified.verify_peer(&call(), 42, &binding), Err(CallError::BadSignature));
    let carol_entry = SenderEntry::join(&carol.g, &carol.p, call()).unwrap();
    let (_, carol_signer) = SignedAnnouncement::sign(&carol_entry, &carol.d).unwrap();
    let forged = carol_signer.sign_peer(&call(), 42).unwrap();
    assert_eq!(verified.verify_peer(&call(), 42, &forged), Err(CallError::BadSignature));
    // Bound to the call too.
    assert_eq!(verified.verify_peer(&CallRef([8; 32]), 41, &binding), Err(CallError::BadSignature));
}

/// The relay forwards only the digest lists of the layers a receiver
/// takes; a frame of another layer inside a covered range is then called
/// forged and stops the honest sender's stream (simulcast layer switch).
#[test]
fn frame_of_a_layer_whose_list_was_not_forwarded_is_not_a_forgery() {
    let (alice, bob, _) = trio();
    let mut s = stream(&alice, &bob);
    let kid = s.entry.kid();
    s.send(AUDIO, b"a");
    let (video, _) = s.send(VIDEO_LOW, b"v");
    let bundle = s.signer.seal().unwrap().for_layers(&[AUDIO]);
    s.bundle(&bundle.encode()).unwrap();
    assert_ne!(s.receive(&video, 0), Err(CallAlarm::FrameForged { kid }));
}

/// A relay that moves Carol's frames onto Alice's stream: Bob refuses them
/// as coming from the wrong member, and Carol's own copy still decrypts
/// (the refusal did not consume her replay window).
#[test]
fn frames_moved_to_another_members_stream_are_refused() {
    let (alice, bob, carol) = trio();
    let mut keys = ReceiverKeys::new();
    let mut entries = Vec::new();
    for m in [&alice, &carol] {
        let entry = SenderEntry::join(&m.g, &m.p, call()).unwrap();
        let (a, _) = SignedAnnouncement::sign(&entry, &m.d).unwrap();
        let v = a.verify(&bob.g, &bob.p, &call()).unwrap();
        keys.install(&v.base, v.leaf).unwrap();
        entries.push((entry, v.leaf));
    }
    let (alice_leaf, carol_leaf) = (entries[0].1, entries[1].1);
    let (frame, _) = entries[1].0.encrypt(b"carol speaking").unwrap();
    assert_eq!(keys.decrypt_from(&frame, Some(alice_leaf), 0), Err(CallError::WrongSender));
    assert_eq!(keys.diagnostics().wrong_sender, 1);
    assert_eq!(keys.decrypt_from(&frame, Some(carol_leaf), 0).unwrap().payload, b"carol speaking");
}

mod live {
    use super::*;
    use qxp_core::call::live::{LiveAlarm, LiveKey, LiveTrack, ManifestSigner, ManifestVerifier, MANIFEST_TIMEOUT_MS};

    const TRACKS: [LiveTrack; 2] = [LiveTrack { track: 0, video: false, layers: 1 }, LiveTrack { track: 1, video: true, layers: 3 }];

    /// Alice goes live; Bob verifies her key against the group.
    fn broadcast(alice: &Member, bob: &Member) -> (ManifestSigner, ManifestVerifier, Vec<u8>, Kid) {
        let entry = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
        let (a, _) = SignedAnnouncement::sign(&entry, &alice.d).unwrap();
        let announcement = a.encode();
        let (signer, key) = ManifestSigner::start(call(), entry.leaf(), entry.kid(), &announcement, &TRACKS, &alice.d).unwrap();
        let key = LiveKey::decode(&key.encode()).unwrap();
        key.verify(&bob.g, &call(), entry.kid()).unwrap();
        (signer, ManifestVerifier::new(&key, &announcement, 0), announcement, entry.kid())
    }

    #[test]
    fn viewers_verify_a_chain_of_manifests_and_survive_drops_and_replays() {
        let (alice, bob, _) = trio();
        let (mut signer, mut v, _, _) = broadcast(&alice, &bob);
        let m: Vec<Vec<u8>> = (0..6u64).map(|i| signer.sign(1_000 + i * 2_000).unwrap()).collect();
        v.on_manifest(&m[0], 1_000).unwrap();
        assert!(v.verified());
        assert_eq!(v.tracks(), TRACKS);
        // A relay drops one, replays and reorders others: counted, ignored.
        v.on_manifest(&m[2], 5_000).unwrap();
        v.on_manifest(&m[2], 5_100).unwrap();
        v.on_manifest(&m[1], 5_200).unwrap();
        v.on_manifest(&m[3], 7_000).unwrap();
        v.poll(7_500).unwrap();
        let d = v.diagnostics();
        assert_eq!((d.verified, d.skipped, d.replayed, d.alarms), (3, 1, 2, 0));
        // Silence past the timeout stops the broadcast.
        assert_eq!(v.poll(7_000 + MANIFEST_TIMEOUT_MS + 1), Err(LiveAlarm::ManifestMissing));
        assert_eq!(v.on_manifest(&m[4], 13_100), Err(LiveAlarm::BadManifest));
    }

    #[test]
    fn forged_spliced_and_foreign_manifests_stop_the_broadcast() {
        let (alice, bob, carol) = trio();
        let (mut signer, _, announcement, kid) = broadcast(&alice, &bob);
        let (mut other, _, _, _) = broadcast(&alice, &bob);
        let (mut carols, _, _, _) = broadcast(&carol, &bob);
        let good = signer.sign(0).unwrap();
        let key_bytes = {
            let entry = SenderEntry::join(&alice.g, &alice.p, call()).unwrap();
            ManifestSigner::start(call(), entry.leaf(), kid, &announcement, &TRACKS, &alice.d).unwrap().1.encode()
        };
        let viewer = || ManifestVerifier::new(&LiveKey::decode(&key_bytes).unwrap(), &announcement, 0);
        // Another broadcast key, Carol's manifests, a flipped body byte, a
        // flipped signature byte, a truncated or padded manifest.
        let mut flipped_body = good.clone();
        flipped_body[90] ^= 1;
        let mut flipped_sig = good.clone();
        *flipped_sig.last_mut().unwrap() ^= 1;
        let truncated = good[..good.len() - 1].to_vec();
        let mut padded = good.clone();
        padded.push(0);
        for (name, m) in [
            ("other key", other.sign(0).unwrap()),
            ("carol", carols.sign(0).unwrap()),
            ("body", flipped_body),
            ("signature", flipped_sig),
            ("truncated", truncated),
            ("padded", padded),
        ] {
            let mut v = viewer();
            assert_eq!(v.on_manifest(&m, 0), Err(LiveAlarm::BadManifest), "{name}");
            assert!(!v.verified() && v.diagnostics().alarms == 1, "{name}");
        }
        // A manifest key claimed for another entry, or for Alice's leaf but
        // signed by Carol, is refused against the group.
        let key = LiveKey::decode(&key_bytes).unwrap();
        assert_eq!(key.verify(&bob.g, &call(), Kid(kid.0 ^ 4)), Err(CallError::Inconsistent));
        assert_eq!(key.verify(&bob.g, &CallRef([9; 32]), kid), Err(CallError::Inconsistent));
        let carol_entry = SenderEntry::join(&carol.g, &carol.p, call()).unwrap();
        let mut forged = ManifestSigner::start(call(), carol_entry.leaf(), kid, &announcement, &TRACKS, &carol.d).unwrap().1.encode();
        forged[33..37].copy_from_slice(&alice.g.own_leaf().to_be_bytes());
        assert_eq!(LiveKey::decode(&forged).unwrap().verify(&bob.g, &call(), kid), Err(CallError::BadSignature));
    }
}

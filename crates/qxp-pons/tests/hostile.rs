//! A hostile Pons (the `hostile` feature) against native members running
//! the client's frame protection: SFrame keys per entry, the receiver's
//! replay window, the sender binding of each stream and the signed frame
//! statements. Alice and Carol send audio and two video layers through the
//! relay to Bob; for each attack Bob must either refuse what was tampered
//! (and count it) or keep playing only genuine frames. No forged frame may
//! ever pass both the key and the statement check.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::time::{Duration, Instant};

use qxp_core::call::{
    CallAlarm, CallRef, FrameCheck, FrameSigner, FrameVerifier, LayerId, ReceiverKeys, SenderEntry,
    SignedAnnouncement,
};
use qxp_core::mls::{validate_key_package, CheckedWelcome, Device, Group, Incoming, Members, Provider};
use qxp_pons::hostile::Fault;
use qxp_pons::native::{Down, Up};
use qxp_pons::{CallKey, MediaMask, MemberId, PeerNo, Pons, PonsConfig, RosterLine, StreamId, TrackKind};

const DAY: u32 = 20_400;
const CALL: CallRef = CallRef([3; 32]);

struct Mls {
    p: Provider,
    d: Device,
    g: Group,
}

fn trio() -> [Mls; 3] {
    let pa = Provider::default();
    let a = Device::create(&pa, DAY).unwrap();
    let mut ga = Group::create(&pa, &a).unwrap();
    let mut joined = Vec::new();
    for _ in 0..2 {
        let p = Provider::default();
        let d = Device::create(&p, DAY).unwrap();
        let (kp, _) = validate_key_package(&pa, &d.key_package(&p).unwrap()).unwrap();
        let (commit, welcome) = ga.add(&pa, &a, kp).unwrap();
        ga.merge_pending(&pa).unwrap();
        for m in &mut joined {
            let m: &mut Mls = m;
            assert!(matches!(m.g.process(&m.p, &commit, Members::Certified).unwrap(), Incoming::CommitMerged { .. }));
        }
        let g = CheckedWelcome::new(&p, &welcome, DAY).unwrap().join(&p).unwrap();
        joined.push(Mls { p, d, g });
    }
    let mut it = joined.into_iter();
    [Mls { p: pa, d: a, g: ga }, it.next().unwrap(), it.next().unwrap()]
}

/// A sending member: its entry, statement signer and native member id.
struct Sender {
    id: MemberId,
    peer: PeerNo,
    entry: SenderEntry,
    signer: FrameSigner,
    /// Every plaintext it sent: what Bob may play.
    sent: Vec<Vec<u8>>,
    frames: u32,
}

/// What Bob accepted and refused.
#[derive(Debug, Default)]
struct Seen {
    played: Vec<Vec<u8>>,
    refused: u64,
    alarms: Vec<CallAlarm>,
}

fn record(up: &Up) -> (u8, Vec<u8>) {
    let r = up.encode();
    (r[0], r[4..].to_vec())
}

fn send(pons: &mut Pons, now: Instant, member: MemberId, up: Up) {
    let (kind, body) = record(&up);
    pons.native_record(now, member, kind, &body);
}

const AUDIO: LayerId = LayerId { track: 0, layer: 0 };

fn run(fault: Option<Fault>) -> (Seen, qxp_core::call::ReceiverDiagnostics, u64) {
    let members = trio();
    let mut pons = Pons::new(PonsConfig {
        public_addr: "127.0.0.1:9".parse().unwrap(),
        max_calls: 4,
        max_members: 8,
        max_members_per_call: 8,
        budget_kbps: 1_000_000,
    })
    .unwrap();
    let t0 = Instant::now();
    let call = CallKey([1; 32]);
    let both = MediaMask { audio: true, video: true };
    let mut ids = Vec::new();
    for (i, media) in [both, MediaMask::default(), both].into_iter().enumerate() {
        let (_, token) = pons.admit_native(call, PeerNo(i as u32 + 1), media, t0).unwrap();
        ids.push(pons.attach_native(&token).unwrap());
    }
    let bob = ids[1];
    // Bob's keys: every sender's announcement verified against his group.
    let mut keys = ReceiverKeys::new();
    let mut verifiers: HashMap<u32, FrameVerifier> = HashMap::new();
    let mut leaf_of_peer: HashMap<PeerNo, u32> = HashMap::new();
    let mut senders = Vec::new();
    for (i, m) in [(0usize, &members[0]), (2, &members[2])] {
        let entry = SenderEntry::join(&m.g, &m.p, CALL).unwrap();
        let (a, signer) = SignedAnnouncement::sign(&entry, &m.d).unwrap();
        let v = a.verify(&members[1].g, &members[1].p, &CALL).unwrap();
        keys.install(&v.base, v.leaf).unwrap();
        let peer = PeerNo(i as u32 + 1);
        leaf_of_peer.insert(peer, v.leaf);
        verifiers.insert(peer.0, FrameVerifier::new(&v));
        senders.push(Sender { id: ids[i], peer, entry, signer, sent: Vec::new(), frames: 0 });
        send(&mut pons, t0, ids[i], Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 });
        send(&mut pons, t0, ids[i], Up::Track { track: 1, kind: TrackKind::Video, layers: 2 });
    }
    // Bob takes layer 0 of each video stream (the default choice).
    let mut owner_of: HashMap<StreamId, PeerNo> = HashMap::new();
    for line in pons.take_roster(bob) {
        if let RosterLine::Added { stream, owner, .. } = line {
            owner_of.insert(stream, owner);
        }
    }
    assert_eq!(owner_of.len(), 4, "two streams of each sender");
    while pons.poll_native().is_some() {}
    pons.set_fault(fault);

    let mut seen = Seen::default();
    // Four seconds at 25 audio and 12.5 video frames a second, two video
    // layers, a statement per second per sender (with every list, under
    // the relay's 4 KiB data-channel limit).
    for tick in 0..100u32 {
        let now = t0 + Duration::from_millis(u64::from(tick) * 40);
        let now_ms = u64::from(tick) * 40;
        for s in &mut senders {
            let mut out = vec![(AUDIO, 0u8, 0u8)];
            if tick % 2 == 0 {
                out.push((LayerId { track: 1, layer: 0 }, 1, 0));
                out.push((LayerId { track: 1, layer: 1 }, 1, 1));
            }
            for (layer, track, l) in out {
                s.frames += 1;
                let plain = format!("peer {} frame {} layer {}", s.peer.0, s.frames, l).into_bytes();
                let (frame, ctr) = s.entry.encrypt(&plain).unwrap();
                s.signer.record(layer, ctr, &frame).unwrap();
                s.sent.push(plain);
                send(&mut pons, now, s.id, Up::Frame { track, layer: l, timestamp: tick * 960, payload: frame });
            }
            if tick % 25 == 24 {
                let bundle = s.signer.seal().unwrap().encode();
                send(&mut pons, now, s.id, Up::Channel(bundle));
            }
        }
        while let Some((to, rec)) = pons.poll_native() {
            if to != bob {
                continue;
            }
            match Down::decode(rec[0], &rec[4..]).unwrap() {
                Down::Frame { stream, payload, .. } => {
                    let Some(owner) = owner_of.get(&stream) else { panic!("unknown stream") };
                    let leaf = leaf_of_peer[owner];
                    match keys.decrypt_from(&payload, Some(leaf), now_ms) {
                        Ok(got) => match verifiers.get_mut(&owner.0).unwrap().on_frame(got.ctr, &payload, now_ms) {
                            Ok(FrameCheck::Verified | FrameCheck::Pending) => seen.played.push(got.payload),
                            Ok(_) => seen.refused += 1,
                            Err(alarm) => seen.alarms.push(alarm),
                        },
                        Err(_) => seen.refused += 1,
                    }
                }
                Down::Channel { sender, data } => {
                    if let Some(v) = verifiers.get_mut(&sender.0) {
                        if let Err(alarm) = v.on_bundle(&data) {
                            seen.alarms.push(alarm);
                        }
                    }
                }
                Down::Keyframe { .. } => {}
            }
        }
        for v in verifiers.values_mut() {
            if let Err(alarm) = v.poll(now_ms) {
                seen.alarms.push(alarm);
            }
        }
    }
    // Everything Bob played is something a sender sent.
    let genuine: std::collections::HashSet<&Vec<u8>> = senders.iter().flat_map(|s| s.sent.iter()).collect();
    assert!(seen.played.iter().all(|p| genuine.contains(p)), "{fault:?}: a forged frame was played");
    let verified: u64 = verifiers.values().map(|v| v.diagnostics().verified_frames).sum();
    (seen, keys.diagnostics(), verified)
}

/// Frames a sender sends that Bob takes (audio and video layer 0).
const TAKEN: usize = 2 * (100 + 50);

#[test]
fn an_honest_relay_delivers_every_frame_verified() {
    let (seen, d, verified) = run(None);
    assert_eq!(seen.played.len(), TAKEN);
    assert!(seen.alarms.is_empty() && seen.refused == 0, "{seen:?}");
    assert_eq!(d, Default::default());
    assert!(verified >= (TAKEN as u64) * 9 / 10, "{verified}");
}

#[test]
fn injected_frames_fail_authentication_and_are_counted() {
    let (seen, d, _) = run(Some(Fault::Inject));
    assert_eq!(seen.played.len(), TAKEN);
    assert!(d.auth_failed + d.unknown_kid + d.malformed > 0 && seen.refused > 0, "{d:?}");
}

#[test]
fn replayed_frames_are_dropped_by_the_window() {
    let (seen, d, _) = run(Some(Fault::Replay));
    assert_eq!(seen.played.len(), TAKEN);
    assert_eq!(d.replayed, TAKEN as u64, "{d:?}");
    assert!(seen.alarms.is_empty(), "{seen:?}");
}

#[test]
fn reordered_frames_still_play_and_verify() {
    let (seen, d, _) = run(Some(Fault::Reorder));
    // The last held frame of each stream is never released.
    assert!(seen.played.len() >= TAKEN - 4, "{}", seen.played.len());
    assert!(seen.alarms.is_empty() && d.replayed == 0, "{seen:?} {d:?}");
}

#[test]
fn selectively_dropped_video_leaves_the_rest_verified() {
    let (seen, _, verified) = run(Some(Fault::DropVideo));
    assert!(seen.played.len() < TAKEN && seen.played.len() > TAKEN / 2, "{}", seen.played.len());
    assert!(seen.alarms.is_empty(), "{seen:?}");
    assert!(verified > 0);
}

#[test]
fn swapped_layers_are_genuine_frames_of_the_same_sender() {
    let (seen, d, _) = run(Some(Fault::SwapLayers));
    // Bob now gets layer 1 frames on his layer 0 slots: still the sender's
    // own frames, signed in its statements, so they verify and play;
    // nothing forged does.
    assert!(seen.played.iter().any(|p| p.ends_with(b"layer 1")));
    assert!(seen.alarms.is_empty() && d.auth_failed == 0, "{:?} {d:?}", seen.alarms);
}

#[test]
fn frames_moved_to_another_senders_stream_are_refused() {
    let (seen, d, _) = run(Some(Fault::SwapSenders));
    assert!(d.wrong_sender > 0, "{d:?}");
    assert!(seen.played.is_empty(), "every frame went to the other sender's stream: {}", seen.played.len());
}

#[test]
fn dropped_statements_stop_the_stream() {
    let (seen, _, _) = run(Some(Fault::DropStatements));
    assert!(!seen.alarms.is_empty(), "{seen:?}");
}

#[test]
fn replayed_statements_are_ignored() {
    let (seen, _, verified) = run(Some(Fault::ReplayStatements));
    assert!(seen.alarms.is_empty(), "{seen:?}");
    assert!(verified >= (TAKEN as u64) * 9 / 10, "{verified}");
}

#[test]
fn statements_relayed_as_another_members_raise_an_alarm() {
    let (seen, _, _) = run(Some(Fault::RewritePeer));
    assert!(seen.alarms.iter().any(|a| matches!(a, CallAlarm::BadStatement { .. })), "{seen:?}");
}

//! A screen shared in an audio call: the member was admitted (and charged)
//! for audio only, so its screen line is admitted on demand, within the
//! budget, before the relay takes a video stream from it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Instant;

use qxp_pons::native::{Down, Up};
use qxp_pons::{CallKey, MediaMask, MemberId, PeerNo, Pons, PonsConfig, PonsError, TrackKind};

fn send(pons: &mut Pons, now: Instant, member: MemberId, up: &Up) {
    let r = up.encode();
    pons.native_record(now, member, r[0], &r[4..]);
}

#[test]
fn an_audio_call_shares_a_screen_once_admitted_within_the_budget() {
    // Two audio members cost 172 kbit/s (86 each way); one screen at the
    // lowest tier to the other member costs 163 more.
    let mut pons = Pons::new(PonsConfig {
        public_addr: "127.0.0.1:9".parse().unwrap(),
        max_calls: 4,
        max_members: 8,
        max_members_per_call: 8,
        budget_kbps: 172 + 163,
    })
    .unwrap();
    let now = Instant::now();
    let call = CallKey([8; 32]);
    let audio = MediaMask { audio: true, video: false };
    let mut ids = Vec::new();
    for peer in [1, 2] {
        let (_, token) = pons.admit_native(call, PeerNo(peer), audio, now).unwrap();
        ids.push(pons.attach_native(&token).unwrap());
    }
    let (alice, bob) = (ids[0], ids[1]);
    assert_eq!(pons.counters().budget_used_kbps, 172);

    pons.admit_screen(alice).unwrap();
    assert_eq!(pons.counters().budget_used_kbps, 172 + 163);
    // Asked again, nothing more is charged.
    pons.admit_screen(alice).unwrap();
    assert_eq!(pons.counters().budget_used_kbps, 172 + 163);
    // Bob's screen does not fit in what is left.
    assert_eq!(pons.admit_screen(bob), Err(PonsError::CapacityFull));

    send(&mut pons, now, alice, &Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 });
    send(&mut pons, now, alice, &Up::Track { track: 1, kind: TrackKind::Video, layers: 1 });
    while pons.poll_native().is_some() {}
    send(&mut pons, now, alice, &Up::Frame { track: 1, layer: 0, timestamp: 0, payload: vec![7; 900] });
    let mut screen = 0;
    while let Some((to, r)) = pons.poll_native() {
        if let Down::Frame { payload, .. } = Down::decode(r[0], &r[4..]).unwrap() {
            screen += usize::from(to == bob && payload.len() == 900);
        }
    }
    assert_eq!(screen, 1, "Bob receives Alice's screen");
    let c = pons.counters();
    assert_eq!((c.native_malformed, c.refused_capacity, c.members), (0, 1, 2), "{c:?}");

    // Leaving gives back the screen's share too.
    pons.leave(alice);
    assert_eq!(pons.counters().budget_used_kbps, 172);
    assert_eq!(pons.admit_screen(alice), Err(PonsError::UnknownMember));
}

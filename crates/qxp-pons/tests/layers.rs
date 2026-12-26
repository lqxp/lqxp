//! Simulcast layer switches as a receiver sees them: when the layer it
//! takes stops and Pons moves it to another one, sequence numbers and RTP
//! timestamps go on from where they were, although every simulcast
//! encoding has its own random timestamp base. A jump there leaves the
//! receiver's decoder holding every frame: the black tile of the group
//! speaker view.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use qxp_pons::native::{Down, Up};
use qxp_pons::{CallKey, Layer, LayerChoice, MediaMask, MemberId, PeerNo, Pons, PonsConfig, RosterLine, TrackKind};

fn send(pons: &mut Pons, now: Instant, member: MemberId, up: &Up) {
    let r = up.encode();
    pons.native_record(now, member, r[0], &r[4..]);
}

#[test]
fn timestamps_go_on_across_a_layer_switch() {
    let mut pons = Pons::new(PonsConfig {
        public_addr: "127.0.0.1:9".parse().unwrap(),
        max_calls: 4,
        max_members: 8,
        max_members_per_call: 8,
        budget_kbps: 1_000_000,
    })
    .unwrap();
    let t0 = Instant::now();
    let call = CallKey([2; 32]);
    let (_, token) = pons.admit_native(call, PeerNo(1), MediaMask { audio: false, video: true }, t0).unwrap();
    let dave = pons.attach_native(&token).unwrap();
    let (_, token) = pons.admit_native(call, PeerNo(2), MediaMask::default(), t0).unwrap();
    let alice = pons.attach_native(&token).unwrap();
    send(&mut pons, t0, dave, &Up::Track { track: 0, kind: TrackKind::Video, layers: 2 });
    let stream = pons
        .take_roster(alice)
        .into_iter()
        .find_map(|l| match l {
            RosterLine::Added { stream, .. } => Some(stream),
            _ => None,
        })
        .unwrap();
    pons.select_layers(alice, &[(stream, LayerChoice::Layer(Layer::new(1).unwrap()))]).unwrap();
    // Two encodings 1.5 billion ticks apart, as two random bases are.
    let base = [7_000u32, 1_500_007_000];
    let mut got = Vec::new();
    for i in 0..120u32 {
        let now = t0 + Duration::from_millis(u64::from(i) * 33);
        // Layer 1 stops after 2 s (a browser lowering its estimate).
        let layers: &[u8] = if i < 60 { &[0, 1] } else { &[0] };
        for &layer in layers {
            let timestamp = base[usize::from(layer)].wrapping_add(i * 3_000);
            send(&mut pons, now, dave, &Up::Frame { track: 0, layer, timestamp, payload: vec![layer; 200] });
        }
        while let Some((to, r)) = pons.poll_native() {
            if to == alice {
                if let Down::Frame { layer, seq, timestamp, .. } = Down::decode(r[0], &r[4..]).unwrap() {
                    got.push((layer, seq, timestamp));
                }
            }
        }
    }
    assert!(got.iter().any(|g| g.0 == 1) && got.last().unwrap().0 == 0, "switched from layer 1 to 0");
    for w in got.windows(2) {
        let (a, b) = (w[0], w[1]);
        assert_eq!(b.1, a.1.wrapping_add(1), "sequence numbers go on: {a:?} {b:?}");
        let step = b.2.wrapping_sub(a.2);
        // Frames 33 ms apart: 2 970 ticks at 90 kHz; a layer switch after
        // the 1 s silence that stops a layer may add that second.
        assert!((1..=200_000).contains(&step), "timestamp step {step} between {a:?} and {b:?}");
    }
    let c = pons.counters();
    // Layer 0 stands in until layer 1's first frame, then layer 1, then
    // layer 0 again: two switches between the two bases.
    assert_eq!((c.layer_switches, c.layer_ts_rebased), (2, 2), "{c:?}");
}

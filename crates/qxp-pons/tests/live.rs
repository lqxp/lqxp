//! Go Live through Pons: one publisher, viewers admitted to receive only.
//! The default 80 Mbit/s budget holds 155 viewers at the 400 kbit/s tier;
//! a viewer cannot send media or reach the other
//! viewers through the data channel.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Instant;

use qxp_pons::native::{Down, Up};
use qxp_pons::{CallKey, Layer, LayerChoice, MediaMask, MemberId, PeerNo, Pons, PonsConfig, PonsError, RosterLine, TrackKind};

fn send(pons: &mut Pons, now: Instant, member: MemberId, up: &Up) {
    let r = up.encode();
    pons.native_record(now, member, r[0], &r[4..]);
}

#[test]
fn the_budget_holds_155_viewers_at_the_400_tier_and_viewers_only_receive() {
    let mut pons = Pons::new(PonsConfig {
        public_addr: "127.0.0.1:9".parse().unwrap(),
        max_calls: 4,
        max_members: 4_096,
        max_members_per_call: 1_000,
        budget_kbps: 80_000,
    })
    .unwrap();
    let now = Instant::now();
    let call = CallKey([7; 32]);
    let (_, token) = pons.admit_native(call, PeerNo(1), MediaMask { audio: true, video: true }, now).unwrap();
    let publisher = pons.attach_native(&token).unwrap();
    send(&mut pons, now, publisher, &Up::Track { track: 0, kind: TrackKind::Audio, layers: 1 });
    send(&mut pons, now, publisher, &Up::Track { track: 1, kind: TrackKind::Video, layers: 3 });

    let mut viewers = Vec::new();
    let refused = loop {
        let peer = PeerNo(viewers.len() as u32 + 2);
        let viewer = match pons.admit_native(call, peer, MediaMask::default(), now) {
            Ok((_, token)) => pons.attach_native(&token).unwrap(),
            Err(e) => break e,
        };
        let video = pons.take_roster(viewer).into_iter().find_map(|l| match l {
            RosterLine::Added { stream, kind: TrackKind::Video, .. } => Some(stream),
            _ => None,
        });
        // The 400 kbit/s tier: layer 1. Past the budget the upgrade is
        // refused and the viewer leaves (a viewer client would stay on the
        // lowest layer; counting the tier is what the plan asks).
        if pons.select_layers(viewer, &[(video.unwrap(), LayerChoice::Layer(Layer::new(1).unwrap()))]).is_err() {
            pons.leave(viewer);
            break PonsError::CapacityFull;
        }
        viewers.push(viewer);
    };
    assert_eq!(refused, PonsError::CapacityFull);
    eprintln!("viewers at the 400 tier: {}", viewers.len());
    assert_eq!(viewers.len(), 155);

    // A viewer's data-channel message is refused and counted; a viewer
    // that declares a track is cut off. The publisher's frame reaches every
    // other viewer.
    send(&mut pons, now, viewers[1], &Up::Channel(vec![1; 64]));
    send(&mut pons, now, viewers[0], &Up::Track { track: 0, kind: TrackKind::Video, layers: 1 });
    while pons.poll_native().is_some() {}
    send(&mut pons, now, publisher, &Up::Frame { track: 1, layer: 1, timestamp: 0, payload: vec![9; 1_000] });
    let mut frames = 0;
    let mut channel = 0;
    while let Some((_, r)) = pons.poll_native() {
        match Down::decode(r[0], &r[4..]).unwrap() {
            Down::Frame { .. } => frames += 1,
            Down::Channel { .. } => channel += 1,
            Down::Keyframe { .. } => {}
        }
    }
    assert_eq!((frames, channel), (154, 0));
    let c = pons.counters();
    assert_eq!((c.channel_refused, c.native_malformed, c.members), (1, 1, 155), "{c:?}");
}

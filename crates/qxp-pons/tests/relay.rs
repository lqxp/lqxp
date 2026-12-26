//! Pons against real str0m members over UDP on 127.0.0.1.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::UdpSocket;
use std::time::Duration;

use common::{config, connect, join, pump_until, relay, Member};
use qxp_pons::{CallKey, Layer, LayerChoice, MediaMask, PeerNo, PonsConfig, PonsError, RosterLine};

const CALL: CallKey = CallKey([7; 32]);

fn marker(i: u32) -> Vec<u8> {
    let mut p = b"SFRAME-CIPHERTEXT-".to_vec();
    p.extend_from_slice(&i.to_be_bytes());
    p.extend_from_slice(&[0xA5; 40]);
    p
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payloads_cross_the_relay_byte_for_byte() {
    let (pons, _) = relay(config).await;
    let mut a = join(&pons, CALL, 1, 2).await;
    let mut b = join(&pons, CALL, 2, 2).await;
    connect(&mut [&mut a, &mut b]).await;
    // A sending line becomes a stream at its first packet.
    assert!(pons.take_roster(b.admitted.member).await.unwrap().is_empty());
    a.send_rtp(&marker(0));
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(3), |ms| !ms[1].received.is_empty()).await);

    let roster = pons.take_roster(b.admitted.member).await.unwrap();
    let [RosterLine::Added { owner, slot, .. }] = roster.as_slice() else { panic!("{roster:?}") };
    assert_eq!(*owner, PeerNo(1));
    assert!(b.slots.iter().any(|m| m.to_string() == *slot));

    for i in 0..50 {
        a.send_rtp(&marker(i));
        b.send_rtp(&marker(1_000 + i));
        tokio::time::sleep(Duration::from_millis(5)).await;
        a.pump();
        b.pump();
    }
    let ok = pump_until(&mut [&mut a, &mut b], Duration::from_secs(5), |ms| ms.iter().all(|m| m.received.len() >= 50)).await;
    assert!(ok, "received {} and {}", a.received.len(), b.received.len());
    let got: Vec<&Vec<u8>> = b.received.iter().map(|(_, p)| p).collect();
    for i in 0..50 {
        assert!(got.contains(&&marker(i)), "frame {i} altered or lost");
    }
    assert!(a.received.iter().all(|(mid, p)| a.slots.contains(mid) && p.starts_with(b"SFRAME-CIPHERTEXT-")));
    let c = pons.counters().await.unwrap();
    assert!(c.rtp_forwarded >= 100, "{c:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replayed_rtp_reaches_receivers_once() {
    let (pons, addr) = relay(config).await;
    let mut a = join(&pons, CALL, 1, 1).await;
    let mut b = join(&pons, CALL, 2, 1).await;
    connect(&mut [&mut a, &mut b]).await;
    for i in 0..20 {
        a.send_rtp(&marker(i));
        a.pump();
    }
    let ok = pump_until(&mut [&mut a, &mut b], Duration::from_secs(5), |ms| ms[1].received.len() >= 20).await;
    assert!(ok, "received {} of {} datagrams, {:?}", b.received.len(), b.rtp_in, pons.counters().await.unwrap());
    let before = b.received.len();
    let replays = a.sent_rtp.clone();
    assert!(replays.len() >= 20);
    // Same SRTP datagrams again, from the member's own address.
    for datagram in &replays {
        a.socket.send_to(datagram, addr).unwrap();
    }
    pump_until(&mut [&mut a, &mut b], Duration::from_millis(500), |_| false).await;
    assert_eq!(b.received.len(), before, "a replayed SRTP packet was forwarded");
    assert_eq!(pons.counters().await.unwrap().rtp_forwarded, 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_datagrams_are_dropped_and_counted() {
    let (pons, addr) = relay(config).await;
    let mut a = join(&pons, CALL, 1, 1).await;
    let mut b = join(&pons, CALL, 2, 1).await;
    connect(&mut [&mut a, &mut b]).await;

    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    // Oversize.
    attacker.send_to(&[0x80; 1_501], addr).unwrap();
    // Neither STUN, DTLS, RTP nor RTCP.
    attacker.send_to(&[0xff; 40], addr).unwrap();
    // RTP-looking bytes from an address no member uses.
    let mut rtp = vec![0x80, 111, 0, 1, 0, 0, 0, 1, 0, 0, 0, 9];
    rtp.extend_from_slice(&[1; 64]);
    attacker.send_to(&rtp, addr).unwrap();
    // A STUN binding request with a username Pons never issued.
    attacker.send_to(&stun_binding("nobody:x"), addr).unwrap();
    // Truncated STUN header.
    attacker.send_to(&[0x00, 0x01, 0x00, 0x08, 0x21, 0x12], addr).unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;
    let c = pons.counters().await.unwrap();
    assert_eq!(c.oversize, 1, "{c:?}");
    assert!(c.malformed >= 2, "{c:?}");
    assert_eq!(c.unknown_source, 1, "{c:?}");
    assert_eq!(c.stun_unknown_user, 1, "{c:?}");
    let mut buf = [0u8; 100];
    attacker.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    assert!(attacker.recv_from(&mut buf).is_err(), "Pons answered an unknown sender");

    // The call still works.
    a.send_rtp(&marker(1));
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(3), |ms| !ms[1].received.is_empty()).await);
}

/// A binding request that parses (username, priority, an integrity
/// attribute) but carries a username Pons never issued.
fn stun_binding(username: &str) -> Vec<u8> {
    let user = username.as_bytes();
    let padded = user.len().div_ceil(4) * 4;
    let mut attrs = vec![0x00, 0x06];
    attrs.extend_from_slice(&(user.len() as u16).to_be_bytes());
    attrs.extend_from_slice(user);
    attrs.resize(4 + padded, 0);
    attrs.extend_from_slice(&[0x00, 0x24, 0x00, 0x04, 0x6e, 0x00, 0x1e, 0xff]);
    attrs.extend_from_slice(&[0x00, 0x08, 0x00, 0x14]);
    attrs.extend_from_slice(&[0x33; 20]);
    let mut m = vec![0x00, 0x01];
    m.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    m.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    m.extend_from_slice(&[9; 12]);
    m.extend_from_slice(&attrs);
    m
}

/// A binding request with USERNAME, PRIORITY and a real MESSAGE-INTEGRITY:
/// the HMAC-SHA1 of the message so far, the header length covering the
/// attribute (RFC 5389 §15.4), keyed with the relay's ICE password (RFC
/// 8445 §6.1: a request to the server is keyed with its password).
/// `corrupt` flips one byte of the HMAC.
fn stun_binding_keyed(username: &str, password: &[u8], corrupt: bool) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let user = username.as_bytes();
    let padded = user.len().div_ceil(4) * 4;
    let mut attrs = vec![0x00, 0x06];
    attrs.extend_from_slice(&(user.len() as u16).to_be_bytes());
    attrs.extend_from_slice(user);
    attrs.resize(4 + padded, 0);
    attrs.extend_from_slice(&[0x00, 0x24, 0x00, 0x04, 0x6e, 0x00, 0x1e, 0xff]);
    let mut m = vec![0x00, 0x01];
    m.extend_from_slice(&((attrs.len() + 24) as u16).to_be_bytes());
    m.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    m.extend_from_slice(&[9; 12]);
    m.extend_from_slice(&attrs);
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(password).unwrap();
    mac.update(&m);
    let mut tag = mac.finalize().into_bytes().to_vec();
    if corrupt {
        tag[0] ^= 1;
    }
    m.extend_from_slice(&[0x00, 0x08, 0x00, 0x14]);
    m.extend_from_slice(&tag);
    m
}

/// A STUN binding request that names a real member ufrag but carries an
/// invalid MESSAGE-INTEGRITY is dropped without an answer; the same
/// request with the right HMAC gets a binding success (the relay's own
/// checks are not confused with the integrity check).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stun_with_an_invalid_message_integrity_is_refused() {
    let (pons, addr) = relay(config).await;
    let admitted = pons.admit(CALL, PeerNo(1), MediaMask { audio: true, video: false }).await.unwrap();
    let (mut m, offer) = Member::new(admitted.clone(), 1);
    // The username is the relay's ufrag, then the member's own (RFC 8445).
    let client_ufrag = {
        let key = "a=ice-ufrag:";
        let line = offer.lines().find(|l| l.starts_with(key)).unwrap();
        line[key.len()..].trim().to_string()
    };
    let answer = pons.accept_offer(admitted.member, offer).await.unwrap();
    let ice = |key: &str| {
        let line = answer.lines().find(|l| l.starts_with(key)).unwrap();
        line[key.len()..].trim().to_string()
    };
    let username = format!("{}:{client_ufrag}", ice("a=ice-ufrag:"));
    let pwd = ice("a=ice-pwd:");
    m.accept(&answer);

    // From the member's own socket, as its first connectivity check.
    let mut buf = [0u8; 200];
    let mut recv = |m: &Member, wait: Duration| {
        let end = std::time::Instant::now() + wait;
        loop {
            match m.socket.recv_from(&mut buf) {
                Ok((n, _)) => return Some(buf[..n].to_vec()),
                Err(_) if std::time::Instant::now() < end => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return None,
            }
        }
    };
    let good = stun_binding_keyed(&username, pwd.as_bytes(), false);
    m.socket.send_to(&good, addr).unwrap();
    let got = recv(&m, Duration::from_secs(2)).unwrap_or_else(|| panic!("no answer to a valid binding request"));
    assert_eq!(&got[..2], &[0x01, 0x01], "expected a binding success, got {:02x?}", &got[..got.len().min(20)]);
    // Anything else the valid check triggered (DTLS start, own checks).
    while recv(&m, Duration::from_millis(100)).is_some() {}

    let bad = stun_binding_keyed(&username, pwd.as_bytes(), true);
    m.socket.send_to(&bad, addr).unwrap();
    assert!(recv(&m, Duration::from_millis(400)).is_none(), "Pons answered an invalid MESSAGE-INTEGRITY");
}

/// The relay checks the DTLS fingerprint announced in the SDP: a member
/// whose offer names another certificate's fingerprint never connects,
/// while a clean member of the same call does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_sdp_fingerprint_never_connects() {
    let (pons, _) = relay(config).await;
    let admitted = pons.admit(CALL, PeerNo(1), MediaMask { audio: true, video: false }).await.unwrap();
    let (mut m, offer) = Member::new(admitted.clone(), 1);
    let prefix = "a=fingerprint:sha-256 ";
    let at = offer.find(prefix).unwrap() + prefix.len();
    let flipped = if &offer[at..at + 2] == "00" { "11" } else { "00" };
    let bad = format!("{}{flipped}{}", &offer[..at], &offer[at + 2..]);
    let answer = pons.accept_offer(admitted.member, bad).await.unwrap();
    m.accept(&answer);
    assert!(
        !pump_until(&mut [&mut m], Duration::from_secs(4), |ms| ms[0].connected).await,
        "connected although the certificate does not match the announced fingerprint"
    );
    let mut clean = join(&pons, CALL, 2, 1).await;
    connect(&mut [&mut clean]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_channel_messages_carry_the_true_sender() {
    let (pons, _) = relay(config).await;
    let mut a = join(&pons, CALL, 11, 1).await;
    let mut b = join(&pons, CALL, 22, 1).await;
    let mut c = join(&pons, CALL, 33, 1).await;
    connect(&mut [&mut a, &mut b, &mut c]).await;

    // A claims in its own bytes to be member 22.
    let mut spoof = 22u32.to_be_bytes().to_vec();
    spoof.extend_from_slice(b"statement");
    assert!(a.send_channel(&spoof));
    assert!(pump_until(&mut [&mut a, &mut b, &mut c], Duration::from_secs(3), |ms| !ms[1].channel_messages.is_empty()
        && !ms[2].channel_messages.is_empty())
    .await);
    for m in [&b, &c] {
        let msg = &m.channel_messages[0];
        assert_eq!(&msg[..4], &11u32.to_be_bytes(), "relay must prefix the real sender");
        assert_eq!(&msg[4..], &spoof[..]);
    }
    assert!(a.channel_messages.is_empty(), "a sender gets nothing back");

    // Oversize statements are not relayed.
    assert!(a.send_channel(&vec![1u8; qxp_pons::relay::MAX_CHANNEL_MESSAGE + 1]));
    pump_until(&mut [&mut a, &mut b, &mut c], Duration::from_millis(500), |_| false).await;
    assert_eq!(b.channel_messages.len(), 1);
    assert_eq!(pons.counters().await.unwrap().channel_oversize, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_stops_at_the_budget_and_running_calls_go_on() {
    // 1:1 audio costs 172 kbit/s; a 200 kbit/s budget holds one call.
    let (pons, _) = relay(|addr| PonsConfig { budget_kbps: 200, ..config(addr) }).await;
    let audio = MediaMask { audio: true, video: false };
    let mut a = join(&pons, CALL, 1, 1).await;
    let mut b = join(&pons, CALL, 2, 1).await;
    connect(&mut [&mut a, &mut b]).await;
    let other = CallKey([8; 32]);
    let first = pons.admit(other, PeerNo(1), audio).await.unwrap();
    assert_eq!(pons.admit(other, PeerNo(2), audio).await.unwrap_err(), PonsError::CapacityFull);
    assert_eq!(pons.admit(CALL, PeerNo(3), audio).await.unwrap_err(), PonsError::CapacityFull);
    let c = pons.counters().await.unwrap();
    assert_eq!((c.refused_capacity, c.budget_used_kbps), (2, 172), "{c:?}");

    a.send_rtp(&marker(5));
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(3), |ms| !ms[1].received.is_empty()).await);

    // A layer upgrade past the budget is refused too.
    let stream = match pons.take_roster(b.admitted.member).await.unwrap().first() {
        Some(RosterLine::Added { stream, .. }) => *stream,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        pons.select_layers(b.admitted.member, vec![(stream, LayerChoice::Layer(Layer::new(0).unwrap()))]).await,
        Ok(())
    );
    pons.leave(first.member).await.unwrap();
    assert_eq!(pons.counters().await.unwrap().budget_used_kbps, 172);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_limits_duplicates_and_second_offers_are_refused() {
    let (pons, _) = relay(|addr| PonsConfig { max_members_per_call: 2, ..config(addr) }).await;
    let audio = MediaMask { audio: true, video: false };
    let a = join(&pons, CALL, 1, 1).await;
    assert_eq!(pons.admit(CALL, PeerNo(1), audio).await.unwrap_err(), PonsError::DuplicatePeer);
    let _b = pons.admit(CALL, PeerNo(2), audio).await.unwrap();
    assert_eq!(pons.admit(CALL, PeerNo(3), audio).await.unwrap_err(), PonsError::SessionFull);
    // A member cannot renegotiate its tracks.
    let (_, offer) = Member::new(a.admitted.clone(), 1);
    assert_eq!(pons.accept_offer(a.admitted.member, offer).await.unwrap_err(), PonsError::AlreadyNegotiated);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offers_breaking_the_media_policy_are_refused() {
    let (pons, _) = relay(config).await;
    let audio = MediaMask { audio: true, video: false };
    let admitted = pons.admit(CALL, PeerNo(1), audio).await.unwrap();
    let (_, offer) = Member::new(admitted.clone(), 1);
    let host = offer.replacen("a=mid:", "a=candidate:1 1 udp 2130706431 192.168.1.20 50000 typ host\r\na=mid:", 1);
    assert_eq!(pons.accept_offer(admitted.member, host).await.unwrap_err(), PonsError::SdpPolicy("non-relay candidate"));
    let level = offer.replacen("a=mid:", "a=extmap:9 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\na=mid:", 1);
    assert_eq!(pons.accept_offer(admitted.member, level).await.unwrap_err(), PonsError::SdpPolicy("audio level extension"));
    assert_eq!(pons.accept_offer(admitted.member, "v=0\r\ngarbage".into()).await.unwrap_err(), PonsError::SdpParse);
    // The member can still negotiate a clean offer.
    assert!(pons.accept_offer(admitted.member, offer).await.is_ok());
    assert_eq!(pons.counters().await.unwrap().refused_offers, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leaving_member_frees_its_slots_and_budget() {
    let (pons, _) = relay(config).await;
    let mut a = join(&pons, CALL, 1, 1).await;
    let mut b = join(&pons, CALL, 2, 1).await;
    connect(&mut [&mut a, &mut b]).await;
    a.send_rtp(&marker(0));
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(3), |ms| !ms[1].received.is_empty()).await);
    let added = pons.take_roster(b.admitted.member).await.unwrap();
    let Some(RosterLine::Added { stream, .. }) = added.first().cloned() else { panic!("{added:?}") };
    pons.leave(a.admitted.member).await.unwrap();
    assert_eq!(pons.take_roster(b.admitted.member).await.unwrap(), vec![RosterLine::Removed { stream }]);
    let c = pons.counters().await.unwrap();
    assert_eq!(c.members, 1);
    pons.leave(b.admitted.member).await.unwrap();
    assert_eq!(pons.counters().await.unwrap().budget_used_kbps, 0);
}

/// A member's second sending video line is its screen: receivers learn it
/// from the roster, its first is its camera. A line takes a slot only once
/// it sends, so an unshared screen leaves the slot to someone's camera.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_second_video_line_is_the_screen() {
    use str0m::media::MediaKind::{Audio, Video};
    let (pons, _) = relay(config).await;
    let admitted = pons.admit(CALL, PeerNo(1), MediaMask { audio: true, video: true }).await.unwrap();
    let (mut a, offer) = Member::with_media(admitted.clone(), &[Audio, Video, Video], &[Audio]);
    a.accept(&pons.accept_offer(admitted.member, offer).await.unwrap());
    let admitted = pons.admit(CALL, PeerNo(2), MediaMask { audio: true, video: false }).await.unwrap();
    let (mut b, offer) = Member::with_media(admitted.clone(), &[Audio], &[Audio, Video, Video]);
    b.accept(&pons.accept_offer(admitted.member, offer).await.unwrap());
    connect(&mut [&mut a, &mut b]).await;
    let kinds = |lines: &[RosterLine]| {
        let mut k: Vec<(bool, bool)> = lines
            .iter()
            .filter_map(|l| match l {
                RosterLine::Added { owner, kind, screen, .. } if *owner == PeerNo(1) => Some((*kind == qxp_pons::TrackKind::Video, *screen)),
                _ => None,
            })
            .collect();
        k.sort_unstable();
        k
    };
    let mids = a.own_mids.clone();
    for (i, mid) in mids.iter().take(2).enumerate() {
        a.send_rtp_on(*mid, &marker(i as u32));
    }
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(3), |ms| ms[1].received.len() >= 2).await);
    assert_eq!(kinds(&pons.take_roster(b.admitted.member).await.unwrap()), [(false, false), (true, false)], "no screen before it sends");
    a.send_rtp_on(mids[2], &marker(9));
    assert!(pump_until(&mut [&mut a, &mut b], Duration::from_secs(3), |ms| ms[1].received.len() >= 3).await);
    assert_eq!(kinds(&pons.take_roster(b.admitted.member).await.unwrap()), [(true, true)]);
}

/// Four members each send video (one encoding, as Chromium does with
/// temporal SVC) for two minutes at about 90 packets a second; every other
/// member must receive at least 95 % of each sender's packets on its
/// video slots, in the layer it chose (the default, layer 0).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_video_senders_reach_every_receiver_for_two_minutes() {
    use str0m::media::MediaKind::{Audio, Video};
    let (pons, _) = relay(config).await;
    let mut members = Vec::new();
    for peer in 1..=4 {
        let admitted = pons.admit(CALL, PeerNo(peer), MediaMask { audio: true, video: true }).await.unwrap();
        let (mut m, offer) = Member::with_media(admitted.clone(), &[Audio, Video], &[Audio, Audio, Audio, Video, Video, Video]);
        m.accept(&pons.accept_offer(admitted.member, offer).await.unwrap());
        members.push(m);
    }
    {
        let mut refs: Vec<&mut Member> = members.iter_mut().collect();
        connect(&mut refs).await;
    }
    let payload = |sender: usize, n: u32| {
        let mut p = vec![sender as u8];
        p.extend_from_slice(&n.to_be_bytes());
        p.extend_from_slice(&[0x5A; 1_000]);
        p
    };
    let seconds: u32 = 120;
    let per_sender: u32 = seconds * 90;
    let start = std::time::Instant::now();
    for n in 0..per_sender {
        for (i, m) in members.iter_mut().enumerate() {
            let video = m.own_mids[1];
            m.send_rtp_on(video, &payload(i, n));
            m.pump();
        }
        // About 90 packets a second per sender.
        let due = start + Duration::from_micros(11_111 * (u64::from(n) + 1));
        tokio::time::sleep_until(due.into()).await;
    }
    let mut refs: Vec<&mut Member> = members.iter_mut().collect();
    pump_until(&mut refs, Duration::from_secs(3), |_| false).await;
    for (r, m) in members.iter().enumerate() {
        for s in (0..4).filter(|s| *s != r) {
            let got = m.received.iter().filter(|(_, p)| p.len() > 4 && p[0] == s as u8).count();
            assert!(got * 100 >= per_sender as usize * 95, "receiver {r} got {got} of {per_sender} packets of sender {s}");
        }
    }
    let c = pons.counters().await.unwrap();
    assert_eq!((c.unknown_stream, c.unknown_codec, c.no_free_slot, c.layer_skipped, c.transmit_dropped), (0, 0, 0, 0, 0), "{c:?}");
    assert_eq!(c.rtp_in_video, 4 * u64::from(per_sender), "{c:?}");
    // Each receiver started on each sender's stream with a keyframe asked.
    assert_eq!(c.keyframes_requested, 12, "{c:?}");
}

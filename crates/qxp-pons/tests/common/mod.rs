//! A call member for tests: a full-ICE str0m client in RTP mode on its own
//! UDP socket on 127.0.0.1, talking to a real Pons task.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use qxp_pons::udp::{spawn, PonsHandle};
use qxp_pons::{Admitted, CallKey, MediaMask, PeerNo, PonsConfig};
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::channel::ChannelId;
use str0m::media::{Direction, MediaKind, Mid};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{Extension, RtpWrite, SeqNo};
use str0m::{Candidate, Event, Input, Output, Rtc};

pub fn config(addr: SocketAddr) -> PonsConfig {
    PonsConfig { public_addr: addr, max_calls: 8, max_members: 32, max_members_per_call: 8, budget_kbps: 80_000 }
}

/// A relay on a fresh 127.0.0.1 port.
pub async fn relay(make: impl FnOnce(SocketAddr) -> PonsConfig) -> (PonsHandle, SocketAddr) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    (spawn(socket, make(addr)).unwrap(), addr)
}

pub struct Member {
    pub rtc: Rtc,
    pub socket: UdpSocket,
    pub addr: SocketAddr,
    pub admitted: Admitted,
    pub own_mid: Mid,
    /// Every sending line, in offer order.
    pub own_mids: Vec<Mid>,
    pub slots: Vec<Mid>,
    pub channel: Option<ChannelId>,
    pub pending: Option<SdpPendingOffer>,
    /// (receiving mid, payload) of every RTP packet that arrived.
    pub received: Vec<(Mid, Vec<u8>)>,
    pub channel_messages: Vec<Vec<u8>>,
    /// RTP datagrams this member sent, for replay tests.
    pub sent_rtp: Vec<Vec<u8>>,
    pub connected: bool,
    /// RTP datagrams that reached the socket, before SRTP.
    pub rtp_in: usize,
    seq: u64,
}

impl Member {
    /// Builds the offer: one sending audio track, `slots` receive slots and
    /// a data channel. Host candidates are removed, as a relay-only
    /// browser would never show them.
    pub fn new(admitted: Admitted, slots: usize) -> (Self, String) {
        Self::with_media(admitted, &[MediaKind::Audio], &vec![MediaKind::Audio; slots])
    }

    /// Like [`Self::new`], plus `video_slots` video receive slots.
    pub fn with_video_slots(admitted: Admitted, slots: usize, video_slots: usize) -> (Self, String) {
        let mut kinds = vec![MediaKind::Audio; slots];
        kinds.extend(std::iter::repeat_n(MediaKind::Video, video_slots));
        Self::with_media(admitted, &[MediaKind::Audio], &kinds)
    }

    /// Builds an offer with sending tracks of `sends` (in that order; the
    /// first is `own_mid`) and receive slots of `slots`.
    pub fn with_media(admitted: Admitted, sends: &[MediaKind], slots: &[MediaKind]) -> (Self, String) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let mut rtc = Rtc::builder()
            .set_rtp_mode(true)
            .clear_codecs()
            .enable_opus(true, false)
            .enable_vp9(true)
            .clear_extension_map()
            .set_extension(1, Extension::RtpMid)
            .build(Instant::now());
        rtc.add_local_candidate(Candidate::host(addr, "udp").unwrap());
        let mut api = rtc.sdp_api();
        let own: Vec<Mid> = sends.iter().map(|k| api.add_media(*k, Direction::SendOnly, None, None, None)).collect();
        let own_mid = own[0];
        let own_mids = own.clone();
        let slot_mids = slots.iter().map(|k| api.add_media(*k, Direction::RecvOnly, None, None, None)).collect();
        api.add_channel("qxp".into());
        let (offer, pending) = api.apply().unwrap();
        let sdp: String =
            offer.to_sdp_string().lines().filter(|l| !l.starts_with("a=candidate:")).map(|l| format!("{l}\r\n")).collect();
        let member = Self {
            rtc,
            socket,
            addr,
            admitted,
            own_mid,
            own_mids,
            slots: slot_mids,
            channel: None,
            pending: Some(pending),
            received: Vec::new(),
            channel_messages: Vec::new(),
            sent_rtp: Vec::new(),
            connected: false,
            rtp_in: 0,
            seq: 1,
        };
        (member, sdp)
    }

    pub fn accept(&mut self, answer: &str) {
        let answer = SdpAnswer::from_sdp_string(answer).unwrap();
        self.rtc.sdp_api().accept_answer(self.pending.take().unwrap(), answer).unwrap();
    }

    /// Drains str0m's output. Called after every input: in RTP mode str0m
    /// holds one received packet until the next poll, so reading two
    /// datagrams before polling loses the first.
    fn drain(&mut self) {
        loop {
            match self.rtc.poll_output().unwrap() {
                Output::Timeout(_) => break,
                Output::Transmit(t) => {
                    let bytes = t.contents.to_vec();
                    if (128..192).contains(&bytes[0]) && !(192..224).contains(&bytes[1]) {
                        self.sent_rtp.push(bytes.clone());
                    }
                    self.socket.send_to(&bytes, t.destination).unwrap();
                }
                Output::Event(e) => self.on_event(e),
            }
        }
    }

    /// One round: output, then each datagram the socket has, then timers.
    pub fn pump(&mut self) {
        self.drain();
        let mut buf = [0u8; 2_000];
        while let Ok((n, source)) = self.socket.recv_from(&mut buf) {
            if n > 1 && (128..192).contains(&buf[0]) && !(192..224).contains(&buf[1]) {
                self.rtp_in += 1;
            }
            let Ok(contents) = buf[..n].try_into() else { continue };
            let input = Input::Receive(Instant::now(), Receive { proto: Protocol::Udp, source, destination: self.addr, contents });
            self.rtc.handle_input(input).unwrap();
            self.drain();
        }
        self.rtc.handle_input(Input::Timeout(Instant::now())).unwrap();
        self.drain();
    }

    fn on_event(&mut self, e: Event) {
        match e {
            Event::Connected => self.connected = true,
            Event::ChannelOpen(id, _) => self.channel = Some(id),
            Event::ChannelData(d) => self.channel_messages.push(d.data),
            Event::RtpPacket(p) => {
                let mid = self.rtc.direct_api().stream_rx(&p.header.ssrc).map(|rx| rx.mid()).unwrap();
                self.received.push((mid, p.payload.to_vec()));
            }
            _ => {}
        }
    }

    /// Sends one RTP packet on our own track with `payload` (stands for an
    /// SFrame ciphertext: Pons must pass it unchanged).
    pub fn send_rtp(&mut self, payload: &[u8]) {
        let pt = self.rtc.codec_config().params().iter().find(|p| p.spec().codec == str0m::format::Codec::Opus).unwrap().pt();
        let seq = self.seq;
        self.seq += 1;
        let mut direct = self.rtc.direct_api();
        let tx = direct.stream_tx_by_mid(self.own_mid, None).unwrap();
        tx.write_rtp(RtpWrite::new(pt, SeqNo::from(seq), (seq * 960) as u32, Instant::now(), payload.to_vec()));
    }

    /// Sends one RTP packet on our sending line `mid` (Opus or VP9 by its
    /// kind).
    pub fn send_rtp_on(&mut self, mid: Mid, payload: &[u8]) {
        let codec = match self.rtc.media(mid).unwrap().kind() {
            MediaKind::Audio => str0m::format::Codec::Opus,
            MediaKind::Video => str0m::format::Codec::Vp9,
        };
        let pt = self.rtc.codec_config().params().iter().find(|p| p.spec().codec == codec).unwrap().pt();
        let seq = self.seq;
        self.seq += 1;
        let mut direct = self.rtc.direct_api();
        let tx = direct.stream_tx_by_mid(mid, None).unwrap();
        tx.write_rtp(RtpWrite::new(pt, SeqNo::from(seq), (seq * 960) as u32, Instant::now(), payload.to_vec()));
    }

    pub fn send_channel(&mut self, data: &[u8]) -> bool {
        let id = self.channel.unwrap();
        self.rtc.channel(id).unwrap().write(true, data).unwrap()
    }
}

/// Admits a member into `call` and negotiates it.
pub async fn join(pons: &PonsHandle, call: CallKey, peer: u32, slots: usize) -> Member {
    let admitted = pons.admit(call, PeerNo(peer), MediaMask { audio: true, video: false }).await.unwrap();
    let (mut m, offer) = Member::new(admitted.clone(), slots);
    let answer = pons.accept_offer(admitted.member, offer).await.unwrap();
    m.accept(&answer);
    m
}

/// Pumps every member until `done` holds or `limit` passes.
pub async fn pump_until(members: &mut [&mut Member], limit: Duration, mut done: impl FnMut(&[&mut Member]) -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        for m in members.iter_mut() {
            m.pump();
        }
        if done(members) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    false
}

pub async fn connect(members: &mut [&mut Member]) {
    let ok = pump_until(members, Duration::from_secs(10), |ms| ms.iter().all(|m| m.connected && m.channel.is_some())).await;
    assert!(ok, "members did not connect and open their data channels");
}

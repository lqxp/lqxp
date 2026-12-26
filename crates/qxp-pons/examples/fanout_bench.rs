//! Relay cost per packet, in process and without sockets: one sender and
//! `n` viewers in one call, all real str0m sessions (ICE, DTLS, SRTP)
//! exchanging datagrams through memory on a virtual clock. Measures the
//! thread CPU time and heap allocations of `Pons` for each sender packet
//! (receive, forward to every viewer, timers, outgoing datagrams drained),
//! the same for viewer RTCP, and live heap bytes per member.
//!
//!   cargo run --release -p qxp-pons --example fanout_bench -- [audio|video] [native|native-sender] [n...]
//!
//! `native` makes every viewer a `NativeTor` member (records counted as
//! outgoing datagrams); `native-sender` makes the sender one, with WebRTC
//! viewers.
//!
//! Each case runs `RUNS` times on fresh packets; the median, minimum and
//! maximum are printed, so a busy machine shows up as spread.
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use qxp_pons::native::Up;
use qxp_pons::{CallKey, MediaMask, MemberId, PeerNo, Pons, PonsConfig, TrackKind};
use str0m::change::SdpAnswer;
use str0m::format::Codec;
use str0m::media::{Direction, MediaKind, Mid};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{Extension, RtpWrite, SeqNo};
use str0m::{Candidate, Input, Output, Rtc};

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        LIVE.fetch_add(layout.size() as u64, Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        LIVE.fetch_add(new_size as u64, Relaxed);
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const RUNS: usize = 7;
const PACKETS: usize = 400;
const AUDIO_PAYLOAD: usize = 60 + 26;
const VIDEO_PAYLOAD: usize = 1_100;
/// Source address the bench gives records of a native sender.
const NATIVE_SENDER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    WebRtc,
    NativeViewers,
    NativeSender,
}

fn cpu_ns() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn is_rtcp(d: &[u8]) -> bool {
    d.len() > 1 && (128..192).contains(&d[0]) && (192..224).contains(&d[1])
}

struct Client {
    rtc: Rtc,
    addr: SocketAddr,
    own: Option<Mid>,
    seq: u64,
}

struct Bench {
    pons: Pons,
    relay: SocketAddr,
    clients: Vec<Client>,
    by_addr: HashMap<SocketAddr, usize>,
    now: Instant,
    next_timer: Instant,
    native_sender: Option<MemberId>,
    native_ts: u32,
}

impl Bench {
    fn new(n: usize, video: bool, mode: Mode) -> Self {
        let relay: SocketAddr = "10.0.0.1:3478".parse().unwrap();
        let config = PonsConfig {
            public_addr: relay,
            max_calls: 16,
            max_members: 4_096,
            max_members_per_call: 1_000,
            budget_kbps: u64::MAX / 2,
        };
        let now = Instant::now();
        let mut pons = Pons::new(config).unwrap();
        let mut clients = Vec::new();
        let mut by_addr = HashMap::new();
        let call = CallKey([7; 32]);
        let mut native_sender = None;
        for i in 0..=n {
            let sender = i == 0;
            let media = MediaMask { audio: sender, video: sender && video };
            if (mode == Mode::NativeViewers && !sender) || (mode == Mode::NativeSender && sender) {
                let (_, token) = pons.admit_native(call, PeerNo(i as u32 + 1), media, now).unwrap();
                let id = pons.attach_native(&token).unwrap();
                if sender {
                    let kind = if video { TrackKind::Video } else { TrackKind::Audio };
                    let r = Up::Track { track: 0, kind, layers: 1 }.encode();
                    pons.native_record(now, id, r[0], &r[4..]).unwrap();
                    native_sender = Some(id);
                }
                continue;
            }
            let admitted = pons.admit(call, PeerNo(i as u32 + 1), media, now).unwrap();
            let addr: SocketAddr = format!("10.1.{}.{}:40000", i / 250, i % 250 + 1).parse().unwrap();
            let mut rtc = Rtc::builder()
                .set_rtp_mode(true)
                .clear_codecs()
                .enable_opus(true, false)
                .enable_vp9(true)
                .clear_extension_map()
                .set_extension(1, Extension::RtpMid)
                .build(now);
            rtc.add_local_candidate(Candidate::host(addr, "udp").unwrap());
            let mut api = rtc.sdp_api();
            let kind = if video { MediaKind::Video } else { MediaKind::Audio };
            let own = if sender {
                Some(api.add_media(kind, Direction::SendOnly, None, None, None))
            } else {
                api.add_media(kind, Direction::RecvOnly, None, None, None);
                None
            };
            let (offer, pending) = api.apply().unwrap();
            let sdp: String =
                offer.to_sdp_string().lines().filter(|l| !l.starts_with("a=candidate:")).map(|l| format!("{l}\r\n")).collect();
            let answer = pons.accept_offer(admitted.member, &sdp).unwrap();
            rtc.sdp_api().accept_answer(pending, SdpAnswer::from_sdp_string(&answer).unwrap()).unwrap();
            by_addr.insert(addr, clients.len());
            clients.push(Client { rtc, addr, own, seq: 1 });
        }
        let next_timer = pons.handle_timeout(now);
        let mut b = Self { pons, relay, clients, by_addr, now, next_timer, native_sender, native_ts: 0 };
        for _ in 0..30_000 {
            b.step(Duration::from_millis(1), true);
            if b.clients.iter().all(|c| c.rtc.is_connected()) {
                // Let the roster settle and the receivers take their slots.
                for _ in 0..200 {
                    b.step(Duration::from_millis(1), true);
                }
                return b;
            }
        }
        panic!("members did not connect");
    }

    /// Advances the clock, runs every timer and delivers every datagram.
    fn step(&mut self, by: Duration, deliver: bool) {
        self.now += by;
        let now = self.now;
        for i in 0..self.clients.len() {
            self.clients[i].rtc.handle_input(Input::Timeout(now)).unwrap();
            self.drain_client(i, deliver);
        }
        if now >= self.next_timer {
            self.next_timer = self.pons.handle_timeout(now);
        }
        self.drain_pons(deliver);
    }

    fn drain_client(&mut self, i: usize, deliver: bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            match self.clients[i].rtc.poll_output().unwrap() {
                Output::Timeout(_) => break,
                Output::Transmit(t) => out.push(t.contents.to_vec()),
                Output::Event(_) => {}
            }
        }
        if deliver {
            let source = self.clients[i].addr;
            for d in &out {
                if let Some(at) = self.pons.receive(self.now, source, d) {
                    self.next_timer = self.next_timer.min(at);
                }
            }
            self.drain_pons(true);
        }
        out
    }

    fn drain_pons(&mut self, deliver: bool) {
        let mut pending = Vec::new();
        while let Some((to, d)) = self.pons.poll_transmit() {
            if deliver {
                pending.push((to, d));
            }
        }
        while self.pons.poll_native().is_some() {}
        for (to, d) in pending {
            let Some(&i) = self.by_addr.get(&to) else { continue };
            let c = &mut self.clients[i];
            let input =
                Input::Receive(self.now, Receive { proto: Protocol::Udp, source: self.relay, destination: c.addr, contents: d.as_slice().try_into().unwrap() });
            c.rtc.handle_input(input).unwrap();
            self.drain_client(i, true);
        }
    }

    /// Datagrams the sender emits for `count` packets, `gap` apart.
    fn sender_packets(&mut self, count: usize, gap: Duration, payload: usize) -> Vec<(Instant, Vec<u8>)> {
        let mut out = Vec::new();
        let body = vec![0x5Au8; payload];
        for _ in 0..count {
            self.now += gap;
            let now = self.now;
            if self.native_sender.is_some() {
                self.native_ts = self.native_ts.wrapping_add(960);
                out.push((now, Up::Frame { track: 0, layer: 0, timestamp: self.native_ts, payload: body.clone() }.encode()));
                continue;
            }
            let c = &mut self.clients[0];
            let codec = if payload == VIDEO_PAYLOAD { Codec::Vp9 } else { Codec::Opus };
            let pt = c.rtc.codec_config().params().iter().find(|p| p.spec().codec == codec).unwrap().pt();
            let own = c.own.unwrap();
            let seq = c.seq;
            c.seq += 1;
            c.rtc.direct_api().stream_tx_by_mid(own, None).unwrap().write_rtp(
                RtpWrite::new(pt, SeqNo::from(seq), (seq * 960) as u32, now, body.clone()).marker(true),
            );
            c.rtc.handle_input(Input::Timeout(now)).unwrap();
            for d in self.drain_client(0, false) {
                out.push((now, d));
            }
        }
        out
    }

    /// What the viewers send over `span` of their own timers: receiver
    /// reports and ICE consent checks.
    fn viewer_control(&mut self, span: Duration) -> Vec<(Instant, SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        let end = self.now + span;
        while self.now < end {
            self.now += Duration::from_millis(50);
            let first = usize::from(self.native_sender.is_none());
            for i in first..self.clients.len() {
                self.clients[i].rtc.handle_input(Input::Timeout(self.now)).unwrap();
                let addr = self.clients[i].addr;
                for d in self.drain_client(i, false) {
                    out.push((self.now, addr, d));
                }
            }
        }
        out
    }

    /// Relay CPU (ns) and allocations for feeding `input` to Pons.
    fn relay_cost(&mut self, input: &[(Instant, SocketAddr, Vec<u8>)]) -> (u64, u64, u64) {
        let (a0, t0) = (ALLOCS.load(Relaxed), cpu_ns());
        let mut sent = 0u64;
        for (at, from, d) in input {
            let next = match self.native_sender {
                Some(id) if *from == NATIVE_SENDER => self.pons.native_record(*at, id, d[0], &d[4..]),
                _ => self.pons.receive(*at, *from, d),
            };
            if let Some(next) = next {
                self.next_timer = self.next_timer.min(next);
            }
            if *at >= self.next_timer {
                self.next_timer = self.pons.handle_timeout(*at);
            }
            while self.pons.poll_transmit().is_some() {
                sent += 1;
            }
            while self.pons.poll_native().is_some() {
                sent += 1;
            }
        }
        (cpu_ns() - t0, ALLOCS.load(Relaxed) - a0, sent)
    }
}

fn stats(mut v: Vec<f64>) -> String {
    v.sort_by(f64::total_cmp);
    format!("{:.2} [{:.2}..{:.2}]", v[v.len() / 2], v[0], v[v.len() - 1])
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let video = args.first().is_some_and(|a| a == "video");
    let mode = if args.iter().any(|a| a == "native") {
        Mode::NativeViewers
    } else if args.iter().any(|a| a == "native-sender") {
        Mode::NativeSender
    } else {
        Mode::WebRtc
    };
    let sizes: Vec<usize> = args.iter().filter_map(|a| a.parse().ok()).collect();
    let sizes = if sizes.is_empty() { vec![2, 10, 50, 155] } else { sizes };
    let (payload, gap) =
        if video { (VIDEO_PAYLOAD, Duration::from_millis(2)) } else { (AUDIO_PAYLOAD, Duration::from_millis(20)) };
    let mode_name = match mode {
        Mode::WebRtc => "webrtc",
        Mode::NativeViewers => "native-viewers",
        Mode::NativeSender => "native-sender",
    };
    println!("kind={} mode={mode_name} payload={payload} runs={RUNS} packets_per_run={PACKETS}", if video { "video" } else { "audio" });
    for n in sizes {
        let live0 = LIVE.load(Relaxed);
        let mut b = Bench::new(n, video, mode);
        let per_member = (LIVE.load(Relaxed) - live0) as f64 / (n + 1) as f64 / 1024.0;
        let sender = if mode == Mode::NativeSender { NATIVE_SENDER } else { b.clients[0].addr };
        let (mut us, mut us_out, mut allocs, mut rtcp_us, mut rtcp_allocs) = (vec![], vec![], vec![], vec![], vec![]);
        let (mut fanout, mut control) = (0.0, 0);
        for _ in 0..RUNS {
            let packets: Vec<_> = b.sender_packets(PACKETS, gap, payload).into_iter().map(|(t, d)| (t, sender, d)).collect();
            let rtp = packets.iter().filter(|p| !is_rtcp(&p.2)).count().max(1);
            let (ns, al, sent) = b.relay_cost(&packets);
            fanout = sent as f64 / rtp as f64;
            us.push(ns as f64 / 1e3 / rtp as f64);
            us_out.push(ns as f64 / sent.max(1) as f64);
            allocs.push(al as f64 / rtp as f64);
            // Let the viewers hear the stream again so their reports are real.
            for _ in 0..20 {
                b.step(Duration::from_millis(5), true);
            }
            let rtcp = b.viewer_control(Duration::from_secs(3));
            control = rtcp.len();
            if !rtcp.is_empty() {
                let (ns, al, _) = b.relay_cost(&rtcp);
                rtcp_us.push(ns as f64 / 1e3 / rtcp.len() as f64);
                rtcp_allocs.push(al as f64 / rtcp.len() as f64);
            }
            b.step(Duration::from_millis(5), true);
        }
        println!(
            "n={n:<3} per_packet_us={} per_out_datagram_ns={} allocs_per_packet={} out_per_packet={fanout:.1} control_us={} control_allocs={} control_datagrams={control} heap_per_member_kib={per_member:.0}",
            stats(us),
            stats(us_out),
            stats(allocs),
            if rtcp_us.is_empty() { "-".into() } else { stats(rtcp_us) },
            if rtcp_allocs.is_empty() { "-".into() } else { stats(rtcp_allocs) },
        );
        let c = b.pons.counters();
        println!(
            "      forwarded={} dropped={} unknown_stream={} no_free_slot={} native_dropped={} unknown_codec={}",
            c.rtp_forwarded, c.transmit_dropped, c.unknown_stream, c.no_free_slot, c.native_dropped, c.unknown_codec
        );
    }
}

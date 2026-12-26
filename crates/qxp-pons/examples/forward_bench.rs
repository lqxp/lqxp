//! Forwarding cost of Pons: CPU time of the relay thread and resident
//! memory of the relay process while `rooms` audio rooms of `size` members
//! each send 50 packets/s (Opus 24 kbit/s CBR: 60-byte frames plus a 26-byte
//! SFrame overhead) for `secs` seconds.
//!
//!   cargo run --release -p qxp-pons --example forward_bench -- <rooms> <size> <secs>
//!
//! The members run in a child process (the same binary with `--members`),
//! so the relay process measures the relay alone. Offers and answers pass
//! through the child's stdin and stdout.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use qxp_pons::udp::spawn;
use qxp_pons::{CallKey, MediaMask, PeerNo, PonsConfig};
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::media::{Direction, MediaKind, Mid};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{Extension, RtpWrite, SeqNo};
use str0m::{Candidate, Event, Input, Output, Rtc};

const PAYLOAD: usize = 60 + 26;

fn ticks(tid: &str) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).unwrap();
    let after = &stat[stat.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = after.split(' ').collect();
    // utime and stime are fields 14 and 15 of stat, 12 and 13 after the name.
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

fn rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--members") {
        return members(&args[2..]);
    }
    let rooms: usize = args.get(1).map_or(4, |a| a.parse().unwrap());
    let size: usize = args.get(2).map_or(4, |a| a.parse().unwrap());
    let secs: u64 = args.get(3).map_or(10, |a| a.parse().unwrap());

    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let (handle_tx, handle_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let tid = std::fs::read_link("/proc/thread-self").unwrap();
        tid_tx.send(tid.file_name().unwrap().to_string_lossy().into_owned()).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let config = PonsConfig {
                public_addr: addr,
                max_calls: 4_096,
                max_members: 16_384,
                max_members_per_call: 1_000,
                budget_kbps: u64::MAX / 2,
            };
            handle_tx.send((spawn(socket, config).unwrap(), addr)).unwrap();
            std::future::pending::<()>().await;
        });
    });
    let tid = tid_rx.recv().unwrap();
    let (pons, addr) = handle_rx.recv().unwrap();
    let rss_idle = rss_kib();

    let mut child = Command::new(&args[0])
        .args(["--members", &rooms.to_string(), &size.to_string(), &secs.to_string(), &addr.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to_child = child.stdin.take().unwrap();
    let mut from_child = BufReader::new(child.stdout.take().unwrap());
    let ask = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    for i in 0..rooms * size {
        let mut line = String::new();
        from_child.read_line(&mut line).unwrap();
        let offer = String::from_utf8(STANDARD.decode(line.trim()).unwrap()).unwrap();
        let call = CallKey([(i / size) as u8; 32]);
        let answer = ask.block_on(async {
            let a = pons.admit(call, PeerNo((i % size) as u32 + 1), MediaMask { audio: true, video: false }).await.unwrap();
            pons.accept_offer(a.member, offer).await.unwrap()
        });
        writeln!(to_child, "{}", STANDARD.encode(answer)).unwrap();
    }
    let mut line = String::new();
    from_child.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "streaming");
    let cpu0 = ticks(&tid);
    let fwd0 = ask.block_on(pons.counters()).unwrap().rtp_forwarded;
    let t0 = Instant::now();
    let mut rss_peak = 0;
    while t0.elapsed() < Duration::from_secs(secs) {
        std::thread::sleep(Duration::from_millis(250));
        rss_peak = rss_peak.max(rss_kib());
    }
    let wall = t0.elapsed().as_secs_f64();
    let cpu = (ticks(&tid) - cpu0) as f64 / 100.0;
    let counters = ask.block_on(pons.counters()).unwrap();
    let forwarded = counters.rtp_forwarded - fwd0;
    line.clear();
    from_child.read_line(&mut line).unwrap();
    child.wait().unwrap();

    let members = rooms * size;
    let streams = rooms * size * (size - 1);
    println!("rooms={rooms} size={size} members={members} forwarded_streams={streams} secs={wall:.1}");
    println!("child: {}", line.trim());
    println!("forwarded_packets={forwarded} ({:.0}/s)", forwarded as f64 / wall);
    println!("relay_thread_cpu={cpu:.2}s ({:.1}% of one core)", 100.0 * cpu / wall);
    println!("cpu_per_forwarded_packet={:.2}us", 1e6 * cpu / forwarded.max(1) as f64);
    println!("cpu_per_stream={:.3}% of one core", 100.0 * cpu / wall / streams as f64);
    println!(
        "rss idle={rss_idle} KiB peak={rss_peak} KiB per_member={:.0} KiB per_stream={:.0} KiB",
        (rss_peak - rss_idle) as f64 / members as f64,
        (rss_peak - rss_idle) as f64 / streams as f64
    );
    let calls = counters.recv_calls + counters.send_calls;
    println!("syscalls_per_forwarded_packet={:.3}", calls as f64 / counters.rtp_forwarded.max(1) as f64);
    println!("counters: {counters:?}");
}

struct Client {
    rtc: Rtc,
    socket: UdpSocket,
    addr: SocketAddr,
    own: Mid,
    pending: Option<SdpPendingOffer>,
    received: u64,
    seq: u64,
}

impl Client {
    /// Feeds each datagram and drains str0m after it: in RTP mode it holds
    /// one received packet until the next poll.
    fn read(&mut self) {
        let mut buf = [0u8; 2_000];
        while let Ok((n, source)) = self.socket.recv_from(&mut buf) {
            let Ok(contents) = buf[..n].try_into() else { continue };
            let input = Input::Receive(Instant::now(), Receive { proto: Protocol::Udp, source, destination: self.addr, contents });
            self.rtc.handle_input(input).unwrap();
            poll(self);
        }
        self.rtc.handle_input(Input::Timeout(Instant::now())).unwrap();
        poll(self);
    }
}

fn members(args: &[String]) {
    let rooms: usize = args[0].parse().unwrap();
    let size: usize = args[1].parse().unwrap();
    let secs: u64 = args[2].parse().unwrap();
    let mut clients = Vec::new();
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let mut out = std::io::stdout();
    for _ in 0..rooms * size {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let mut rtc = Rtc::builder()
            .set_rtp_mode(true)
            .clear_codecs()
            .enable_opus(true, false)
            .clear_extension_map()
            .set_extension(1, Extension::RtpMid)
            .build(Instant::now());
        rtc.add_local_candidate(Candidate::host(addr, "udp").unwrap());
        let mut api = rtc.sdp_api();
        let own = api.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        for _ in 1..size {
            api.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        let (offer, pending) = api.apply().unwrap();
        let sdp: String =
            offer.to_sdp_string().lines().filter(|l| !l.starts_with("a=candidate:")).map(|l| format!("{l}\r\n")).collect();
        writeln!(out, "{}", STANDARD.encode(sdp)).unwrap();
        out.flush().unwrap();
        let answer = String::from_utf8(STANDARD.decode(lines.next().unwrap().unwrap().trim()).unwrap()).unwrap();
        let mut c = Client { rtc, socket, addr, own, pending: Some(pending), received: 0, seq: 1 };
        c.rtc.sdp_api().accept_answer(c.pending.take().unwrap(), SdpAnswer::from_sdp_string(&answer).unwrap()).unwrap();
        clients.push(c);
    }
    // Connect.
    let end = Instant::now() + Duration::from_secs(30);
    while Instant::now() < end && !clients.iter().all(|c| c.rtc.is_connected()) {
        for c in &mut clients {
            drive(c);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(clients.iter().all(|c| c.rtc.is_connected()), "members did not connect");
    writeln!(out, "streaming").unwrap();
    out.flush().unwrap();
    let start = Instant::now();
    let mut next_frame = start;
    let payload = vec![0x5Au8; PAYLOAD];
    while start.elapsed() < Duration::from_secs(secs) {
        if Instant::now() >= next_frame {
            next_frame += Duration::from_millis(20);
            for c in &mut clients {
                let pt = c.rtc.codec_config().params()[0].pt();
                let seq = c.seq;
                c.seq += 1;
                let own = c.own;
                let mut direct = c.rtc.direct_api();
                let tx = direct.stream_tx_by_mid(own, None).unwrap();
                tx.write_rtp(RtpWrite::new(pt, SeqNo::from(seq), (seq * 960) as u32, Instant::now(), payload.clone()));
            }
        }
        for c in &mut clients {
            drive(c);
        }
        std::thread::sleep(Duration::from_micros(500));
    }
    let received: u64 = clients.iter().map(|c| c.received).sum();
    let expected = (rooms * size * (size - 1)) as u64 * secs * 50;
    writeln!(out, "received={received} expected~{expected}").unwrap();
}

fn drive(c: &mut Client) {
    poll(c);
    c.read();
}

fn poll(c: &mut Client) {
    loop {
        match c.rtc.poll_output().unwrap() {
            Output::Timeout(_) => break,
            Output::Transmit(t) => {
                c.socket.send_to(&t.contents, t.destination).ok();
            }
            Output::Event(Event::RtpPacket(_)) => c.received += 1,
            Output::Event(_) => {}
        }
    }
}

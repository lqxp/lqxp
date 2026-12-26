//! Runs a [`Pons`] on one UDP socket in its own task. The Studio talks to
//! it through a [`PonsHandle`]; every request waits on a bounded queue.
//! Native connections ([`crate::native`]) each get a reader and a writer
//! task that talk to the relay task through the same queue.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;

use crate::native::{read_hello, read_record, write_records, NativeToken, HELLO_TIMEOUT};
use crate::relay::MAX_DATAGRAM;
use crate::{Admitted, CallKey, Counters, LayerChoice, MediaMask, MemberId, PeerNo, Pons, PonsConfig, PonsError, RosterLine, StreamId};

/// Requests waiting for the relay task.
const COMMAND_QUEUE: usize = 256;
/// Records waiting for one native connection's writer. A stalled stream
/// loses frames rather than delaying every later one: late media is lost
/// media.
const NATIVE_QUEUE: usize = 64;
/// Records written per flush.
const WRITE_BATCH: usize = 16;
/// Native connections waiting for their `HELLO`. Past it the oldest one is
/// closed to make room: an unauthenticated stream costs a task and buffers
/// for up to [`HELLO_TIMEOUT`], and nothing about its sender may be used to
/// tell it from a member (no address reaches Pons). Refusing the newest
/// instead let a slow trickle of silent streams hold every place, so no
/// member could join; evicting the oldest means a flood must open this many
/// streams within one member's `HELLO` delay to keep it out.
pub const MAX_PENDING_HELLO: usize = 256;

enum Command {
    Admit { call: CallKey, peer: PeerNo, media: MediaMask, reply: oneshot::Sender<Result<Admitted, PonsError>> },
    Offer { member: MemberId, sdp: String, reply: oneshot::Sender<Result<String, PonsError>> },
    Roster { member: MemberId, reply: oneshot::Sender<Vec<RosterLine>> },
    Layers { member: MemberId, choices: Vec<(StreamId, LayerChoice)>, reply: oneshot::Sender<Result<(), PonsError>> },
    Screen { member: MemberId, reply: oneshot::Sender<Result<(), PonsError>> },
    Leave { member: MemberId },
    Counters { reply: oneshot::Sender<Counters> },
    AdmitNative { call: CallKey, peer: PeerNo, media: MediaMask, reply: oneshot::Sender<Result<(Admitted, NativeToken), PonsError>> },
    Attach { token: NativeToken, out: mpsc::Sender<Vec<u8>>, reply: oneshot::Sender<Result<MemberId, PonsError>> },
    Record { member: MemberId, kind: u8, body: Vec<u8> },
    Closed { member: MemberId },
}

#[derive(Clone)]
pub struct PonsHandle {
    commands: mpsc::Sender<Command>,
    pending: Arc<Mutex<Pending>>,
    handshakes: Arc<HandshakeCounters>,
}

/// Connections still waiting for their `HELLO`, oldest first.
#[derive(Default)]
struct Pending {
    next: u64,
    tasks: VecDeque<(u64, AbortHandle)>,
}

/// What happened to native connections before they reached the relay task.
#[derive(Default)]
struct HandshakeCounters {
    pending_evicted: AtomicU64,
    no_hello: AtomicU64,
}

impl PonsHandle {
    async fn ask<T>(&self, make: impl FnOnce(oneshot::Sender<T>) -> Command) -> Result<T, PonsError> {
        let (reply, answer) = oneshot::channel();
        self.commands.send(make(reply)).await.map_err(|_| PonsError::Io)?;
        answer.await.map_err(|_| PonsError::Io)
    }

    pub async fn admit(&self, call: CallKey, peer: PeerNo, media: MediaMask) -> Result<Admitted, PonsError> {
        self.ask(|reply| Command::Admit { call, peer, media, reply }).await?
    }

    pub async fn accept_offer(&self, member: MemberId, sdp: String) -> Result<String, PonsError> {
        self.ask(|reply| Command::Offer { member, sdp, reply }).await?
    }

    pub async fn take_roster(&self, member: MemberId) -> Result<Vec<RosterLine>, PonsError> {
        self.ask(|reply| Command::Roster { member, reply }).await
    }

    pub async fn select_layers(&self, member: MemberId, choices: Vec<(StreamId, LayerChoice)>) -> Result<(), PonsError> {
        self.ask(|reply| Command::Layers { member, choices, reply }).await?
    }

    pub async fn admit_screen(&self, member: MemberId) -> Result<(), PonsError> {
        self.ask(|reply| Command::Screen { member, reply }).await?
    }

    pub async fn leave(&self, member: MemberId) -> Result<(), PonsError> {
        self.commands.send(Command::Leave { member }).await.map_err(|_| PonsError::Io)
    }

    pub async fn counters(&self) -> Result<Counters, PonsError> {
        let c = self.ask(|reply| Command::Counters { reply }).await?;
        Ok(Counters {
            native_pending_evicted: self.handshakes.pending_evicted.load(Ordering::Relaxed),
            native_no_hello: self.handshakes.no_hello.load(Ordering::Relaxed),
            ..c
        })
    }

    pub async fn admit_native(&self, call: CallKey, peer: PeerNo, media: MediaMask) -> Result<(Admitted, NativeToken), PonsError> {
        self.ask(|reply| Command::AdmitNative { call, peer, media, reply }).await?
    }

    /// Serves one native connection (already decrypted: TLS ends before
    /// this) until either side closes it. When [`MAX_PENDING_HELLO`]
    /// connections already wait for their `HELLO`, the oldest is closed.
    pub fn serve_native<S>(&self, stream: S)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        // Held across the spawn so the task cannot leave the list before it
        // is in it: a stale entry would let an eviction abort a member.
        let mut pending = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while pending.tasks.len() >= MAX_PENDING_HELLO {
            let Some((_, oldest)) = pending.tasks.pop_front() else { break };
            oldest.abort();
            self.handshakes.pending_evicted.fetch_add(1, Ordering::Relaxed);
        }
        let id = pending.next;
        pending.next += 1;
        let task = tokio::spawn(native_connection(self.commands.clone(), self.handshakes.clone(), self.pending.clone(), id, stream));
        pending.tasks.push_back((id, task.abort_handle()));
    }
}

async fn native_connection<S>(
    commands: mpsc::Sender<Command>,
    handshakes: Arc<HandshakeCounters>,
    pending: Arc<Mutex<Pending>>,
    id: u64,
    stream: S,
)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let hello = tokio::time::timeout(HELLO_TIMEOUT, read_hello(&mut reader)).await;
    // Out of the list before anything else: from here an eviction must not
    // reach this task.
    pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).tasks.retain(|(t, _)| *t != id);
    let Ok(Ok(token)) = hello else {
        handshakes.no_hello.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let (out, mut queue) = mpsc::channel::<Vec<u8>>(NATIVE_QUEUE);
    let (reply, answer) = oneshot::channel();
    if commands.send(Command::Attach { token, out, reply }).await.is_err() {
        return;
    }
    let Ok(Ok(member)) = answer.await else { return };
    let to_relay = commands.clone();
    let reading = tokio::spawn(async move {
        while let Ok((kind, body)) = read_record(&mut reader).await {
            if to_relay.send(Command::Record { member, kind, body }).await.is_err() {
                return;
            }
        }
        to_relay.send(Command::Closed { member }).await.ok();
    });
    // The relay drops our queue when the member leaves; the stream is then
    // shut and the reader stopped.
    let mut batch = Vec::with_capacity(WRITE_BATCH);
    while queue.recv_many(&mut batch, WRITE_BATCH).await > 0 {
        if write_records(&mut writer, &batch).await.is_err() {
            break;
        }
        batch.clear();
    }
    reading.abort();
    commands.send(Command::Closed { member }).await.ok();
    tokio::io::AsyncWriteExt::shutdown(&mut writer).await.ok();
}

/// Starts the relay on `socket`. It stops when every handle is dropped.
pub fn spawn(socket: UdpSocket, config: PonsConfig) -> Result<PonsHandle, PonsError> {
    let pons = Pons::new(config)?;
    let (commands, queue) = mpsc::channel(COMMAND_QUEUE);
    tokio::spawn(run(socket, pons, queue));
    Ok(PonsHandle { commands, pending: Arc::default(), handshakes: Arc::default() })
}

/// Datagrams read per wakeup before the replies go out, and datagrams
/// handed to the kernel per `sendmmsg`.
const BATCH: usize = 64;

async fn run(socket: UdpSocket, mut pons: Pons, mut queue: mpsc::Receiver<Command>) {
    // One byte more than accepted, so an oversize datagram is seen as such
    // instead of arriving truncated.
    let mut buf = vec![0u8; MAX_DATAGRAM + 1];
    let mut batch = Vec::with_capacity(BATCH);
    let mut next = pons.handle_timeout(Instant::now());
    let mut native: HashMap<MemberId, mpsc::Sender<Vec<u8>>> = HashMap::new();
    loop {
        tokio::select! {
            ready = socket.readable() => {
                // ICMP errors surface here on Linux; the socket stays usable.
                if ready.is_ok() {
                    let now = Instant::now();
                    for _ in 0..BATCH {
                        pons.count_recv_call();
                        let Ok((n, source)) = socket.try_recv_from(&mut buf) else { break };
                        if let Some(at) = pons.receive(now, source, &buf[..n]) {
                            next = next.min(at);
                        }
                    }
                }
            }
            command = queue.recv() => {
                let Some(command) = command else { return };
                let now = Instant::now();
                let is_record = matches!(command, Command::Record { .. });
                // A dropped reply means the asker gave up; nothing to do.
                match command {
                    Command::Admit { call, peer, media, reply } => { reply.send(pons.admit(call, peer, media, now)).ok(); }
                    Command::Offer { member, sdp, reply } => { reply.send(pons.accept_offer(member, &sdp)).ok(); }
                    Command::Roster { member, reply } => { reply.send(pons.take_roster(member)).ok(); }
                    Command::Layers { member, choices, reply } => { reply.send(pons.select_layers(member, &choices)).ok(); }
                    Command::Screen { member, reply } => { reply.send(pons.admit_screen(member)).ok(); }
                    Command::Leave { member } => pons.leave(member),
                    Command::Counters { reply } => { reply.send(pons.counters()).ok(); }
                    Command::AdmitNative { call, peer, media, reply } => { reply.send(pons.admit_native(call, peer, media, now)).ok(); }
                    Command::Attach { token, out, reply } => {
                        let attached = pons.attach_native(&token);
                        if let Ok(member) = attached {
                            native.insert(member, out);
                        }
                        reply.send(attached).ok();
                    }
                    Command::Record { member, kind, body } => {
                        if let Some(at) = pons.native_record(now, member, kind, &body) {
                            next = next.min(at);
                        }
                    }
                    Command::Closed { member } => pons.native_closed(member),
                }
                // Records only wake their call; anything else may change
                // any member's timers.
                if !is_record {
                    next = pons.handle_timeout(now);
                }
            }
            () = tokio::time::sleep_until(next.into()) => {
                next = pons.handle_timeout(Instant::now());
            }
        }
        loop {
            batch.clear();
            while batch.len() < BATCH {
                let Some(t) = pons.poll_transmit() else { break };
                batch.push(t);
            }
            if batch.is_empty() {
                break;
            }
            send_batch(&socket, &mut pons, &batch).await;
        }
        while let Some((member, record)) = pons.poll_native() {
            if native.get(&member).is_none_or(|out| out.try_send(record).is_err()) {
                pons.count_native_dropped();
            }
        }
        for member in pons.take_native_gone() {
            native.remove(&member);
        }
    }
}

/// Sends `batch` in as few system calls as the kernel allows. A datagram
/// the kernel refuses is counted and skipped, as a lone `send_to` would be.
#[cfg(target_os = "linux")]
async fn send_batch(socket: &UdpSocket, pons: &mut Pons, batch: &[(std::net::SocketAddr, Vec<u8>)]) {
    let mut done = 0;
    while done < batch.len() {
        pons.count_send_call();
        match socket.try_io(tokio::io::Interest::WRITABLE, || send_many(socket, &batch[done..])) {
            Ok(n) => done += n.max(1),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if socket.writable().await.is_err() {
                    pons.count_send_error();
                    done += 1;
                }
            }
            Err(_) => {
                pons.count_send_error();
                done += 1;
            }
        }
    }
}

/// One `sendmmsg`; returns how many datagrams the kernel took.
#[cfg(target_os = "linux")]
fn send_many(socket: &UdpSocket, batch: &[(std::net::SocketAddr, Vec<u8>)]) -> std::io::Result<usize> {
    use rustix::net::{sendmmsg, MMsgHdr, SendAncillaryBuffer, SendFlags, SocketAddrAny};
    use std::io::IoSlice;

    let addrs: Vec<SocketAddrAny> = batch.iter().map(|(to, _)| SocketAddrAny::from(*to)).collect();
    let iovs: Vec<[IoSlice<'_>; 1]> = batch.iter().map(|(_, d)| [IoSlice::new(d)]).collect();
    let mut controls: Vec<SendAncillaryBuffer<'_, '_, '_>> = batch.iter().map(|_| SendAncillaryBuffer::default()).collect();
    let mut headers: Vec<MMsgHdr<'_>> =
        addrs.iter().zip(&iovs).zip(&mut controls).map(|((a, iov), c)| MMsgHdr::new_with_addr(a, iov, c)).collect();
    Ok(sendmmsg(socket, &mut headers, SendFlags::empty())?)
}

#[cfg(not(target_os = "linux"))]
async fn send_batch(socket: &UdpSocket, pons: &mut Pons, batch: &[(std::net::SocketAddr, Vec<u8>)]) {
    for (to, datagram) in batch {
        pons.count_send_call();
        if socket.send_to(datagram, to).await.is_err() {
            pons.count_send_error();
        }
    }
}

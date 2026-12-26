//! The relay itself, without I/O: members, their WebRTC sessions and the
//! forwarding between them.
//!
//! Each member has one str0m `Rtc` in ICE-lite and RTP mode. Pons never
//! depacketizes: an RTP payload is an SFrame ciphertext and goes out to the
//! other members byte for byte, under new SSRC, sequence numbers and
//! timestamps. A member offers its own tracks plus receive-only "slots";
//! Pons maps the streams of the others onto those slots and says which
//! stream sits in which slot in the roster, so a join never needs a new
//! offer.
//!
//! Members are found by ICE username (from STUN) and then by the UDP
//! source of their checked STUN, kept in memory for routing only.
//!
//! App members on the `NativeTor` stream type (see [`crate::native`]) have
//! no `Rtc`: they send whole frames over one byte stream, receive frames on
//! virtual slots, and Pons writes their audio frames as RTP to browsers.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

use str0m::change::SdpOffer;
use str0m::channel::ChannelId;
use str0m::config::{CryptoProvider, DtlsCert};
use str0m::format::{Codec, PayloadParams};
use str0m::ice::StunMessage;
use str0m::media::{Direction, KeyframeRequestKind, MediaKind, Mid, Pt, Rid, Rids};
use str0m::net::{DatagramRecv, Protocol, Receive};
use str0m::rtp::{RtpPacket, RtpWrite, SeqNo, Ssrc};
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc, RtcConfig};

use crate::budget::{join_kbps, stream_kbps, Budget, Layer, MediaMask};
use crate::native::{Down, NativeToken, Up, FLAG_MARKER, FLAG_PACKET, MAX_PACKET, MAX_RECORD, MAX_TRACKS};
use crate::sdp_policy::check_offer;
use crate::{Counters, PonsError};

/// Largest UDP datagram taken in; anything longer is dropped unread.
pub const MAX_DATAGRAM: usize = 1_500;
/// Largest data-channel message relayed (a frame statement with its lists:,
/// about 2 420 + 50 × 16 bytes for audio).
pub const MAX_CHANNEL_MESSAGE: usize = 4_096;
/// A member admitted but not connected after this long is removed.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Datagrams waiting for the socket; past it they are dropped and counted.
pub const MAX_PENDING_TRANSMITS: usize = 8_192;
/// UDP sources remembered per member (relay candidates of one TURN server).
const MAX_ADDRS_PER_MEMBER: usize = 4;
/// Roster lines waiting for one member.
const MAX_ROSTER_BACKLOG: usize = 1_024;
/// Member polls per drive; members still waiting are polled by the next
/// drive, which then comes at once.
const MAX_DRIVE_POLLS: usize = 8_192;
/// Longest sleep between two timer passes (expiry is checked on each).
const TIMER_TICK: Duration = Duration::from_millis(100);
/// Records waiting for native connections; past it they are dropped and counted.
const MAX_PENDING_NATIVE: usize = 1_024;
/// Virtual receive slots of one native member.
const MAX_NATIVE_SLOTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallKey(pub [u8; 32]);

/// A member's number in its call, given by the Studio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerNo(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberId(u64);

/// Member ids are a counter Pons owns, never chosen by a peer, so the
/// member map can skip SipHash: a multiplicative mix spreads them.
#[derive(Default)]
struct MemberIdHasher(u64);

impl Hasher for MemberIdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

type MemberMap<V> = HashMap<MemberId, V, BuildHasherDefault<MemberIdHasher>>;

/// Random id of one incoming track, shown to receivers instead of SSRCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackKind {
    Audio,
    Video,
}

/// What a receiver learns about the streams of its call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterLine {
    /// `stream` of member `owner` now arrives on the receive slot `slot`;
    /// `screen` marks the owner's shared screen.
    Added { stream: StreamId, owner: PeerNo, kind: TrackKind, screen: bool, slot: String },
    /// `stream` stopped; its slot is free again.
    Removed { stream: StreamId },
}

/// A receiver's choice for one stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerChoice {
    Layer(Layer),
    Off,
}

pub struct PonsConfig {
    /// Address and port of the relay's UDP socket, as candidates name it.
    pub public_addr: SocketAddr,
    pub max_calls: usize,
    pub max_members: usize,
    pub max_members_per_call: usize,
    /// Egress budget in kbit/s (80 Mbit/s by default).
    pub budget_kbps: u64,
}

/// Answer to an admitted member.
#[derive(Debug, Clone)]
pub struct Admitted {
    pub member: MemberId,
}

struct Source {
    stream: StreamId,
    kind: TrackKind,
    /// The owner's second sending video line: its shared screen.
    screen: bool,
    /// Simulcast RIDs in offer order: layer i is `rids[i]`.
    rids: Vec<Rid>,
    /// When each simulcast layer last sent a packet.
    layer_seen: [Option<Instant>; LAYERS],
    /// Receivers fed by this stream and the index of the slot it fills.
    fanout: Vec<(MemberId, usize)>,
}

/// Simulcast layers a stream may have.
const LAYERS: usize = Layer::MAX as usize + 1;
/// RTP clock of video (VP9, AV1): 90 kHz.
const RTP_VIDEO_CLOCK_KHZ: u64 = 90;
/// A layer silent for this long counts as stopped.
const LAYER_ACTIVE: Duration = Duration::from_millis(1_000);

/// The layer a receiver gets of a simulcast stream: the one it chose if the
/// sender sends it, else the nearest lower one sent, else the lowest higher
/// one. A browser stops its upper layers when its bandwidth estimate is low,
/// so a receiver that chose one of them would otherwise get nothing.
fn effective_layer(chosen: usize, active: [bool; LAYERS]) -> Option<usize> {
    (0..=chosen.min(LAYERS - 1)).rev().find(|i| active[*i]).or_else(|| (chosen + 1..LAYERS).find(|i| active[*i]))
}

/// Where a slot's packets come from and how they are renumbered.
struct Feed {
    owner: MemberId,
    source_mid: Mid,
    stream: StreamId,
    layer: LayerChoice,
    /// SSRC the last forwarded packet came from; a change rebases numbers.
    from_ssrc: Option<Ssrc>,
    /// Layer the last forwarded packet came from: keyframe requests go there.
    sent_layer: Option<Layer>,
    seq_offset: i64,
    ts_offset: u32,
    /// Last payload type seen from the sender and its number for the
    /// receiver, so the codec table is searched only when it changes.
    pt_map: Option<(Pt, Pt)>,
}

struct Slot {
    mid: Mid,
    kind: TrackKind,
    feed: Option<Feed>,
    last_seq: Option<u64>,
    last_ts: u32,
    /// When the packet carrying `last_ts` arrived.
    last_at: Option<Instant>,
}

/// How a member reaches Pons.
enum Link {
    WebRtc(Box<Rtc>),
    Native(Native),
    /// Its session panicked and was dropped; the member leaves at the next
    /// timer pass.
    Faulted,
}

/// Runs a call into the WebRTC stack. A panic in there would end the relay
/// task, and with it every call of the server: it is counted instead (the
/// panic hook has reported it), and the caller gives up what `f` worked on.
/// Only for the stack: a panic of the relay itself is not caught.
fn contained<T>(faults: &mut u64, f: impl FnOnce() -> T) -> Option<T> {
    // Unwind safe: `f` changes nothing but a session, dropped on a panic.
    let done = catch_unwind(AssertUnwindSafe(f)).ok();
    if done.is_none() {
        *faults += 1;
    }
    done
}

struct Native {
    token: NativeToken,
    tracks: HashMap<Mid, NativeTrack>,
}

struct NativeTrack {
    track: u8,
    kind: TrackKind,
    layers: u8,
    /// Frames sent per layer: the sequence numbers Pons renumbers from.
    sent: [u64; Layer::MAX as usize + 1],
}

fn native_mid(track: u8) -> Mid {
    Mid::from(format!("n{track}").as_str())
}

impl Link {
    fn rtc(&mut self) -> Option<&mut Rtc> {
        match self {
            Self::WebRtc(rtc) => Some(rtc),
            Self::Native(_) | Self::Faulted => None,
        }
    }

    fn is_alive(&self) -> bool {
        match self {
            Self::WebRtc(rtc) => rtc.is_alive(),
            // A closed native stream leaves at once (`native_closed`).
            Self::Native(_) => true,
            Self::Faulted => false,
        }
    }
}

/// What one forwarded unit came as: an RTP packet of a WebRTC sender, or a
/// whole frame of a native one.
#[derive(Clone, Copy)]
enum Origin {
    Rtp(Pt),
    NativeAudio,
    NativeVideo,
}

#[derive(Clone)]
pub(crate) struct Unit {
    stream: StreamId,
    layer: Layer,
    ssrc: Ssrc,
    seq: u64,
    timestamp: u32,
    marker: bool,
    at: Instant,
    payload: Arc<[u8]>,
    origin: Origin,
}

struct Member {
    call: CallKey,
    peer: PeerNo,
    sends: MediaMask,
    link: Link,
    /// ICE username of a WebRTC member, empty for a native one.
    ufrag: String,
    admitted_at: Instant,
    negotiated: bool,
    connected: bool,
    reserved_kbps: u64,
    channel: Option<ChannelId>,
    sources: HashMap<Mid, Source>,
    /// Video lines the member sends, in offer order: camera, then screen.
    send_video: Vec<Mid>,
    slots: Vec<Slot>,
    roster: VecDeque<RosterLine>,
    addrs: VecDeque<SocketAddr>,
    /// When str0m wants its next timeout.
    next_timeout: Instant,
    /// Queued for polling: its session took input since the last poll.
    dirty: bool,
}

impl Member {
    /// Runs `f` on the member's WebRTC session, if it has one. A panic ends
    /// this session and no other (see [`contained`]).
    fn session<T>(&mut self, faults: &mut u64, f: impl FnOnce(&mut Rtc) -> T) -> Option<T> {
        let rtc = self.link.rtc()?;
        let done = contained(faults, || f(rtc));
        if done.is_none() {
            self.link = Link::Faulted;
        }
        done
    }
}

struct Call {
    members: Vec<MemberId>,
}

pub struct Pons {
    config: PonsConfig,
    crypto: Arc<CryptoProvider>,
    cert: DtlsCert,
    members: MemberMap<Member>,
    calls: HashMap<CallKey, Call>,
    by_ufrag: HashMap<String, MemberId>,
    by_addr: HashMap<SocketAddr, MemberId>,
    by_token: HashMap<[u8; 16], MemberId>,
    native_out: VecDeque<(MemberId, Vec<u8>)>,
    native_gone: Vec<MemberId>,
    budget: Budget,
    counters: Counters,
    transmits: VecDeque<(SocketAddr, Vec<u8>)>,
    /// Members to poll, each at most once (see `Member::dirty`).
    dirty: Vec<MemberId>,
    #[cfg(feature = "hostile")]
    hostile: crate::hostile::HostileState,
    next_member: u64,
}

fn random_bytes<const N: usize>() -> Result<[u8; N], PonsError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| PonsError::Random)?;
    Ok(b)
}

fn ice_token(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The relay's self-signed DTLS certificate, on ECDSA P-384: dimpl's
/// `generate_certificate` hardcodes P-256, and the deployment rule is no
/// P-256 anywhere (Chrome stops trusting P-256 CA keys on 15 March 2027;
/// WebRTC certificates are authenticated by their SDP fingerprint, not by
/// a chain, so the curve is the relay's choice). dimpl's aws-lc-rs backend
/// signs and verifies ecdsa_secp384r1_sha384, and both Chrome (BoringSSL)
/// and Firefox (NSS) accept it in DTLS 1.2 (RFC 8422; the P-256 mandate of
/// RFC 8827 §6.5 is an interoperability minimum, not an exclusion). Same
/// rcgen and backend as dimpl: no new crypto.
fn dtls_certificate() -> Result<DtlsCert, PonsError> {
    use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, PKCS_ECDSA_P384_SHA384};
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|_| PonsError::Crypto)?;
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|_| PonsError::Crypto)?;
    let mut name = DistinguishedName::new();
    name.push(DnType::OrganizationName, "DTLS".to_string());
    name.push(DnType::CommonName, "DTLS Peer".to_string());
    params.distinguished_name = name;
    params.is_ca = IsCa::NoCa;
    // A random serial: Firefox refuses two certificates with the same
    // issuer and serial, even across processes (str0m#517).
    params.serial_number = Some(random_bytes::<16>()?.to_vec().into());
    // Validity: the certificate is made when the process starts and never
    // rotated (changing it mid-call would change the fingerprint and drop
    // the members). One year, as dimpl does, covers any process uptime; the
    // one-hour backdating absorbs clock skew between relay and browsers.
    // rcgen's defaults (1975-01-01 to 4096-01-01) are not relied on.
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(365);
    let cert = params.self_signed(&key_pair).map_err(|_| PonsError::Crypto)?;
    Ok(DtlsCert { certificate: cert.der().to_vec(), private_key: key_pair.serialize_der() })
}

fn track_kind(kind: MediaKind) -> TrackKind {
    if kind == MediaKind::Audio {
        TrackKind::Audio
    } else {
        TrackKind::Video
    }
}

impl Pons {
    pub fn new(config: PonsConfig) -> Result<Self, PonsError> {
        let provider = Arc::new(str0m::crypto::from_feature_flags());
        // One certificate for the process: every member talks to the same
        // relay anyway, and generating a P-384 key per join costs CPU.
        let cert = dtls_certificate()?;
        Ok(Self {
            budget: Budget::new(config.budget_kbps),
            config,
            crypto: provider,
            cert,
            members: MemberMap::default(),
            calls: HashMap::new(),
            by_ufrag: HashMap::new(),
            by_addr: HashMap::new(),
            by_token: HashMap::new(),
            native_out: VecDeque::new(),
            native_gone: Vec::new(),
            counters: Counters::default(),
            transmits: VecDeque::new(),
            dirty: Vec::new(),
            #[cfg(feature = "hostile")]
            hostile: crate::hostile::HostileState::default(),
            next_member: 1,
        })
    }

    #[must_use]
    pub fn counters(&self) -> Counters {
        Counters { budget_used_kbps: self.budget.used(), members: self.members.len() as u64, ..self.counters }
    }

    fn rtc_config(&self, creds: IceCreds) -> RtcConfig {
        Rtc::builder()
            .set_ice_lite(true)
            .set_rtp_mode(true)
            .set_local_ice_credentials(creds)
            .set_crypto_provider(self.crypto.clone())
            .set_dtls_cert(self.cert.clone())
            .clear_codecs()
            .enable_opus(true, false)
            .enable_vp9(true)
            .enable_av1(true)
            .clear_extension_map()
            .set_extension(1, str0m::rtp::Extension::RtpMid)
            .set_extension(2, str0m::rtp::Extension::RtpStreamId)
            .set_extension(3, str0m::rtp::Extension::RepairedRtpStreamId)
            // Transport-wide feedback lets each sender's bandwidth estimate
            // grow; without it browsers keep their upper simulcast layers off.
            .set_extension(4, str0m::rtp::Extension::TransportSequenceNumber)
            .set_stats_interval(None)
            .set_send_buffer_audio(64)
            .set_send_buffer_video(256)
            .set_sctp_max_buffered_amount(4 * MAX_CHANNEL_MESSAGE)
    }

    /// Lets a member of `call` in, if the call, the relay and the budget
    /// have room. The Studio calls this after the member paid its token.
    pub fn admit(&mut self, call: CallKey, peer: PeerNo, media: MediaMask, now: Instant) -> Result<Admitted, PonsError> {
        let cost = self.reserve_join(call, peer, media, now)?;
        let rtc = random_bytes::<12>().and_then(|u| Ok((u, random_bytes::<24>()?))).and_then(|(ufrag, pass)| {
            let creds = IceCreds { ufrag: ice_token(&ufrag), pass: ice_token(&pass) };
            let mut rtc = self.rtc_config(creds.clone()).build(now);
            let local = Candidate::host(self.config.public_addr, "udp").map_err(|_| PonsError::Config)?;
            rtc.add_local_candidate(local).ok_or(PonsError::Config)?;
            Ok((rtc, creds.ufrag))
        });
        let (rtc, ufrag) = match rtc {
            Ok(r) => r,
            Err(e) => {
                self.budget.release(cost);
                return Err(e);
            }
        };
        let id = self.insert_member(call, peer, media, cost, Link::WebRtc(Box::new(rtc)), ufrag.clone(), now);
        self.by_ufrag.insert(ufrag, id);
        Ok(Admitted { member: id })
    }

    /// Admits an app member on the `NativeTor` stream type, on the same
    /// limits and budget. It attaches with the returned token, which the
    /// Studio passes on inside its Noise channel.
    pub fn admit_native(
        &mut self,
        call: CallKey,
        peer: PeerNo,
        media: MediaMask,
        now: Instant,
    ) -> Result<(Admitted, NativeToken), PonsError> {
        let cost = self.reserve_join(call, peer, media, now)?;
        let token = match (random_bytes::<16>(), random_bytes::<16>()) {
            (Ok(id), Ok(secret)) => NativeToken { id, secret },
            _ => {
                self.budget.release(cost);
                return Err(PonsError::Random);
            }
        };
        let link = Link::Native(Native { token: token.clone(), tracks: HashMap::new() });
        let id = self.insert_member(call, peer, media, cost, link, String::new(), now);
        self.by_token.insert(token.id, id);
        Ok((Admitted { member: id }, token))
    }

    /// Lets a member admitted without video send a screen: each other
    /// member of the call receives it at the lowest layer, charged now. A
    /// member admitted with video already may (its second video line).
    pub fn admit_screen(&mut self, member: MemberId) -> Result<(), PonsError> {
        let Some(m) = self.members.get(&member) else { return Err(PonsError::UnknownMember) };
        if m.sends.video {
            return Ok(());
        }
        let others = self.calls.get(&m.call).map_or(0, |c| c.members.len().saturating_sub(1));
        let cost = u64::from(stream_kbps(true, Layer::LOW)) * others as u64;
        if !self.budget.reserve(cost) {
            self.counters.refused_capacity += 1;
            return Err(PonsError::CapacityFull);
        }
        if let Some(m) = self.members.get_mut(&member) {
            m.sends.video = true;
            m.reserved_kbps += cost;
        }
        Ok(())
    }

    /// Checks the limits and reserves the join's cost in the budget.
    fn reserve_join(&mut self, call: CallKey, peer: PeerNo, media: MediaMask, now: Instant) -> Result<u64, PonsError> {
        self.expire(now);
        let in_call = self.calls.get(&call).map_or(0, |c| c.members.len());
        if in_call == 0 && self.calls.len() >= self.config.max_calls {
            self.counters.refused_capacity += 1;
            return Err(PonsError::CapacityFull);
        }
        if self.members.len() >= self.config.max_members {
            self.counters.refused_capacity += 1;
            return Err(PonsError::CapacityFull);
        }
        if in_call >= self.config.max_members_per_call {
            self.counters.refused_session_full += 1;
            return Err(PonsError::SessionFull);
        }
        let others = self.calls.get(&call).map(|c| c.members.as_slice()).unwrap_or_default();
        if others.iter().any(|m| self.members.get(m).is_some_and(|m| m.peer == peer)) {
            self.counters.refused_duplicate_peer += 1;
            return Err(PonsError::DuplicatePeer);
        }
        // What the others said they send, negotiated or not yet: counting
        // only flowing streams would let a burst of joins pass before the
        // first offers.
        let (mut audio, mut video) = (0u32, 0u32);
        for m in others.iter().filter_map(|m| self.members.get(m)) {
            audio += u32::from(m.sends.audio);
            video += u32::from(m.sends.video);
        }
        let cost = join_kbps(media, in_call as u32, audio, video);
        if !self.budget.reserve(cost) {
            self.counters.refused_capacity += 1;
            return Err(PonsError::CapacityFull);
        }
        Ok(cost)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_member(
        &mut self,
        call: CallKey,
        peer: PeerNo,
        sends: MediaMask,
        cost: u64,
        link: Link,
        ufrag: String,
        now: Instant,
    ) -> MemberId {
        let id = MemberId(self.next_member);
        self.next_member += 1;
        self.members.insert(
            id,
            Member {
                call,
                peer,
                sends,
                link,
                ufrag,
                admitted_at: now,
                negotiated: false,
                connected: false,
                reserved_kbps: cost,
                channel: None,
                sources: HashMap::new(),
                send_video: Vec::new(),
                slots: Vec::new(),
                roster: VecDeque::new(),
                addrs: VecDeque::new(),
                next_timeout: now,
                dirty: true,
            },
        );
        self.dirty.push(id);
        self.calls.entry(call).or_insert_with(|| Call { members: Vec::new() }).members.push(id);
        id
    }

    /// Answers the member's one offer. A second offer is refused: slots
    /// make renegotiation unnecessary, and accepting it would let a member
    /// swap its tracks under the receivers' feet.
    pub fn accept_offer(&mut self, member: MemberId, offer: &str) -> Result<String, PonsError> {
        let m = self.members.get_mut(&member).ok_or(PonsError::UnknownMember)?;
        if m.negotiated || m.link.rtc().is_none() {
            self.counters.refused_offers += 1;
            return Err(PonsError::AlreadyNegotiated);
        }
        if let Err(e) = check_offer(offer) {
            self.counters.refused_offers += 1;
            return Err(e);
        }
        let answered = m.session(&mut self.counters.stack_faults, |rtc| {
            let parsed = SdpOffer::from_sdp_string(offer).ok()?;
            // Receive-only m-lines of the offer are the member's slots.
            let receive_only: Vec<Mid> =
                parsed.media_lines.iter().filter(|l| l.direction() == Direction::RecvOnly).map(|l| l.mid()).collect();
            let send_only: Vec<Mid> =
                parsed.media_lines.iter().filter(|l| l.direction() == Direction::SendOnly).map(|l| l.mid()).collect();
            let answer = rtc.sdp_api().accept_offer(parsed).ok()?.to_sdp_string();
            let slots: Vec<Slot> = receive_only
                .into_iter()
                .filter_map(|mid| rtc.media(mid).map(|media| (mid, track_kind(media.kind()))))
                .map(|(mid, kind)| Slot { mid, kind, feed: None, last_seq: None, last_ts: 0, last_at: None })
                .collect();
            let send_video: Vec<Mid> =
                send_only.into_iter().filter(|mid| rtc.media(*mid).is_some_and(|x| x.kind() == MediaKind::Video)).collect();
            Some((answer, slots, send_video))
        });
        let Some((answer, slots, send_video)) = answered.flatten() else {
            self.counters.refused_offers += 1;
            return Err(PonsError::SdpParse);
        };
        m.send_video = send_video;
        m.slots = slots;
        m.negotiated = true;
        if !m.dirty {
            m.dirty = true;
            self.dirty.push(member);
        }
        self.slot_existing_streams(member);
        Ok(answer)
    }

    /// Gives a member that just became able to receive a slot for every
    /// stream already flowing in its call.
    fn slot_existing_streams(&mut self, member: MemberId) {
        let Some(call) = self.members.get(&member).map(|m| m.call) else { return };
        let existing: Vec<(MemberId, Mid)> = self.calls.get(&call).map_or_else(Vec::new, |c| {
            c.members
                .iter()
                .filter(|o| **o != member)
                .filter_map(|o| self.members.get(o).map(|om| (o, om)))
                .flat_map(|(o, om)| om.sources.keys().map(move |mid| (*o, *mid)))
                .collect()
        });
        for (owner, mid) in existing {
            self.assign_slot(member, owner, mid);
        }
    }

    /// Roster lines waiting for `member`.
    pub fn take_roster(&mut self, member: MemberId) -> Vec<RosterLine> {
        self.members.get_mut(&member).map(|m| m.roster.drain(..).collect()).unwrap_or_default()
    }

    /// Applies a receiver's layer choices. An upgrade past the budget is
    /// refused and the stream stays on its layer.
    pub fn select_layers(&mut self, member: MemberId, choices: &[(StreamId, LayerChoice)]) -> Result<(), PonsError> {
        let m = self.members.get_mut(&member).ok_or(PonsError::UnknownMember)?;
        let mut refused = false;
        for (stream, choice) in choices {
            let Some(slot) = m.slots.iter_mut().find(|s| s.feed.as_ref().is_some_and(|f| f.stream == *stream)) else {
                self.counters.unknown_stream += 1;
                continue;
            };
            let Some(feed) = slot.feed.as_mut() else { continue };
            let video = slot.kind == TrackKind::Video;
            let cost = |c: LayerChoice| match c {
                LayerChoice::Off => 0,
                LayerChoice::Layer(l) => u64::from(stream_kbps(video, l)),
            };
            let (old, new) = (cost(feed.layer), cost(*choice));
            if new > old {
                if !self.budget.reserve(new - old) {
                    self.counters.refused_capacity += 1;
                    refused = true;
                    continue;
                }
                m.reserved_kbps += new - old;
            } else {
                self.budget.release(old - new);
                m.reserved_kbps -= (old - new).min(m.reserved_kbps);
            }
            feed.layer = *choice;
        }
        if refused {
            Err(PonsError::CapacityFull)
        } else {
            Ok(())
        }
    }

    /// Removes a member: its streams leave every slot they fed.
    pub fn leave(&mut self, member: MemberId) {
        let Some(m) = self.members.remove(&member) else { return };
        self.budget.release(m.reserved_kbps);
        self.by_ufrag.remove(&m.ufrag);
        if let Link::Native(n) = &m.link {
            self.by_token.remove(&n.token.id);
            self.native_gone.push(member);
        }
        for a in &m.addrs {
            self.by_addr.remove(a);
        }
        if let Some(call) = self.calls.get_mut(&m.call) {
            call.members.retain(|o| *o != member);
            if call.members.is_empty() {
                self.calls.remove(&m.call);
            }
        }
        let others: Vec<MemberId> = self.calls.get(&m.call).map(|c| c.members.clone()).unwrap_or_default();
        for o in others {
            let Some(om) = self.members.get_mut(&o) else { continue };
            for source in om.sources.values_mut() {
                source.fanout.retain(|(r, _)| *r != member);
            }
            for slot in &mut om.slots {
                if let Some(feed) = slot.feed.take_if(|f| f.owner == member) {
                    if om.roster.len() < MAX_ROSTER_BACKLOG {
                        om.roster.push_back(RosterLine::Removed { stream: feed.stream });
                    } else {
                        self.counters.roster_dropped += 1;
                    }
                }
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        let stale: Vec<MemberId> = self
            .members
            .iter()
            .filter(|(_, m)| !m.link.is_alive() || (!m.connected && now.duration_since(m.admitted_at) > CONNECT_TIMEOUT))
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            self.counters.expired += 1;
            self.leave(id);
        }
    }

    /// One datagram from the socket. `source` is used to route the next
    /// datagrams of the same member and nothing else. Returns when the
    /// members of the call it touched need [`Self::handle_timeout`] next.
    pub fn receive(&mut self, now: Instant, source: SocketAddr, contents: &[u8]) -> Option<Instant> {
        if contents.len() > MAX_DATAGRAM {
            self.counters.oversize += 1;
            return None;
        }
        let Some(Ok(datagram)) = contained(&mut self.counters.stack_faults, || DatagramRecv::try_from(contents)) else {
            self.counters.malformed += 1;
            return None;
        };
        let member = match self.by_addr.get(&source) {
            Some(m) => *m,
            None => self.stun_member(contents)?,
        };
        let m = self.members.get_mut(&member)?;
        let input = Input::Receive(
            now,
            Receive { proto: Protocol::Udp, source, destination: self.config.public_addr, contents: datagram },
        );
        let taken = m.session(&mut self.counters.stack_faults, |rtc| {
            rtc.accepts(&input).then(|| {
                let is_stun = StunMessage::parse(contents).is_ok();
                rtc.handle_input(input).map(|()| is_stun)
            })
        })?;
        let Some(taken) = taken else {
            self.counters.not_accepted += 1;
            return None;
        };
        let Ok(is_stun) = taken else {
            self.counters.rejected_input += 1;
            return None;
        };
        // The source is remembered only once str0m took a STUN request that
        // carries this member's ICE password (integrity is checked inside).
        if is_stun && !m.addrs.contains(&source) && !self.by_addr.contains_key(&source) {
            if m.addrs.len() >= MAX_ADDRS_PER_MEMBER {
                if let Some(old) = m.addrs.pop_front() {
                    self.by_addr.remove(&old);
                }
            }
            m.addrs.push_back(source);
            self.by_addr.insert(source, member);
        }
        if !m.dirty {
            m.dirty = true;
            self.dirty.push(member);
        }
        Some(self.drive(now))
    }

    fn stun_member(&mut self, contents: &[u8]) -> Option<MemberId> {
        let Some(Ok(stun)) = contained(&mut self.counters.stack_faults, || StunMessage::parse(contents)) else {
            self.counters.unknown_source += 1;
            return None;
        };
        let local = stun.split_username().map(|(local, _)| local);
        match local.and_then(|u| self.by_ufrag.get(u)) {
            Some(id) => Some(*id),
            None => {
                self.counters.stun_unknown_user += 1;
                None
            }
        }
    }

    /// Timers of every member; returns when to call again.
    pub fn handle_timeout(&mut self, now: Instant) -> Instant {
        // Only sessions whose own timer is due: feeding every member on any
        // timer made each tick cost the whole relay. Native members have none.
        for (id, m) in &mut self.members {
            if !matches!(m.link, Link::WebRtc(_)) {
                continue;
            }
            if m.next_timeout <= now {
                if let Some(Err(_)) = m.session(&mut self.counters.stack_faults, |rtc| rtc.handle_input(Input::Timeout(now))) {
                    self.counters.rejected_input += 1;
                }
                if !m.dirty {
                    m.dirty = true;
                    self.dirty.push(*id);
                }
            }
        }
        self.expire(now);
        self.drive(now);
        let mut next = now + TIMER_TICK;
        for m in self.members.values().filter(|m| matches!(m.link, Link::WebRtc(_))) {
            next = next.min(m.next_timeout);
        }
        if self.dirty.is_empty() {
            next
        } else {
            now
        }
    }

    pub(crate) fn count_send_error(&mut self) {
        self.counters.send_errors += 1;
    }

    pub(crate) fn count_send_call(&mut self) {
        self.counters.send_calls += 1;
    }

    pub(crate) fn count_recv_call(&mut self) {
        self.counters.recv_calls += 1;
    }

    /// Next datagram for the socket.
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        self.transmits.pop_front()
    }

    /// Polls the queued members until each waits on a timer, forwarding
    /// what comes out; returns the earliest timer among them.
    fn drive(&mut self, now: Instant) -> Instant {
        let mut next = now + TIMER_TICK;
        for _ in 0..MAX_DRIVE_POLLS {
            let Some(id) = self.dirty.pop() else { return next };
            if let Some(t) = self.poll_member(id) {
                next = next.min(t);
            }
        }
        now
    }

    fn poll_member(&mut self, id: MemberId) -> Option<Instant> {
        if let Some(m) = self.members.get_mut(&id) {
            m.dirty = false;
        }
        loop {
            let m = self.members.get_mut(&id)?;
            if !m.link.rtc()?.is_alive() {
                return None;
            }
            let output = match m.session(&mut self.counters.stack_faults, Rtc::poll_output)? {
                Ok(o) => o,
                Err(_) => {
                    self.counters.rejected_input += 1;
                    m.link.rtc()?.disconnect();
                    return None;
                }
            };
            match output {
                Output::Timeout(t) => {
                    if let Some(m) = self.members.get_mut(&id) {
                        m.next_timeout = t;
                    }
                    return Some(t);
                }
                Output::Transmit(t) => {
                    if self.transmits.len() < MAX_PENDING_TRANSMITS {
                        self.transmits.push_back((t.destination, t.contents.into()));
                    } else {
                        self.counters.transmit_dropped += 1;
                    }
                }
                Output::Event(e) => self.on_event(id, e),
            }
        }
    }

    fn on_event(&mut self, id: MemberId, event: Event) {
        let Some(m) = self.members.get_mut(&id) else { return };
        match event {
            Event::Connected => m.connected = true,
            Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                if let Some(rtc) = m.link.rtc() {
                    rtc.disconnect();
                }
            }
            Event::RtpPacket(packet) => self.forward_rtp(id, &packet),
            Event::ChannelOpen(channel, _) => m.channel = Some(channel),
            Event::ChannelData(data) => {
                if data.data.len() > MAX_CHANNEL_MESSAGE {
                    self.counters.channel_oversize += 1;
                } else {
                    self.forward_channel(id, &data.data);
                }
            }
            Event::KeyframeRequest(req) => {
                self.request_keyframe(id, |s| s.mid == req.mid, req.kind);
            }
            _ => {}
        }
    }

    fn add_source(&mut self, from: MemberId, mid: Mid) {
        let Ok(stream) = random_bytes::<4>().map(|b| StreamId(u32::from_be_bytes(b))) else {
            self.counters.random_failures += 1;
            return;
        };
        let Some(m) = self.members.get_mut(&from) else { return };
        let screen = m.send_video.get(1) == Some(&mid);
        let (kind, rids) = match &mut m.link {
            Link::WebRtc(rtc) => {
                let Some(media) = rtc.media(mid) else { return };
                let rids = match media.rids_rx() {
                    Rids::Specific(rids) => rids.clone(),
                    _ => Vec::new(),
                };
                (track_kind(media.kind()), rids)
            }
            Link::Native(n) => {
                let Some(t) = n.tracks.get(&mid) else { return };
                (t.kind, Vec::new())
            }
            Link::Faulted => return,
        };
        let source = Source { stream, kind, screen, rids, layer_seen: [None; LAYERS], fanout: Vec::new() };
        m.sources.insert(mid, source);
        let others: Vec<MemberId> =
            self.calls.get(&m.call).map(|c| c.members.iter().copied().filter(|o| *o != from).collect()).unwrap_or_default();
        for o in others {
            self.assign_slot(o, from, mid);
        }
    }

    /// Gives `receiver` a free slot for the stream `owner` sends on `mid`.
    /// A native receiver gets a new virtual slot.
    fn assign_slot(&mut self, receiver: MemberId, owner: MemberId, mid: Mid) {
        let Some((stream, kind, screen, peer)) =
            self.members.get(&owner).and_then(|o| o.sources.get(&mid).map(|s| (s.stream, s.kind, s.screen, o.peer)))
        else {
            return;
        };
        let Some(r) = self.members.get_mut(&receiver) else { return };
        if !r.negotiated || r.slots.iter().any(|s| s.feed.as_ref().is_some_and(|f| f.stream == stream)) {
            return;
        }
        if matches!(r.link, Link::Native(_)) && !r.slots.iter().any(|s| s.kind == kind && s.feed.is_none()) {
            if r.slots.len() >= MAX_NATIVE_SLOTS {
                self.counters.no_free_slot += 1;
                return;
            }
            let mid = Mid::from(format!("s{}", r.slots.len()).as_str());
            r.slots.push(Slot { mid, kind, feed: None, last_seq: None, last_ts: 0, last_at: None });
        }
        let Some(index) = r.slots.iter().position(|s| s.kind == kind && s.feed.is_none()) else {
            self.counters.no_free_slot += 1;
            return;
        };
        let slot = &mut r.slots[index];
        slot.feed = Some(Feed {
            owner,
            source_mid: mid,
            stream,
            layer: LayerChoice::Layer(Layer::LOW),
            from_ssrc: None,
            sent_layer: None,
            seq_offset: 0,
            ts_offset: 0,
            pt_map: None,
        });
        let line = RosterLine::Added { stream, owner: peer, kind, screen, slot: slot.mid.to_string() };
        if r.roster.len() < MAX_ROSTER_BACKLOG {
            r.roster.push_back(line);
        } else {
            self.counters.roster_dropped += 1;
        }
        if let Some(source) = self.members.get_mut(&owner).and_then(|o| o.sources.get_mut(&mid)) {
            source.fanout.push((receiver, index));
        }
        // The receiver's decoder starts on a keyframe: ask the owner for one
        // now rather than wait for the receiver's own request.
        if kind == TrackKind::Video {
            self.request_keyframe(receiver, |s| s.feed.as_ref().is_some_and(|f| f.stream == stream), KeyframeRequestKind::Pli);
        }
    }

    /// Asks the sender feeding the receiver's slot that `which` picks for a
    /// key frame.
    fn request_keyframe(&mut self, receiver: MemberId, which: impl Fn(&Slot) -> bool, kind: KeyframeRequestKind) {
        let Some(feed) = self.members.get(&receiver).and_then(|m| m.slots.iter().find(|s| which(s))).and_then(|s| s.feed.as_ref())
        else {
            return;
        };
        let LayerChoice::Layer(chosen) = feed.layer else { return };
        let layer = feed.sent_layer.unwrap_or(chosen);
        let (owner, mid) = (feed.owner, feed.source_mid);
        self.request_layer_keyframe(owner, mid, layer, kind);
    }

    fn forward_rtp(&mut self, from: MemberId, packet: &RtpPacket) {
        let Some(sender) = self.members.get_mut(&from) else { return };
        let Some(rtc) = sender.link.rtc() else { return };
        let ssrc = packet.header.ssrc;
        let Some((mid, rid)) = rtc.direct_api().stream_rx(&ssrc).map(|rx| (rx.mid(), rx.rid())) else {
            self.counters.unknown_stream += 1;
            return;
        };
        // A sending line becomes a stream at its first packet, so lines that
        // never send (a screen not shared, a microphone muted from the
        // start) take no receive slot from the others.
        // A member sends only the media it was admitted (and charged) for:
        // a viewer of a broadcast or a listener of a room sends nothing.
        if !sender.sources.contains_key(&mid) {
            let sends = sender.sends;
            let allowed = rtc.media(mid).is_some_and(|m| {
                matches!(m.direction(), Direction::RecvOnly | Direction::SendRecv)
                    && if m.kind() == MediaKind::Audio { sends.audio } else { sends.video }
            });
            if !allowed {
                self.counters.refused_sources += 1;
                return;
            }
            self.add_source(from, mid);
        }
        let Some(source) = self.members.get(&from).and_then(|m| m.sources.get(&mid)) else {
            self.counters.unknown_stream += 1;
            return;
        };
        let layer = match rid {
            None => Some(Layer::LOW),
            Some(rid) => source.rids.iter().position(|r| *r == rid).and_then(|i| u8::try_from(i).ok()).and_then(Layer::new),
        };
        let Some(layer) = layer else {
            self.counters.unknown_stream += 1;
            return;
        };
        let unit = Unit {
            stream: source.stream,
            layer,
            ssrc,
            seq: *packet.seq_no,
            timestamp: packet.header.timestamp,
            marker: packet.header.marker,
            at: packet.timestamp,
            payload: packet.payload.clone(),
            origin: Origin::Rtp(packet.header.payload_type),
        };
        self.deliver(from, mid, &unit);
    }

    /// Sends one packet or frame of `from`'s stream on `mid` to every
    /// receiver that takes it at its layer, renumbered onto the receiver's
    /// slot.
    fn deliver(&mut self, from: MemberId, mid: Mid, unit: &Unit) {
        #[cfg(feature = "hostile")]
        if let Some(fault) = self.hostile.fault.take() {
            self.deliver_hostile(fault, from, mid, unit);
            self.hostile.fault = Some(fault);
            return;
        }
        let Some(source) = self.members.get_mut(&from).and_then(|m| m.sources.get_mut(&mid)) else { return };
        // Taken out for the loop and put back: the receivers live in the
        // same map as the sender.
        let fanout = std::mem::take(&mut source.fanout);
        let video = source.kind == TrackKind::Video;
        if let Some(seen) = source.layer_seen.get_mut(usize::from(unit.layer.index())) {
            *seen = Some(unit.at);
        }
        let active = source.layer_seen.map(|seen| seen.is_some_and(|t| unit.at.saturating_duration_since(t) < LAYER_ACTIVE));
        if video {
            self.counters.rtp_in_video += 1;
        } else {
            self.counters.rtp_in_audio += 1;
        }
        let mut switched = false;
        let mut params: Option<PayloadParams> = None;
        let src_seq = unit.seq as i64;
        for &(r, index) in &fanout {
            let Some(rm) = self.members.get_mut(&r) else { continue };
            let Some(slot) = rm.slots.get_mut(index) else { continue };
            let Some(feed) = slot.feed.as_mut().filter(|f| f.stream == unit.stream) else { continue };
            let wanted = match feed.layer {
                LayerChoice::Off => false,
                LayerChoice::Layer(l) => effective_layer(usize::from(l.index()), active) == Some(usize::from(unit.layer.index())),
            };
            if !wanted {
                self.counters.layer_skipped += 1;
                continue;
            }
            if feed.from_ssrc != Some(unit.ssrc) {
                // New origin (first packet, or another layer): continue the
                // receiver's numbering where it stopped.
                let next_seq = slot.last_seq.map_or(1, |s| s + 1) as i64;
                feed.seq_offset = next_seq - src_seq;
                if feed.from_ssrc.is_none() {
                    feed.ts_offset = slot.last_ts.wrapping_add(3_000).wrapping_sub(unit.timestamp);
                } else {
                    // Another layer: each simulcast encoding has its own
                    // random RTP timestamp base, so the timestamps go on
                    // from the receiver's last one by the time elapsed. Kept
                    // as they were, a jump of up to 2^31 ticks makes the
                    // receiver's decoder hold every frame: a black tile.
                    let elapsed = slot.last_at.map_or(0, |t| unit.at.saturating_duration_since(t).as_millis() as u64);
                    let ticks = (elapsed.min(60_000) * RTP_VIDEO_CLOCK_KHZ).max(1) as u32;
                    let rebased = slot.last_ts.wrapping_add(ticks).wrapping_sub(unit.timestamp);
                    if (unit.timestamp.wrapping_add(feed.ts_offset).wrapping_sub(slot.last_ts) as i32).unsigned_abs() > 90_000 {
                        self.counters.layer_ts_rebased += 1;
                    }
                    feed.ts_offset = rebased;
                    self.counters.layer_switches += 1;
                    // The receiver needs a keyframe of the new layer.
                    switched = true;
                }
                feed.from_ssrc = Some(unit.ssrc);
                feed.sent_layer = Some(unit.layer);
            }
            let out_seq = src_seq + feed.seq_offset;
            if out_seq <= 0 {
                self.counters.unknown_stream += 1;
                continue;
            }
            let out_seq = out_seq as u64;
            let out_ts = unit.timestamp.wrapping_add(feed.ts_offset);
            let cached = feed.pt_map;
            if slot.last_seq.is_none_or(|l| out_seq > l) {
                slot.last_seq = Some(out_seq);
                slot.last_ts = out_ts;
                slot.last_at = Some(unit.at);
            }
            let (slot_mid, slot_kind) = (slot.mid, slot.kind);
            if let Link::Native(_) = rm.link {
                let flags = if matches!(unit.origin, Origin::Rtp(_)) { FLAG_PACKET } else { 0 }
                    | if unit.marker { FLAG_MARKER } else { 0 };
                let record = Down::Frame {
                    stream: unit.stream,
                    layer: unit.layer.index(),
                    flags,
                    seq: out_seq as u16,
                    timestamp: out_ts,
                    payload: unit.payload.clone(),
                };
                self.push_native(r, record.encode());
                self.counters.rtp_forwarded += 1;
                continue;
            }
            let out_pt = match unit.origin {
                Origin::Rtp(pt) => match cached {
                    Some((from_pt, to_pt)) if from_pt == pt => Some(to_pt),
                    _ => {
                        if params.is_none() {
                            params = self.members.get(&from).and_then(|s| match &s.link {
                                Link::WebRtc(rtc) => rtc.codec_config().params().iter().find(|p| p.pt() == pt).copied(),
                                Link::Native(_) | Link::Faulted => None,
                            });
                        }
                        let Some(rm) = self.members.get_mut(&r) else { continue };
                        let to_pt = params.and_then(|p| rm.link.rtc()?.codec_config().match_params(p)).map(|p| p.pt());
                        if let (Some(to_pt), Some(feed)) = (to_pt, rm.slots.get_mut(index).and_then(|s| s.feed.as_mut())) {
                            feed.pt_map = Some((pt, to_pt));
                        }
                        to_pt
                    }
                },
                Origin::NativeAudio => self
                    .members
                    .get_mut(&r)
                    .and_then(|rm| rm.link.rtc())
                    .and_then(|rtc| rtc.codec_config().params().iter().find(|p| p.spec().codec == Codec::Opus).map(|p| p.pt())),
                // A browser expects codec-packetized video (VP9/AV1
                // descriptors) that Pons cannot build from an opaque frame.
                Origin::NativeVideo => {
                    self.counters.native_video_to_webrtc += 1;
                    continue;
                }
            };
            let Some(out_pt) = out_pt else {
                self.counters.unknown_codec += 1;
                continue;
            };
            let Some(rm) = self.members.get_mut(&r) else { continue };
            let write = RtpWrite::new(out_pt, SeqNo::from(out_seq), out_ts, unit.at, unit.payload.clone())
                .marker(unit.marker)
                .nackable(slot_kind == TrackKind::Video);
            let written = rm.session(&mut self.counters.stack_faults, |rtc| {
                rtc.direct_api().stream_tx_by_mid(slot_mid, None).map(|tx| tx.write_rtp(write))
            });
            let Some(written) = written else { continue };
            if written.is_none() {
                self.counters.no_free_slot += 1;
                continue;
            }
            self.counters.rtp_forwarded += 1;
            if slot_kind == TrackKind::Video {
                self.counters.rtp_forwarded_video += 1;
            }
            if !rm.dirty {
                rm.dirty = true;
                self.dirty.push(r);
            }
        }
        if let Some(source) = self.members.get_mut(&from).and_then(|m| m.sources.get_mut(&mid)) {
            source.fanout = fanout;
        }
        if switched {
            self.request_layer_keyframe(from, mid, unit.layer, KeyframeRequestKind::Pli);
        }
    }

    /// Asks `owner` for a keyframe of `layer` of its stream on `mid`.
    fn request_layer_keyframe(&mut self, owner: MemberId, mid: Mid, layer: Layer, kind: KeyframeRequestKind) {
        let Some(o) = self.members.get_mut(&owner) else { return };
        let rid = o.sources.get(&mid).and_then(|s| s.rids.get(usize::from(layer.index())).copied());
        self.counters.keyframes_requested += 1;
        let record = match &mut o.link {
            Link::WebRtc(rtc) => {
                if let Some(rx) = rtc.direct_api().stream_rx_by_mid(mid, rid) {
                    rx.request_keyframe(kind);
                }
                if !o.dirty {
                    o.dirty = true;
                    self.dirty.push(owner);
                }
                None
            }
            Link::Native(n) => n.tracks.get(&mid).map(|t| Down::Keyframe { track: t.track, layer: layer.index() }.encode()),
            Link::Faulted => None,
        };
        if let Some(record) = record {
            self.push_native(owner, record);
        }
    }

    fn forward_channel(&mut self, from: MemberId, data: &[u8]) {
        #[cfg(feature = "hostile")]
        if let Some(fault) = self.hostile.fault.take() {
            self.forward_channel_hostile(fault, from, data);
            self.hostile.fault = Some(fault);
            return;
        }
        self.forward_channel_as(from, data, None);
    }

    /// Relays `data` from `from` as sent by `peer` (the true sender when
    /// `None`); only a hostile test relay names anyone else.
    fn forward_channel_as(&mut self, from: MemberId, data: &[u8], peer: Option<PeerNo>) {
        let Some(sender) = self.members.get(&from) else { return };
        // Statements come only from members that send media: a viewer must
        // not reach every other viewer of a broadcast.
        if sender.sends == MediaMask::default() {
            self.counters.channel_refused += 1;
            return;
        }
        let peer = peer.unwrap_or(sender.peer);
        // The relay, not the sender, says who sent it.
        let mut message = Vec::with_capacity(4 + data.len());
        message.extend_from_slice(&peer.0.to_be_bytes());
        message.extend_from_slice(data);
        let Some(call) = self.calls.get(&sender.call) else { return };
        for &r in &call.members {
            if r == from {
                continue;
            }
            let Some(rm) = self.members.get_mut(&r) else { continue };
            match rm.link {
                Link::WebRtc(_) => {
                    let Some(channel) = rm.channel else { continue };
                    let written = rm.session(&mut self.counters.stack_faults, |rtc| rtc.channel(channel).map(|mut c| c.write(true, &message)));
                    match written.flatten() {
                        None => continue,
                        Some(Ok(true)) => self.counters.channel_forwarded += 1,
                        Some(_) => self.counters.channel_dropped += 1,
                    }
                }
                Link::Faulted => continue,
                Link::Native(_) => {
                    if self.native_out.len() < MAX_PENDING_NATIVE {
                        self.native_out.push_back((r, Down::Channel { sender: peer, data: data.to_vec() }.encode()));
                        self.counters.channel_forwarded += 1;
                    } else {
                        self.counters.native_dropped += 1;
                    }
                    continue;
                }
            }
            if !rm.dirty {
                rm.dirty = true;
                self.dirty.push(r);
            }
        }
    }

    fn push_native(&mut self, member: MemberId, record: Vec<u8>) -> bool {
        if self.native_out.len() < MAX_PENDING_NATIVE {
            self.native_out.push_back((member, record));
            true
        } else {
            self.counters.native_dropped += 1;
            false
        }
    }

    /// A native connection presents its token. A token attaches once.
    pub fn attach_native(&mut self, token: &NativeToken) -> Result<MemberId, PonsError> {
        let found = self.by_token.get(&token.id).copied();
        let member = found.and_then(|id| {
            let m = self.members.get_mut(&id)?;
            match &m.link {
                Link::Native(n) if n.token.secret_matches(&token.secret) && !m.connected => {
                    m.connected = true;
                    m.negotiated = true;
                    Some(id)
                }
                _ => None,
            }
        });
        let Some(member) = member else {
            self.counters.native_refused += 1;
            return Err(PonsError::UnknownMember);
        };
        self.slot_existing_streams(member);
        Ok(member)
    }

    /// One record from an attached native member. A record that does not
    /// parse or breaks the rules closes the member: its stream is reliable,
    /// so a bad record is a bug or an attack, never line noise.
    pub fn native_record(&mut self, now: Instant, member: MemberId, kind: u8, body: &[u8]) -> Option<Instant> {
        self.members.get(&member)?;
        let ok = match Up::decode(kind, body) {
            Ok(up) => self.native_up(now, member, up),
            Err(_) => false,
        };
        if !ok {
            self.counters.native_malformed += 1;
            self.leave(member);
            return None;
        }
        Some(self.drive(now))
    }

    fn native_up(&mut self, now: Instant, member: MemberId, up: Up) -> bool {
        let Some(m) = self.members.get_mut(&member) else { return false };
        let Link::Native(n) = &mut m.link else { return false };
        match up {
            Up::Hello(_) => false,
            Up::Track { track, kind, layers } => {
                let allowed = match kind {
                    TrackKind::Audio => m.sends.audio && layers == 1,
                    TrackKind::Video => m.sends.video && (1..=Layer::MAX + 1).contains(&layers),
                };
                let mid = native_mid(track);
                if !allowed || n.tracks.len() >= MAX_TRACKS || n.tracks.contains_key(&mid) {
                    return false;
                }
                n.tracks.insert(mid, NativeTrack { track, kind, layers, sent: [0; Layer::MAX as usize + 1] });
                self.add_source(member, mid);
                true
            }
            Up::Frame { track, layer, timestamp, payload } => {
                let mid = native_mid(track);
                let Some(t) = n.tracks.get_mut(&mid) else { return false };
                // A sound frame goes on to browsers as it is, in one datagram.
                let most = if t.kind == TrackKind::Audio { MAX_PACKET } else { MAX_RECORD };
                if layer >= t.layers || payload.len() > most {
                    return false;
                }
                t.sent[usize::from(layer)] += 1;
                let (seq, kind) = (t.sent[usize::from(layer)], t.kind);
                let Some(stream) = m.sources.get(&mid).map(|s| s.stream) else { return false };
                let Some(layer_no) = Layer::new(layer) else { return false };
                let unit = Unit {
                    stream,
                    layer: layer_no,
                    // One numbering per layer, as one SSRC per simulcast layer.
                    ssrc: Ssrc::from(u32::from(layer)),
                    seq,
                    timestamp,
                    marker: true,
                    at: now,
                    payload: payload.into(),
                    origin: if kind == TrackKind::Audio { Origin::NativeAudio } else { Origin::NativeVideo },
                };
                self.deliver(member, mid, &unit);
                true
            }
            Up::Channel(data) => {
                if data.len() > MAX_CHANNEL_MESSAGE {
                    self.counters.channel_oversize += 1;
                } else {
                    self.forward_channel(member, &data);
                }
                true
            }
            Up::Keyframe { stream } => {
                self.request_keyframe(member, |s| s.feed.as_ref().is_some_and(|f| f.stream == stream), KeyframeRequestKind::Pli);
                true
            }
        }
    }

    /// The native connection of `member` closed.
    pub fn native_closed(&mut self, member: MemberId) {
        self.leave(member);
    }

    /// Next record for a native connection.
    pub fn poll_native(&mut self) -> Option<(MemberId, Vec<u8>)> {
        self.native_out.pop_front()
    }

    /// Native members that left: their connections are to be closed.
    pub fn take_native_gone(&mut self) -> Vec<MemberId> {
        std::mem::take(&mut self.native_gone)
    }

    pub(crate) fn count_native_dropped(&mut self) {
        self.counters.native_dropped += 1;
    }
}
#[cfg(feature = "hostile")]
impl Pons {
    /// Makes this relay tamper with what it forwards from now on.
    pub fn set_fault(&mut self, fault: Option<crate::hostile::Fault>) {
        self.hostile.fault = fault;
    }

    fn deliver_hostile(&mut self, fault: crate::hostile::Fault, from: MemberId, mid: Mid, unit: &Unit) {
        use crate::hostile::Fault;
        self.hostile.frames += 1;
        let n = self.hostile.frames;
        let video = self.members.get(&from).and_then(|m| m.sources.get(&mid)).is_some_and(|s| s.kind == TrackKind::Video);
        match fault {
            Fault::Inject => {
                self.deliver(from, mid, unit);
                if n.is_multiple_of(5) {
                    let mut forged = unit.clone();
                    forged.seq += 1_000_000;
                    forged.payload = random_payload(unit.payload.len()).into();
                    self.deliver(from, mid, &forged);
                }
            }
            Fault::Replay => {
                self.deliver(from, mid, unit);
                let mut again = unit.clone();
                again.seq += 1_000_000;
                self.deliver(from, mid, &again);
            }
            Fault::Oversize => {
                let mut long = unit.clone();
                long.payload = random_payload(3_000).into();
                self.deliver(from, mid, &long);
            }
            Fault::Reorder => match self.hostile.held.remove(&unit.stream) {
                Some((f, m, held)) => {
                    self.deliver(from, mid, unit);
                    self.deliver(f, m, &held);
                }
                None => {
                    self.hostile.held.insert(unit.stream, (from, mid, unit.clone()));
                }
            },
            Fault::DropVideo => {
                if !(video && n.is_multiple_of(3)) {
                    self.deliver(from, mid, unit);
                }
            }
            Fault::SwapLayers => {
                let mut swapped = unit.clone();
                if video {
                    swapped.layer = Layer::new(1 - unit.layer.index().min(1)).unwrap_or(Layer::LOW);
                }
                self.deliver(from, mid, &swapped);
            }
            Fault::SwapSenders => {
                // Another sender's stream of the same kind in the call.
                let other = self.members.get(&from).and_then(|m| self.calls.get(&m.call)).and_then(|c| {
                    c.members.iter().filter(|o| **o != from).find_map(|o| {
                        self.members
                            .get(o)?
                            .sources
                            .iter()
                            .find(|(_, s)| (s.kind == TrackKind::Video) == video)
                            .map(|(m, _)| (*o, *m))
                    })
                });
                match other {
                    Some((o, m)) => {
                        let mut moved = unit.clone();
                        if let Some(s) = self.members.get(&o).and_then(|x| x.sources.get(&m)) {
                            moved.stream = s.stream;
                        }
                        self.deliver(o, m, &moved);
                    }
                    None => self.deliver(from, mid, unit),
                }
            }
            Fault::DropStatements | Fault::ReplayStatements | Fault::RewritePeer => self.deliver(from, mid, unit),
        }
    }

    fn forward_channel_hostile(&mut self, fault: crate::hostile::Fault, from: MemberId, data: &[u8]) {
        use crate::hostile::Fault;
        match fault {
            Fault::DropStatements => {}
            Fault::ReplayStatements => {
                self.forward_channel_as(from, data, None);
                self.forward_channel_as(from, data, None);
                if let Some(previous) = self.hostile.last_channel.insert(from, data.to_vec()) {
                    self.forward_channel_as(from, &previous, None);
                }
            }
            Fault::RewritePeer => {
                let other = self
                    .members
                    .get(&from)
                    .and_then(|m| self.calls.get(&m.call))
                    .and_then(|c| c.members.iter().find(|o| **o != from))
                    .and_then(|o| self.members.get(o))
                    .map(|o| o.peer);
                self.forward_channel_as(from, data, other);
            }
            _ => self.forward_channel_as(from, data, None),
        }
    }
}

#[cfg(feature = "hostile")]
fn random_payload(len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    if getrandom::fill(&mut b).is_err() {
        b.fill(0x5a);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receiver_gets_the_nearest_layer_sent() {
        let only_low = [true, false, false];
        assert_eq!(effective_layer(2, only_low), Some(0), "upper layers stopped: the lowest one");
        assert_eq!(effective_layer(1, [true, true, false]), Some(1));
        assert_eq!(effective_layer(2, [true, true, false]), Some(1));
        assert_eq!(effective_layer(0, [false, true, true]), Some(1), "no lower layer: the nearest higher one");
        assert_eq!(effective_layer(2, [true, true, true]), Some(2));
        assert_eq!(effective_layer(1, [false; LAYERS]), None);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn the_dtls_certificate_is_p384() {
        // The public key algorithm of the generated certificate, read from
        // subjectPublicKeyInfo by a real X.509 parser: id-ecPublicKey on
        // secp384r1 (1.3.132.0.34), never P-256 (1.2.840.10045.3.1.7). The
        // validity window is the documented one (now - 1 h, now + 365 d).
        // The call tests (tests/relay.rs, tests/live.rs) run the real DTLS
        // handshake on this certificate.
        let cert = dtls_certificate().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert.certificate).unwrap();
        let spki = parsed.public_key();
        assert_eq!(spki.algorithm.algorithm.to_id_string(), "1.2.840.10045.2.1", "not an EC key");
        let curve = spki.algorithm.parameters.as_ref().unwrap().as_oid().unwrap();
        assert_eq!(curve.to_id_string(), "1.3.132.0.34", "the key is not P-384");
        assert_ne!(curve.to_id_string(), "1.2.840.10045.3.1.7", "the key is P-256");
        let t = parsed.validity();
        let now = time::OffsetDateTime::now_utc();
        assert!(t.not_before.to_datetime() <= now && t.not_after.to_datetime() > now + time::Duration::days(364));
    }
}

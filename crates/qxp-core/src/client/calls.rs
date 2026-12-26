//! Calls of this device. Ringing, answers and hang-ups are MLS messages of
//! the conversation (content type `CallEvent`): they leave with the usual
//! send shaping and ring only once a verified checkpoint covers them, like
//! any message. A call of a group rings every member; members come and go
//! freely, so one member's answer or hang-up never ends it for the others.
//! A group's voice room never rings: its capability is exported from the
//! group for one epoch and one UTC day, so any member can join it and the
//! relay cannot link its sessions across days. While a call runs, the device is a member on the Studio
//! ([`super::studio`]) and announces its media entry to the other members
//! inside sealed signals, so the relay never sees an MLS leaf index.
//!
//! Nothing here is persisted: a restart ends every call.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use qxp_wire::body::{CallRole, RelayKind, StreamKind as WireStreamKind, StreamLine, StreamLines, TurnGrant, RELAY_CONTENT_MAX};

use super::call_log::{is_missed, CallLogEntry};
use super::studio::{studio_url, StudioEvent, StudioLink};
use super::Client;
use crate::call::machine::{
    ours_kept, Action, Answer, CallMachine, Dropped, Input, InviteRefused, Origin, Party, Step, CLOCK_SKEW_MS, RING_MS,
};
use crate::call::live::{LiveKey, LiveTrack, ManifestSigner, ManifestVerifier, LIVE_KEY_LEN, MANIFEST_PERIOD_MS};
use crate::call::{
    CallCap, CallError, CallGroup, CallNonce, CallRef, FrameCheck, FrameSigner, FrameVerifier, Kid, LayerId, LeafSigner, ReceiverKeys,
    SenderEntry, SignalKind, SignedAnnouncement, VerifiedEntry, VerifyState, ANNOUNCEMENT_LEN, MAX_BUNDLE_LEN, MAX_RECORD_LEN,
    MAX_SIGNAL_PAYLOAD, STATEMENT_PERIOD_MS,
};
use crate::sig::MLDSA44_SIG_LEN;
use crate::content::{CallControl, CallInvite};
use crate::mls::{Group, Provider};
use crate::model::{
    CallCounts, CallDirection, CallEnd, CallId, CallMedia, CallPeer, CallPeerView, CallReaction, CallState, CallTransport, CallView,
    ClientEvent, ContentType, ConversationId, FrameCounts, MediaFlags, MemberRef, NativeMediaToken, PeerChange, RelayMessage,
    SignalPayload, StreamChange, StreamKind, StreamLayer,
};
use crate::tokens::Context;

mod host;
pub use host::{GRANT_BACKUP_MS, KEY_GRACE_MS};
use crate::{CoreError, Result};

/// Calls held at once (ringing, running or being set up).
pub const MAX_CALLS: usize = 8;
/// Other members tracked in one call.
pub const MAX_CALL_PEERS: usize = 1_000;
/// Ended calls and calls of other devices remembered, so that a replayed
/// invitation does not ring again and late answers are told apart.
pub const MAX_SEEN_CALLS: usize = 256;
/// An announce signal: the signed entry announcement, then the statement
/// key's signature of the sender's peer number, then `u8 len || name`, the
/// display name the member shows in the call (at most
/// [`MAX_CALL_NAME`] bytes, empty allowed).
pub const ANNOUNCE_PAYLOAD_LEN: usize = ANNOUNCEMENT_LEN + MLDSA44_SIG_LEN;
/// Longest display name in an announcement, in bytes.
pub const MAX_CALL_NAME: usize = 64;

/// The display name an announcement may carry: no control characters, at
/// most [`MAX_CALL_NAME`] bytes cut on a character boundary.
fn call_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_CALL_NAME {
            break;
        }
        out.push(c);
    }
    out
}

/// The name at the end of an announce payload; `None` when malformed.
fn announced_name(tail: &[u8]) -> Option<String> {
    let (&len, name) = tail.split_first()?;
    let name = std::str::from_utf8(name).ok().filter(|n| n.len() == usize::from(len))?;
    (call_name(name) == name).then(|| super::messaging::sanitize_display_name(name))
}
/// Largest padding slot of a media frame: a 2 500 kbit/s video frame at
/// 30 frames per second is about 10 400 bytes.
pub const MAX_FRAME_SLOT: usize = 65_536;

/// Frame keys of one Studio membership: our sending entry and the entries
/// of the members whose announcement verified.
struct MediaKeys {
    sender: SenderEntry,
    receivers: ReceiverKeys,
    counts: FrameCounts,
    /// Leaf of each member (by peer number) whose announcement verified.
    leaves: HashMap<u32, u32>,
    /// Signs what we send, a statement per second.
    signer: FrameSigner,
    /// Statements sealed and not yet taken by the media path.
    outbox: VecDeque<Vec<u8>>,
    sealed_at_ms: Option<u64>,
    /// Checks each member's frames against its statements, by peer number.
    verifiers: HashMap<u32, FrameVerifier>,
    /// Our broadcast (Go Live): its manifest signer and when it last signed.
    live: Option<(ManifestSigner, Option<u64>)>,
    /// The manifest chain of each broadcasting member, by peer number.
    lives: HashMap<u32, ManifestVerifier>,
    /// We joined to watch a broadcast: frames of a member that does not
    /// broadcast are never shown.
    viewer: bool,
    /// The call moved to keys we were not given: nothing more is sent
    /// under these.
    stopped: bool,
}

/// Data-channel messages kept for the media path between two takes.
const MAX_OUTBOX: usize = 8;
/// First byte of a data-channel message: what follows.
const CHANNEL_STATEMENT: u8 = 1;
const CHANNEL_MANIFEST: u8 = 2;

/// The frame keys of a running call, for the media path (the browser's
/// encoded-transform worker): frames are encrypted and decrypted without
/// waiting behind signalling on the client. It holds the keys only, and
/// they stop working for new members once the membership closes.
///
/// Every frame is padded inside the SFrame plaintext to a multiple of the
/// slot the caller gives (ISO/IEC 7816-4 padding: `0x80` then zeros), so
/// that a frame's length shows its slot and nothing of its content.
///
/// Any member can derive every member's frame key, so a frame plays only
/// on the stream the relay says is its sender's and only while that
/// sender's signed statements cover it ([`FrameVerifier`]): our own
/// statements leave through [`Self::take_statements`], the members' come
/// in through [`Self::on_statement`].
#[derive(Clone)]
pub struct CallFrames(Arc<Mutex<MediaKeys>>);

impl CallFrames {
    fn new(sender: SenderEntry, signer: FrameSigner) -> Self {
        Self(Arc::new(Mutex::new(MediaKeys {
            sender,
            receivers: ReceiverKeys::new(),
            counts: FrameCounts::default(),
            leaves: HashMap::new(),
            signer,
            outbox: VecDeque::with_capacity(MAX_OUTBOX),
            sealed_at_ms: None,
            verifiers: HashMap::new(),
            live: None,
            lives: HashMap::new(),
            viewer: false,
            stopped: false,
        })))
    }

    fn keys(&self) -> Result<std::sync::MutexGuard<'_, MediaKeys>> {
        self.0.lock().map_err(|_| CoreError::State("frame keys poisoned"))
    }

    /// Takes the frame key and statement key of member `peer`, whose
    /// announcement verified.
    fn admit(&self, peer: u32, entry: &VerifiedEntry) -> core::result::Result<(), CallError> {
        let mut keys = self.0.lock().map_err(|_| CallError::Malformed)?;
        keys.receivers.install(&entry.base, entry.leaf)?;
        keys.leaves.insert(peer, entry.leaf);
        // An announcement repeated (a broadcast starting) keeps the
        // statement state of the entry.
        if keys.verifiers.get(&peer).is_none_or(|v| v.kid() != entry.base.kid()) {
            keys.verifiers.insert(peer, FrameVerifier::new(entry));
        }
        Ok(())
    }

    /// Forgets member `peer`: its frames no longer decrypt.
    fn evict(&self, peer: u32) {
        if let Ok(mut keys) = self.0.lock() {
            keys.leaves.remove(&peer);
            keys.verifiers.remove(&peer);
            keys.lives.remove(&peer);
        }
    }

    /// Refuses to encrypt from now on.
    fn stop(&self) {
        if let Ok(mut keys) = self.0.lock() {
            keys.stopped = true;
        }
    }

    /// Takes the manifest key of member `peer`'s broadcast, verified
    /// against the group, for its entry announced as `announcement`.
    fn admit_live(&self, peer: u32, key: &LiveKey, announcement: &[u8], now_ms: u64) -> core::result::Result<(), CallError> {
        let mut keys = self.0.lock().map_err(|_| CallError::Malformed)?;
        keys.lives.entry(peer).or_insert_with(|| ManifestVerifier::new(key, announcement, now_ms));
        Ok(())
    }

    /// Pads and encrypts one frame of ours on `track` (one statement list
    /// per track).
    pub fn encrypt(&self, payload: &[u8], slot: usize, track: u8) -> Result<Vec<u8>> {
        if slot == 0 || slot > MAX_FRAME_SLOT || usize::from(track) >= crate::call::MAX_LAYERS {
            return Err(CoreError::Invalid);
        }
        let len = (payload.len() + 1).div_ceil(slot) * slot;
        let mut padded = Vec::with_capacity(len);
        padded.extend_from_slice(payload);
        padded.push(0x80);
        padded.resize(len, 0);
        let mut keys = self.keys()?;
        if keys.stopped {
            return Err(CoreError::State("call keys changed"));
        }
        if keys.signer.bundle_len() + MAX_RECORD_LEN > MAX_BUNDLE_LEN {
            keys.seal()?;
        }
        let (frame, ctr) = keys.sender.encrypt(&padded)?;
        let layer = LayerId { track, layer: 0 };
        if keys.signer.record(layer, ctr, &frame).is_err() {
            // A full list: seal it, then this frame starts the next one.
            keys.seal()?;
            keys.signer.record(layer, ctr, &frame).map_err(|_| CoreError::Invalid)?;
        }
        keys.counts.encrypted += 1;
        Ok(frame)
    }

    /// Our statements to send to the members (each one data-channel
    /// message), sealing one when a period has passed. Also stops the
    /// streams of members whose frames waited too long for theirs.
    pub fn take_statements(&self, now_ms: u64) -> Result<Vec<Vec<u8>>> {
        let mut keys = self.keys()?;
        if keys.sealed_at_ms.is_none_or(|at| now_ms.saturating_sub(at) >= STATEMENT_PERIOD_MS) {
            keys.seal()?;
            keys.sealed_at_ms = Some(now_ms);
        }
        let mut stopped = 0;
        for verifier in keys.verifiers.values_mut() {
            if matches!(verifier.state(), VerifyState::Stopped(_)) {
                continue;
            }
            stopped += u64::from(verifier.poll(now_ms).is_err());
        }
        keys.counts.statements_missing += stopped;
        let mut missing = 0;
        for live in keys.lives.values_mut() {
            if live.verified() || live.diagnostics().alarms == 0 {
                missing += u64::from(live.poll(now_ms).is_err());
            }
        }
        keys.counts.manifests_missing += missing;
        let due = keys.live.as_ref().is_some_and(|(_, at)| at.is_none_or(|at| now_ms.saturating_sub(at) >= MANIFEST_PERIOD_MS));
        if due {
            if let Some((signer, at)) = keys.live.as_mut() {
                let manifest = signer.sign(now_ms)?;
                *at = Some(now_ms);
                keys.push(CHANNEL_MANIFEST, &manifest);
                keys.counts.manifests += 1;
            }
        }
        Ok(keys.outbox.drain(..).collect())
    }

    /// A message of the relay's data channel: the sender's peer number
    /// (`u32`, big endian), then what it sent: a frame statement, or a
    /// manifest of its broadcast. One that does not verify stops that
    /// member's stream or broadcast.
    pub fn on_statement(&self, message: &[u8], now_ms: u64) -> Result<()> {
        let mut keys = self.keys()?;
        let Some((peer, rest)) = message.split_first_chunk::<4>() else {
            keys.counts.statements_refused += 1;
            return Err(CoreError::Invalid);
        };
        let peer = u32::from_be_bytes(*peer);
        match rest.split_first() {
            Some((&CHANNEL_MANIFEST, manifest)) => {
                let refused = keys.lives.get_mut(&peer).is_none_or(|live| live.on_manifest(manifest, now_ms).is_err());
                if refused {
                    keys.counts.manifests_refused += 1;
                    return Err(CoreError::Invalid);
                }
            }
            Some((&CHANNEL_STATEMENT, bundle)) => {
                let verified = keys.verifiers.get_mut(&peer).map(|v| (v.kid(), v.on_bundle(bundle)));
                let Some((kid, Ok(ctrs))) = verified else {
                    keys.counts.statements_refused += 1;
                    return Err(CoreError::Invalid);
                };
                // Only verified frames move the replay window.
                for ctr in ctrs {
                    keys.receivers.authenticated(kid, ctr);
                }
            }
            _ => {
                keys.counts.statements_refused += 1;
                return Err(CoreError::Invalid);
            }
        }
        Ok(())
    }

    /// Decrypts a frame that came on a stream the relay said is `peer`'s
    /// and removes its padding. A frame of anyone else, one its sender's
    /// statements contradict, and any frame of a stopped stream are
    /// refused. Every refusal is counted; a refused frame must not be
    /// played.
    pub fn decrypt_from(&self, frame: &[u8], peer: u32, now_ms: u64) -> Result<Vec<u8>> {
        let mut keys = self.keys()?;
        // A peer without a verified announcement has no leaf: u32::MAX is
        // never a leaf index, so its frames are refused.
        let leaf = keys.leaves.get(&peer).copied().unwrap_or(u32::MAX);
        let received = keys.receivers.decrypt_from(frame, Some(leaf), now_ms)?;
        let checked = keys.verifiers.get_mut(&peer).map(|v| v.on_frame(received.ctr, frame, now_ms));
        match checked {
            Some(Ok(FrameCheck::Verified)) => keys.receivers.authenticated(received.kid, received.ctr),
            Some(Ok(_)) => {}
            _ => {
                keys.counts.unverified += 1;
                return Err(CoreError::Invalid);
            }
        }
        // A broadcast shows nothing until a manifest verifies; a viewer
        // shows only broadcasts.
        let live = keys.lives.get(&peer).map(ManifestVerifier::verified);
        if live == Some(false) || (live.is_none() && keys.viewer) {
            keys.counts.live_unverified += 1;
            return Err(CoreError::Invalid);
        }
        let mut payload = received.payload;
        match payload.iter().rposition(|b| *b != 0) {
            Some(end) if payload[end] == 0x80 => {
                payload.truncate(end);
                keys.counts.decrypted += 1;
                Ok(payload)
            }
            _ => {
                keys.counts.bad_padding += 1;
                Err(CoreError::Invalid)
            }
        }
    }

    /// Key id of our entry (the SFrame header of our frames carries it).
    pub fn kid(&self) -> Result<u64> {
        Ok(self.keys()?.sender.kid().0)
    }

    pub fn counts(&self) -> Result<FrameCounts> {
        let keys = self.keys()?;
        let d = keys.receivers.diagnostics();
        Ok(FrameCounts {
            malformed: d.malformed,
            unknown_key: d.unknown_kid,
            replayed: d.replayed,
            auth_failed: d.auth_failed,
            wrong_sender: d.wrong_sender,
            ..keys.counts
        })
    }
}

impl MediaKeys {
    fn seal(&mut self) -> Result<()> {
        let bundle = self.signer.seal()?.encode();
        self.push(CHANNEL_STATEMENT, &bundle);
        self.counts.statements += 1;
        Ok(())
    }

    fn push(&mut self, kind: u8, body: &[u8]) {
        if self.outbox.len() == MAX_OUTBOX {
            // Nobody takes them: the members stop our stream as they would
            // for any statement lost.
            self.outbox.pop_front();
            self.counts.statements_dropped += 1;
        }
        let mut message = Vec::with_capacity(1 + body.len());
        message.push(kind);
        message.extend_from_slice(body);
        self.outbox.push_back(message);
    }
}

#[derive(Default)]
struct PeerInfo {
    leaf: Option<u32>,
    verified: bool,
    media: Option<MediaFlags>,
    name: Option<String>,
    /// It has our announcement, without which it cannot open our frames.
    announced: bool,
    /// Its announcement, read while the contact's new key waits for the
    /// user's answer ([`Client::call_waits_for_key`]).
    waiting: Option<Vec<u8>>,
}

/// The conversation a call belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CallScope {
    /// A 1:1 conversation, by contact id.
    Direct(String),
    Group(ConversationId),
}

impl CallScope {
    fn conversation(&self) -> Result<ConversationId> {
        match self {
            Self::Direct(contact_id) => Client::conversation_of(contact_id),
            Self::Group(conversation) => Ok(*conversation),
        }
    }
}

/// A call of a group or a voice room. Simpler than a 1:1 call: nobody's
/// answer ends it for the others.
#[derive(Clone, Debug)]
struct GroupLife {
    direction: CallDirection,
    state: CallState,
    ring_until_ms: u64,
    /// Member who rang: only it may cancel the ring.
    inviter: Option<MemberRef>,
    /// Voice room: the group epoch and UTC day of its capability.
    room: Option<(u64, u32)>,
}

enum Life {
    Direct(CallMachine),
    Group(GroupLife),
}

impl Life {
    fn state(&self) -> CallState {
        match self {
            Self::Direct(m) => m.state(),
            Self::Group(g) => g.state,
        }
    }

    fn direction(&self) -> CallDirection {
        match self {
            Self::Direct(m) => m.direction(),
            Self::Group(g) => g.direction,
        }
    }

    fn room(&self) -> Option<(u64, u32)> {
        match self {
            Self::Direct(_) => None,
            Self::Group(g) => g.room,
        }
    }
}

pub(crate) struct CallEntry {
    /// The handle the platform knows the call by: the first call ref. It
    /// stays when the call moves to another capability (an invitation
    /// sent again in a new epoch, a crossed call answered instead).
    id: CallId,
    cap: CallCap,
    /// The capability of our first invitation, after it was sent again:
    /// the callee may still answer that one.
    earlier: Option<CallCap>,
    /// Nonce of a 1:1 invitation, sent or received.
    nonce: Option<CallNonce>,
    /// Epoch the invitation names.
    epoch: u64,
    /// Message id of our invitation and its feed position.
    invite_msg: Option<[u8; 16]>,
    invite_at: Option<u64>,
    /// A commit was ordered before our invitation: send it again.
    reinvite_due: bool,
    scope: CallScope,
    life: Life,
    media: CallMedia,
    created_ms: u64,
    /// When the call first became active (for the call history).
    answered_ms: Option<u64>,
    /// Message id of our accept, to learn its feed position.
    accept_msg: Option<[u8; 16]>,
    peer: Option<u32>,
    peers: BTreeMap<u32, PeerInfo>,
    /// Frame keys of the membership, while joined.
    frames: Option<CallFrames>,
    /// Our signed announcement, sent to each member that joins.
    announcement: Option<Vec<u8>>,
    /// Waiting room, removals and the keys they close the call under.
    host: host::HostState,
}

impl CallEntry {
    fn new(id: CallId, cap: CallCap, scope: CallScope, life: Life, media: CallMedia, now: u64) -> Self {
        Self {
            id,
            cap,
            earlier: None,
            nonce: None,
            epoch: 0,
            invite_msg: None,
            invite_at: None,
            reinvite_due: false,
            scope,
            life,
            media,
            created_ms: now,
            answered_ms: None,
            accept_msg: None,
            peer: None,
            peers: BTreeMap::new(),
            frames: None,
            announcement: None,
            host: host::HostState::open(),
        }
    }

    /// A 1:1 call of `invite`, sent or received.
    fn direct(cap: CallCap, invite: &CallInvite, contact_id: &str, machine: CallMachine, now: u64) -> Self {
        let id = CallId::from_bytes(cap.call_ref().0);
        let mut entry = Self::new(id, cap, CallScope::Direct(contact_id.to_owned()), Life::Direct(machine), invite.media, now);
        entry.nonce = Some(invite.nonce);
        entry.epoch = invite.epoch;
        entry
    }

    /// The contact of a 1:1 call.
    fn contact(&self) -> Option<&str> {
        match &self.scope {
            CallScope::Direct(contact_id) => Some(contact_id),
            CallScope::Group(_) => None,
        }
    }

    /// The machine of a 1:1 call.
    fn machine(&self) -> Option<&CallMachine> {
        match &self.life {
            Life::Direct(machine) => Some(machine),
            Life::Group(_) => None,
        }
    }

    /// The id both sides use in call messages.
    fn wire(&self) -> CallId {
        CallId::from_bytes(self.cap.call_ref().0)
    }

    fn view(&self) -> Result<CallView> {
        Ok(CallView {
            call: self.id,
            conversation: self.scope.conversation()?,
            direction: self.life.direction(),
            state: self.life.state(),
            media: self.media,
            created_ms: self.created_ms,
            room: self.life.room().is_some(),
            group: matches!(self.scope, CallScope::Group(_)),
            peer: self.peer.map(CallPeer),
            peers: self
                .peers
                .iter()
                .map(|(p, i)| CallPeerView {
                    peer: CallPeer(*p),
                    leaf: i.leaf,
                    verified: i.verified,
                    media: i.media,
                    name: i.name.clone(),
                })
                .collect(),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    Ended,
    /// Placed by another device of this account.
    Elsewhere,
}

/// An invitation read one epoch too late. It ends as a missed call when
/// it would have rung out, unless the caller sends it again first.
struct LateInvite {
    contact_id: String,
    nonce: CallNonce,
    media: CallMedia,
    due_ms: u64,
}

/// The calls of a client and what it refused about them.
#[derive(Default)]
pub(crate) struct Calls {
    entries: Vec<CallEntry>,
    seen: VecDeque<(CallId, Seen)>,
    /// Invitations that rang here or lost a crossing, by conversation: the
    /// same invitation sent again in a new epoch is the same call.
    rung: VecDeque<(String, CallNonce)>,
    late: Vec<LateInvite>,
    /// Call messages and media states dropped here, and the refusals of
    /// links already closed (a live link counts its own).
    counts: CallCounts,
    /// Removals in voice rooms that are not open here (`host`).
    room_removals: VecDeque<(CallId, MemberRef, u64, crate::call::host::HostControl)>,
    #[cfg(feature = "hostile")]
    stay_when_removed: bool,
}

impl Calls {
    pub(crate) fn counts(&self) -> CallCounts {
        self.counts
    }

    fn get(&self, id: &CallId) -> Option<&CallEntry> {
        self.entries.iter().find(|e| e.id == *id)
    }

    fn get_mut(&mut self, id: &CallId) -> Option<&mut CallEntry> {
        self.entries.iter_mut().find(|e| e.id == *id)
    }

    /// The handle of the call a call message names. An answer to our
    /// first invitation moves the call back to it.
    fn by_wire(&mut self, wire: &CallId) -> Option<CallId> {
        let entry = self.entries.iter_mut().find(|e| {
            e.wire() == *wire || e.earlier.as_ref().is_some_and(|c| CallId::from_bytes(c.call_ref().0) == *wire)
        })?;
        if entry.wire() != *wire {
            if let Some(earlier) = entry.earlier.take() {
                entry.earlier = Some(std::mem::replace(&mut entry.cap, earlier));
            }
        }
        Some(entry.id)
    }

    fn has_rung(&self, contact_id: &str, nonce: &CallNonce) -> bool {
        self.rung.iter().any(|(c, n)| c == contact_id && n == nonce)
            || self.entries.iter().any(|e| e.contact() == Some(contact_id) && e.nonce == Some(*nonce))
    }

    fn rang(&mut self, contact_id: &str, nonce: CallNonce) {
        if self.rung.len() >= MAX_SEEN_CALLS {
            self.rung.pop_front();
        }
        self.rung.push_back((contact_id.to_owned(), nonce));
        self.late.retain(|l| l.contact_id != contact_id || l.nonce != nonce);
    }

    fn seen(&self, id: &CallId) -> Option<Seen> {
        self.seen.iter().find(|(s, _)| s == id).map(|(_, how)| *how)
    }

    fn remember(&mut self, id: CallId, how: Seen) {
        if self.seen(&id).is_some() {
            return;
        }
        if self.seen.len() >= MAX_SEEN_CALLS {
            self.seen.pop_front();
        }
        self.seen.push_back((id, how));
    }

    fn count_drop(&mut self, why: Dropped) {
        match why {
            Dropped::WrongParty => self.counts.wrong_party += 1,
            Dropped::Superseded => self.counts.superseded += 1,
            Dropped::Elsewhere => self.counts.elsewhere += 1,
            Dropped::Crossed => self.counts.crossed += 1,
        }
    }

    fn absorb(&mut self, c: CallCounts) {
        let t = &mut self.counts;
        t.forged += c.forged;
        t.replayed += c.replayed;
        t.misdirected += c.misdirected;
        t.malformed += c.malformed;
        t.announcements_refused += c.announcements_refused;
        t.messages_dropped += c.messages_dropped;
        t.studio_errors += c.studio_errors;
        t.stale_invites += c.stale_invites;
        t.replayed_invites += c.replayed_invites;
        t.wrong_party += c.wrong_party;
        t.superseded += c.superseded;
        t.elsewhere += c.elsewhere;
        t.crossed += c.crossed;
        t.reinvites += c.reinvites;
        t.host_refused += c.host_refused;
    }
}

/// A membership on the Studio, held by the platform like the feed
/// connection and driven by [`Client::sync_call`].
pub struct CallConn {
    call: CallId,
    link: StudioLink,
    call_ref: CallRef,
    kid: Kid,
    frames: CallFrames,
    /// Flags of our last `MEDIA_STATE`.
    flags: MediaFlags,
    role: CallRole,
}

impl CallConn {
    #[must_use]
    pub fn call(&self) -> CallId {
        self.call
    }

    #[must_use]
    pub fn peer(&self) -> CallPeer {
        CallPeer(self.link.peer())
    }

    /// Key id of our media entry, as announced.
    #[must_use]
    pub fn kid(&self) -> Kid {
        self.kid
    }

    /// The frame keys of this membership, for the media path.
    #[must_use]
    pub fn frames(&self) -> CallFrames {
        self.frames.clone()
    }

    /// Refusals counted on this link so far.
    #[must_use]
    pub fn counts(&self) -> CallCounts {
        self.link.counts()
    }
}

/// What [`Client::sync_call`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallStatus {
    /// Silent for the idle time; call again.
    Continue,
    /// The call ended: close the connection with [`Client::close_call`].
    Ended,
}

/// A relay message as the platform sees it; `None` when it does not parse.
fn relay_message(kind: RelayKind, content: &[u8]) -> Option<RelayMessage> {
    Some(match kind {
        RelayKind::Turn => {
            let grant = TurnGrant::decode(content).ok()?;
            RelayMessage::Turn {
                expires: grant.expires,
                username: grant.username.to_owned(),
                password: grant.password.to_owned(),
                urls: grant.urls.split(' ').filter(|u| !u.is_empty()).map(str::to_owned).collect(),
            }
        }
        RelayKind::Answer => RelayMessage::Answer { sdp: std::str::from_utf8(content).ok()?.to_owned() },
        RelayKind::Native => RelayMessage::Native { token: NativeMediaToken(content.try_into().ok()?) },
        RelayKind::Streams => RelayMessage::Streams {
            changes: StreamLines::decode(content)
                .ok()?
                .into_iter()
                .map(|line| match line {
                    StreamLine::Added { stream, owner, kind, slot } => StreamChange::Added {
                        stream,
                        owner: CallPeer(owner),
                        kind: match kind {
                            WireStreamKind::Audio => StreamKind::Audio,
                            WireStreamKind::Video => StreamKind::Video,
                            WireStreamKind::Screen => StreamKind::Screen,
                        },
                        slot: slot.to_owned(),
                    },
                    StreamLine::Removed { stream } => StreamChange::Removed { stream },
                })
                .collect(),
        },
        RelayKind::ScreenAdmission => match content {
            [0] => RelayMessage::Screen { admitted: false },
            [1] => RelayMessage::Screen { admitted: true },
            _ => return None,
        },
        RelayKind::Open | RelayKind::Offer | RelayKind::Screen => return None,
    })
}

impl Client {
    fn call_event(&mut self, event: ClientEvent) {
        match &event {
            ClientEvent::CallState { call, state: CallState::Active } => {
                let now = self.now();
                if let Some(e) = self.calls.get_mut(call) {
                    e.answered_ms.get_or_insert(now);
                }
            }
            ClientEvent::CallMissed { conversation, media } => self.log_missed(*conversation, *media),
            _ => {}
        }
        self.events.push(super::QueuedEvent::Call(event));
    }

    /// Ends a call: one event, and the call is forgotten.
    fn end_call(&mut self, id: &CallId, end: CallEnd) {
        let Some(pos) = self.calls.entries.iter().position(|e| e.id == *id) else {
            return;
        };
        let entry = self.calls.entries.swap_remove(pos);
        if let (None, Ok(conversation)) = (entry.life.room(), entry.scope.conversation()) {
            let (direction, answered) = (entry.life.direction(), entry.answered_ms.is_some());
            self.log_call(CallLogEntry {
                id: *id,
                conversation,
                direction,
                media: entry.media,
                end,
                started_ms: entry.created_ms,
                answered,
                duration_ms: entry.answered_ms.map_or(0, |a| self.now().saturating_sub(a)),
                missed: is_missed(direction, answered, end),
                expires_ms: None,
            });
        }
        self.calls.remember(*id, Seen::Ended);
        self.calls.remember(entry.wire(), Seen::Ended);
        if let Some(earlier) = &entry.earlier {
            self.calls.remember(CallId::from_bytes(earlier.call_ref().0), Seen::Ended);
        }
        self.call_event(ClientEvent::CallState { call: *id, state: CallState::Ended { end } });
    }

    /// Steps the machine of call `id`; a message it asks for has already
    /// left.
    fn step_call(&mut self, id: &CallId, input: Input) {
        let now = self.now();
        let Some(entry) = self.calls.get_mut(id) else {
            return;
        };
        let machine = match &mut entry.life {
            Life::Direct(machine) => machine,
            Life::Group(g) => {
                let next = match (input, g.state) {
                    (Input::PeerJoined, CallState::Calling | CallState::Connecting) => CallState::Active,
                    (Input::Tick, CallState::Ringing) if now >= g.ring_until_ms => CallState::Ended { end: CallEnd::Missed },
                    (Input::Tick, CallState::Calling) if now >= g.ring_until_ms => CallState::Ended { end: CallEnd::NoAnswer },
                    _ => return,
                };
                self.set_group_state(id, next);
                return;
            }
        };
        let step = machine.step(input, now);
        let state = machine.state();
        match step {
            Step::Moved { .. } => match state {
                CallState::Ended { end } => self.end_call(id, end),
                _ => self.call_event(ClientEvent::CallState { call: *id, state }),
            },
            Step::Dropped(why) => self.calls.count_drop(why),
            Step::Unchanged | Step::Refused => {}
        }
    }

    fn call_group(&self, contact_id: &str) -> Result<Group> {
        let group_id = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .map(|c| c.group_id.clone())
            .ok_or(CoreError::NotFound)?;
        Group::load(&self.provider, &group_id)
    }

    fn set_group_state(&mut self, id: &CallId, state: CallState) {
        let Some(Life::Group(g)) = self.calls.get_mut(id).map(|e| &mut e.life) else {
            return;
        };
        if g.state == state {
            return;
        }
        g.state = state;
        match state {
            CallState::Ended { end } => self.end_call(id, end),
            _ => self.call_event(ClientEvent::CallState { call: *id, state }),
        }
    }

    /// The scope of a conversation id: a held group, else a contact.
    fn call_scope(&self, id: &str) -> Result<CallScope> {
        let conversation = ConversationId::from_text(id)?;
        if self.is_group(conversation) {
            return Ok(CallScope::Group(conversation));
        }
        if !self.state.contacts.iter().any(|c| c.id == id) {
            return Err(CoreError::NotFound);
        }
        Ok(CallScope::Direct(id.to_owned()))
    }

    /// Runs `f` on the call's MLS group with our leaf key in it.
    fn with_call_group<T>(
        &self,
        scope: &CallScope,
        f: impl FnOnce(&dyn CallGroup, &dyn LeafSigner, &Provider) -> Result<T>,
    ) -> Result<T> {
        match scope {
            CallScope::Direct(contact_id) => {
                let group = self.call_group(contact_id)?;
                f(&group, self.signer_for(contact_id)?, &self.provider)
            }
            CallScope::Group(conversation) => {
                let (group, leaf) = self.held(*conversation)?.device.call_keys();
                f(group, leaf, &self.provider)
            }
        }
    }

    /// Sends a call message; returns its message id.
    async fn send_call_control(&mut self, scope: &CallScope, control: &CallControl) -> Result<[u8; 16]> {
        match scope {
            CallScope::Direct(contact_id) => self.send_app(contact_id, ContentType::CallEvent, control.encode(), None).await,
            // Nothing follows a group call message by its id.
            CallScope::Group(conversation) => self.send_group_call_control(*conversation, control).await.map(|_| [0; 16]),
        }
    }

    /// Calls a contact or a group (`contact_id` is the conversation id):
    /// the invitation leaves with the usual send delay and rings for
    /// [`RING_MS`]. Join the Studio with [`Client::connect_call`]
    /// meanwhile.
    pub async fn start_call(&mut self, contact_id: &str, media: CallMedia) -> Result<CallId> {
        if self.is_blocked(contact_id) {
            return Err(CoreError::Blocked);
        }
        if self.calls.entries.len() >= MAX_CALLS {
            return Err(CoreError::State("too many calls"));
        }
        if let CallScope::Group(conversation) = self.call_scope(contact_id)? {
            return self.start_group_call(conversation, media, false).await;
        }
        self.may_write_to(contact_id)?;
        // The capability belongs to the epoch the invitation is encrypted
        // in: it must not wait behind our pending commit.
        Box::pin(self.release_held()).await?;
        let group = self.call_group(contact_id)?;
        if group.has_pending_commit() {
            return Err(CoreError::State("conversation epoch is changing"));
        }
        let nonce = CallNonce::random()?;
        let cap = CallCap::invited(&group, &self.provider, &nonce)?;
        let invite = CallInvite { nonce, epoch: group.epoch(), media, ring_ms: RING_MS, waiting_room: false };
        let scope = CallScope::Direct(contact_id.to_owned());
        let msg = self.send_call_control(&scope, &CallControl::Invite(invite.clone())).await?;
        let now = self.now();
        let machine = CallMachine::outgoing(now, RING_MS);
        let mut entry = CallEntry::direct(cap, &invite, contact_id, machine, now);
        entry.invite_msg = Some(msg);
        let id = entry.id;
        self.calls.entries.push(entry);
        self.call_event(ClientEvent::CallState { call: id, state: CallState::Calling });
        Ok(id)
    }

    /// Opens the voice room of a group (it never rings); join the Studio
    /// with [`Client::connect_call`]. The room changes with the group epoch
    /// and the UTC day: the call then ends with [`CallEnd::RoomChanged`]
    /// and the room is joined again.
    pub fn join_room(&mut self, conversation: &str) -> Result<CallId> {
        let scope = self.call_scope(conversation)?;
        let CallScope::Group(group) = &scope else {
            return Err(CoreError::Invalid);
        };
        self.held(*group)?.device.may_call().map_err(super::groups::group_error)?;
        let day = self.today();
        let (cap, epoch) =
            self.with_call_group(&scope, |group, _, provider| Ok((CallCap::room(group, provider, day)?, group.epoch())))?;
        let id = CallId::from_bytes(cap.call_ref().0);
        if self.calls.get(&id).is_some() {
            return Ok(id);
        }
        if self.calls.entries.len() >= MAX_CALLS {
            return Err(CoreError::State("too many calls"));
        }
        let now = self.now();
        let life = GroupLife {
            direction: CallDirection::Outgoing,
            state: CallState::Connecting,
            ring_until_ms: u64::MAX,
            inviter: None,
            room: Some((epoch, day)),
        };
        let media = CallMedia { audio: true, video: true, screen: true };
        let mut entry = CallEntry::new(id, cap, scope, Life::Group(life), media, now);
        if let CallScope::Group(conversation) = entry.scope {
            entry.host = self.room_host_state(conversation, &id);
        }
        self.calls.entries.push(entry);
        self.call_event(ClientEvent::CallState { call: id, state: CallState::Connecting });
        Ok(id)
    }

    /// Runs a user action through the call's machine, sending what it
    /// says before showing the new state. The machine steps again after
    /// the send: the deposit may have changed it meanwhile.
    async fn act(&mut self, id: &CallId, action: Action) -> Result<()> {
        let entry = self.calls.get(id).ok_or(CoreError::NotFound)?;
        let (scope, wire) = (entry.scope.clone(), entry.wire());
        let mut probe = match &entry.life {
            Life::Direct(machine) => machine.clone(),
            Life::Group(g) => {
                let g = g.clone();
                return self.act_in_group(id, &scope, &g, action).await;
            }
        };
        let Step::Moved { send } = probe.step(Input::Local(action), self.now()) else {
            return Err(CoreError::Invalid);
        };
        if let Some(answer) = send {
            match self.send_call_control(&scope, &CallControl::Answer(answer, wire)).await {
                Ok(msg) if answer == Answer::Accept => {
                    if let Some(e) = self.calls.get_mut(id) {
                        e.accept_msg = Some(msg);
                    }
                }
                // Ending a call never asks to confirm a key: it ends here,
                // and the other side's timers end it there.
                Err(CoreError::KeyUnconfirmed { .. }) if answer != Answer::Accept => {}
                other => {
                    other?;
                }
            }
        }
        self.step_call(id, Input::Local(action));
        Ok(())
    }

    /// A user action on a group call. Leaving sends nothing: the others see
    /// us leave in the roster, and the call goes on without us.
    async fn act_in_group(&mut self, id: &CallId, scope: &CallScope, life: &GroupLife, action: Action) -> Result<()> {
        let (send, next) = match (action, life.state) {
            (Action::Accept, CallState::Ringing) => (Some(Answer::Accept), CallState::Connecting),
            (Action::Decline | Action::HangUp, CallState::Ringing) => (Some(Answer::Decline), CallState::Ended { end: CallEnd::Declined }),
            (Action::HangUp, CallState::Calling) if life.room.is_none() => {
                (Some(Answer::Cancel), CallState::Ended { end: CallEnd::Cancelled })
            }
            (Action::HangUp, CallState::Calling | CallState::Connecting | CallState::Active) => {
                (None, CallState::Ended { end: CallEnd::HungUp })
            }
            _ => return Err(CoreError::Invalid),
        };
        if let Some(answer) = send {
            self.send_call_control(scope, &CallControl::Answer(answer, *id)).await?;
        }
        self.set_group_state(id, next);
        Ok(())
    }

    /// Answers a ringing call; join the Studio with [`Client::connect_call`].
    pub async fn accept_call(&mut self, id: &CallId) -> Result<()> {
        self.act(id, Action::Accept).await
    }

    pub async fn decline_call(&mut self, id: &CallId) -> Result<()> {
        self.act(id, Action::Decline).await
    }

    /// Stops our outgoing call before it is answered.
    pub async fn cancel_call(&mut self, id: &CallId) -> Result<()> {
        let entry = self.calls.get(id).ok_or(CoreError::NotFound)?;
        if entry.life.direction() != CallDirection::Outgoing || entry.life.state() != CallState::Calling {
            return Err(CoreError::Invalid);
        }
        self.act(id, Action::HangUp).await
    }

    /// Leaves a call that was answered (or cancels one still calling,
    /// declines one still ringing).
    pub async fn hang_up(&mut self, id: &CallId, conn: Option<CallConn>) -> Result<()> {
        if let Some(conn) = conn {
            self.close_call(conn).await;
        }
        self.act(id, Action::HangUp).await
    }

    /// Joins the Studio for a call we placed or accepted. Our media entry
    /// is announced to each member once, when the roster names it (the
    /// members already there come in the first roster).
    pub async fn connect_call(&mut self, id: &CallId) -> Result<CallConn> {
        self.join_studio(id, CallRole::Speaker).await
    }

    /// Joins the Studio of a call to watch a broadcast (Go Live): the
    /// relay admits us to receive only, and only the frames of a member
    /// whose manifests verify are shown.
    pub async fn watch_call(&mut self, id: &CallId) -> Result<CallConn> {
        self.join_studio(id, CallRole::Listener).await
    }

    /// Goes live in the connected call: draws the broadcast's manifest key,
    /// binds it to our leaf, announces it to every member (and to each one
    /// joining later), and signs a manifest of `tracks` every two seconds
    /// on the data channel with our statements.
    pub async fn start_live(&mut self, conn: &mut CallConn, tracks: &[LiveTrack]) -> Result<()> {
        let entry = self.calls.get(&conn.call).ok_or(CoreError::NotFound)?;
        self.may_signal(&conn.call)?;
        let (scope, mut payload) = (entry.scope.clone(), entry.announcement.clone().ok_or(CoreError::Invalid)?);
        if payload.len() != ANNOUNCE_PAYLOAD_LEN + 1 + usize::from(payload[ANNOUNCE_PAYLOAD_LEN]) {
            return Err(CoreError::Conflict("already live"));
        }
        let (call_ref, kid) = (conn.call_ref, conn.kid);
        let (signer, key) = self.with_call_group(&scope, |group, leaf_key, _| {
            ManifestSigner::start(call_ref, group.own_leaf(), kid, &payload[..ANNOUNCEMENT_LEN], tracks, leaf_key)
        })?;
        payload.extend_from_slice(&key.encode());
        conn.frames.keys()?.live = Some((signer, None));
        if let Some(e) = self.calls.get_mut(&conn.call) {
            e.announcement = Some(payload.clone());
        }
        conn.link.signal(0, SignalKind::Announce, &payload, self.now()).await
    }

    /// Ends our broadcast: no more manifests, so viewers stop showing it
    /// within the manifest timeout; members joining later see no key.
    pub fn stop_live(&mut self, conn: &mut CallConn) -> Result<()> {
        conn.frames.keys()?.live = None;
        if let Some(Some(a)) = self.calls.get_mut(&conn.call).map(|e| e.announcement.as_mut()) {
            a.truncate(ANNOUNCE_PAYLOAD_LEN + 1 + usize::from(a[ANNOUNCE_PAYLOAD_LEN]));
        }
        Ok(())
    }

    async fn join_studio(&mut self, id: &CallId, role: CallRole) -> Result<CallConn> {
        let entry = self.calls.get(id).ok_or(CoreError::NotFound)?;
        if !matches!(entry.life.state(), CallState::Calling | CallState::Connecting | CallState::Active)
            || entry.peer.is_some()
        {
            return Err(CoreError::Invalid);
        }
        if !entry.host.keyed() {
            return Err(CoreError::Conflict("not admitted to the call"));
        }
        if let CallScope::Direct(contact_id) = &entry.scope {
            self.may_write_to(contact_id)?;
        }
        self.studio_member(id, role).await
    }

    /// Joins the Studio under the call's current capability.
    async fn studio_member(&mut self, id: &CallId, role: CallRole) -> Result<CallConn> {
        let entry = self.calls.get(id).ok_or(CoreError::NotFound)?;
        let (cap, mask, room) = (entry.cap.clone(), entry.media.mask(), entry.life.room().is_some());
        let token = self.take_token(Context::Call).await?;
        let url = studio_url(&self.config.poste_rpc_url)?;
        let joined =
            StudioLink::join(self.platform.as_ref(), &url, &self.keys.poste, &cap, &token, role, mask).await;
        let link = match joined {
            Ok(link) => link,
            Err(CoreError::CallRefused(reason)) => {
                self.end_call(id, CallEnd::Refused { refusal: reason.into() });
                return Err(CoreError::CallRefused(reason));
            }
            Err(e) => return Err(e),
        };
        let (entry, announcement, signer) = self.with_media_group(id, |group, leaf_key, provider| {
            let entry = SenderEntry::join(group, provider, cap.call_ref())?;
            let (announcement, signer) = SignedAnnouncement::sign(&entry, leaf_key)?;
            Ok((entry, announcement, signer))
        })?;
        let mut announcement = announcement.encode();
        announcement.extend_from_slice(&signer.sign_peer(&cap.call_ref(), link.peer())?);
        let name = call_name(&self.state.display_name);
        // At most MAX_CALL_NAME bytes.
        announcement.push(name.len() as u8);
        announcement.extend_from_slice(name.as_bytes());
        let (call_ref, kid) = (entry.call_ref(), entry.kid());
        let frames = CallFrames::new(entry, signer);
        frames.keys()?.viewer = role == CallRole::Listener;
        if let Some(e) = self.calls.get_mut(id) {
            e.peer = Some(link.peer());
            e.peers.clear();
            e.announcement = Some(announcement);
            e.frames = Some(frames.clone());
            e.host.joined();
        }
        if room {
            self.set_group_state(id, CallState::Active);
        }
        Ok(CallConn { call: *id, link, call_ref, kid, frames, flags: MediaFlags::default(), role })
    }

    /// Processes what the Studio sends until it is silent for `idle_ms`,
    /// renewing the membership and keeping it alive as needed.
    pub async fn sync_call(&mut self, conn: &mut CallConn, idle_ms: u64) -> Result<CallStatus> {
        let id = conn.call;
        let started = self.now();
        loop {
            self.expire_calls().await;
            if self.room_moved(&id) {
                self.end_call(&id, CallEnd::RoomChanged);
            }
            let Some(entry) = self.calls.get(&id) else {
                return Ok(CallStatus::Ended);
            };
            let group = matches!(entry.scope, CallScope::Group(_));
            let closed_at = entry.host.closed_at();
            let waits = self.call_waits_for_key(&id);
            // A 1:1 call goes on where it is meanwhile.
            if entry.cap.call_ref() != conn.call_ref && !waits {
                // A group call moves after a removal: the old reference is
                // closed first, so the Studio and Pons drop whoever stays
                // on it, the removed member included.
                if group && closed_at.is_none() {
                    let now = self.now();
                    // The Studio also drops us when the socket closes; the
                    // others then move on reading the removal.
                    conn.link.close(now).await.ok();
                }
                // The call moved to another capability: the other side
                // joins under that one.
                let joined = match self.studio_member(&id, conn.role).await {
                    Ok(joined) => joined,
                    Err(CoreError::CallRefused(_)) => return Ok(CallStatus::Ended),
                    Err(e) => return Err(e),
                };
                let old = std::mem::replace(conn, joined);
                self.calls.absorb(old.link.counts());
                old.link.leave(self.now()).await;
                if group {
                    self.call_event(ClientEvent::CallHost { call: id, event: crate::model::CallHostEvent::Moved });
                }
                continue;
            }
            if let Some(at) = closed_at {
                // Dropped on a close, and the feed is past it without a
                // removal: the close was not a host's; join the same
                // reference again.
                let now = self.now();
                if entry.host.keyed() && self.feed_past_close(at) {
                    let joined = match self.studio_member(&id, conn.role).await {
                        Ok(joined) => joined,
                        Err(CoreError::CallRefused(_)) => return Ok(CallStatus::Ended),
                        Err(e) => return Err(e),
                    };
                    let old = std::mem::replace(conn, joined);
                    self.calls.absorb(old.link.counts());
                    old.link.leave(now).await;
                    self.call_event(ClientEvent::CallHost { call: id, event: crate::model::CallHostEvent::Moved });
                    continue;
                }
                if now >= started + idle_ms {
                    return Ok(CallStatus::Continue);
                }
                // The feed brings the removal, a grant moves the call.
                self.platform.sleep((started + idle_ms - now).min(100)).await;
                continue;
            }
            if !waits {
                self.meet_waiting_peers(conn).await?;
            }
            let now = self.now();
            if conn.link.renewal_due(now) {
                let token = self.take_token(Context::Call).await?;
                conn.link.renew(&token, now).await?;
            } else if now >= conn.link.next_due() {
                conn.link.ping(now).await?;
            }
            let wait = conn.link.next_due().saturating_sub(now).min((started + idle_ms).saturating_sub(now));
            let events = match conn.link.next(wait.max(1)).await {
                Ok(events) => events,
                Err(CoreError::Timeout) => {
                    if self.now() >= started + idle_ms {
                        return Ok(CallStatus::Continue);
                    }
                    continue;
                }
                Err(e) if super::messaging::is_transport(&e) => {
                    self.end_call(&id, CallEnd::ConnectionLost);
                    return Ok(CallStatus::Ended);
                }
                Err(e) => return Err(e),
            };
            for event in events {
                self.on_studio_event(conn, event).await?;
            }
        }
    }

    /// A 1:1 call goes on when the contact's key changes, with the member
    /// that was in it: it was set up under the old key. Until the user
    /// confirms the new one, nothing new is given to it: no announcement
    /// to a member that joins (it cannot open our frames without), no
    /// session data, no move to another capability, no new invitation.
    fn call_waits_for_key(&self, id: &CallId) -> bool {
        // A removed contact confirms nothing any more.
        self.calls.get(id).and_then(CallEntry::contact).is_some_and(|c| self.unconfirmed_key(c).is_some() || self.peer_key_of(c).is_err())
    }

    fn may_signal(&self, id: &CallId) -> Result<()> {
        match self.calls.get(id).and_then(CallEntry::contact) {
            Some(c) if self.call_waits_for_key(id) => self.may_write_to(c).and(Err(CoreError::NotFound)),
            _ => Ok(()),
        }
    }

    /// Gives our announcement to the members that do not have it, and
    /// reads the ones put aside.
    async fn meet_waiting_peers(&mut self, conn: &mut CallConn) -> Result<()> {
        let id = conn.call;
        let Some(entry) = self.calls.get_mut(&id) else {
            return Ok(());
        };
        let Some(announcement) = entry.announcement.clone() else {
            return Ok(());
        };
        let new: Vec<u32> = entry.peers.iter().filter(|(_, p)| !p.announced).map(|(peer, _)| *peer).collect();
        let waiting: Vec<(u32, Vec<u8>)> = entry.peers.iter_mut().filter_map(|(peer, p)| Some((*peer, p.waiting.take()?))).collect();
        for peer in new {
            conn.link.signal(peer, SignalKind::Announce, &announcement, self.now()).await?;
            if let Some(p) = self.calls.get_mut(&id).and_then(|e| e.peers.get_mut(&peer)) {
                p.announced = true;
            }
        }
        for (peer, payload) in waiting {
            self.on_announcement(conn, peer, &payload)?;
        }
        Ok(())
    }

    async fn on_studio_event(&mut self, conn: &mut CallConn, event: StudioEvent) -> Result<()> {
        let id = conn.call;
        match event {
            StudioEvent::Joined(peer) => {
                let Some(entry) = self.calls.get_mut(&id) else {
                    return Ok(());
                };
                if entry.peers.contains_key(&peer) {
                    return Ok(());
                }
                if entry.peers.len() >= MAX_CALL_PEERS {
                    self.calls.counts.messages_dropped += 1;
                    return Ok(());
                }
                entry.peers.insert(peer, PeerInfo::default());
                self.call_event(ClientEvent::CallPeer { call: id, peer: CallPeer(peer), change: PeerChange::Joined });
                self.step_call(&id, Input::PeerJoined);
                if !self.call_waits_for_key(&id) {
                    self.meet_waiting_peers(conn).await?;
                }
            }
            StudioEvent::Left(peer) => {
                let removed = self.calls.get_mut(&id).is_some_and(|e| e.peers.remove(&peer).is_some());
                if removed {
                    self.call_event(ClientEvent::CallPeer { call: id, peer: CallPeer(peer), change: PeerChange::Left });
                }
            }
            StudioEvent::Signal { from, signal } => match signal.kind {
                SignalKind::Announce => self.on_announcement(conn, from, &signal.payload)?,
                SignalKind::Session => self.call_event(ClientEvent::CallSignal {
                    call: id,
                    from: CallPeer(from),
                    payload: SignalPayload(signal.payload),
                }),
            },
            StudioEvent::Relay { kind, content } => match relay_message(kind, &content) {
                Some(message) => self.call_event(ClientEvent::CallRelay { call: id, message }),
                None => self.calls.counts.malformed += 1,
            },
            StudioEvent::MediaState { from, flags, reaction } => {
                let reaction = if reaction == 0 { Some(None) } else { CallReaction::from_code(reaction).map(Some) };
                let (Some(media), Some(reaction)) = (MediaFlags::from_bits(flags), reaction) else {
                    self.calls.counts.malformed += 1;
                    return Ok(());
                };
                let Some(info) = self.calls.get_mut(&id).and_then(|e| e.peers.get_mut(&from)) else {
                    return Ok(());
                };
                let changed = info.media != Some(media);
                info.media = Some(media);
                if changed {
                    self.call_event(ClientEvent::CallMediaState { call: id, peer: CallPeer(from), media });
                }
                if let Some(reaction) = reaction {
                    self.call_event(ClientEvent::CallReaction { call: id, peer: CallPeer(from), reaction });
                }
            }
            StudioEvent::Refused(qxp_wire::body::RefusalReason::Closed) if self.on_studio_closed(&id) => {}
            StudioEvent::Refused(reason) => self.end_call(&id, CallEnd::Refused { refusal: reason.into() }),
            // The socket closing after a close.
            StudioEvent::Closed if self.calls.get(&id).is_some_and(|e| e.host.closed_at().is_some()) => {}
            StudioEvent::Closed => self.end_call(&id, CallEnd::ConnectionLost),
        }
        Ok(())
    }

    /// Verifies a member's entry announcement against the conversation and
    /// installs its frame key.
    fn on_announcement(&mut self, conn: &mut CallConn, from: u32, payload: &[u8]) -> Result<()> {
        let id = conn.call;
        if self.calls.get(&id).is_none() {
            return Ok(());
        }
        if self.call_waits_for_key(&id) {
            if let Some(p) = self.calls.get_mut(&id).and_then(|e| e.peers.get_mut(&from)) {
                p.waiting = Some(payload.to_vec());
            }
            return Ok(());
        }
        let call_ref = conn.call_ref;
        let checked = self.with_media_group(&id, |group, _, provider| {
            Ok(if payload.len() > ANNOUNCE_PAYLOAD_LEN {
                let (announcement, rest) = payload.split_at(ANNOUNCEMENT_LEN);
                let (binding, tail) = rest.split_at(MLDSA44_SIG_LEN);
                // The name, then the manifest key of a broadcast, if any.
                let (name, live) = tail.split_at((1 + usize::from(tail[0])).min(tail.len()));
                announced_name(name)
                    .ok_or(CallError::Malformed)
                    .and_then(|name| SignedAnnouncement::decode(announcement).map(|a| (a, name)))
                    .and_then(|(a, name)| a.verify(group, provider, &call_ref).map(|v| (v, name)))
                    .and_then(|(v, name)| v.verify_peer(&call_ref, from, binding).map(|()| (v, name)))
                    .and_then(|(v, name)| if v.leaf == group.own_leaf() { Err(CallError::Inconsistent) } else { Ok((v, name)) })
                    .and_then(|(v, name)| {
                        let key = match live.len() {
                            0 => None,
                            LIVE_KEY_LEN => {
                                let key = LiveKey::decode(live)?;
                                key.verify(group, &call_ref, v.base.kid())?;
                                Some(key)
                            }
                            _ => return Err(CallError::Malformed),
                        };
                        Ok((v, name, key, announcement))
                    })
            } else {
                Err(CallError::Malformed)
            })
        })?;
        // A member a host removed, or one still waiting, has no place here.
        let checked = checked.and_then(|c| if self.may_announce(&id, c.0.leaf) { Ok(c) } else { Err(CallError::NotMember) });
        let now = self.now();
        let Some(entry) = self.calls.get_mut(&id) else {
            return Ok(());
        };
        let installed = checked.and_then(|(v, name, live, announcement)| {
            let frames = entry.frames.as_ref().ok_or(CallError::Malformed)?;
            frames.admit(from, &v)?;
            if let Some(key) = live {
                frames.admit_live(from, &key, announcement, now)?;
            }
            Ok((v.leaf, name))
        });
        let change = match (installed, entry.peers.get_mut(&from)) {
            (Ok((leaf, name)), Some(info)) => {
                if info.verified && info.leaf == Some(leaf) {
                    return Ok(());
                }
                info.leaf = Some(leaf);
                info.verified = true;
                info.name = (!name.is_empty()).then_some(name);
                PeerChange::Verified
            }
            // A member the roster has not named (or no longer names).
            (Ok(_), None) => {
                self.calls.counts.messages_dropped += 1;
                return Ok(());
            }
            (Err(_), info) => {
                if let Some(info) = info {
                    info.verified = false;
                    info.leaf = None;
                }
                conn.link.announcement_refused();
                PeerChange::Refused
            }
        };
        self.call_event(ClientEvent::CallPeer { call: id, peer: CallPeer(from), change });
        Ok(())
    }

    /// Sends session data to one member, or to all of them.
    pub async fn send_call_signal(&mut self, conn: &mut CallConn, to: Option<CallPeer>, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_SIGNAL_PAYLOAD {
            return Err(CoreError::TooLarge);
        }
        self.may_signal(&conn.call)?;
        conn.link.signal(to.map_or(0, |p| p.0), SignalKind::Session, payload, self.now()).await
    }

    /// Opens this member's media session on the relay. The answer comes as
    /// a `CallRelay` event: TURN credentials for `Direct`, the native stream
    /// token for `Tor`. One session per membership.
    pub async fn open_call_media(&mut self, conn: &mut CallConn, transport: CallTransport) -> Result<()> {
        conn.link.relay(RelayKind::Open, &[transport.wire() as u8], self.now()).await
    }

    /// Asks the relay to take our screen in a call joined without video
    /// (the budget charged only our sound). The answer comes as a
    /// `CallRelay` event, [`RelayMessage::Screen`]; until it says admitted,
    /// the relay drops the screen's packets.
    pub async fn request_call_screen(&mut self, conn: &mut CallConn) -> Result<()> {
        conn.link.relay(RelayKind::Screen, &[], self.now()).await
    }

    /// The one SDP offer of a `Direct` session; the answer comes as a
    /// `CallRelay` event.
    pub async fn send_call_media_offer(&mut self, conn: &mut CallConn, sdp: &str) -> Result<()> {
        if sdp.len() > RELAY_CONTENT_MAX {
            return Err(CoreError::TooLarge);
        }
        conn.link.relay(RelayKind::Offer, sdp.as_bytes(), self.now()).await
    }

    /// Tells the other members our microphone, camera, screen and deafened state.
    pub async fn set_media_state(&mut self, conn: &mut CallConn, media: MediaFlags) -> Result<()> {
        conn.link.media_state(media.bits(), 0, self.now()).await?;
        conn.flags = media;
        Ok(())
    }

    /// Chooses the layer of the members' streams we receive: the highest
    /// for the one shown large, the lowest for thumbnails, none for those
    /// not shown. At most 64 streams per call; the relay keeps a stream on
    /// its layer when the budget refuses an upgrade.
    pub async fn select_layers(&mut self, conn: &mut CallConn, choices: &[StreamLayer]) -> Result<()> {
        use qxp_wire::body::{LayerChoice, LAYER_OFF};
        let wire: Vec<LayerChoice> = choices
            .iter()
            .map(|c| match c.layer {
                Some(layer) if layer <= 2 => Ok(LayerChoice { stream: c.stream, layer }),
                Some(_) => Err(CoreError::Invalid),
                None => Ok(LayerChoice { stream: c.stream, layer: LAYER_OFF }),
            })
            .collect::<Result<_>>()?;
        conn.link.select_layers(&wire, self.now()).await
    }

    /// Shows a reaction to the other members, once.
    pub async fn send_reaction(&mut self, conn: &mut CallConn, reaction: CallReaction) -> Result<()> {
        conn.link.media_state(conn.flags.bits(), reaction.code(), self.now()).await
    }

    /// A voice room whose group epoch or UTC day changed since it was
    /// joined (or whose group is gone).
    fn room_moved(&self, id: &CallId) -> bool {
        let Some((epoch, day, scope)) = self.calls.get(id).and_then(|e| e.life.room().map(|(epoch, day)| (epoch, day, e.scope.clone())))
        else {
            return false;
        };
        let current = self.with_call_group(&scope, |group, _, _| Ok(group.epoch()));
        current != Ok(epoch) || self.today() != day
    }

    /// Leaves the Studio (the call itself stays as it is).
    pub async fn close_call(&mut self, conn: CallConn) {
        self.calls.absorb(conn.link.counts());
        if let Some(e) = self.calls.get_mut(&conn.call) {
            e.peer = None;
            e.peers.clear();
            e.frames = None;
        }
        conn.link.leave(self.now()).await;
    }

    /// Calls of this device that have not ended.
    #[must_use]
    pub fn calls(&self) -> Vec<CallView> {
        self.calls.entries.iter().filter_map(|e| e.view().ok()).collect()
    }

    #[must_use]
    pub fn call_view(&self, id: &CallId) -> Option<CallView> {
        self.calls.get(id).and_then(|e| e.view().ok())
    }

    /// Frame keys installed for a call (one per verified member entry).
    #[must_use]
    pub fn call_keys(&self, id: &CallId) -> usize {
        self.calls.get(id).and_then(|e| e.frames.as_ref()).and_then(|f| f.0.lock().ok().map(|k| k.receivers.len())).unwrap_or(0)
    }

    /// Feed position of one of our deposits: settles a race between our
    /// accept and another device's answer.
    pub(super) fn on_own_call_position(&mut self, msg_id: [u8; 16], seq: u64) {
        if let Some(e) = self.calls.entries.iter_mut().find(|e| e.invite_msg == Some(msg_id)) {
            e.invite_at = Some(seq);
            return;
        }
        let Some(id) = self.calls.entries.iter().find(|e| e.accept_msg == Some(msg_id)).map(|e| e.id) else {
            return;
        };
        self.step_call(&id, Input::OwnAnswerAt(seq));
    }

    /// A call message of the contact from its device at MLS leaf `leaf`
    /// ([`Self::author_of`] named it: one of ours stops before), read past
    /// its checkpoint at feed position `seq`.
    pub(super) async fn on_call_message(&mut self, contact_id: &str, leaf: u32, seq: u64, sent_at_ms: u64, control: CallControl) {
        let Ok(group) = self.call_group(contact_id) else {
            self.calls.counts.messages_dropped += 1;
            return;
        };
        let origin = Origin { party: Party::Theirs, leaf, seq };
        match control {
            // A one-to-one call has no host and no waiting room.
            CallControl::Host(..) | CallControl::Key(..) => self.calls.counts.messages_dropped += 1,
            CallControl::Invite(invite) if invite.waiting_room => self.calls.counts.messages_dropped += 1,
            CallControl::Invite(invite) => self.on_invite(contact_id, &group, origin, sent_at_ms, &invite).await,
            CallControl::Answer(answer, wire) => {
                let call = self.calls.entries.iter().find(|e| {
                    e.wire() == wire || e.earlier.as_ref().is_some_and(|c| CallId::from_bytes(c.call_ref().0) == wire)
                });
                match (call.map(|e| e.contact() == Some(contact_id)), self.calls.seen(&wire)) {
                    (Some(true), _) => {
                        if let Some(id) = self.calls.by_wire(&wire) {
                            self.step_call(&id, Input::Remote(origin, answer));
                        }
                    }
                    // Only the conversation that carries a call may change it.
                    (Some(false), _) => self.calls.counts.wrong_party += 1,
                    (None, Some(Seen::Elsewhere)) => self.calls.counts.elsewhere += 1,
                    (None, _) => self.calls.counts.messages_dropped += 1,
                }
            }
        }
    }

    async fn on_invite(&mut self, contact_id: &str, group: &Group, origin: Origin, sent_at_ms: u64, invite: &CallInvite) {
        let now = self.now();
        let Ok(conversation) = Self::conversation_of(contact_id) else {
            self.calls.counts.messages_dropped += 1;
            return;
        };
        // The capability can be derived only in the epoch it names.
        let cap = if invite.epoch == group.epoch() {
            match CallCap::invited(group, &self.provider, &invite.nonce) {
                Ok(cap) => Some(cap),
                Err(_) => {
                    self.calls.counts.messages_dropped += 1;
                    return;
                }
            }
        } else {
            None
        };
        let id = cap.as_ref().map(|c| CallId::from_bytes(c.call_ref().0));
        if id.is_some_and(|id| self.calls.seen(&id).is_some() || self.calls.get(&id).is_some()) {
            self.calls.counts.replayed_invites += 1;
            return;
        }
        let incoming = CallMachine::incoming(origin, invite.epoch, group.epoch(), sent_at_ms, invite.ring_ms, now);
        match (incoming, cap, id) {
            (Ok(machine), Some(cap), Some(id)) => {
                // Sent again in a new epoch, of a call that already rang.
                if self.calls.has_rung(contact_id, &invite.nonce) {
                    self.calls.counts.replayed_invites += 1;
                    return;
                }
                if self.cross(contact_id, origin, &cap, invite).await {
                    return;
                }
                if self.calls.entries.len() >= MAX_CALLS {
                    self.calls.counts.messages_dropped += 1;
                    return;
                }
                self.calls.rang(contact_id, invite.nonce);
                self.calls.entries.push(CallEntry::direct(cap, invite, contact_id, machine, now));
                self.call_event(ClientEvent::CallIncoming { call: id, conversation, media: invite.media });
            }
            (Err(InviteRefused::OwnDevice), _, id) => {
                if let Some(id) = id {
                    self.calls.remember(id, Seen::Elsewhere);
                }
                self.calls.counts.elsewhere += 1;
            }
            (Err(InviteRefused::Expired), _, Some(id)) => {
                self.calls.remember(id, Seen::Ended);
                self.call_event(ClientEvent::CallMissed { conversation, media: invite.media });
            }
            _ => {
                self.calls.counts.stale_invites += 1;
                // Of the epoch we just left: the caller sends it again in
                // ours if it reads the commit while still calling.
                let ring_until = sent_at_ms.saturating_add(u64::from(invite.ring_ms)).min(now.saturating_add(u64::from(invite.ring_ms)));
                let waits = invite.epoch < group.epoch()
                    && ring_until.saturating_add(CLOCK_SKEW_MS) >= now
                    && self.calls.late.len() < MAX_CALLS
                    && !self.calls.has_rung(contact_id, &invite.nonce);
                if waits {
                    self.calls.late.push(LateInvite {
                        contact_id: contact_id.to_owned(),
                        nonce: invite.nonce,
                        media: invite.media,
                        due_ms: ring_until,
                    });
                } else {
                    self.call_event(ClientEvent::CallMissed { conversation, media: invite.media });
                }
            }
        }
    }

    /// An invitation of the contact while our own call to them is still
    /// unanswered. Both sides keep the call with the lower id; the side
    /// whose call lost answers the other one under its own handle and
    /// cancels its invitation (the contact's other devices ring for it).
    /// Returns whether the invitation was settled that way.
    async fn cross(&mut self, contact_id: &str, origin: Origin, cap: &CallCap, invite: &CallInvite) -> bool {
        let theirs = CallId::from_bytes(cap.call_ref().0);
        let Some((ours, machine)) = self.calls.entries.iter().find_map(|e| {
            let machine = e.machine().filter(|m| m.direction() == CallDirection::Outgoing && m.state() == CallState::Calling)?;
            (e.contact() == Some(contact_id)).then_some((e, machine))
        }) else {
            return false;
        };
        let (id, wire) = (ours.id, ours.wire());
        let input = Input::Crossed { origin, ours_kept: ours_kept(&wire, &theirs) };
        let scope = ours.scope.clone();
        match machine.clone().step(input, self.now()) {
            Step::Dropped(Dropped::Crossed) => {
                self.calls.counts.crossed += 1;
                self.calls.remember(theirs, Seen::Ended);
                self.calls.rang(contact_id, invite.nonce);
                true
            }
            Step::Moved { send: Some(Answer::Accept) } => {
                let accept = match self.send_call_control(&scope, &CallControl::Answer(Answer::Accept, theirs)).await {
                    Ok(msg) => msg,
                    Err(e) => {
                        // It rings like any invitation; ours rings out.
                        self.last_error = Some(format!("call message not sent: {e}"));
                        return false;
                    }
                };
                if let Err(e) = self.send_call_control(&scope, &CallControl::Answer(Answer::Cancel, wire)).await {
                    self.last_error = Some(format!("call message not sent: {e}"));
                }
                self.calls.counts.crossed += 1;
                self.calls.remember(wire, Seen::Ended);
                self.calls.rang(contact_id, invite.nonce);
                if let Some(e) = self.calls.get_mut(&id) {
                    e.cap = cap.clone();
                    e.earlier = None;
                    e.nonce = Some(invite.nonce);
                    e.epoch = invite.epoch;
                    e.invite_msg = None;
                    e.accept_msg = Some(accept);
                }
                self.step_call(&id, input);
                true
            }
            _ => false,
        }
    }

    /// A commit of the conversation in `group_id` was ordered at `seq` and
    /// moved it on from `epoch_before`. Our unanswered invitations of that
    /// epoch placed after it (or of unknown position) are read by the
    /// callee in the new epoch, where they cannot ring: they are sent
    /// again, once, by [`Self::send_reinvites`].
    pub(super) fn on_commit_ordered(&mut self, group_id: &[u8], epoch_before: u64, seq: u64, checkpoint_ms: Option<u64>) {
        if let Some(at) = checkpoint_ms {
            self.note_replaced(group_id, |epoch| epoch == epoch_before, at);
        }
        let Some(contact_id) = self.state.contacts.iter().find(|c| c.group_id == group_id).map(|c| c.id.clone()) else {
            return;
        };
        for e in &mut self.calls.entries {
            let CallScope::Direct(contact) = &e.scope else {
                continue;
            };
            let Life::Direct(machine) = &mut e.life else {
                continue;
            };
            if *contact == contact_id && e.epoch == epoch_before && e.invite_at.is_none_or(|at| seq < at) && machine.take_reinvite() {
                e.reinvite_due = true;
            }
        }
    }

    /// The calls to invite again, but those whose contact's new key waits
    /// for the user's answer.
    fn due_reinvites(&self) -> impl Iterator<Item = CallId> + '_ {
        self.calls.entries.iter().filter(|e| e.reinvite_due).map(|e| e.id).filter(|id| !self.call_waits_for_key(id))
    }

    pub(super) fn reinvites_due(&self) -> bool {
        self.due_reinvites().next().is_some()
    }

    /// Sends again, in the conversation's current epoch, the invitations
    /// marked by [`Self::on_commit_ordered`]. Same nonce, so the callee
    /// counts it as the same call; it rings for what is left of the first.
    pub(super) async fn send_reinvites(&mut self) {
        let now = self.now();
        let due: Vec<CallId> = self.due_reinvites().collect();
        for id in due {
            let Some(e) = self.calls.get_mut(&id) else {
                continue;
            };
            e.reinvite_due = false;
            let (scope, media) = (e.scope.clone(), e.media);
            let (CallScope::Direct(contact), Some(nonce), Life::Direct(machine)) = (&scope, e.nonce, &e.life) else {
                continue;
            };
            let ring_ms = u32::try_from(machine.ring_until_ms().saturating_sub(now)).unwrap_or(RING_MS).min(RING_MS);
            if machine.state() != CallState::Calling || ring_ms == 0 {
                continue;
            }
            let sent = async {
                let group = self.call_group(contact)?;
                let cap = CallCap::invited(&group, &self.provider, &nonce)?;
                let invite = CallInvite { nonce, epoch: group.epoch(), media, ring_ms, waiting_room: false };
                let msg = self.send_call_control(&scope, &CallControl::Invite(invite.clone())).await?;
                Ok::<_, CoreError>((cap, invite.epoch, msg))
            }
            .await;
            match sent {
                Ok((cap, epoch, msg)) => {
                    self.calls.counts.reinvites += 1;
                    if let Some(e) = self.calls.get_mut(&id) {
                        e.earlier = Some(std::mem::replace(&mut e.cap, cap));
                        e.epoch = epoch;
                        e.invite_msg = Some(msg);
                        e.invite_at = None;
                    }
                }
                // It rings out on our side; the callee keeps a missed call.
                Err(e) => self.last_error = Some(format!("call invitation not sent again: {e}")),
            }
        }
    }

    /// When [`Self::expire_calls`] has work: a call in progress is
    /// stepped at every run.
    pub(super) fn calls_due_at(&self, due: &mut impl FnMut(u64)) {
        if !self.calls.entries.is_empty() {
            due(self.now());
        }
        self.calls.late.iter().for_each(|l| due(l.due_ms));
    }

    /// A call message of a group from member `sender`, read past its
    /// checkpoint.
    pub(super) fn on_group_call_message(&mut self, conversation: ConversationId, sender: MemberRef, seq: u64, sent_at_ms: u64, control: CallControl) {
        let scope = CallScope::Group(conversation);
        let Ok((own, epoch)) = self.held(conversation).and_then(|h| {
            let me = h.device.own_member().map_err(super::groups::group_error)?;
            Ok((me == sender, h.device.call_keys().0.epoch()))
        }) else {
            self.calls.counts.messages_dropped += 1;
            return;
        };
        match control {
            CallControl::Invite(invite) => self.on_group_invite(scope, sender, own, epoch, sent_at_ms, &invite),
            CallControl::Answer(answer, id) => {
                let Some(entry) = self.calls.get(&id) else {
                    // Calls of others we were not rung for, or that ended here.
                    return;
                };
                let Life::Group(life) = &entry.life else {
                    self.calls.counts.wrong_party += 1;
                    return;
                };
                if entry.scope != scope {
                    self.calls.counts.wrong_party += 1;
                    return;
                }
                let next = match (answer, life.direction, life.state) {
                    (Answer::Accept, CallDirection::Outgoing, CallState::Calling) => CallState::Connecting,
                    // Answered or declined on another device of ours.
                    (Answer::Accept | Answer::Decline, CallDirection::Incoming, CallState::Ringing) if own => {
                        CallState::Ended { end: CallEnd::AnsweredElsewhere }
                    }
                    (Answer::Cancel, CallDirection::Incoming, CallState::Ringing) if life.inviter == Some(sender) => {
                        CallState::Ended { end: CallEnd::Cancelled }
                    }
                    (Answer::Cancel, ..) => {
                        self.calls.counts.wrong_party += 1;
                        return;
                    }
                    // One member's answer or hang-up changes nothing for us.
                    _ => return,
                };
                self.set_group_state(&id, next);
            }
            CallControl::Host(control, id) => self.on_host_control(conversation, sender, seq, control, id),
            CallControl::Key(key, id) => self.on_call_key(conversation, sender, key, id),
        }
    }

    fn on_group_invite(&mut self, scope: CallScope, sender: MemberRef, own: bool, epoch: u64, sent_at_ms: u64, invite: &CallInvite) {
        let now = self.now();
        let Ok(conversation) = scope.conversation() else { return };
        if own {
            self.calls.counts.elsewhere += 1;
            return;
        }
        // Only a host opens a waiting room: nobody else could admit.
        let host = self.held(conversation).ok().and_then(|h| h.device.policy().ok()).is_some_and(|p| crate::call::host::is_host(&p, sender));
        if invite.waiting_room && !host {
            self.calls.counts.host_refused += 1;
            return;
        }
        let ring_until = sent_at_ms.saturating_add(u64::from(invite.ring_ms)).min(now + u64::from(invite.ring_ms));
        if invite.epoch != epoch || ring_until.saturating_add(CLOCK_SKEW_MS) < now {
            self.calls.counts.stale_invites += 1;
            self.call_event(ClientEvent::CallMissed { conversation, media: invite.media });
            return;
        }
        let Ok(cap) = self.with_call_group(&scope, |group, _, provider| CallCap::invited(group, provider, &invite.nonce)) else {
            self.calls.counts.messages_dropped += 1;
            return;
        };
        let id = CallId::from_bytes(cap.call_ref().0);
        if self.calls.seen(&id).is_some() || self.calls.get(&id).is_some() {
            self.calls.counts.replayed_invites += 1;
            return;
        }
        if self.calls.entries.len() >= MAX_CALLS {
            self.calls.counts.messages_dropped += 1;
            return;
        }
        let life = GroupLife {
            direction: CallDirection::Incoming,
            state: CallState::Ringing,
            ring_until_ms: ring_until,
            inviter: Some(sender),
            room: None,
        };
        let mut entry = CallEntry::new(id, cap, scope, Life::Group(life), invite.media, now);
        if invite.waiting_room {
            entry.host = host::HostState::waiting_room(false);
        }
        self.calls.entries.push(entry);
        self.call_event(ClientEvent::CallIncoming { call: id, conversation, media: invite.media });
    }

    /// Ends invitations that rang out, cancels our calls nobody answered
    /// and leaves answered calls the other side never reached.
    pub(super) async fn expire_calls(&mut self) {
        self.send_reinvites().await;
        self.host_work().await;
        let now = self.now();
        let (missed, late): (Vec<LateInvite>, Vec<LateInvite>) =
            std::mem::take(&mut self.calls.late).into_iter().partition(|l| now >= l.due_ms);
        self.calls.late = late;
        for l in missed {
            if let Ok(conversation) = Self::conversation_of(&l.contact_id) {
                self.call_event(ClientEvent::CallMissed { conversation, media: l.media });
            }
        }
        let due: Vec<(CallId, CallId, CallScope, Option<Answer>)> = self
            .calls
            .entries
            .iter()
            .filter_map(|e| match &e.life {
                Life::Direct(machine) => match machine.clone().step(Input::Tick, now) {
                    Step::Moved { send } => Some((e.id, e.wire(), e.scope.clone(), send)),
                    _ => None,
                },
                Life::Group(g) => match g.state {
                    CallState::Ringing if now >= g.ring_until_ms => Some((e.id, e.wire(), e.scope.clone(), None)),
                    CallState::Calling if now >= g.ring_until_ms => Some((e.id, e.wire(), e.scope.clone(), Some(Answer::Cancel))),
                    _ => None,
                },
            })
            .collect();
        for (id, wire, scope, send) in due {
            if let Some(answer) = send {
                if let Err(e) = self.send_call_control(&scope, &CallControl::Answer(answer, wire)).await {
                    // The other side's timers end the call there too.
                    self.last_error = Some(format!("call message not sent: {e}"));
                }
            }
            self.step_call(&id, Input::Tick);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::mls::{validate_key_package, CheckedWelcome, Device, Incoming, Members, PairKeys, PairSide, Provider};
    use crate::sig::IdentityKey;

    const DAY: u32 = 20_400;

    #[test]
    fn announced_names_are_bounded_and_clean() {
        assert_eq!(call_name("Zoë\u{7}"), "Zoë");
        let long = "é".repeat(40);
        assert_eq!(call_name(&long).len(), 64);
        assert_eq!(announced_name(&[3, b'B', b'o', b'b']), Some("Bob".to_owned()));
        assert_eq!(announced_name(&[0]), Some(String::new()));
        assert_eq!(announced_name(&[4, b'B', 0xe2, 0x80, 0xae]), Some("B".to_owned()), "an override is taken, not shown");
        assert_eq!(announced_name(&[]), None);
        assert_eq!(announced_name(&[4, b'B', b'o', b'b']), None, "length must match");
        assert_eq!(announced_name(&[1, 7]), None, "no control characters");
        assert_eq!(announced_name(&[2, 0xc3, 0x28]), None, "UTF-8 only");
        let mut long = vec![65u8];
        long.extend_from_slice(&[b'a'; 65]);
        assert_eq!(announced_name(&long), None, "at most 64 bytes");
    }

    #[test]
    fn every_open_microphone_stays_in_view() {
        let life = GroupLife { direction: CallDirection::Outgoing, state: CallState::Active, ring_until_ms: 0, inviter: None, room: Some((1, DAY)) };
        let id = CallId::from_bytes([1; 32]);
        let mut entry = CallEntry::new(id, CallCap::random().unwrap(), CallScope::Group(ConversationId::from_bytes([2; 16])), Life::Group(life), CallMedia::default(), 0);
        let on = MediaFlags { microphone: true, ..MediaFlags::default() };
        for p in 1..=10 {
            entry.peers.insert(p, PeerInfo { media: Some(on), ..PeerInfo::default() });
        }
        let view = entry.view().unwrap();
        assert!(view.room && view.group);
        assert_eq!(view.peers.len(), 10);
        assert!(view.peers.iter().all(|p| p.media == Some(on)));
    }

    /// Frames come back as sent, padded to the slot; tampered, replayed,
    /// unknown-key and badly padded frames are refused and counted.
    #[test]
    fn call_frames_pad_encrypt_and_refuse() {
        let p = Provider::default();
        let d = Device::create(&p, DAY).unwrap();
        let g = Group::create(&p, &d).unwrap();
        let member = |call_ref: CallRef| {
            let entry = SenderEntry::join(&g, &p, call_ref).unwrap();
            let (announcement, signer) = SignedAnnouncement::sign(&entry, &d).unwrap();
            let verified = announcement.verify(&g, &p, &call_ref).unwrap();
            (CallFrames::new(entry, signer), verified)
        };
        let (frames, entry) = member(CallRef([4; 32]));
        let (bob, _) = member(CallRef([4; 32]));
        bob.admit(2, &entry).unwrap();

        let a = frames.encrypt(&[9u8; 60], 128, 0).unwrap();
        let b = frames.encrypt(&[1u8; 3], 128, 0).unwrap();
        let c = frames.encrypt(&[2u8; 128], 128, 1).unwrap();
        assert_eq!(a.len(), b.len());
        assert!(c.len() > a.len() && c.len() - a.len() == 128);
        assert!(!a.windows(60).any(|w| w == [9u8; 60]));
        assert_eq!(bob.decrypt_from(&a, 2, 0).unwrap(), vec![9u8; 60]);
        assert_eq!(bob.decrypt_from(&b, 2, 0).unwrap(), vec![1u8; 3]);
        assert_eq!(bob.decrypt_from(&c, 2, 0).unwrap(), vec![2u8; 128]);

        assert!(bob.decrypt_from(&a, 2, 0).is_err());
        let mut tampered = frames.encrypt(&[5u8; 10], 64, 0).unwrap();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(bob.decrypt_from(&tampered, 2, 0).is_err());
        let (stranger, _) = member(CallRef([5; 32]));
        assert!(bob.decrypt_from(&stranger.encrypt(&[1], 64, 0).unwrap(), 2, 0).is_err());
        // No padding marker: a frame of a peer that skipped the padding.
        let unpadded = frames.0.lock().unwrap().sender.encrypt(&[3u8; 16]).unwrap().0;
        assert!(bob.decrypt_from(&unpadded, 2, 0).is_err());
        assert!(frames.encrypt(&[1], 0, 0).is_err() && frames.encrypt(&[1], MAX_FRAME_SLOT + 1, 0).is_err());
        assert!(frames.encrypt(&[1], 64, crate::call::MAX_LAYERS as u8).is_err());

        let n = bob.counts().unwrap();
        assert_eq!((n.decrypted, n.replayed, n.auth_failed, n.unknown_key, n.bad_padding), (3, 1, 1, 1, 1));
        assert_eq!(frames.counts().unwrap().encrypted, 4);
    }

    /// Statements are sealed early rather than grow past what the relay
    /// forwards in one message.
    #[test]
    fn statements_stay_within_one_relay_message() {
        let p = Provider::default();
        let d = Device::create(&p, DAY).unwrap();
        let g = Group::create(&p, &d).unwrap();
        let entry = SenderEntry::join(&g, &p, CallRef([7; 32])).unwrap();
        let (_, signer) = SignedAnnouncement::sign(&entry, &d).unwrap();
        let frames = CallFrames::new(entry, signer);
        for i in 0..300u32 {
            frames.encrypt(&[1; 100], 128, (i % 3) as u8).unwrap();
        }
        let sealed = frames.take_statements(0).unwrap();
        assert!(sealed.len() >= 3, "{} statements", sealed.len());
        assert!(sealed.iter().all(|s| s.len() <= MAX_BUNDLE_LEN));
        assert!(sealed.iter().all(|s| s[0] == CHANNEL_STATEMENT));
        let listed: usize = sealed.iter().map(|s| crate::call::StatementBundle::decode(&s[1..]).unwrap().lists.iter().map(|l| l.frames.len()).sum::<usize>()).sum();
        assert_eq!(listed, 300);
    }

    /// A member's frames play only on its own stream and only while its
    /// signed statements cover them: a frame moved onto another member's
    /// stream, a frame encrypted under the member's key but absent from its
    /// statements (any member can derive that key) and a statement whose
    /// signature fails are all refused and counted.
    #[test]
    fn frames_need_their_stream_and_their_statement() {
        let (p, pc) = (Provider::default(), Provider::default());
        let (d, dc) = (Device::create(&p, DAY).unwrap(), Device::create(&pc, DAY).unwrap());
        let mut g = Group::create(&p, &d).unwrap();
        let (kp, _) = validate_key_package(&p, &dc.key_package(&pc).unwrap()).unwrap();
        let (_, welcome) = g.add(&p, &d, kp).unwrap();
        g.merge_pending(&p).unwrap();
        let gc = CheckedWelcome::new(&pc, &welcome, DAY).unwrap().join(&pc).unwrap();
        let call_ref = CallRef([6; 32]);
        let member = |own: &Group, own_p: &Provider, device: &Device| {
            let entry = SenderEntry::join(own, own_p, call_ref).unwrap();
            let (announcement, signer) = SignedAnnouncement::sign(&entry, device).unwrap();
            let verified = announcement.verify(&g, &p, &call_ref).unwrap();
            (CallFrames::new(entry, signer), verified)
        };
        let (alice, alice_entry) = member(&g, &p, &d);
        let (carol, carol_entry) = member(&gc, &pc, &dc);
        let (bob, _) = member(&g, &p, &d);
        bob.admit(2, &alice_entry).unwrap();
        bob.admit(4, &carol_entry).unwrap();
        let from = |peer: u32, bundle: &[u8]| [&peer.to_be_bytes()[..], bundle].concat();

        let first = alice.encrypt(&[1; 40], 128, 0).unwrap();
        assert_eq!(bob.decrypt_from(&first, 2, 0).unwrap(), vec![1; 40]);
        let moved = alice.encrypt(&[2; 40], 128, 0).unwrap();
        assert!(bob.decrypt_from(&moved, 4, 0).is_err(), "a frame of Alice on Carol's stream");
        let statements = alice.take_statements(0).unwrap();
        assert_eq!(statements.len(), 1);
        bob.on_statement(&from(2, &statements[0]), 0).unwrap();

        // Carol encrypts under Alice's key: valid SFrame, not in Alice's statement.
        let forged = alice.0.lock().unwrap().sender.encrypt(&[[3u8; 41].as_slice(), &[0x80]].concat()).unwrap().0;
        let genuine = alice.encrypt(&[4; 40], 128, 0).unwrap();
        for s in alice.take_statements(STATEMENT_PERIOD_MS).unwrap() {
            bob.on_statement(&from(2, &s), 0).unwrap();
        }
        assert!(bob.decrypt_from(&forged, 2, STATEMENT_PERIOD_MS).is_err(), "a forged frame of Alice");
        assert!(bob.decrypt_from(&genuine, 2, STATEMENT_PERIOD_MS).is_err(), "Alice's stream stays stopped");

        // A statement of Carol's that does not verify stops Carol's stream.
        let mut bad = carol.take_statements(0).unwrap().remove(0);
        let at = bad.len() - 2;
        bad[at] ^= 1;
        assert!(bob.on_statement(&from(4, &bad), 0).is_err());
        let after = carol.encrypt(&[5; 40], 128, 1).unwrap();
        assert!(bob.decrypt_from(&after, 4, 0).is_err(), "Carol's stream after a bad statement");

        let n = bob.counts().unwrap();
        assert_eq!((n.decrypted, n.wrong_sender, n.statements_refused, n.unverified), (1, 1, 1, 3));
        assert_eq!(alice.counts().unwrap().statements, 2);
    }

    /// Frames that statements verified move the replay window: a frame
    /// replayed long after, past the unverified buffer, is still refused.
    #[test]
    fn verified_frames_stay_replays_past_the_unverified_buffer() {
        let p = Provider::default();
        let d = Device::create(&p, DAY).unwrap();
        let g = Group::create(&p, &d).unwrap();
        let call_ref = CallRef([7; 32]);
        let member = || {
            let entry = SenderEntry::join(&g, &p, call_ref).unwrap();
            let (announcement, signer) = SignedAnnouncement::sign(&entry, &d).unwrap();
            let verified = announcement.verify(&g, &p, &call_ref).unwrap();
            (CallFrames::new(entry, signer), verified)
        };
        let ((alice, alice_entry), (bob, _)) = (member(), member());
        bob.admit(2, &alice_entry).unwrap();
        let mut frames = Vec::new();
        for i in 0..crate::call::MAX_UNVERIFIED as u64 + 100 {
            let f = alice.encrypt(&[1; 40], 128, 0).unwrap();
            bob.decrypt_from(&f, 2, i).unwrap();
            frames.push(f);
            for s in alice.take_statements(i * STATEMENT_PERIOD_MS).unwrap() {
                bob.on_statement(&[&2u32.to_be_bytes()[..], &s].concat(), i).unwrap();
            }
        }
        for f in &frames[frames.len() - 3..] {
            assert!(bob.decrypt_from(f, 2, 0).is_err());
        }
        assert_eq!(bob.counts().unwrap().replayed, 3);
    }

    /// A viewer shows a broadcast only while its manifests verify: nothing
    /// before the first, nothing of a member that does not broadcast,
    /// nothing after a forged manifest or once manifests stop.
    #[test]
    fn a_viewer_shows_a_broadcast_only_under_verified_manifests() {
        use crate::call::live::MANIFEST_TIMEOUT_MS;
        let (p, pc) = (Provider::default(), Provider::default());
        let (d, dc) = (Device::create(&p, DAY).unwrap(), Device::create(&pc, DAY).unwrap());
        let mut g = Group::create(&p, &d).unwrap();
        let (kp, _) = validate_key_package(&p, &dc.key_package(&pc).unwrap()).unwrap();
        let (_, welcome) = g.add(&p, &d, kp).unwrap();
        g.merge_pending(&p).unwrap();
        let gc = CheckedWelcome::new(&pc, &welcome, DAY).unwrap().join(&pc).unwrap();
        let call_ref = CallRef([8; 32]);
        let member = |own: &Group, own_p: &Provider, device: &Device| {
            let entry = SenderEntry::join(own, own_p, call_ref).unwrap();
            let (announcement, signer) = SignedAnnouncement::sign(&entry, device).unwrap();
            let verified = announcement.verify(&g, &p, &call_ref).unwrap();
            (CallFrames::new(entry, signer), verified, announcement.encode())
        };
        let (alice, alice_entry, announced) = member(&g, &p, &d);
        let (carol, carol_entry, _) = member(&gc, &pc, &dc);
        let tracks = [LiveTrack { track: 0, video: false, layers: 1 }, LiveTrack { track: 1, video: true, layers: 3 }];
        let (signer, key) =
            ManifestSigner::start(call_ref, g.own_leaf(), alice_entry.base.kid(), &announced, &tracks, &d).unwrap();
        alice.keys().unwrap().live = Some((signer, None));
        let viewer = || {
            let (v, _, _) = member(&g, &p, &d);
            v.admit(2, &alice_entry).unwrap();
            v.admit_live(2, &key, &announced, 0).unwrap();
            v.admit(4, &carol_entry).unwrap();
            v.keys().unwrap().viewer = true;
            v
        };
        let (bob, dave) = (viewer(), viewer());
        let from = |peer: u32, m: &[u8]| [&peer.to_be_bytes()[..], m].concat();

        let early = alice.encrypt(&[1; 40], 128, 1).unwrap();
        assert!(bob.decrypt_from(&early, 2, 0).is_err(), "before any manifest");
        let sent = alice.take_statements(0).unwrap();
        assert_eq!(sent.iter().map(|m| m[0]).collect::<Vec<_>>(), [CHANNEL_STATEMENT, CHANNEL_MANIFEST]);
        for m in &sent {
            bob.on_statement(&from(2, m), 0).unwrap();
        }
        let frame = alice.encrypt(&[2; 40], 128, 1).unwrap();
        assert_eq!(bob.decrypt_from(&frame, 2, 0).unwrap(), vec![2; 40]);
        assert!(bob.decrypt_from(&carol.encrypt(&[3; 40], 128, 1).unwrap(), 4, 0).is_err(), "Carol does not broadcast");

        // Dave's copy of the manifest was tampered with on the way.
        dave.on_statement(&from(2, &sent[0]), 0).unwrap();
        let mut forged = sent[1].clone();
        forged[60] ^= 1;
        assert!(dave.on_statement(&from(2, &forged), 0).is_err());
        assert!(dave.on_statement(&from(2, &sent[1]), 0).is_err(), "the broadcast stays stopped");
        assert!(dave.decrypt_from(&frame, 2, 0).is_err());

        // No manifest past the timeout stops the broadcast for Bob (the
        // statements still come).
        for m in alice.take_statements(1_000).unwrap() {
            bob.on_statement(&from(2, &m), 1_000).unwrap();
        }
        bob.take_statements(MANIFEST_TIMEOUT_MS + 1).unwrap();
        assert!(bob.decrypt_from(&alice.encrypt(&[4; 40], 128, 1).unwrap(), 2, MANIFEST_TIMEOUT_MS + 1).is_err());

        let (b, dv) = (bob.counts().unwrap(), dave.counts().unwrap());
        assert_eq!((b.decrypted, b.live_unverified, b.manifests_missing), (1, 3, 1));
        assert_eq!((dv.manifests_refused, dv.live_unverified), (2, 1));
        assert_eq!(alice.counts().unwrap().manifests, 1);
    }

    /// Two devices of one identity and a contact's device in one group:
    /// each device tells its sibling from the contact by the leaf
    /// credential, and a leaf nobody holds is refused.
    #[test]
    fn a_household_tells_its_devices_from_the_contact() {
        let ik = IdentityKey::generate().unwrap();
        let (p1, p2, pc) = (Provider::default(), Provider::default(), Provider::default());
        let d1 = Device::create_with_identity(&p1, DAY, &ik).unwrap();
        let d2 = Device::create_with_identity(&p2, DAY, &ik).unwrap();
        let contact = Device::create(&pc, DAY).unwrap();
        let mut g1 = Group::create(&p1, &d1).unwrap();
        let (kp, _) = validate_key_package(&p1, &d2.key_package(&p2).unwrap()).unwrap();
        let (_, welcome) = g1.add(&p1, &d1, kp).unwrap();
        g1.merge_pending(&p1).unwrap();
        let mut g2 = CheckedWelcome::new(&p2, &welcome, DAY).unwrap().join(&p2).unwrap();
        let (kp, _) = validate_key_package(&p1, &contact.key_package(&pc).unwrap()).unwrap();
        let (commit, welcome) = g1.add(&p1, &d1, kp).unwrap();
        g1.merge_pending(&p1).unwrap();
        assert!(matches!(g2.process(&p2, &commit, Members::Certified).unwrap(), Incoming::CommitMerged { .. }));
        let gc = CheckedWelcome::new(&pc, &welcome, DAY).unwrap().join(&pc).unwrap();

        let (l1, l2, lc) = (g1.own_leaf(), g2.own_leaf(), gc.own_leaf());
        let (ours, theirs) = (ik.public(), contact.identity_public());
        let side = |g: &Group, leaf, peer| g.pair_side(leaf, &PairKeys::new(peer, DAY));
        assert_eq!(side(&g1, l2, &theirs), Some(PairSide::Own));
        assert_eq!(side(&g2, l1, &theirs), Some(PairSide::Own));
        assert_eq!(side(&g1, lc, &theirs), Some(PairSide::Peer));
        assert_eq!(side(&gc, l1, &ours), Some(PairSide::Peer));
        assert_eq!(side(&gc, l2, &ours), Some(PairSide::Peer));
        assert_eq!(side(&g1, 40, &theirs), None);
    }
}

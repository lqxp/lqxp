//! Host controls of a group call, wired to the call (`call::host` holds
//! the rules, `call::closed` the keys).
//!
//! Controls are MLS call messages of the group. Every client applies the
//! controls of the others in feed order under the group policy, and its
//! own when the Poste acknowledges them. A one-to-one call has no host.
//!
//! A call with a waiting room, or one a member was removed from, is
//! closed: its capability is random, drawn by a host, and reaches a
//! member only sealed to the key that member asked with. So a member who
//! waits, was denied or was removed holds neither the frame keys nor the
//! call reference the others meet under on the Studio.
//!
//! Removal. The host that removes draws a new capability; the
//! feed position of its removal names the rotation, and the highest one
//! wins when two hosts remove at once. Once the Poste acknowledged the
//! removal, the host's next [`Client::sync_call`] closes the old call
//! reference on the Studio (`CALL_CLOSE`): the Studio drops every member
//! of it, the removed one included, and Pons closes their media sessions,
//! so nothing the call sends reaches the old reference any more. Each
//! member still in the call asks for the new capability with a fresh key,
//! the host answers each allowed member, and the call moves to the new
//! call reference. A member that reads the removal sends nothing more
//! under the old keys. A member the Studio dropped goes back to the old
//! reference only once its feed verified a checkpoint signed at least
//! [`CLOCK_SKEW_MS`] after the close and still brought no removal: the
//! removal was acknowledged before the close, so that checkpoint covers
//! it, and the close was a modified member's, not a host's. A feed that
//! runs late therefore never takes a member back to where the removed
//! member waits with the old keys.

use crate::call::closed::{request_id, seal_grant, ClosedGroup, RequestKey, REQUEST_KEY_LEN};
use crate::call::host::{is_host, CallRoster, HostControl, RosterChange, MAX_WAITING};
use crate::call::{CallCap, CallGroup, CallNonce, LeafSigner};
use crate::content::{CallControl, CallInvite, CallKey};
use crate::group::policy::Policy;
use crate::mls::Provider;
use crate::model::{
    CallDirection, CallEnd, CallHostEvent, CallHostView, CallId, CallMedia, CallPeer, CallState, ClientEvent, ConversationId,
    MemberRef, PeerChange, SentId,
};
use crate::{CoreError, Result};

use super::super::groups::group_error;
use super::super::Client;
use super::{CallEntry, CallScope, GroupLife, Life, MAX_CALLS};
use crate::call::machine::{CLOCK_SKEW_MS, RING_MS};

/// A host that did not draw the capability answers a key request this
/// long after it, unless it read another host's grant meanwhile.
pub const GRANT_BACKUP_MS: u64 = 5_000;
/// How long a member waits for the capability of a removal before it is
/// told the call stalled ([`CallHostEvent::KeyStalled`]).
pub const KEY_GRACE_MS: u64 = 15_000;
/// Request keys kept per member (one per device asking).
// a member with more devices in one call than this starves its
// oldest request; raise it if households grow past four call devices.
const MAX_ASKED_PER_MEMBER: usize = 4;
const MAX_ASKED: usize = 2 * MAX_WAITING;
const KEY_REQUEST_TRIES: u8 = 3;
/// Removals remembered for voice rooms not open on this device.
const MAX_ROOM_REMOVALS: usize = 64;

struct Asked {
    member: MemberRef,
    key: Box<[u8; REQUEST_KEY_LEN]>,
    due_ms: u64,
}

/// The host side of one group call on this device.
pub(super) struct HostState {
    roster: CallRoster,
    /// Feed position of the removal the capability answers; 0 before any.
    rotation: u64,
    /// We hold the capability of `rotation`.
    keyed: bool,
    /// We drew it: we answer key requests at once.
    drew: bool,
    /// Our key request, until its grant.
    request: Option<RequestKey>,
    /// Sends of our key request left to try.
    want_key: u8,
    /// Since when we run on the keys of an older rotation.
    stale_since: Option<u64>,
    /// Key requests of members, for the hosts to answer.
    asked: Vec<Asked>,
    /// When the Studio dropped us because a member closed the call
    /// reference; until we join again.
    closed_at: Option<u64>,
}

impl HostState {
    /// A call any member of the group may join.
    pub(super) fn open() -> Self {
        Self::new(false, true)
    }

    /// A call with a waiting room; `drew`: we opened it.
    pub(super) fn waiting_room(drew: bool) -> Self {
        Self::new(true, drew)
    }

    fn new(waiting_room: bool, keyed: bool) -> Self {
        Self {
            roster: CallRoster::new(waiting_room),
            rotation: 0,
            keyed,
            drew: waiting_room && keyed,
            request: None,
            want_key: 0,
            stale_since: None,
            asked: Vec::new(),
            closed_at: None,
        }
    }

    fn closed(&self) -> bool {
        self.roster.waiting_room() || self.rotation > 0
    }

    /// Whether this device holds the keys the call runs on.
    pub(super) fn keyed(&self) -> bool {
        self.keyed
    }

    /// When the Studio dropped us on a `CALL_CLOSE`, until we join again.
    pub(super) fn closed_at(&self) -> Option<u64> {
        self.closed_at
    }

    /// We joined the Studio (again).
    pub(super) fn joined(&mut self) {
        self.closed_at = None;
    }
}

struct Ctx {
    conversation: ConversationId,
    policy: Policy,
    me: MemberRef,
}

impl Client {
    fn host_ctx(&self, id: &CallId) -> Result<Ctx> {
        let entry = self.calls.get(id).ok_or(CoreError::NotFound)?;
        // A one-to-one call has no host and no waiting room.
        let CallScope::Group(conversation) = entry.scope else {
            return Err(CoreError::Invalid);
        };
        let device = &self.held(conversation)?.device;
        Ok(Ctx { conversation, policy: device.policy().map_err(group_error)?, me: device.own_member().map_err(group_error)? })
    }

    fn host_event(&mut self, id: &CallId, event: CallHostEvent) {
        self.call_event(ClientEvent::CallHost { call: *id, event });
    }

    /// Runs `f` on the group the call's media keys come from: the MLS
    /// group, joined with the capability once the call is closed.
    pub(super) fn with_media_group<T>(
        &self,
        id: &CallId,
        f: impl FnOnce(&dyn CallGroup, &dyn LeafSigner, &Provider) -> Result<T>,
    ) -> Result<T> {
        let entry = self.calls.get(id).ok_or(CoreError::NotFound)?;
        let closed = entry.host.closed().then(|| entry.cap.clone());
        self.with_call_group(&entry.scope, |group, leaf, provider| match &closed {
            Some(cap) => f(&ClosedGroup::new(group, cap)?, leaf, provider),
            None => f(group, leaf, provider),
        })
    }

    /// Whether the member behind `leaf` may be in call `id`: nobody a
    /// host removed, nobody still waiting.
    pub(super) fn may_announce(&self, id: &CallId, leaf: u32) -> bool {
        let Some(entry) = self.calls.get(id) else {
            return false;
        };
        let CallScope::Group(conversation) = entry.scope else {
            return true;
        };
        let Ok(held) = self.held(conversation) else {
            return false;
        };
        match (held.device.policy(), held.device.member_at(leaf)) {
            (Ok(policy), Some(member)) => entry.host.roster.may_take_part(&policy, member),
            _ => false,
        }
    }

    /// Calls a group with a waiting room: hosts join at once, the others
    /// ask ([`Self::send_join_request`]) and wait for a host. Only a host
    /// may open one.
    pub async fn start_call_with_waiting_room(&mut self, conversation: &str, media: CallMedia) -> Result<CallId> {
        let CallScope::Group(conversation) = self.call_scope(conversation)? else {
            return Err(CoreError::Invalid);
        };
        if self.calls.entries.len() >= MAX_CALLS {
            return Err(CoreError::State("too many calls"));
        }
        let device = &self.held(conversation)?.device;
        if !is_host(&device.policy().map_err(group_error)?, device.own_member().map_err(group_error)?) {
            return Err(CoreError::Conflict("only a host opens a waiting room"));
        }
        self.start_group_call(conversation, media, true).await
    }

    pub(super) async fn start_group_call(&mut self, conversation: ConversationId, media: CallMedia, waiting_room: bool) -> Result<CallId> {
        self.held(conversation)?.device.may_call().map_err(group_error)?;
        let scope = CallScope::Group(conversation);
        let nonce = CallNonce::random()?;
        let (cap, epoch) =
            self.with_call_group(&scope, |group, _, provider| Ok((CallCap::invited(group, provider, &nonce)?, group.epoch())))?;
        let id = CallId::from_bytes(cap.call_ref().0);
        let invite = CallInvite { nonce, epoch, media, ring_ms: RING_MS, waiting_room };
        self.send_call_control(&scope, &CallControl::Invite(invite)).await?;
        let now = self.now();
        let life = GroupLife {
            direction: CallDirection::Outgoing,
            state: CallState::Calling,
            ring_until_ms: now + u64::from(RING_MS),
            inviter: None,
            room: None,
        };
        let mut entry = CallEntry::new(id, cap, scope, Life::Group(life), media, now);
        if waiting_room {
            // The invitation's capability only names the call: every
            // member derives it. The media runs under one we draw.
            entry.cap = CallCap::random()?;
            entry.host = HostState::waiting_room(true);
        }
        self.calls.entries.push(entry);
        self.call_event(ClientEvent::CallState { call: id, state: CallState::Calling });
        Ok(id)
    }

    /// Who may take part in a group call and what this device may do.
    #[must_use]
    pub fn call_host_view(&self, id: &CallId) -> Option<CallHostView> {
        let ctx = self.host_ctx(id).ok()?;
        let host = &self.calls.get(id)?.host;
        let allowed = host.roster.may_take_part(&ctx.policy, ctx.me);
        Some(CallHostView {
            waiting_room: host.roster.waiting_room(),
            host: is_host(&ctx.policy, ctx.me),
            can_join: allowed && host.keyed,
            must_ask: !host.keyed && host.request.is_none() && host.want_key == 0,
            waiting_self: host.roster.waiting().contains(&ctx.me),
            waiting: host.roster.waiting().to_vec(),
            removed: host.roster.removed().collect(),
        })
    }

    /// Sends a group call message and returns its feed position.
    pub(super) async fn send_group_call_control(&mut self, conversation: ConversationId, control: &CallControl) -> Result<u64> {
        let now = self.now();
        let i = self.held_index(conversation)?;
        let msg_id = SentId::draw()?;
        let (params, slot, accepts) = self.label_at();
        let Client { provider, held_groups, .. } = self;
        let deposit = held_groups[i]
            .device
            .encrypt_call(provider, control, msg_id, now, crate::group::LabelAt { params: &params, slot, accepts })
            .map_err(group_error)?;
        self.refresh_group_labels();
        self.deposit_group(&deposit).await
    }

    /// A call message written by hand, as a modified client would send.
    #[cfg(feature = "hostile")]
    pub async fn send_call_control_unchecked(&mut self, conversation: ConversationId, control: &CallControl) -> Result<u64> {
        self.send_group_call_control(conversation, control).await
    }

    /// From now on this client stays in a call it is removed from, with
    /// the keys and the Studio membership it has, as a modified client
    /// would.
    #[cfg(feature = "hostile")]
    pub fn stay_when_removed(&mut self) {
        self.calls.stay_when_removed = true;
    }

    /// The id of our pending key request, as every member reads it.
    #[cfg(feature = "hostile")]
    #[must_use]
    pub fn own_call_request(&self, id: &CallId) -> Option<[u8; 32]> {
        self.calls.get(id)?.host.request.as_ref().map(|k| request_id(k.public()))
    }

    /// Key requests this host still owes, as a modified-client test reads it.
    #[cfg(feature = "hostile")]
    #[must_use]
    pub fn pending_call_grants(&self, id: &CallId) -> Option<usize> {
        Some(self.calls.get(id)?.host.asked.len())
    }

    /// Asks to join a call this device has no key of: behind a waiting
    /// room the member is put on the waiting list for a host to admit or
    /// deny; after a removal a host answers by itself. `Admitted` follows
    /// when the key is here.
    pub async fn send_join_request(&mut self, id: &CallId) -> Result<()> {
        let ctx = self.host_ctx(id)?;
        let host = &self.calls.get(id).ok_or(CoreError::NotFound)?.host;
        if host.keyed {
            return Err(CoreError::Conflict("already admitted"));
        }
        let allowed = host.roster.may_take_part(&ctx.policy, ctx.me);
        if !allowed {
            let mut probe = host.roster.clone();
            match probe.apply(&ctx.policy, ctx.me, HostControl::JoinRequest) {
                Ok(_) => {
                    let control = CallControl::Host(HostControl::JoinRequest, *id);
                    let seq = self.send_group_call_control(ctx.conversation, &control).await?;
                    self.apply_own(id, &ctx, HostControl::JoinRequest, seq);
                }
                // Already waiting: the key request below is sent again.
                Err(crate::call::host::ControlRefusal::AlreadyIn) => {}
                Err(_) => return Err(CoreError::Conflict("no waiting room to ask at")),
            }
        }
        self.send_key_request(id, &ctx).await
    }

    async fn send_key_request(&mut self, id: &CallId, ctx: &Ctx) -> Result<()> {
        let key = RequestKey::generate()?;
        let rotation = self.calls.get(id).ok_or(CoreError::NotFound)?.host.rotation;
        let control = CallControl::Key(CallKey::Request { key: Box::new(*key.public()), rotation }, *id);
        self.send_group_call_control(ctx.conversation, &control).await?;
        if let Some(host) = self.calls.get_mut(id).map(|e| &mut e.host) {
            // A removal read while the request left asks again by itself.
            if host.rotation == rotation && !host.keyed {
                host.request = Some(key);
                host.want_key = 0;
            }
        }
        Ok(())
    }

    /// Lets a waiting (or removed) member into the call.
    pub async fn admit_to_call(&mut self, id: &CallId, member: MemberRef) -> Result<()> {
        self.send_host_control(id, HostControl::Admit(member)).await?;
        // Its key request is answered now.
        self.host_work().await;
        Ok(())
    }

    /// Refuses a waiting member.
    pub async fn deny_from_call(&mut self, id: &CallId, member: MemberRef) -> Result<()> {
        self.send_host_control(id, HostControl::Deny(member)).await
    }

    /// Asks every other member to turn its microphone off. A request: each
    /// member's user may turn it on again.
    pub async fn mute_all_in_call(&mut self, id: &CallId) -> Result<()> {
        self.send_host_control(id, HostControl::MuteAll).await
    }

    /// Takes a member out of the call: the call moves to new keys and a
    /// new call reference that the member does not get.
    pub async fn remove_from_call(&mut self, id: &CallId, member: MemberRef) -> Result<()> {
        self.send_host_control(id, HostControl::Remove(member)).await
    }

    async fn send_host_control(&mut self, id: &CallId, control: HostControl) -> Result<()> {
        let ctx = self.host_ctx(id)?;
        let host = &self.calls.get(id).ok_or(CoreError::NotFound)?.host;
        // Refused here as every member would refuse it.
        host.roster.clone().apply(&ctx.policy, ctx.me, control).map_err(|_| CoreError::Conflict("host control refused"))?;
        if matches!(control, HostControl::Admit(_)) && host.closed() && !host.keyed {
            return Err(CoreError::Conflict("join the call before admitting"));
        }
        let seq = self.send_group_call_control(ctx.conversation, &CallControl::Host(control, *id)).await?;
        self.apply_own(id, &ctx, control, seq);
        Ok(())
    }

    /// Applies a control of ours once the Poste acknowledged it at `seq`.
    fn apply_own(&mut self, id: &CallId, ctx: &Ctx, control: HostControl, seq: u64) {
        let Some(entry) = self.calls.get_mut(id) else {
            return;
        };
        if let Ok(change) = entry.host.roster.apply(&ctx.policy, ctx.me, control) {
            if matches!(control, HostControl::Remove(_)) {
                self.note_room_removal(ctx.conversation, ctx.me, seq, control, *id);
            }
            self.host_changed(id, ctx, change, seq, true);
        }
    }

    /// A host control of a group's call from `sender`, read at feed
    /// position `seq`.
    pub(super) fn on_host_control(&mut self, conversation: ConversationId, sender: MemberRef, seq: u64, control: HostControl, id: CallId) {
        // A removal in the group's voice room matters later too, should
        // we open the room (again).
        if matches!(control, HostControl::Remove(_)) {
            self.note_room_removal(conversation, sender, seq, control, id);
        }
        let Some(entry) = self.calls.get(&id) else {
            // A call we are not in.
            return;
        };
        if entry.scope != CallScope::Group(conversation) {
            self.calls.counts.wrong_party += 1;
            return;
        }
        let Ok(ctx) = self.host_ctx(&id) else {
            self.calls.counts.messages_dropped += 1;
            return;
        };
        let applied = self.calls.get_mut(&id).map(|e| e.host.roster.apply(&ctx.policy, sender, control));
        match applied {
            Some(Ok(change)) => self.host_changed(&id, &ctx, change, seq, false),
            _ => self.calls.counts.host_refused += 1,
        }
    }

    /// Keeps a removal read while the voice room `id` of `conversation`
    /// is not open here.
    fn note_room_removal(&mut self, conversation: ConversationId, sender: MemberRef, seq: u64, control: HostControl, id: CallId) {
        let day = self.today();
        let room = self.with_call_group(&CallScope::Group(conversation), |group, _, provider| CallCap::room(group, provider, day));
        if !room.is_ok_and(|cap| cap.call_ref().0 == *id.as_bytes()) {
            return;
        }
        if self.calls.room_removals.len() >= MAX_ROOM_REMOVALS {
            self.calls.room_removals.pop_front();
        }
        self.calls.room_removals.push_back((id, sender, seq, control));
    }

    /// The host state of voice room `id` as it is opened here: closed
    /// when a member was removed from it meanwhile, so this device asks a
    /// host for the key like any member who stayed.
    pub(super) fn room_host_state(&self, conversation: ConversationId, id: &CallId) -> HostState {
        let mut state = HostState::open();
        let Ok(policy) = self.held(conversation).and_then(|h| h.device.policy().map_err(group_error)) else {
            return state;
        };
        for (_, sender, seq, control) in self.calls.room_removals.iter().filter(|r| r.0 == *id) {
            if state.roster.apply(&policy, *sender, *control).is_ok() && *seq > state.rotation {
                state.rotation = *seq;
                state.keyed = false;
            }
        }
        state
    }

    fn host_changed(&mut self, id: &CallId, ctx: &Ctx, change: RosterChange, seq: u64, mine: bool) {
        let now = self.now();
        let Some(entry) = self.calls.get_mut(id) else {
            return;
        };
        let host = &mut entry.host;
        match change {
            RosterChange::Waiting(_) => {}
            RosterChange::Denied(member) => {
                host.asked.retain(|a| a.member != member);
                if member == ctx.me {
                    host.request = None;
                    host.want_key = 0;
                    self.host_event(id, CallHostEvent::Denied);
                }
            }
            RosterChange::Admitted(member) => {
                let due = if mine { now } else { now + GRANT_BACKUP_MS };
                host.asked.iter_mut().filter(|a| a.member == member).for_each(|a| a.due_ms = due);
            }
            RosterChange::MutedAll { by } => {
                if !mine && by != ctx.me && entry.peer.is_some() {
                    self.host_event(id, CallHostEvent::MuteRequested { by });
                }
                return;
            }
            RosterChange::Removed(member) => {
                host.asked.retain(|a| a.member != member);
                if member == ctx.me {
                    #[cfg(feature = "hostile")]
                    if self.calls.stay_when_removed {
                        return;
                    }
                    self.host_event(id, CallHostEvent::Removed);
                    self.set_group_state(id, CallState::Ended { end: CallEnd::Removed });
                    return;
                }
                if seq > host.rotation {
                    let asked_before = host.request.take().is_some() || host.want_key > 0;
                    host.rotation = seq;
                    host.asked.clear();
                    host.want_key = 0;
                    let drawn = if mine { CallCap::random().ok() } else { None };
                    host.drew = drawn.is_some();
                    host.keyed = drawn.is_some();
                    host.stale_since = None;
                    match drawn {
                        Some(cap) => entry.cap = cap,
                        None => {
                            let in_call = entry.peer.is_some();
                            if host.roster.may_take_part(&ctx.policy, ctx.me) && (in_call || asked_before) {
                                host.want_key = KEY_REQUEST_TRIES;
                            }
                            host.stale_since = in_call.then_some(now);
                            // The removed member still derives these keys:
                            // nothing more is sent under them.
                            if let Some(frames) = &entry.frames {
                                frames.stop();
                            }
                        }
                    }
                }
                self.drop_media_of(id, ctx.conversation, member);
            }
        }
        self.host_event(id, CallHostEvent::WaitingChanged);
    }

    /// The Studio dropped us because a member closed the call reference
    /// (a host's removal). A group call waits for the feed
    /// ([`Self::feed_past_close`]) instead of ending; false for a
    /// one-to-one call.
    pub(super) fn on_studio_closed(&mut self, id: &CallId) -> bool {
        let now = self.now();
        let Some(entry) = self.calls.get_mut(id).filter(|e| matches!(e.scope, CallScope::Group(_))) else {
            return false;
        };
        entry.host.closed_at = Some(now);
        entry.peers.clear();
        if let Some(frames) = &entry.frames {
            frames.stop();
        }
        true
    }

    /// Whether our feed is surely past a `CALL_CLOSE` read at `closed_at`
    /// (our clock): it verified a checkpoint signed after the close even
    /// if our clock is [`CLOCK_SKEW_MS`] behind the server's. Every item
    /// acknowledged before the close, a host's removal included, is below
    /// that checkpoint and was read.
    pub(super) fn feed_past_close(&self, closed_at: u64) -> bool {
        #[cfg(feature = "hostile")]
        if self.calls.stay_when_removed {
            // A modified client goes back at once.
            return true;
        }
        self.verifier.feed_checkpoint_ms() >= closed_at.saturating_add(CLOCK_SKEW_MS)
            && self.verifier.verified_until() >= self.verifier.feed_end()
    }

    /// Stops playing a removed member: its frame keys go, its tile shows
    /// as refused.
    fn drop_media_of(&mut self, id: &CallId, conversation: ConversationId, member: MemberRef) {
        let Some(entry) = self.calls.get(id) else {
            return;
        };
        let Ok(held) = self.held(conversation) else {
            return;
        };
        let gone: Vec<u32> = entry
            .peers
            .iter()
            .filter(|(_, info)| info.leaf.and_then(|l| held.device.member_at(l)) == Some(member))
            .map(|(peer, _)| *peer)
            .collect();
        for peer in gone {
            if let Some(entry) = self.calls.get_mut(id) {
                if let Some(info) = entry.peers.get_mut(&peer) {
                    info.verified = false;
                    info.leaf = None;
                }
                if let Some(frames) = &entry.frames {
                    frames.evict(peer);
                }
            }
            self.call_event(ClientEvent::CallPeer { call: *id, peer: CallPeer(peer), change: PeerChange::Refused });
        }
    }

    /// A key message of a group's call from `sender`.
    pub(super) fn on_call_key(&mut self, conversation: ConversationId, sender: MemberRef, key: CallKey, id: CallId) {
        let now = self.now();
        let Some(entry) = self.calls.get(&id) else {
            return;
        };
        if entry.scope != CallScope::Group(conversation) {
            self.calls.counts.wrong_party += 1;
            return;
        }
        let Ok(ctx) = self.host_ctx(&id) else {
            self.calls.counts.messages_dropped += 1;
            return;
        };
        let Some(entry) = self.calls.get_mut(&id) else {
            return;
        };
        let host = &mut entry.host;
        match key {
            CallKey::Request { key, rotation } => {
                // Only hosts answer; a request for keys the call left, or
                // of an open call, has no answer.
                if !is_host(&ctx.policy, ctx.me) || !host.closed() || rotation != host.rotation {
                    return;
                }
                if host.asked.iter().any(|a| a.key == key) {
                    return;
                }
                let of_member = host.asked.iter().filter(|a| a.member == sender).count();
                if of_member >= MAX_ASKED_PER_MEMBER {
                    if let Some(oldest) = host.asked.iter().position(|a| a.member == sender) {
                        host.asked.remove(oldest);
                    }
                } else if host.asked.len() >= MAX_ASKED {
                    self.calls.counts.host_refused += 1;
                    return;
                }
                let due_ms = if host.drew { now } else { now + GRANT_BACKUP_MS };
                host.asked.push(Asked { member: sender, key, due_ms });
            }
            CallKey::Grant { request, rotation, sealed } => {
                // Another host answered: nothing more is owed. A grant
                // from anyone else must not make the hosts forget a request.
                if is_host(&ctx.policy, sender) {
                    host.asked.retain(|a| request_id(&a.key) != request);
                }
                let Some(ours) = host.request.as_ref().filter(|k| request_id(k.public()) == request) else {
                    return;
                };
                // Only a host hands out the call, and only its current
                // keys: an old grant sent again after a removal is void.
                let opened = (is_host(&ctx.policy, sender) && rotation == host.rotation)
                    .then(|| ours.open(&id, rotation, &sealed).ok())
                    .flatten();
                let Some(cap) = opened else {
                    self.calls.counts.host_refused += 1;
                    return;
                };
                host.request = None;
                host.want_key = 0;
                host.stale_since = None;
                host.keyed = true;
                entry.cap = cap;
                self.host_event(&id, CallHostEvent::Admitted);
            }
        }
    }

    /// The sends host controls ask of this device: our key request after
    /// a removal, the grants we owe as a host, and the stop of our media
    /// when no grant came.
    pub(super) async fn host_work(&mut self) {
        let now = self.now();
        let ids: Vec<CallId> = self.calls.entries.iter().filter(|e| matches!(e.scope, CallScope::Group(_))).map(|e| e.id).collect();
        for id in ids {
            let Ok(ctx) = self.host_ctx(&id) else {
                continue;
            };
            let Some(entry) = self.calls.get_mut(&id) else {
                continue;
            };
            let host = &mut entry.host;
            if host.stale_since.is_some_and(|since| now >= since + KEY_GRACE_MS) && !host.keyed {
                host.stale_since = None;
                self.host_event(&id, CallHostEvent::KeyStalled);
            }
            let Some(host) = self.calls.get_mut(&id).map(|e| &mut e.host) else {
                continue;
            };
            if host.want_key > 0 && !host.keyed {
                host.want_key -= 1;
                if let Err(e) = self.send_key_request(&id, &ctx).await {
                    self.last_error = Some(format!("call key request not sent: {e}"));
                }
            }
            let Some(entry) = self.calls.get_mut(&id) else {
                continue;
            };
            if !entry.host.keyed || !entry.host.closed() || !is_host(&ctx.policy, ctx.me) {
                continue;
            }
            let (cap, rotation) = (entry.cap.clone(), entry.host.rotation);
            let roster = &entry.host.roster;
            let (due, later): (Vec<Asked>, Vec<Asked>) = std::mem::take(&mut entry.host.asked)
                .into_iter()
                .partition(|a| now >= a.due_ms && roster.may_take_part(&ctx.policy, a.member));
            entry.host.asked = later;
            for asked in due {
                let sent = match seal_grant(&cap, &id, rotation, &asked.key) {
                    Ok(sealed) => {
                        let grant = CallKey::Grant { request: request_id(&asked.key), rotation, sealed };
                        self.send_group_call_control(ctx.conversation, &CallControl::Key(grant, id)).await.map(|_| ())
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = sent {
                    // The member asks again, or another host answers.
                    self.last_error = Some(format!("call key not granted: {e}"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::checkpoint::VerifiedCheckpoint;
    use crate::client::bench::{self, NOW_MS};
    use crate::feed::{FeedProgress, FeedState, FeedVerifier};
    use qxp_wire::body::{Item, ENVELOPE_LEN, ITEM_LEN, LABEL_LEN};

    #[test]
    fn only_a_feed_checkpoint_with_its_items_handled_reopens_a_call() {
        let (body, key) = bench::checkpoint().unwrap();
        let client = || {
            let mut client = bench::client().unwrap();
            client.verifier = FeedVerifier::new(key.clone(), FeedState::new(1), FeedProgress::default());
            client
        };
        let verified = || VerifiedCheckpoint::verify(&body, &key).unwrap();
        let closed_at = NOW_MS - CLOCK_SKEW_MS;

        let mut elsewhere = client();
        elsewhere.verifier.on_verified_checkpoint_elsewhere(verified()).unwrap();
        assert!(!elsewhere.feed_past_close(closed_at), "the request channel cannot prove that the feed read a removal");

        let mut feed = client();
        feed.verifier.on_verified_checkpoint(verified(), 1).unwrap();
        assert!(feed.feed_past_close(closed_at));

        let mut item = [0; ITEM_LEN];
        Item { seq: 100, label: &[1; LABEL_LEN], envelope: &[2; ENVELOPE_LEN] }.encode(&mut item).unwrap();
        feed.verifier.on_item(&item, 1).unwrap();
        assert!(!feed.feed_past_close(closed_at), "a covered item still waits for its proof and handling");
        feed.verifier.note_handled(100);
        assert!(feed.feed_past_close(closed_at));
    }
}

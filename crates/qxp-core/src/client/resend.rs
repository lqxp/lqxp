//! Messages of a Kêr room sent again when a commit overtook them.
//!
//! A Kêr room keeps no secret of a past epoch: every member refuses a
//! message the feed put after the commit that ended its epoch
//! ([`GroupDevice::is_late`](crate::group::GroupDevice::is_late)). The
//! verdict depends on two feed positions only, so the sender reaches it
//! too: it keeps what it sent until the feed is settled past it, and sends
//! what was refused again in the new epoch, with the same id and date.
//! Unless someone joined in between: they would read what was written
//! before they came, so the sender is told instead. Only what holds
//! nothing to read is sent all the same ([`nothing_to_read`]).

use serde::{Deserialize, Serialize};

use super::groups::group_error;
use super::polls::PollAction;
use super::state::{ClientEvent, DepositKind, MessageStatus, StoredToken};
use super::Client;
use crate::kdf::sha256;
use crate::model::{Alarm, AppContent, ConversationId, Delete, GroupEvent, GroupKind, MessageId, Receipt, SentId};
use crate::message_id::NewMessage;
use crate::tokens::Context;
use crate::{CoreError, Result};

/// One of our messages in a Kêr room, until the feed tells whether the
/// members read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InFlight {
    pub conversation: ConversationId,
    epoch: u64,
    /// SHA-256 of the MLS message: names its deposit, sealed again or not.
    key: [u8; 32],
    pub msg_id: MessageId,
    /// The id it was sent under, and goes again under: what the members
    /// make its name from.
    sent: SentId,
    sent_at_ms: u64,
    content: AppContent,
    receipt: Option<Receipt>,
    /// Where we read it back on the feed, never what the Poste only said.
    pub seq: Option<u64>,
    /// A later message of ours replaced it: refused, it is not sent again.
    superseded: bool,
    /// Refused by the members, to send again.
    pub late: bool,
    /// For a reaction: whether ours was there before, for the members as
    /// far as we knew.
    before: bool,
}

/// Messages of Kêr rooms whose place on the feed is not settled, at most;
/// nothing more is written there meanwhile.
pub(crate) const MAX_IN_FLIGHT: usize = 512;

/// Whether `new` makes `old`, message `old_id`, moot: sent again behind
/// it, `old` would undo it.
fn replaces(new: &AppContent, old: &AppContent, old_id: MessageId) -> bool {
    let deleted = |targets: &[MessageId]| {
        targets.contains(&old_id)
            || match old {
                AppContent::Edit(e) => targets.contains(&e.target),
                AppContent::Reaction(r) => targets.contains(&r.target),
                _ => false,
            }
    };
    match (new, old) {
        (AppContent::Edit(a), AppContent::Edit(b)) => a.target == b.target,
        (AppContent::Reaction(a), AppContent::Reaction(b)) => a.target == b.target && a.emoji == b.emoji,
        (AppContent::PollVote(a), AppContent::PollVote(b)) => a.poll == b.poll,
        (AppContent::Pin(a), AppContent::Pin(b)) => a.target == b.target,
        (AppContent::GroupEvent(GroupEvent::Pin { target: a } | GroupEvent::Unpin { target: a }), AppContent::GroupEvent(GroupEvent::Pin { target: b } | GroupEvent::Unpin { target: b })) => a == b,
        (AppContent::GroupEvent(GroupEvent::Metadata { .. }), AppContent::GroupEvent(GroupEvent::Metadata { .. })) => true,
        (AppContent::Receipt(_), AppContent::Receipt(_)) => true,
        (AppContent::Delete(d), _) => deleted(&d.targets),
        (AppContent::GroupEvent(GroupEvent::ModeratorDelete { targets }), _) => deleted(targets),
        (AppContent::GroupEvent(GroupEvent::Mute { member: a, .. } | GroupEvent::Unmute { member: a }), AppContent::GroupEvent(GroupEvent::Mute { member: b, .. } | GroupEvent::Unmute { member: b })) => a == b,
        _ => false,
    }
}

/// The message or poll `content` changes: a member who reads it first
/// ignores it.
fn about(content: &AppContent) -> Option<MessageId> {
    match content {
        AppContent::Edit(e) => Some(e.target),
        AppContent::Reaction(r) => Some(r.target),
        AppContent::PollVote(v) => Some(v.poll),
        AppContent::PollClose(c) => Some(c.poll),
        AppContent::GroupEvent(GroupEvent::Pin { target } | GroupEvent::Unpin { target }) => Some(*target),
        _ => None,
    }
}

/// Whether `content` names messages, polls or members by their ids and says
/// nothing else: a deletion, a mute, a pin, the close of a poll. A client
/// that never had the message it names ignores it.
fn nothing_to_read(content: &AppContent) -> bool {
    match content {
        AppContent::Delete(_) | AppContent::PollClose(_) => true,
        AppContent::GroupEvent(event) => {
            matches!(event, GroupEvent::Mute { .. } | GroupEvent::Unmute { .. } | GroupEvent::ModeratorDelete { .. } | GroupEvent::Pin { .. } | GroupEvent::Unpin { .. })
        }
        _ => false,
    }
}

impl Client {
    pub(super) fn is_ker_room(&self, i: usize) -> bool {
        self.held_groups[i].device.policy().is_ok_and(|p| p.kind == GroupKind::KerRoom)
    }

    /// Remembers a message just encrypted in held group `i` as `mls`.
    /// `again`: a refused one, sent for the second time.
    pub(super) fn note_in_flight(&mut self, i: usize, mls: &[u8], NewMessage { sent, id: msg_id }: NewMessage, (sent_at_ms, again): (u64, bool), content: &AppContent, receipt: Option<Receipt>) {
        if !self.is_ker_room(i) {
            return;
        }
        let (conversation, epoch) = (self.held_groups[i].conversation, self.held_groups[i].device.epoch());
        let before = matches!(content, AppContent::Reaction(r) if self.messages.find(conversation, &r.target).is_some_and(|m| m.reactions.iter().any(|x| x.author == crate::model::Author::Me && x.emoji == r.emoji)));
        let list = &mut self.state.ext.ker_in_flight;
        if !again {
            for old in list.iter_mut().filter(|f| f.conversation == conversation && f.epoch != epoch) {
                old.superseded |= replaces(content, &old.content, old.msg_id);
            }
        }
        // What it is about is still to be sent again: it goes behind it.
        let late = !again && list.iter().any(|f| f.late && about(content) == Some(f.msg_id));
        list.push(InFlight { conversation, epoch, key: sha256(&[mls]), msg_id, sent, sent_at_ms, content: content.clone(), receipt, seq: None, superseded: false, late, before });
        self.dirty = true;
    }

    /// The deposit of `payload` was taken back before it left: there is
    /// nothing to send again.
    pub(super) fn forget_deposit(&mut self, payload: &[u8]) {
        let key = sha256(&[payload]);
        self.state.ext.ker_in_flight.retain(|f| f.key != key);
    }

    /// `receipt` as our switches and the members' allow it now, `None` if
    /// nothing is left of it. A read position covers delivery.
    fn receipt_now(&self, conversation: ConversationId, mut receipt: Receipt) -> Option<Receipt> {
        if !self.state.ext.settings.read_receipts || !self.others_accept(conversation, crate::proto::ACCEPTS_SEEN) {
            receipt.delivered = receipt.delivered.or(receipt.read.take());
            receipt.read = None;
        }
        (self.receipts_allowed(conversation) && (receipt.delivered.is_some() || receipt.read.is_some())).then_some(receipt)
    }

    /// The feed delivered the deposit of `payload` at `seq`, its first copy
    /// counting.
    pub(super) fn in_flight_at(&mut self, payload: &[u8], seq: u64) {
        if self.state.ext.ker_in_flight.is_empty() {
            return;
        }
        let key = sha256(&[payload]);
        if let Some(f) = self.state.ext.ker_in_flight.iter_mut().find(|f| f.key == key) {
            f.seq = Some(f.seq.map_or(seq, |first| first.min(seq)));
            self.dirty = true;
        }
    }

    /// Whether `item` is another copy of a deposit of held group `i` read
    /// back already. The others read the one the feed put first: that place
    /// is ours too.
    pub(super) fn is_own_copy(&mut self, i: usize, item: &crate::feed::VerifiedItem) -> bool {
        if !self.is_ker_room(i) || self.state.ext.ker_in_flight.is_empty() {
            return false;
        }
        let keys = self.held_groups[i].device.watched_keys(self.now()).into_iter().find(|k| k.matches(&item.label));
        let Some(Ok(key)) = keys.map(|k| k.envelope_key(&item.label)) else { return false };
        let Ok(mls) = crate::envelope::open_envelope(&key, &item.label, &item.envelope[..]) else { return false };
        let sent = sha256(&[&mls]);
        let Some((id, was)) = self.state.ext.ker_in_flight.iter().find(|f| f.key == sent).and_then(|f| Some((f.msg_id, f.seq?))) else { return false };
        if item.seq < was {
            self.in_flight_at(&mls, item.seq);
            self.held_groups[i].device.own_mute_at(&id, item.seq);
            for a in self.state.ext.own_poll_actions.iter_mut().filter(|a| a.seq == was) {
                (a.seq, a.checkpoint_ms) = (item.seq, item.checkpoint_ms);
            }
        }
        true
    }

    /// Whether message `id` of ours is in a Kêr room and not settled.
    pub(super) fn is_in_flight(&self, id: &MessageId) -> bool {
        self.state.ext.ker_in_flight.iter().any(|f| f.msg_id == *id)
    }

    pub(super) fn is_ker_conversation(&self, conversation: ConversationId) -> bool {
        self.held_index(conversation).is_ok_and(|i| self.is_ker_room(i))
    }

    /// The Kêr rooms and their epochs.
    pub(super) fn ker_epochs(&self) -> Vec<(ConversationId, u64)> {
        let rooms = (0..self.held_groups.len()).filter(|i| self.is_ker_room(*i));
        rooms.map(|i| (self.held_groups[i].conversation, self.held_groups[i].device.epoch())).collect()
    }

    /// Messages erased from the store: their text does not outlive them
    /// here, nor what we sent about them.
    pub(super) fn forget_in_flight(&mut self, ids: &[MessageId]) {
        let gone = AppContent::Delete(Delete { targets: ids.to_vec() });
        self.state.ext.ker_in_flight.retain(|f| !replaces(&gone, &f.content, f.msg_id));
    }

    /// Whether one of our group messages may still leave this device.
    pub(super) fn group_message_waits(&self, id: &MessageId) -> bool {
        self.is_in_flight(id)
            || self.state.pending.iter().any(|p| matches!(p.kind, DepositKind::GroupMessage { msg_id } if msg_id == *id.as_bytes()))
    }

    /// Every item of `room` before this position was delivered; `None`
    /// while a slot is still being fetched on another connection.
    pub(super) fn feed_read_until(&self, room: ConversationId) -> Option<u64> {
        #[cfg(test)]
        if let Some(until) = self.read_until {
            return until.map(|until| until.min(self.kept_from(room)));
        }
        self.feed_complete.then(|| self.feed_delivered(room))
    }

    /// Every item of `room` before this position, of the slots the open
    /// connections watch, was delivered, and handled unless it waits for
    /// those before it.
    pub(super) fn feed_delivered(&self, room: ConversationId) -> u64 {
        #[cfg(test)]
        if let Some(until) = self.read_until {
            return until.unwrap_or(0).min(self.kept_from(room));
        }
        self.verifier.verified_until().min(self.verifier.feed_end()).min(self.kept_from(room))
    }

    /// Every item of `room` before this position was delivered and handled.
    pub(super) fn feed_settled(&self, room: ConversationId) -> Option<u64> {
        let held = self.ker_held.iter().find(|(_, (r, _))| *r == room).map_or(u64::MAX, |(seq, _)| *seq);
        self.feed_read_until(room).map(|until| until.min(held))
    }

    /// Kêr rooms, once the feed is settled: our messages the members
    /// refused are marked to be sent again, the others forgotten, and the
    /// secrets of the epochs that ended leave this device. Those leave
    /// after a time even when the feed is not settled.
    pub(crate) fn settle_ker_rooms(&mut self) {
        self.settle_rooms(|client, room| client.feed_settled(room));
    }

    #[cfg(test)]
    pub(crate) fn settle_ker_rooms_at(&mut self, until: Option<u64>) {
        self.settle_rooms(|_, _| until);
    }

    fn settle_rooms(&mut self, settled: impl Fn(&Self, ConversationId) -> Option<u64>) {
        let now = self.now();
        for i in 0..self.held_groups.len() {
            if !self.is_ker_room(i) {
                continue;
            }
            let until = settled(self, self.held_groups[i].conversation);
            let g = &self.held_groups[i];
            // Our own commit read back and not merged yet ends the epoch.
            let until = until.map(|until| g.pending_seq.map_or(until, |seq| until.min(seq)));
            let conversation = g.conversation;
            let (mut refused, mut taken) = (Vec::new(), Vec::new());
            let mut written = 0;
            self.state.ext.ker_in_flight.retain_mut(|f| {
                written += 1;
                let Some(until) = until.filter(|_| f.conversation == conversation && !f.late) else {
                    return true;
                };
                let early = refused.iter().any(|(_, r): &(usize, InFlight)| about(&f.content) == Some(r.msg_id));
                let over = g.device.ended_before(f.epoch, until);
                if !early && !over && f.seq.is_none_or(|seq| seq >= until) {
                    return true;
                }
                // Not read back though its epoch is over: it is behind the
                // commit, or never left. `early`: what it is about was
                // refused, so the members ignored it.
                if let Some(seq) = f.seq.filter(|seq| !early && !g.device.is_late(f.epoch, *seq)) {
                    taken.push((written, f.clone(), seq));
                    return false;
                }
                f.late = true;
                refused.push((written, f.clone()));
                !f.superseded
            });
            // The feed may put a later message before an earlier one: that
            // one, refused, is not sent again behind it either.
            for (n, f) in &mut refused {
                if !f.superseded && taken.iter().any(|(later, by, _)| later > n && replaces(&by.content, &f.content, f.msg_id)) {
                    f.superseded = true;
                    self.state.ext.ker_in_flight.retain(|o| o.key != f.key);
                }
            }
            let Client { provider, held_groups, .. } = self;
            match held_groups[i].device.settle(provider, until, now) {
                Ok(settled) => {
                    self.dirty |= settled.changed;
                    if settled.lost {
                        self.alarm_about(Alarm::MessageWithheld, &conversation.to_text());
                    }
                }
                Err(e) => self.last_error = Some(format!("past epochs not erased: {e}")),
            }
            for (_, f, seq) in taken {
                self.own_pin_ordered(&f.msg_id, seq);
                self.dirty = true;
            }
            for (_, f) in refused {
                self.held_groups[i].device.forget_post(f.sent_at_ms);
                if let AppContent::GroupEvent(event) = &f.content {
                    self.held_groups[i].device.own_event_refused(&f.msg_id, event);
                }
                self.own_pin_refused(&f.msg_id);
                // Our own view counted on it.
                self.state.ext.own_poll_actions.retain(|a| f.seq != Some(a.seq));
                // Not deposited yet, or its acknowledgement was lost: the
                // members refuse it either way.
                self.state.pending.retain(|p| sha256(&[&p.payload]) != f.key);
                self.set_message_status(&f.msg_id, MessageStatus::Pending, None);
                if f.superseded {
                    self.undo(&f);
                }
                self.dirty = true;
            }
        }
    }

    /// Takes back here an edit or a reaction of ours the members do not
    /// have. A later reaction of ours stands, and starts from what was
    /// there before this one.
    fn undo(&mut self, f: &InFlight) {
        let target = match &f.content {
            AppContent::Edit(e) => {
                self.messages.take_back_edit(f.conversation, &e.target, &f.msg_id);
                e.target
            }
            AppContent::Reaction(r) => {
                let mut waiting = self.state.ext.ker_in_flight.iter_mut();
                if let Some(next) = waiting.find(|n| n.key != f.key && n.conversation == f.conversation && matches!(n.content, AppContent::Reaction(_)) && replaces(&n.content, &f.content, f.msg_id)) {
                    next.before = f.before;
                    return;
                }
                if f.superseded {
                    return;
                }
                let before = crate::model::Reaction { add: f.before, ..r.clone() };
                // Refused only on a message erased or full since.
                let _ = self.messages.apply_reaction(f.conversation, crate::model::Author::Me, &before);
                r.target
            }
            _ => return,
        };
        self.dirty = true;
        self.push_event(ClientEvent::MessageChanged { contact_id: f.conversation.to_text(), message_id: target.to_text() });
    }

    /// Sends again, in the order they were written, the messages the
    /// members refused. What we may no longer send, or what someone who
    /// joined since would read, is given up and
    /// reported (`groupChangeLost`, counted); a network failure or a group
    /// change in progress leaves the rest for the next maintenance.
    pub(crate) async fn resend_late(&mut self) -> Result<()> {
        loop {
            self.state.ext.ker_in_flight.retain(|f| !(f.late && f.superseded));
            let Some(mut f) = self.state.ext.ker_in_flight.iter().find(|f| f.late).cloned() else {
                return Ok(());
            };
            let i = self.held_index(f.conversation)?;
            let busy = |g: &super::groups::HeldGroup| g.device.has_pending_commit() || g.device.has_pending_proposals();
            if busy(&self.held_groups[i]) {
                return Ok(());
            }
            let grew = self.held_groups[i].device.grew_since(f.epoch);
            if grew && !nothing_to_read(&f.content) {
                self.state.ext.ker_in_flight.retain(|o| o.key != f.key);
                self.dirty = true;
                self.not_sent_again(&f, "someone joined since");
                continue;
            }
            if let AppContent::Receipt(receipt) = f.content {
                let Some(receipt) = self.receipt_now(f.conversation, receipt) else {
                    self.state.ext.ker_in_flight.retain(|o| o.key != f.key);
                    self.dirty = true;
                    continue;
                };
                f.content = AppContent::Receipt(receipt);
            }
            let token = match self.take_token_entry(Context::Deposit).await {
                Err(CoreError::NoToken) => StoredToken { context: Context::Deposit.code(), day: self.today(), token: Vec::new() },
                token => token?,
            };
            // A receipt beside it names a message the newcomer never had.
            let receipt = f.receipt.filter(|_| !grew).and_then(|r| self.receipt_now(f.conversation, r));
            // Nor is it told when this was first done.
            let sent_at_ms = if grew { self.now() } else { f.sent_at_ms };
            let sealed = self.seal_held(f.conversation, &f.content, receipt, f.sent, Some(sent_at_ms), token);
            self.state.ext.ker_in_flight.retain(|o| o.key != f.key);
            self.dirty = true;
            let (seal, mls, token) = match sealed {
                Ok(sealed) => sealed,
                Err(e) => {
                    self.not_sent_again(&f, &e.to_string());
                    continue;
                }
            };
            let conversation = f.conversation;
            if let Some(again) = self.state.ext.ker_in_flight.last_mut().filter(|n| n.msg_id == f.msg_id) {
                again.before = f.before;
            }
            if let AppContent::GroupEvent(event) = &f.content {
                self.show_own_event(conversation, f.msg_id, event);
            }
            let kind = match &f.content {
                AppContent::PollVote(v) => DepositKind::PollAction { conversation, poll: v.poll, action: PollAction::Vote(v.choices) },
                AppContent::PollClose(c) => DepositKind::PollAction { conversation, poll: c.poll, action: PollAction::Close },
                // It may not leave alone everywhere.
                AppContent::Receipt(_) => DepositKind::Receipt { conversation },
                _ => DepositKind::GroupMessage { msg_id: *f.msg_id.as_bytes() },
            };
            let now = self.now();
            Box::pin(self.queue_deposit(seal, mls, kind, token, now)).await?;
        }
    }

    /// The person is told that `f` did not reach the others; a receipt is
    /// not theirs to send again.
    fn not_sent_again(&mut self, f: &InFlight, why: &str) {
        if matches!(f.content, AppContent::Receipt(_)) {
            return;
        }
        self.undo(f);
        self.drops.group_changes_lost += 1;
        self.last_error = Some(format!("a message a group change overtook was not sent again: {why}"));
        let message = self.messages.find(f.conversation, &about(&f.content).unwrap_or(f.msg_id)).map(|m| m.id.to_text());
        self.push_event(ClientEvent::GroupChangeLost { conversation: f.conversation.to_text(), message });
    }

    /// Encrypts in held group `conversation` under a token already taken,
    /// given back on failure. `sent_at_ms`: the date of a refused message
    /// sent again.
    pub(super) fn seal_held(
        &mut self,
        conversation: ConversationId,
        content: &AppContent,
        receipt: Option<Receipt>,
        sent: SentId,
        sent_at_ms: Option<u64>,
        token: StoredToken,
    ) -> Result<(super::state::SealRef, Vec<u8>, Vec<u8>)> {
        let i = self.held_index(conversation)?;
        // A receipt we sent since replaced tells nothing more.
        self.state.ext.ker_in_flight.retain(|f| !(f.superseded && matches!(f.content, AppContent::Receipt(_))));
        if sent_at_ms.is_none() && self.is_ker_room(i) && self.state.ext.ker_in_flight.len() >= MAX_IN_FLIGHT {
            self.give_back_token(token);
            return Err(CoreError::Conflict("the room is not up to date"));
        }
        let now = self.now();
        let (params, slot, accepts) = self.label_at();
        let Client { provider, held_groups, .. } = self;
        let at = crate::group::LabelAt { params: &params, slot, accepts };
        let device = &mut held_groups[i].device;
        let deposit = match sent_at_ms {
            None => device.encrypt_carrying(provider, content, receipt.as_ref(), sent, now, at),
            Some(then) => device.encrypt_again(provider, content, receipt.as_ref(), sent, (then, now), at),
        };
        let deposit = match deposit {
            Ok(deposit) => deposit,
            Err(e) => {
                self.give_back_token(token);
                return Err(group_error(e));
            }
        };
        self.refresh_group_labels();
        let label = *deposit.label.as_bytes();
        let keys = self.held_groups[i].device.watched_keys(now).into_iter().find(|k| k.matches(&label)).ok_or(CoreError::NotFound)?;
        let mls = crate::envelope::open_envelope(&*keys.envelope_key(&label)?, &label, &deposit.envelope)?;
        let device = &self.held_groups[i].device;
        let id = device.message_id(device.own_member().map_err(group_error)?, sent);
        self.note_in_flight(i, &mls, NewMessage { sent, id }, (sent_at_ms.unwrap_or(now), sent_at_ms.is_some()), content, receipt);
        Ok((super::state::SealRef::Parcel { keys }, mls, token.token))
    }
}

#[cfg(test)]
pub(super) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::client::bench;
    use crate::client::groups::HeldGroup;
    use crate::client::state::PendingDeposit;
    use crate::group::tests::KerRoomFixture;
    use crate::group::{GroupError, Received};
    use crate::household::group::Refusal;
    use crate::model::{MemberRef, MessageFlags, OutgoingContent, PollCreate, TextFormat};

    /// Without network every call ends at once.
    pub(in crate::client) fn done<T>(f: impl std::future::Future<Output = T>) -> T {
        match std::pin::pin!(f).poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
            std::task::Poll::Ready(out) => out,
            std::task::Poll::Pending => panic!("waits for the network"),
        }
    }

    /// Alice's client holds member 1 of a room of three; the owner and Bob
    /// are bare devices.
    pub(in crate::client) struct Room {
        pub alice: Client,
        me: MemberRef,
        pub room: ConversationId,
        pub others: KerRoomFixture,
    }

    impl Room {
        pub fn new() -> Self {
            Self::of(KerRoomFixture::new(3))
        }

        fn of(mut others: KerRoomFixture) -> Self {
            let (provider, device) = others.take(1);
            let me = device.own_member().unwrap();
            let (alice, room) = Self::client(provider, device);
            Self { alice, me, room, others }
        }

        /// A client holding `device` and nothing else.
        pub fn client(provider: crate::mls::Provider, device: crate::group::GroupDevice) -> (Client, ConversationId) {
            let mut client = bench::client_at(KerRoomFixture::NOW).unwrap();
            // Offline: the token keys count as just read.
            client.log_synced_ms = KerRoomFixture::NOW;
            client.provider = provider;
            let room = crate::client::groups::conversation_of_group(&device.id());
            client.held_groups.push(HeldGroup {
                conversation: room,
                name: "room".into(),
                device,
                contact_key: Vec::new(),
                pending_seq: None,
                pending_welcome: None,
                invitations: Vec::new(),
                pending_snapshot: None,
            });
            (client, room)
        }

        fn write(&mut self, body: &str) -> MessageId {
            let content = OutgoingContent::Text { body: body.into(), format: TextFormat::Plain, reply_to: None, mentions: Vec::new(), everyone: false };
            done(self.alice.send_group(self.room, content, MessageFlags::default())).unwrap()
        }

        /// The owner's commit at `seq`, applied by everyone.
        fn commit(&mut self, demote_alice: bool, seq: u64) {
            let device = &mut self.alice.held_groups[0].device;
            let commit = self.others.commit(demote_alice.then_some((self.me, &mut *device)), seq);
            device.apply_commit(&self.alice.provider, 0, &commit, seq, KerRoomFixture::TODAY, KerRoomFixture::NOW).unwrap();
        }

        /// The owner's Add of a newcomer at `seq`, applied by everyone.
        fn add(&mut self, seq: u64) {
            let (proposals, commit) = self.others.add(seq);
            let device = &mut self.alice.held_groups[0].device;
            if let Some(proposals) = proposals {
                device.apply_proposals(&self.alice.provider, 0, &proposals, KerRoomFixture::TODAY).unwrap();
            }
            device.apply_commit(&self.alice.provider, 0, &commit, seq, KerRoomFixture::TODAY, KerRoomFixture::NOW).unwrap();
        }

        /// What Alice's client told: the messages of `GroupChangeLost`.
        fn lost(&mut self) -> Vec<Option<MessageId>> {
            let events = self.alice.take_events().into_iter();
            events.filter_map(|e| if let crate::model::ClientEvent::GroupChangeLost { message, .. } = e { Some(message) } else { None }).collect()
        }

        /// The feed puts Alice's oldest deposit at `seq` and she reads it.
        fn order(&mut self, seq: u64) -> PendingDeposit {
            let deposit = self.alice.state.pending.remove(0);
            self.alice.on_own_included(deposit.clone(), seq, KerRoomFixture::NOW).unwrap();
            deposit
        }

        fn read(&mut self, d: &PendingDeposit, seq: u64) -> crate::group::GroupResult<Received> {
            self.others.read(d.label, &d.envelope, seq)
        }

        fn resend(&mut self, until: u64) {
            self.alice.settle_ker_rooms_at(Some(until));
            done(self.alice.resend_late()).unwrap();
        }

        fn muted(&self, member: MemberRef) -> Option<u64> {
            self.alice.held_groups[0].device.muted_until(member, KerRoomFixture::NOW)
        }

        /// The feed hands Alice these items; everything before `until` was
        /// delivered.
        pub fn deliver(&mut self, items: Vec<crate::feed::VerifiedItem>, until: Option<u64>) {
            self.alice.read_until = Some(until);
            done(self.alice.on_verified(items)).unwrap();
        }

        pub fn shown(&self) -> Vec<&str> {
            self.alice.messages.conversation(self.room).filter_map(|m| m.text()).collect()
        }

        fn status(&self, id: MessageId) -> MessageStatus {
            self.alice.messages.own(&id).unwrap().status.clone()
        }
    }

    fn body_of(received: &Received) -> (&str, MessageId, u64) {
        match received {
            Received::Content { content: AppContent::Text(t), msg_id, sent_at_ms, .. } => (&t.body, *msg_id, *sent_at_ms),
            other => panic!("{other:?}"),
        }
    }

    const MUTED: u64 = KerRoomFixture::NOW + 3_600_000;
    const OLDER: GroupError = GroupError::Refused(Refusal::OlderEpoch);

    #[test]
    fn a_message_a_commit_overtook_is_sent_again_and_shown_once() {
        let mut r = Room::new();
        let id = r.write("hello");
        let sent_at = r.alice.messages.own(&id).unwrap().sent_at_ms;
        r.commit(false, 10);
        let first = r.order(11);
        assert_eq!(r.read(&first, 11), Err(OLDER));
        assert_eq!(r.status(id), MessageStatus::Included);
        // Not settled yet: nothing is decided.
        r.resend(10);
        assert!(r.alice.state.pending.is_empty());
        r.resend(12);
        assert_eq!((r.alice.state.pending.len(), r.status(id)), (1, MessageStatus::Pending));
        r.resend(12);
        assert_eq!(r.alice.state.pending.len(), 1, "once");
        let second = r.order(12);
        let read = r.read(&second, 12).unwrap();
        assert_eq!(body_of(&read), ("hello", id, sent_at));
        // The server replays both copies: nothing more is shown.
        assert!(r.read(&second, 13).is_err());
        assert_eq!(r.read(&first, 14), Err(OLDER));
        r.resend(15);
        assert!(r.alice.state.pending.is_empty() && r.alice.state.ext.ker_in_flight.is_empty());
        assert_eq!(r.status(id), MessageStatus::Included);
        assert_eq!(r.alice.messages.conversation(r.room).filter(|m| m.id == id).count(), 1);
    }

    /// A newcomer never reads what was written before they came.
    #[test]
    fn a_message_an_add_overtook_is_not_sent_again_and_it_is_told() {
        let mut r = Room::new();
        let id = r.write("before you came");
        r.add(10);
        r.order(11);
        r.lost();
        r.resend(12);
        assert!(r.alice.state.pending.is_empty() && r.alice.state.ext.ker_in_flight.is_empty());
        assert_eq!((r.lost(), r.alice.drops.group_changes_lost), (vec![Some(id)], 1));
        // Written after they came, overtaken by another change: sent again.
        let id = r.write("welcome");
        r.commit(false, 13);
        r.order(14);
        r.resend(15);
        let again = r.order(16);
        assert_eq!(body_of(&r.read(&again, 16).unwrap()).1, id);
        assert_eq!(r.lost(), []);
    }

    /// Overtaken by an Add: a deletion is sent again and holds ids alone;
    /// what can be read is not, and the author is told which message it
    /// was about.
    #[test]
    fn of_what_an_add_overtook_only_what_holds_nothing_to_read_is_sent_again() {
        let mut r = Room::new();
        let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: None };
        let old = r.write("old");
        let kept = r.write("kept");
        let poll = done(r.alice.create_poll(r.room, draft)).unwrap();
        (5..8).for_each(|seq| drop(r.order(seq)));
        r.resend(9);
        assert!(r.alice.state.ext.ker_in_flight.is_empty());
        done(r.alice.edit_message(r.room, kept, "edited")).unwrap();
        done(r.alice.toggle_reaction(r.room, kept, crate::model::Emoji::parse("👍").unwrap())).unwrap();
        done(r.alice.vote_poll(r.room, poll, 1)).unwrap();
        done(r.alice.delete_for_everyone(r.room, &[old])).unwrap();
        // One that carries a receipt too.
        let receipt = Receipt { delivered: Some(kept), read: None };
        r.alice.state.ext.ker_in_flight.last_mut().unwrap().receipt = Some(receipt);
        r.add(10);
        (11..15).for_each(|seq| drop(r.order(seq)));
        r.lost();
        r.resend(16);
        assert_eq!(r.lost(), [Some(kept), Some(kept), Some(poll)]);
        assert_eq!(r.alice.state.pending.len(), 1);
        let again = r.order(17);
        // `read` holds that the newcomer reads what the others do.
        let expected = AppContent::Delete(Delete { targets: vec![old] });
        assert!(matches!(r.read(&again, 17), Ok(Received::Content { content, receipt: None, .. }) if content == expected));
    }

    /// Queues a receipt alone, as [`Client::receipts_due`] seals it.
    fn receipt(r: &mut Room, receipt: Receipt) -> [u8; 16] {
        let sent = r.alice.new_message(r.room).unwrap().sent;
        let (seal, mls, token) = done(r.alice.seal_in_group(r.room, &AppContent::Receipt(receipt), false, sent)).unwrap();
        r.alice.enqueue_deposit(seal, mls, DepositKind::Receipt { conversation: r.room }, token, KerRoomFixture::NOW).unwrap().0
    }

    /// A receipt taken back before it left waits in the receipts again: a
    /// commit does not make this engine send it too.
    #[test]
    fn a_receipt_taken_back_is_not_sent_again() {
        let mut r = Room::new();
        let id = receipt(&mut r, Receipt { delivered: Some(MessageId::from_bytes([1; 16])), read: None });
        assert!(r.alice.take_back_unsent(r.room, id));
        r.commit(false, 10);
        r.resend(11);
        assert!(r.alice.state.pending.is_empty() && r.alice.state.ext.ker_in_flight.is_empty());
    }

    /// A refused receipt goes again as a receipt: held where a deposit
    /// alone names its connection, and without what "seen" turned off since
    /// no longer tells.
    #[test]
    fn a_refused_receipt_goes_again_under_the_rules_of_receipts() {
        let mut r = Room::new();
        let read = MessageId::from_bytes([1; 16]);
        receipt(&mut r, Receipt { delivered: None, read: Some(read) });
        r.alice.state.ext.settings.read_receipts = false;
        r.alice.config.deposits_linked = true;
        r.commit(false, 10);
        r.resend(11);
        let [again] = &r.alice.state.pending[..] else { panic!("one deposit") };
        assert_eq!(again.kind, DepositKind::Receipt { conversation: r.room });
        assert!(r.alice.holds_receipt(again.id));
        assert_eq!(r.alice.state.ext.ker_in_flight[0].content, AppContent::Receipt(Receipt { delivered: Some(read), read: None }));
    }

    /// A newcomer's client ignores what names a message it never had.
    #[test]
    fn a_newcomer_ignores_what_names_a_message_it_never_had() {
        let mut r = Room::new();
        r.add(10);
        let old = MessageId::from_bytes([1; 16]);
        let events = [
            AppContent::Delete(Delete { targets: vec![old] }),
            AppContent::PollClose(crate::model::PollClose { poll: old }),
            AppContent::GroupEvent(GroupEvent::ModeratorDelete { targets: vec![old] }),
            AppContent::GroupEvent(GroupEvent::Pin { target: old }),
            AppContent::GroupEvent(GroupEvent::Unpin { target: old }),
        ];
        assert!(events.iter().all(nothing_to_read));
        let sent: Vec<_> = (20u8..).zip(&events).map(|(n, c)| r.others.send(0, c, SentId::from_bytes([n; 16]))).collect();
        let (provider, device) = r.others.take(3);
        let (mut newcomer, room) = Room::client(provider, device);
        for (seq, sent) in (11..).zip(sent) {
            done(newcomer.on_held_group_item(room, &item(seq, sent, 0))).unwrap();
        }
        assert_eq!(newcomer.messages.conversation(room).count(), 0);
        assert!(newcomer.pinned_messages(room).unwrap().is_empty() && newcomer.state.ext.pins.marks.is_empty());
        let told = newcomer.take_events();
        assert!(told.iter().all(|e| matches!(e, crate::model::ClientEvent::GroupChanged { .. })), "{told:?}");
    }

    /// Our group pin shows at once and takes the place where we read it
    /// back, once the members are known to have taken it: someone's later
    /// unpin holds, whatever the Poste acknowledged.
    #[test]
    fn our_group_pin_takes_its_position_from_the_feed() {
        let mut r = Room::of(KerRoomFixture::moderated(3));
        let (sent, id) = r.others.id(2, 7);
        let said = r.others.write(2, "the rules", sent);
        done(r.alice.on_held_group_item(r.room, &item(5, said, 0))).unwrap();
        r.alice.show_own_event(r.room, MessageId::from_bytes([9; 16]), &GroupEvent::Pin { target: id });
        assert_eq!(r.alice.pinned_messages(r.room).unwrap().len(), 1, "shown at once");
        // One the members refused shows no more.
        r.alice.own_pin_refused(&MessageId::from_bytes([9; 16]));
        assert!(r.alice.pinned_messages(r.room).unwrap().is_empty());
        done(r.alice.moderate(r.room, GroupEvent::Pin { target: id })).unwrap();
        r.alice.on_group_pin(r.room, &GroupEvent::Unpin { target: id }, 12);
        r.order(11);
        assert!(r.alice.state.ext.pins.marks.iter().all(|m| m.seq == 12), "not known to be taken yet");
        r.alice.settle_ker_rooms_at(Some(13));
        assert!(r.alice.pinned_messages(r.room).unwrap().is_empty());
        let pins = &r.alice.state.ext.pins;
        assert_eq!((pins.marks[0].seq, pins.pending.len()), (12, 0));
    }

    /// One the members refused holds no position: the copy sent again does.
    #[test]
    fn an_overtaken_pin_of_ours_takes_the_position_of_the_second_copy() {
        let mut r = Room::of(KerRoomFixture::moderated(3));
        let (sent, id) = r.others.id(2, 7);
        let said = r.others.write(2, "the rules", sent);
        done(r.alice.on_held_group_item(r.room, &item(5, said, 0))).unwrap();
        done(r.alice.moderate(r.room, GroupEvent::Pin { target: id })).unwrap();
        r.commit(false, 10);
        r.order(11);
        assert!(r.alice.state.ext.pins.marks.is_empty(), "refused by the members");
        r.resend(12);
        assert_eq!((r.alice.state.pending.len(), r.alice.state.ext.pins.pending.len()), (1, 1));
        r.order(13);
        r.resend(14);
        let pins = &r.alice.state.ext.pins;
        assert_eq!((pins.marks[0].seq, pins.marks[0].pinned, pins.pending.len()), (13, true, 0));
        assert_eq!(r.alice.pinned_messages(r.room).unwrap().len(), 1);
    }

    /// The voter is told: at once when the vote came after the close, and
    /// when members back after the close may not count it.
    #[test]
    fn a_voter_is_told_of_a_vote_that_may_not_count() {
        let mut r = Room::new();
        let (checkpoint, key) = bench::checkpoint().unwrap();
        r.alice.verifier = crate::feed::FeedVerifier::new(key, crate::feed::FeedState::new(1), Default::default());
        r.alice.verifier.on_checkpoint(&checkpoint, 1).unwrap();
        let latest = r.alice.verifier.state().last.as_ref().unwrap().time_ms;
        let today = crate::client::transport::day_of(latest);
        for (n, days, uncertain) in [(1u8, 1, true), (2, 2, false)] {
            let (id, poll) = r.others.id(2, n);
            let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: Some(crate::model::Day(today + days)) };
            let sent = r.others.send(2, &AppContent::PollCreate(draft), id);
            done(r.alice.on_held_group_item(r.room, &item(100 + u64::from(n), sent, latest))).unwrap();
            r.lost();
            r.alice.read_until = Some(Some(1_000));
            r.alice.own_poll_action_at(r.room, poll, PollAction::Vote(1), (120, latest));
            r.alice.confirm_poll_actions(Some(130));
            let view = r.alice.poll_view(r.room, poll).unwrap();
            assert_eq!((view.own_choices, view.own_vote_uncertain, r.lost()), (1, uncertain, vec![]), "{days} days");
            // A second vote, proven once the poll was closed.
            r.alice.own_poll_action_at(r.room, poll, PollAction::Vote(2), (121, u64::from(today + days) * 86_400_000));
            r.alice.confirm_poll_actions(Some(130));
            assert_eq!((r.alice.poll_view(r.room, poll).unwrap().own_choices, r.lost()), (1, vec![Some(poll)]));
        }
    }

    /// The Poste says a position before the commit and orders the message
    /// after it: only the item read back counts.
    #[test]
    fn the_position_in_an_acknowledgement_settles_nothing() {
        let mut r = Room::new();
        let id = r.write("hello");
        let deposit = r.alice.state.pending[0].id;
        r.alice.on_deposit_acked(deposit, 9);
        assert_eq!(r.status(id), MessageStatus::Acked);
        r.commit(false, 10);
        r.resend(12);
        assert_eq!((r.alice.state.pending.len(), r.status(id)), (1, MessageStatus::Pending), "sent again");
        let again = r.order(13);
        assert_eq!(body_of(&r.read(&again, 13).unwrap()).1, id);

        let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: None };
        let poll = done(r.alice.create_poll(r.room, draft)).unwrap();
        r.order(14);
        done(r.alice.vote_poll(r.room, poll, 1)).unwrap();
        let deposit = r.alice.state.pending[0].id;
        r.alice.on_deposit_acked(deposit, 15);
        assert!(r.alice.state.ext.own_poll_actions.is_empty());
        assert_eq!(r.alice.poll_view(r.room, poll).unwrap().own_choices, 1, "shown as ours meanwhile");
        r.order(16);
        assert_eq!(r.alice.state.ext.own_poll_actions.iter().map(|a| a.seq).collect::<Vec<_>>(), [16]);
    }

    pub(in crate::client) fn item(seq: u64, (label, envelope): ([u8; 32], Vec<u8>), checkpoint_ms: u64) -> crate::feed::VerifiedItem {
        crate::feed::VerifiedItem { seq, label, envelope: envelope.into_boxed_slice().try_into().unwrap(), checkpoint_ms }
    }

    /// An event that never entered the queue did not happen, here either.
    #[test]
    fn a_moderation_event_that_could_not_be_queued_is_undone() {
        let mut r = Room::of(KerRoomFixture::moderated(3));
        let id = r.write("stays");
        r.order(5);
        r.resend(6);
        let bob = r.others.member(2);
        let log = r.alice.held_groups[0].device.admin_log().len();
        r.alice.queue_refuses = true;
        for event in [GroupEvent::ModeratorDelete { targets: vec![id] }, GroupEvent::Pin { target: id }, GroupEvent::Mute { member: bob, until_ms: MUTED }] {
            assert_eq!(done(r.alice.moderate(r.room, event)), Err(CoreError::TooLarge));
        }
        assert_eq!(r.shown(), ["stays"]);
        assert!(r.alice.pinned_messages(r.room).unwrap().is_empty());
        assert_eq!(r.muted(bob), None);
        assert_eq!(r.alice.held_groups[0].device.admin_log().len(), log);
        assert!(r.alice.state.pending.is_empty() && r.alice.state.ext.ker_in_flight.is_empty());
    }

    /// A moderation event goes through the deposit queue: offline, or with
    /// its acknowledgement lost, it still leaves, and its position is that
    /// of the item read back, the first copy's.
    #[test]
    fn a_moderation_event_waits_in_the_queue_and_takes_its_position_from_the_feed() {
        let mut r = Room::of(KerRoomFixture::moderated(3));
        let bob = r.others.member(2);
        done(r.alice.mute_group_member(r.room, bob, Some(MUTED))).unwrap();
        let id = r.alice.state.ext.ker_in_flight[0].msg_id;
        assert_eq!(r.alice.state.pending.len(), 1);
        assert!(matches!(r.alice.state.pending[0].kind, DepositKind::GroupMessage { msg_id } if msg_id == *id.as_bytes()));
        assert_eq!(r.muted(bob), Some(MUTED));
        let sent = r.order(11);
        r.alice.in_flight_at(&sent.payload, 13);
        assert_eq!(r.alice.state.ext.ker_in_flight[0].seq, Some(11));
        assert!(matches!(r.read(&sent, 11), Ok(Received::Moderated { .. })));
        r.alice.settle_ker_rooms_at(Some(14));
        assert!(r.alice.state.ext.ker_in_flight.is_empty());
        assert_eq!((r.muted(bob), r.others.muted(bob)), (Some(MUTED), Some(MUTED)));
    }

    /// The feed never settles: a day after the commit the client erases,
    /// saves, and tells the person what may be missing.
    #[test]
    fn past_secrets_do_not_wait_for_a_feed_that_never_settles() {
        let mut r = Room::new();
        let commit = r.others.commit(None, 10);
        let applied = KerRoomFixture::NOW - crate::client::messaging::OLD_EPOCH_TTL_MS;
        r.alice.held_groups[0].device.apply_commit(&r.alice.provider, 0, &commit, 10, KerRoomFixture::TODAY, applied).unwrap();
        assert_eq!(r.alice.feed_settled(r.room), None);
        r.alice.take_events();
        r.alice.dirty = false;
        r.alice.settle_ker_rooms();
        assert!(r.alice.dirty, "or the secrets stay on disk");
        assert_eq!(r.alice.held_groups[0].device.erase_due_at(), None);
        let told = r.alice.take_events();
        assert!(told.iter().any(|e| matches!(e, crate::model::ClientEvent::Alarm { alarm: Alarm::MessageWithheld, conversation: Some(c) } if *c == r.room)), "{told:?}");
    }

    /// Two messages a commit overtook, in slow mode: the later one does not
    /// refuse the earlier when both are sent again.
    #[test]
    fn slow_mode_lets_two_overtaken_messages_be_sent_again() {
        let mut r = Room::of(KerRoomFixture::open(3));
        // A role is exempt from slow mode: Alice loses hers.
        r.commit(true, 4);
        let commit = r.others.slow_mode(10, 5);
        r.alice.held_groups[0].device.apply_commit(&r.alice.provider, 0, &commit, 5, KerRoomFixture::TODAY, KerRoomFixture::NOW).unwrap();
        r.write("one");
        r.alice.platform = Box::new(bench::Offline(KerRoomFixture::NOW + 10_000));
        r.write("two");
        r.commit(false, 10);
        r.order(11);
        r.order(12);
        r.lost();
        r.resend(13);
        assert_eq!((r.alice.state.pending.len(), r.lost()), (2, vec![]));
        for (seq, body) in [(14, "one"), (15, "two")] {
            let again = r.order(seq);
            assert_eq!(body_of(&r.read(&again, seq).unwrap()).0, body);
        }
    }

    /// A member back after the closing day counts the votes proven before
    /// it, and only those.
    #[test]
    fn a_vote_is_dated_by_its_own_item_and_not_by_the_latest_checkpoint() {
        const DAY_MS: u64 = 86_400_000;
        let mut r = Room::new();
        let (checkpoint, key) = bench::checkpoint().unwrap();
        r.alice.verifier = crate::feed::FeedVerifier::new(key, crate::feed::FeedState::new(1), Default::default());
        r.alice.verifier.on_checkpoint(&checkpoint, 1).unwrap();
        let latest = r.alice.verifier.state().last.as_ref().unwrap().time_ms;
        let closes = crate::model::Day(crate::client::transport::day_of(latest));
        let before = u64::from(closes.0) * DAY_MS - 1;
        let (id, poll) = r.others.id(2, 5);
        let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: Some(closes) };
        let vote = |choices| AppContent::PollVote(crate::model::PollVote { poll, choices });
        let sent = [
            (r.others.send(2, &AppContent::PollCreate(draft), id), before),
            (r.others.send(2, &vote(1), SentId::from_bytes([6; 16])), before),
            (r.others.send(0, &vote(2), SentId::from_bytes([7; 16])), before + 1),
        ];
        for (seq, (sent, checkpoint_ms)) in (5..).zip(sent) {
            done(r.alice.on_held_group_item(r.room, &item(seq, sent, checkpoint_ms))).unwrap();
        }
        let view = r.alice.poll_view(r.room, poll).unwrap();
        assert_eq!((view.closed, view.voters, view.options[0].voters.len()), (true, 1, 1));
        assert_eq!(r.alice.drops.poll_votes_after_close, 1);
    }

    /// Items a network failure left keep the time they were proven under.
    #[test]
    fn items_kept_for_later_keep_their_time() {
        let mut r = Room::new();
        let said = r.others.write(2, "hello", SentId::from_bytes([6; 16]));
        let pointer = r.others.pointer();
        r.alice.read_until = Some(Some(u64::MAX));
        done(r.alice.on_verified(vec![item(5, pointer, 1_000), item(6, said, 2_000)])).unwrap();
        assert_eq!(r.alice.state.retry.iter().map(|i| i.seq).collect::<Vec<_>>(), [5, 6], "{:?}", r.alice.last_error);
        assert_eq!(r.alice.state.ext.retry_times, [(5, 1_000), (6, 2_000)]);
        r.alice.state.retry.remove(0);
        r.alice.state.ext.deferred_pointers.clear();
        done(r.alice.on_verified(Vec::new())).unwrap();
        assert!(r.alice.state.retry.is_empty() && r.alice.state.ext.retry_times.is_empty());
        let shown = r.alice.messages.conversation(r.room).next().unwrap();
        assert_eq!(shown.committed_at_ms, Some(2_000));
    }

    #[test]
    fn a_message_ordered_before_the_commit_is_not_sent_again() {
        let mut r = Room::new();
        let id = r.write("in time");
        let deposit = r.order(9);
        r.commit(false, 10);
        assert_eq!(body_of(&r.read(&deposit, 9).unwrap()).0, "in time");
        r.resend(12);
        assert!(r.alice.state.pending.is_empty() && r.alice.state.ext.ker_in_flight.is_empty());
        assert_eq!(r.status(id), MessageStatus::Included);
    }

    #[test]
    fn an_erased_message_is_not_kept_to_be_sent_again() {
        let mut r = Room::new();
        let id = r.write("quokka");
        assert_eq!(r.alice.delete_local(r.room, &[id]), Err(CoreError::NotEditable), "it still leaves");
        r.commit(false, 10);
        r.order(11);
        assert!(serde_json::to_string(&r.alice.state.ext).unwrap().contains("quokka"));
        r.alice.erased(r.room, &[id]);
        assert!(!serde_json::to_string(&r.alice.state.ext).unwrap().contains("quokka"));
        r.resend(12);
        assert!(r.alice.state.pending.is_empty());
    }

    /// Offline when the commit came: the copy of the old epoch never
    /// leaves, and the state keeps the messages across a restart.
    #[test]
    fn a_message_still_queued_at_the_commit_leaves_once_in_the_new_epoch() {
        let mut r = Room::new();
        let ids = [r.write("one"), r.write("two")];
        r.commit(false, 10);
        let kept = serde_json::to_vec(&r.alice.state.ext).unwrap();
        r.alice.state.ext = serde_json::from_slice(&kept).unwrap();
        r.resend(11);
        assert_eq!(r.alice.state.pending.len(), 2);
        for (seq, id) in (12..).zip(ids) {
            let deposit = r.order(seq);
            assert_eq!(body_of(&r.read(&deposit, seq).unwrap()).1, id);
        }
    }

    #[test]
    fn a_demoted_member_s_message_is_not_sent_again_and_it_is_told() {
        let mut r = Room::new();
        let id = r.write("too late");
        r.commit(true, 10);
        let first = r.order(11);
        assert_eq!(r.read(&first, 11), Err(OLDER));
        r.alice.take_events();
        r.resend(12);
        assert!(r.alice.state.pending.is_empty() && r.alice.state.ext.ker_in_flight.is_empty());
        assert_eq!((r.status(id), r.alice.drops.group_changes_lost), (MessageStatus::Pending, 1));
        assert!(r.alice.take_events().iter().any(|e| matches!(e, crate::model::ClientEvent::GroupChangeLost { .. })));
        assert_eq!(r.alice.delete_local(r.room, &[id]), Ok(1), "nothing holds it any more");
        // A modified client that sends it all the same is hidden.
        let params = *r.alice.slot_params();
        let at = crate::group::LabelAt { params: &params, slot: r.alice.slot_now(), accepts: 1 };
        let g = &mut r.alice.held_groups[0].device;
        g.ignore_own_checks();
        let forged = g.encrypt(&r.alice.provider, &AppContent::Text(crate::model::Text { body: "too late".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: MessageFlags::default() }), SentId::from_bytes(*id.as_bytes()), KerRoomFixture::NOW, at).unwrap();
        assert!(matches!(r.others.read(*forged.label.as_bytes(), &forged.envelope, 13), Ok(Received::Hidden { .. })));
    }

    /// Our own tally never counts a vote the members refused, and counts it
    /// where they do once it is sent again.
    #[test]
    fn a_vote_a_commit_overtook_counts_where_it_is_sent_again() {
        let mut r = Room::new();
        let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: None };
        let poll = done(r.alice.create_poll(r.room, draft)).unwrap();
        r.order(8);
        done(r.alice.vote_poll(r.room, poll, 1)).unwrap();
        r.commit(false, 10);
        r.order(11);
        assert_eq!(r.alice.state.ext.own_poll_actions.iter().map(|a| a.seq).collect::<Vec<_>>(), [11]);
        r.resend(12);
        assert!(r.alice.state.ext.own_poll_actions.is_empty());
        assert_eq!(r.alice.poll_view(r.room, poll).unwrap().own_choices, 1, "shown as ours meanwhile");
        let second = r.order(13);
        assert!(matches!(r.read(&second, 13), Ok(Received::Content { content: AppContent::PollVote(_), .. })));
        assert_eq!(r.alice.state.ext.own_poll_actions.iter().map(|a| a.seq).collect::<Vec<_>>(), [13]);
    }

    /// One message id of one author is one message, whoever sends it again;
    /// another member who copies the id hides nobody's message.
    #[test]
    fn a_message_id_shows_once_per_author() {
        let mut r = Room::new();
        let id = SentId::from_bytes([7; 16]);
        for (seq, (from, body)) in (5..).zip([(2, "bob"), (2, "bob again"), (0, "owner, same id")]) {
            let (label, envelope) = r.others.write(from, body, id);
            let item = crate::feed::VerifiedItem { seq, label, envelope: envelope.into_boxed_slice().try_into().unwrap(), checkpoint_ms: KerRoomFixture::NOW };
            done(r.alice.on_held_group_item(r.room, &item)).unwrap();
        }
        let shown: Vec<&str> = r.alice.messages.conversation(r.room).filter_map(|m| m.text()).collect();
        assert_eq!(shown, ["bob", "owner, same id"], "{:?}", r.alice.last_error);
        assert_eq!(r.alice.drops.duplicates, 1);
    }

    #[test]
    fn a_refused_vote_is_not_sent_again_over_a_newer_one() {
        let mut r = Room::new();
        let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: None };
        let poll = done(r.alice.create_poll(r.room, draft)).unwrap();
        r.order(8);
        done(r.alice.vote_poll(r.room, poll, 1)).unwrap();
        r.commit(false, 10);
        done(r.alice.vote_poll(r.room, poll, 2)).unwrap();
        r.order(11);
        r.order(12);
        r.resend(13);
        assert!(r.alice.state.pending.is_empty(), "the newer vote stands");
    }

    /// Back after a while: the connection of the current slot brings items
    /// before the catch-up brings the commit that took their author's
    /// role. They wait, and the person sees that the room is behind.
    #[test]
    fn an_item_waits_for_everything_before_it() {
        let mut r = Room::of(KerRoomFixture::moderated(4));
        let dan = r.others.member(3);
        let (sent, old) = r.others.id(2, 1);
        let gone = r.others.write(2, "deleted at 9", sent);
        let delete = r.others.send(2, &AppContent::Delete(Delete { targets: vec![old] }), SentId::from_bytes([2; 16]));
        let said = r.others.write(2, "before the mute", SentId::from_bytes([3; 16]));
        let bob = r.others.member(2);
        let mute = r.others.send(0, &AppContent::GroupEvent(GroupEvent::Mute { member: bob, until_ms: MUTED }), SentId::from_bytes([4; 16]));
        let late = r.others.write(3, "no longer allowed", SentId::from_bytes([5; 16]));
        let commit = r.others.commit(Some((dan, &mut r.alice.held_groups[0].device)), 10);
        r.alice.bundles.insert(10, commit);
        let pointer = r.others.last_commit.clone();
        // The live connection first.
        r.deliver(vec![item(9, delete, 0), item(11, late, 0)], None);
        r.deliver(vec![item(8, mute, 0)], None);
        assert!(r.shown().is_empty(), "{:?}", r.shown());
        assert!(r.alice.groups()[0].behind);
        assert!(r.alice.take_events().iter().any(|e| matches!(e, crate::model::ClientEvent::GroupChanged { .. })));
        assert_eq!(r.muted(bob), None);
        // Then the catch-up.
        r.deliver(vec![item(6, gone, 0), item(7, said, 0), item(10, pointer, 0)], Some(20));
        assert_eq!(r.shown(), ["before the mute"], "{:?}", r.alice.last_error);
        assert_eq!((r.muted(bob), r.alice.held_groups[0].device.epoch()), (Some(MUTED), 2));
        assert!(!r.alice.groups()[0].behind);
        assert!(r.alice.take_events().iter().any(|e| matches!(e, crate::model::ClientEvent::GroupChanged { .. })));
    }

    /// Items that wait live in memory only: the saved state has not
    /// handled them, and a new epoch is watched from its commit's slot.
    #[test]
    fn a_restart_fetches_the_items_that_waited_again() {
        let mut r = Room::new();
        let (_, key) = bench::checkpoint().unwrap();
        let progress = crate::feed::FeedProgress { handled_until: 20, handled_recent: [11, 12].into(), ..Default::default() };
        r.alice.verifier = crate::feed::FeedVerifier::new(key, r.alice.state.feed.clone(), progress);
        let slot = r.alice.slot_now();
        r.alice.state.ext.watch_from_slot = Some(slot + 1);
        let said = r.others.write(2, "waits", SentId::from_bytes([3; 16]));
        r.deliver(vec![item(11, said, 0)], None);
        let state = r.alice.export_state().unwrap();
        assert_eq!(r.alice.state.ext.watch_from_slot, Some(slot + 1), "the running client goes on");
        let config = serde_json::from_str(include_str!("../../tests/data/v1/client-config.json")).unwrap();
        let again = Client::new(config, Box::new(bench::Offline(KerRoomFixture::NOW)), Some(&state)).unwrap();
        let progress = again.verifier.progress();
        assert_eq!((progress.handled_until, progress.handled_recent.iter().copied().collect::<Vec<_>>()), (11, vec![12]));
        assert_eq!(again.state.ext.watch_from_slot, Some(slot));
        // A commit read meanwhile: its epoch is watched from its slot on.
        let commit = r.others.commit(None, 13);
        r.alice.bundles.insert(13, commit);
        let pointer = r.others.last_commit.clone();
        r.deliver(vec![item(13, pointer, 0)], Some(14));
        assert_eq!((r.alice.state.ext.watch_from_slot, r.alice.ker_epoch_from, r.alice.feed_read_until(r.alice.held_groups[0].conversation)), (Some(slot), Some(slot), None));
    }

    /// A server that never sends what is missing fills no memory: the
    /// latest items go and are fetched again.
    #[test]
    fn the_items_that_wait_are_bounded() {
        let mut r = Room::new();
        let (label, envelope) = r.others.write(2, "waits", SentId::from_bytes([3; 16]));
        r.alice.read_until = Some(None);
        for seq in 0..=super::super::inbox::MAX_KER_HELD as u64 {
            r.alice.hold_ker_item(r.room, item(seq + 10, (label, envelope.clone()), 0));
        }
        assert_eq!(r.alice.ker_held.len(), super::super::inbox::MAX_KER_HELD);
        assert!(!r.alice.ker_held.contains_key(&(super::super::inbox::MAX_KER_HELD as u64 + 10)));
        // Written down: read up to there, and fetched again.
        assert_eq!(r.alice.kept_from(r.room), super::super::inbox::MAX_KER_HELD as u64 + 10);
        assert_eq!(r.alice.drops.pending_overflow, 1);
    }

    /// Two copies of our message, the later one read first: the members took
    /// the one before the commit.
    #[test]
    fn our_message_stands_where_its_first_copy_does() {
        let mut r = Room::new();
        let id = r.write("in time");
        r.commit(false, 11);
        let deposit = r.order(12);
        let copy = item(10, (deposit.label, deposit.envelope.to_vec()), 0);
        r.deliver(vec![copy], Some(20));
        done(r.alice.resend_late()).unwrap();
        assert_eq!((r.alice.state.pending.len(), r.alice.state.ext.ker_in_flight.len()), (0, 0), "sent twice");
        assert_eq!(r.status(id), MessageStatus::Included);
    }

    /// One room is flooded: what gives way is its own.
    #[test]
    fn a_flooded_room_costs_the_others_nothing() {
        let (mut alice, mut rooms) = rooms(2);
        alice.read_until = Some(None);
        let (flood, quiet) = (rooms[0].0, rooms[1].0);
        let noise = rooms[0].1.write(2, "noise", SentId::from_bytes([3; 16]));
        let said = rooms[1].1.write(2, "said", SentId::from_bytes([4; 16]));
        let full = super::super::inbox::MAX_KER_HELD as u64;
        (0..full + 500).for_each(|n| alice.hold_ker_item(flood, item(10 + n, noise.clone(), 0)));
        (0..20).for_each(|n| alice.hold_ker_item(quiet, item(10_000 + n, said.clone(), 0)));
        let held = |c: &Client, room| c.ker_held.values().filter(|(r, _)| *r == room).count() as u64;
        assert_eq!((held(&alice, flood), held(&alice, quiet)), (full - 20, 20));
        assert_eq!((alice.kept_from(flood), alice.kept_from(quiet)), (10 + full - 20, u64::MAX));
    }

    /// Our mute and the owner's unmute: the feed decides, for us as for
    /// the others.
    #[test]
    fn our_mute_takes_its_place_in_the_feed() {
        for (ours, theirs, muted) in [(21, 20, Some(MUTED)), (20, 21, None)] {
            let mut r = Room::of(KerRoomFixture::moderated(3));
            let bob = r.others.member(2);
            done(r.alice.mute_group_member(r.room, bob, Some(MUTED))).unwrap();
            assert_eq!(r.muted(bob), Some(MUTED), "shown at once");
            let unmute = r.others.send(0, &AppContent::GroupEvent(GroupEvent::Unmute { member: bob }), SentId::from_bytes([4; 16]));
            let mine = r.alice.state.pending[0].clone();
            let echo = item(ours, (mine.label, mine.envelope.to_vec()), 0);
            let theirs = item(theirs, unmute.clone(), 0);
            r.deliver(vec![echo, theirs.clone()], Some(30));
            let mut read = [(ours, mine.label, mine.envelope.to_vec()), (theirs.seq, unmute.0, unmute.1)];
            read.sort_unstable_by_key(|(seq, ..)| *seq);
            // The owner made its unmute itself: Bob's device judges.
            let bobs = read.map(|(seq, label, envelope)| r.others.read_as(2, label, &envelope, seq));
            assert!(bobs.iter().all(|b| matches!(b, Ok(Received::Moderated { .. }))), "{bobs:?}");
            assert_eq!((r.muted(bob), r.others.muted_as(2, bob)), (muted, muted), "ours at {ours}");
        }
    }

    /// The members refused our mute and our role is gone: undone here.
    #[test]
    fn a_refused_mute_of_ours_is_undone() {
        let mut r = Room::of(KerRoomFixture::moderated(3));
        let bob = r.others.member(2);
        done(r.alice.mute_group_member(r.room, bob, Some(MUTED))).unwrap();
        assert_eq!(r.alice.held_groups[0].device.admin_log().len(), 1);
        r.commit(true, 10);
        r.order(11);
        r.resend(12);
        assert_eq!((r.muted(bob), r.others.muted(bob)), (None, None));
        assert!(r.alice.held_groups[0].device.admin_log().is_empty());
        assert_eq!(r.alice.drops.group_changes_lost, 1);
        // One that could not be sealed neither.
        let refused = done(r.alice.mute_group_member(r.room, bob, Some(MUTED)));
        assert!(refused.is_err() && r.muted(bob).is_none());
    }

    /// An old pin is not sent again over a newer unpin.
    #[test]
    fn a_refused_pin_is_not_sent_again_over_a_newer_unpin() {
        let mut r = Room::of(KerRoomFixture::moderated(3));
        let (sent, id) = r.others.id(2, 7);
        let said = r.others.write(2, "the rules", sent);
        done(r.alice.on_held_group_item(r.room, &item(5, said, 0))).unwrap();
        done(r.alice.pin_message(r.room, id)).unwrap();
        r.commit(false, 10);
        done(r.alice.unpin_message(r.room, id)).unwrap();
        r.order(11);
        r.order(12);
        r.resend(13);
        assert!(r.alice.state.pending.is_empty(), "the unpin stands");
        assert!(r.alice.pinned_messages(r.room).unwrap().is_empty());
        let named = |a: u8| AppContent::GroupEvent(GroupEvent::Pin { target: MessageId::from_bytes([a; 16]) });
        assert!(!replaces(&named(1), &named(2), id));
    }

    /// Given up, an edit and a reaction leave our screen as the others see
    /// it.
    #[test]
    fn an_edit_and_a_reaction_given_up_are_undone() {
        let mut r = Room::new();
        let id = r.write("original");
        r.order(5);
        r.resend(6);
        let thumb = crate::model::Emoji::parse("👍").unwrap();
        done(r.alice.toggle_reaction(r.room, id, thumb.clone())).unwrap();
        r.order(7);
        r.resend(8);
        done(r.alice.edit_message(r.room, id, "edited")).unwrap();
        // Taken away, put back, taken away: the members keep the first.
        for _ in 0..3 {
            done(r.alice.toggle_reaction(r.room, id, thumb.clone())).unwrap();
        }
        r.add(10);
        (11..15).for_each(|seq| drop(r.order(seq)));
        r.resend(16);
        assert!(r.alice.state.pending.is_empty());
        let m = r.alice.messages.find(r.room, &id).unwrap();
        assert_eq!((m.text(), m.edits.len(), m.reactions.len()), (Some("original"), 0, 1));
        let query = crate::model::SearchQuery { text: "edited".into(), conversation: None, limit: 10, offset: 0 };
        assert!(r.alice.search(&query).unwrap().messages.is_empty());
    }

    /// An edit the feed put before the second copy of its message was
    /// ignored by the members: it goes again behind it.
    #[test]
    fn an_edit_follows_its_message_sent_again() {
        let mut r = Room::new();
        let id = r.write("draft");
        r.commit(false, 10);
        done(r.alice.edit_message(r.room, id, "final")).unwrap();
        r.order(11);
        r.order(12);
        // Only the text is settled, then written about once more.
        r.alice.settle_ker_rooms_at(Some(12));
        done(r.alice.toggle_reaction(r.room, id, crate::model::Emoji::parse("👍").unwrap())).unwrap();
        r.order(13);
        r.resend(14);
        assert_eq!(r.alice.state.pending.len(), 3, "what changes the text goes again too");
        let again: Vec<_> = (15..18).map(|seq| (seq, r.order(seq))).collect();
        let read: Vec<_> = again.iter().map(|(seq, d)| r.read(d, *seq).unwrap()).collect();
        assert!(matches!(&read[..], [Received::Content { content: AppContent::Text(_), .. }, Received::Content { content: AppContent::Edit(_), .. }, Received::Content { content: AppContent::Reaction(_), .. }]), "{read:?}");
        r.resend(20);
        assert!(r.alice.state.pending.is_empty() && r.alice.state.ext.ker_in_flight.is_empty());
    }

    /// Our vote and the close behind it, read together: our own tally
    /// counts the vote as the members do.
    #[test]
    fn our_vote_counts_before_a_close_read_with_it() {
        let mut r = Room::new();
        let (id, poll) = r.others.id(0, 5);
        let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: None };
        let sent = r.others.send(0, &AppContent::PollCreate(draft), id);
        r.deliver(vec![item(5, sent, 0)], Some(6));
        done(r.alice.vote_poll(r.room, poll, 1)).unwrap();
        let mine = r.alice.state.pending[0].clone();
        let close = r.others.send(0, &AppContent::PollClose(crate::model::PollClose { poll }), SentId::from_bytes([6; 16]));
        r.lost();
        r.deliver(vec![item(8, (mine.label, mine.envelope.to_vec()), 0), item(9, close, 0)], Some(20));
        r.alice.confirm_poll_actions(Some(20));
        let view = r.alice.poll_view(r.room, poll).unwrap();
        assert_eq!((view.closed, view.voters, view.own_choices, r.lost()), (true, 1, 1, vec![]));
    }

    /// Two votes of one epoch, the feed puts the later one first and the
    /// commit between them: the older one stays refused.
    #[test]
    fn a_refused_vote_does_not_come_back_over_a_later_one_the_members_took() {
        let mut r = Room::new();
        let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: None };
        let poll = done(r.alice.create_poll(r.room, draft)).unwrap();
        r.order(5);
        r.resend(6);
        done(r.alice.vote_poll(r.room, poll, 1)).unwrap();
        done(r.alice.vote_poll(r.room, poll, 2)).unwrap();
        let first = r.alice.state.pending.remove(0);
        r.order(9);
        r.commit(false, 10);
        r.alice.on_own_included(first, 11, KerRoomFixture::NOW).unwrap();
        r.resend(12);
        assert!(r.alice.state.pending.is_empty() && r.alice.state.ext.ker_in_flight.is_empty());
    }

    /// A newcomer does not learn when we deleted: the date is that of the
    /// second sending. Without a newcomer the first date stands.
    #[test]
    fn what_a_newcomer_reads_again_carries_no_older_date() {
        for grew in [true, false] {
            let mut r = Room::new();
            let id = r.write("old");
            r.order(5);
            r.resend(6);
            done(r.alice.delete_for_everyone(r.room, &[id])).unwrap();
            if grew { r.add(10) } else { r.commit(false, 10) }
            r.order(11);
            let later = KerRoomFixture::NOW + 60_000;
            r.alice.platform = Box::new(bench::Offline(later));
            r.alice.log_synced_ms = later;
            r.resend(12);
            let again = r.order(13);
            let Ok(Received::Content { sent_at_ms, .. }) = r.read(&again, 13) else { panic!() };
            assert_eq!(sent_at_ms, if grew { later } else { KerRoomFixture::NOW });
        }
    }

    /// The feed never settles: what waits for it stays bounded, and the
    /// person is told by the refusal.
    #[test]
    fn what_waits_for_a_feed_that_never_settles_is_bounded() {
        let mut r = Room::new();
        let id = r.write("one");
        r.commit(false, 10);
        let one = r.alice.state.ext.ker_in_flight[0].clone();
        r.alice.state.ext.ker_in_flight.resize(MAX_IN_FLIGHT, one);
        let content = OutgoingContent::Text { body: "more".into(), format: TextFormat::Plain, reply_to: None, mentions: Vec::new(), everyone: false };
        let refused = done(r.alice.send_group(r.room, content, MessageFlags::default()));
        assert!(matches!(refused, Err(CoreError::Conflict(_))), "{refused:?}");
        assert_eq!(r.alice.state.ext.ker_in_flight.len(), MAX_IN_FLIGHT);
        r.alice.state.ext.ker_in_flight.truncate(1);
        // Sending again is never refused.
        r.order(11);
        r.resend(12);
        assert_eq!((r.alice.state.pending.len(), r.status(id)), (1, MessageStatus::Pending));
        // The epochs that ended.
        for seq in 20..100 {
            r.commit(false, seq);
        }
        let device = &r.alice.held_groups[0].device;
        assert_eq!(device.ended_epochs(), 64);
        assert!(device.is_late(1, 101) && device.is_late(80, 101) && !device.is_late(80, 20));
    }

    /// Alice's client in `n` rooms of three, and the others of each.
    fn rooms(n: usize) -> (Client, Vec<(ConversationId, KerRoomFixture)>) {
        let mut alice: Option<Client> = None;
        let mut rooms = Vec::new();
        for _ in 0..n {
            let mut r = Room::new();
            match alice.as_mut() {
                None => alice = Some(r.alice),
                Some(client) => {
                    client.provider.absorb(&r.alice.provider);
                    client.held_groups.push(r.alice.held_groups.pop().unwrap());
                }
            }
            rooms.push((r.room, r.others));
        }
        (alice.unwrap(), rooms)
    }

    fn texts(c: &Client, room: ConversationId) -> Vec<&str> {
        c.messages.conversation(room).filter_map(|m| m.text()).collect()
    }

    /// Two groups, each with a commit whose bundle is not to be had, the
    /// later one read first: both are applied once their bundles come.
    #[test]
    fn a_second_failed_download_keeps_the_first_pointer() {
        let (mut alice, mut rooms) = rooms(2);
        let a = rooms[0].1.commit(None, 20);
        let b = rooms[1].1.commit(None, 10);
        let pointers = [rooms[0].1.last_commit.clone(), rooms[1].1.last_commit.clone()];
        alice.read_until = Some(Some(END));
        done(alice.on_verified(vec![item(20, pointers[0].clone(), 0)])).unwrap();
        done(alice.on_verified(vec![item(10, pointers[1].clone(), 0)])).unwrap();
        assert_eq!(alice.state.retry.iter().map(|i| i.seq).collect::<Vec<_>>(), [10, 20], "{:?}", alice.last_error);
        assert!(alice.groups().iter().all(|g| g.behind));
        // They come one after the other.
        for (seq, commit) in [(10, b), (20, a)] {
            alice.bundles.insert(seq, commit);
            // The slot was read again for the epoch before.
            alice.read_until = Some(Some(END));
            done(alice.on_verified(Vec::new())).unwrap();
        }
        let epochs: Vec<u64> = alice.held_groups.iter().map(|g| g.device.epoch()).collect();
        assert_eq!(epochs, [2, 2], "{:?}", alice.last_error);
        assert!(alice.state.retry.is_empty() && alice.state.ext.deferred_pointers.is_empty());
        assert!(!alice.groups().iter().any(|g| g.behind));
    }

    /// Four groups whose bundles come when the server wants, items in any
    /// order, restarts: every commit is applied and every message read.
    #[test]
    fn several_groups_follow_whatever_comes_first() {
        let (mut alice, mut rooms) = rooms(4);
        let mut state = 7u64;
        let mut draw = |n: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % n
        };
        let (mut feed, mut bundles) = (Vec::new(), std::collections::BTreeMap::new());
        let mut expected: Vec<Vec<String>> = vec![Vec::new(); rooms.len()];
        for seq in 10..90u64 {
            let g = draw(rooms.len());
            let sent = if draw(3) == 0 {
                bundles.insert(seq, rooms[g].1.commit(None, seq));
                rooms[g].1.last_commit.clone()
            } else {
                expected[g].push(format!("{seq}"));
                rooms[g].1.write(2, &format!("{seq}"), SentId::from_bytes([seq as u8; 16]))
            };
            feed.push(item(seq, sent, 0));
        }
        let logs: Vec<_> = rooms.iter().map(|(_, others)| others.log()).collect();
        let last: Vec<u64> = rooms.iter_mut().map(|(_, others)| others.epoch()).collect();
        let saved = Saved::of(&mut alice);
        let open = |saved: &Saved| {
            let mut c = saved.open(&logs[0], &std::collections::BTreeMap::new());
            c.held_groups.iter_mut().zip(&logs).for_each(|(g, log)| g.device.set_ker(log.clone()));
            c
        };
        for round in 0..30 {
            let mut c = open(&saved);
            let mut left = feed.clone();
            for step in 0..2_000 {
                // Later on the server gives everything.
                let honest = step > 300;
                c.bundles = bundles.iter().filter(|_| honest || draw(3) == 0).map(|(seq, b)| (*seq, b.clone())).collect();
                let (mut known, mut rest): (Vec<_>, Vec<_>) = left.into_iter().partition(|i| c.recipient_of(&i.label).unwrap().is_some());
                let batch: Vec<_> = (0..draw(5)).map_while(|_| (!known.is_empty()).then(|| known.remove(draw(known.len())))).collect();
                let missing = known.iter().chain(&rest).map(|i| i.seq).min().unwrap_or(END);
                c.read_until = Some(Some(missing));
                done(c.on_verified(batch)).unwrap();
                rest.append(&mut known);
                if draw(8) == 7 {
                    rest.extend(c.ker_held.values().map(|(_, item)| item.clone()));
                    c = open(&Saved::of(&mut c));
                }
                left = rest;
                if left.is_empty() && c.ker_held.is_empty() && c.state.retry.is_empty() {
                    break;
                }
            }
            let epochs: Vec<u64> = c.held_groups.iter().map(|g| g.device.epoch()).collect();
            assert_eq!(epochs, last, "round {round}: {:?}", c.last_error);
            for ((room, _), expected) in rooms.iter().zip(&expected) {
                assert_eq!(&texts(&c, *room), expected, "round {round}");
            }
        }
    }

    /// The server shows Alice a shorter state log than the one a commit
    /// names: she waits, says so, and follows once she read the log.
    #[test]
    fn a_commit_that_names_a_state_not_read_yet_waits_for_it() {
        let mut r = Room::new();
        let commit = r.others.move_pin(10);
        let pointer = r.others.last_commit.clone();
        r.alice.bundles.insert(10, commit);
        let after = r.others.write(2, "after", SentId::from_bytes([8; 16]));
        r.alice.take_events();
        r.deliver(vec![item(10, pointer, 1_000)], Some(END));
        // Asked again in vain, over a restart too.
        r.deliver(Vec::new(), Some(END));
        let bundles = r.alice.bundles.clone();
        let read_so_far = r.alice.held_groups[0].device.ker_log().unwrap();
        r.alice = Saved::of(&mut r.alice).open(&read_so_far, &bundles);
        r.deliver(Vec::new(), Some(END));
        assert_eq!(r.alice.held_groups[0].device.epoch(), 1);
        assert_eq!(r.alice.state.retry.iter().map(|i| i.seq).collect::<Vec<_>>(), [10], "{:?}", r.alice.last_error);
        assert!(r.alice.groups()[0].behind);
        r.alice.held_groups[0].device.set_ker(r.others.log());
        r.deliver(Vec::new(), Some(END));
        assert_eq!(r.alice.held_groups[0].device.epoch(), 2, "cut off: {:?}", r.alice.last_error);
        assert!(!r.alice.groups()[0].behind);
        r.deliver(vec![item(11, after, 2_000)], Some(END));
        assert_eq!(r.shown(), ["after"]);
    }

    /// A commit names a state a later version of the app wrote: this one
    /// neither refuses it nor goes on without it. The room says that the
    /// app must be updated, and follows once it was.
    #[test]
    fn a_commit_on_a_state_of_a_later_version_waits_for_the_update() {
        let mut r = Room::new();
        let commit = r.others.move_pin(10);
        let pointer = r.others.last_commit.clone();
        r.alice.bundles.insert(10, commit);
        let after = r.others.write(2, "after", SentId::from_bytes([8; 16]));
        r.alice.held_groups[0].device.set_ker(std::sync::Arc::new(r.others.log_with_unknown_end()));
        // A witnessed head much later: a missing state would be refused.
        r.alice.held_groups[0].device.set_ker_shown(10 * crate::group::MAX_CLOCK_LEAD_MS);
        r.deliver(vec![item(10, pointer, 1_000)], Some(END));
        r.deliver(Vec::new(), Some(END));
        assert_eq!((r.alice.held_groups[0].device.epoch(), r.alice.drops.group_refused), (1, 0), "{:?}", r.alice.last_error);
        assert_eq!(r.alice.state.retry.iter().map(|i| i.seq).collect::<Vec<_>>(), [10]);
        assert!(r.alice.groups()[0].needs_update);
        // The updated app reads the same log whole.
        r.alice.held_groups[0].device.set_ker(r.others.log());
        r.deliver(Vec::new(), Some(END));
        assert_eq!(r.alice.held_groups[0].device.epoch(), 2, "{:?}", r.alice.last_error);
        assert!(!r.alice.groups()[0].needs_update);
        r.deliver(vec![item(11, after, 2_000)], Some(END));
        assert_eq!(r.shown(), ["after"]);
    }

    /// A stolen staff key stopped every reader; once the owner revoked it,
    /// a device that was offline meanwhile follows the room with no update.
    #[test]
    fn a_room_goes_on_once_the_key_that_stopped_it_is_revoked() {
        let mut r = Room::new();
        let stolen = r.others.stop_by_stolen_key();
        r.alice.held_groups[0].device.set_ker(r.others.log());
        assert!(r.alice.groups()[0].needs_update);
        r.others.revoke(stolen);
        let commit = r.others.move_pin(10);
        let pointer = r.others.last_commit.clone();
        r.alice.bundles.insert(10, commit);
        let after = r.others.write(2, "after", SentId::from_bytes([8; 16]));
        // Alice has not read the revocation yet: the commit waits.
        r.deliver(vec![item(10, pointer, 1_000)], Some(END));
        assert_eq!((r.alice.held_groups[0].device.epoch(), r.alice.drops.group_refused), (1, 0), "{:?}", r.alice.last_error);
        r.alice.held_groups[0].device.set_ker(r.others.log());
        r.deliver(Vec::new(), Some(END));
        assert_eq!(r.alice.held_groups[0].device.epoch(), 2, "{:?}", r.alice.last_error);
        assert!(!r.alice.groups()[0].needs_update);
        r.deliver(vec![item(11, after, 2_000)], Some(END));
        assert_eq!(r.shown(), ["after"]);
    }

    /// A stolen staff key writes an entry nobody can read, and a changed app
    /// pins the room past it. The commit waits, then is refused once the
    /// owner revoked the key: the room goes on, with no update of the app.
    #[test]
    fn a_room_pinned_past_a_bogus_op_goes_on_after_the_revocation() {
        let mut r = Room::new();
        let said = r.others.write(2, "still here", SentId::from_bytes([8; 16]));
        let (stolen, commit) = r.others.pin_past_stolen_key(10);
        r.alice.bundles.insert(10, commit);
        let pointer = r.others.last_commit.clone();
        r.alice.held_groups[0].device.set_ker(r.others.log());
        r.deliver(vec![item(10, pointer, 1_000), item(11, said, 1_000)], Some(END));
        assert_eq!((r.shown().len(), r.alice.drops.group_refused), (0, 0), "{:?}", r.alice.last_error);
        assert!(r.alice.groups()[0].needs_update);
        r.others.revoke(stolen);
        r.alice.held_groups[0].device.set_ker(r.others.log());
        r.deliver(Vec::new(), Some(END));
        assert_eq!((r.shown(), r.alice.held_groups[0].device.epoch()), (vec!["still here"], 1), "{:?}", r.alice.last_error);
        assert_eq!(r.alice.drops.group_refused, 1);
        assert!(!r.alice.groups()[0].needs_update);
        assert!(r.alice.state.retry.is_empty() && r.alice.state.ext.deferred_pointers.is_empty());
    }

    /// A pin nobody can have read: once a later head of the log is shown
    /// without it, the commit is refused and the room goes on.
    #[test]
    fn an_invented_pin_does_not_hold_the_room_for_ever() {
        let mut r = Room::new();
        let said = r.others.write(2, "still here", SentId::from_bytes([8; 16]));
        let commit = r.others.move_pin(10);
        r.alice.bundles.insert(10, commit);
        let pointer = r.others.last_commit.clone();
        r.deliver(vec![item(10, pointer, 1_000), item(11, said, 1_000)], Some(END));
        assert!(r.shown().is_empty());
        let device = &mut r.alice.held_groups[0].device;
        device.set_ker_shown(1_000 + crate::group::MAX_CLOCK_LEAD_MS);
        r.deliver(Vec::new(), Some(END));
        assert!(r.shown().is_empty(), "a head as old as the commit proves nothing");
        r.alice.held_groups[0].device.set_ker_shown(1_001 + crate::group::MAX_CLOCK_LEAD_MS);
        r.deliver(Vec::new(), Some(END));
        assert_eq!((r.shown(), r.alice.held_groups[0].device.epoch()), (vec!["still here"], 1));
        assert!(r.alice.state.retry.is_empty() && r.alice.state.ext.deferred_pointers.is_empty());
    }

    /// A peer's commit that cannot be fetched yet keeps the items behind
    /// it in its conversation; the others go on.
    #[test]
    fn items_behind_a_commit_not_fetched_yet_are_kept() {
        let mut r = Room::new();
        let one = r.alice.bench_conversation(1).unwrap();
        let reference = crate::envelope::ObjectRef { id: [1; 32], read_cap: [2; 32], key: [3; 32], class: 1, digest: [4; 32] };
        let slot = r.alice.slot_now();
        r.alice.state.ext.deferred_commits.push(crate::client::state::DeferredCommit { group_id: one.group_id.clone(), seq: 4, slot, reference, checkpoint_ms: None });
        let keys = r.alice.state.groups[0].epochs[0].keys.clone();
        let label = keys.make_label(slot, r.alice.slots.tag_bits(slot, keys.class)).unwrap();
        let said = r.others.write(2, "hello", SentId::from_bytes([6; 16]));
        let behind = item(5, (label, said.1.clone()), 1_000);
        r.deliver(vec![behind, item(6, said, 2_000)], Some(100));
        assert_eq!(r.shown(), ["hello"], "{:?}", r.alice.last_error);
        assert_eq!(r.alice.state.ext.deferred_commits.len(), 1);
        assert_eq!(r.alice.state.retry.iter().map(|i| i.seq).collect::<Vec<_>>(), [5]);
        assert_eq!(r.alice.state.ext.retry_times, [(5, 1_000)]);
        r.alice.state.ext.deferred_commits.clear();
        r.deliver(Vec::new(), Some(100));
        assert!(r.alice.state.retry.is_empty(), "read, and dropped: it was never ours");
    }

    /// What a member's client holds of the room, as text. `public`: only
    /// what every member must agree on.
    fn state_of(c: &Client, room: ConversationId, members: &[MemberRef], public: bool) -> Vec<String> {
        let me = c.held_groups[0].device.own_member().unwrap();
        let who = |a: crate::model::Author| match a {
            crate::model::Author::Me => me,
            crate::model::Author::Peer { contact_key, .. } => MemberRef(contact_key),
        };
        let mut out: Vec<String> = Vec::new();
        for m in c.messages.conversation(room) {
            let mut reactions: Vec<String> = m.reactions.iter().map(|x| format!("{:?} {:?}", who(x.author), x.emoji)).collect();
            reactions.sort();
            let votes = c.poll_view(room, m.id).ok().map(|v| (v.closed, v.voters, v.options.iter().map(|o| { let mut by: Vec<String> = o.voters.iter().map(|x| format!("{x:?}")).collect(); by.sort(); by }).collect::<Vec<_>>()));
            out.push(format!("{:?} {:?} {:?} {:?} {reactions:?} pinned {} {votes:?}", m.id, who(m.author), m.text(), m.edits.iter().map(|e| e.id).collect::<Vec<_>>(), m.extras.pinned));
            if !public {
                out.push(format!("{:?} {:?} {:?}", m.id, m.status, m.seq));
            }
        }
        out.sort();
        let device = &c.held_groups[0].device;
        out.push(format!("epoch {} {:?}", device.epoch(), members.iter().map(|m| device.muted_until(*m, KerRoomFixture::NOW)).collect::<Vec<_>>()));
        if !public {
            out.push(format!("{:?}", c.state.ext.ker_in_flight.iter().map(|f| (f.msg_id, f.late)).collect::<Vec<_>>()));
            out.push(format!("{:?} {:?}", c.state.ext.own_poll_actions, c.state.ext.pins.pending));
        }
        out
    }

    /// A member's client as saved, read back.
    struct Saved {
        state: Vec<u8>,
        messages: Vec<u8>,
    }

    impl Saved {
        fn of(c: &mut Client) -> Self {
            Self { state: c.export_state().unwrap(), messages: c.export_message_store().unwrap() }
        }

        fn open(&self, log: &std::sync::Arc<crate::ker::KerLog>, bundles: &std::collections::BTreeMap<u64, Vec<u8>>) -> Client {
            let config = serde_json::from_str(include_str!("../../tests/data/v1/client-config.json")).unwrap();
            let mut c = Client::new(config, Box::new(bench::Offline(KerRoomFixture::NOW)), Some(&self.state)).unwrap();
            c.import_message_store(&self.messages).unwrap();
            c.log_synced_ms = KerRoomFixture::NOW;
            c.held_groups[0].device.set_ker(log.clone());
            c.bundles = bundles.clone();
            c
        }
    }

    const END: u64 = 1_000;

    /// Reads `feed` in the arrival order `draw` picks: any items the client
    /// watches, in any batches, with restarts. The client only ever knows
    /// where the first item it still misses is, or that it does not know.
    /// Zeros read the feed live.
    fn read_all(saved: &Saved, feed: &[crate::feed::VerifiedItem], log: &std::sync::Arc<crate::ker::KerLog>, bundles: &std::collections::BTreeMap<u64, Vec<u8>>, mut draw: impl FnMut(usize) -> usize) -> Client {
        let mut c = saved.open(log, bundles);
        let mut left: Vec<crate::feed::VerifiedItem> = feed.to_vec();
        loop {
            let watched = |c: &Client, i: &crate::feed::VerifiedItem| c.recipient_of(&i.label).unwrap().is_some() || c.state.pending.iter().any(|p| p.label == i.label);
            let (mut known, mut rest): (Vec<_>, Vec<_>) = left.into_iter().partition(|i| watched(&c, i));
            let mut batch = Vec::new();
            for _ in 0..1 + draw(6) {
                if !known.is_empty() {
                    batch.push(known.remove(draw(known.len())));
                }
            }
            let missing = known.iter().map(|i| i.seq).min().unwrap_or(END);
            let ended = batch.is_empty();
            c.read_until = Some((ended || draw(3) < 2).then_some(missing));
            done(c.on_verified(batch)).unwrap();
            assert!(c.state.retry.is_empty(), "{:?}", c.last_error);
            // Nothing watched is missing and no epoch opened: the end.
            if ended && c.read_until == Some(Some(END)) {
                c.confirm_poll_actions(Some(END));
                assert!(c.ker_held.is_empty());
                return c;
            }
            rest.append(&mut known);
            if draw(8) == 7 {
                rest.extend(c.ker_held.values().map(|(_, item)| item.clone()));
                c = Saved::of(&mut c).open(log, bundles);
            }
            left = rest;
        }
    }

    /// One feed, read by Alice and by Carol in every kind of arrival a
    /// server can produce, live or late: each ends in one state, and both
    /// agree once what was overtaken is sent again.
    #[test]
    fn every_arrival_order_ends_in_the_same_state() {
        let mut r = Room::of(KerRoomFixture::moderated(5));
        let (provider, device) = r.others.take(3);
        let members: Vec<MemberRef> = [r.me, device.own_member().unwrap(), r.others.member(0), r.others.member(2), r.others.member(4)].into();
        let (bob, dan) = (members[3], members[4]);
        let (mut carol, room) = Room::client(provider, device);
        let mut n = 0u8;
        let mut fresh = || {
            n += 1;
            SentId::from_bytes([n; 16])
        };
        let thumb = crate::model::Emoji::parse("👍").unwrap();
        let react = |target, add| AppContent::Reaction(crate::model::Reaction { target, emoji: thumb.clone(), add });
        let edit = |target, body: &str| AppContent::Edit(crate::model::Edit { target, body: body.into() });
        let event = AppContent::GroupEvent;
        let draft = PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: None };

        // Read by both before anything goes wrong.
        let ids = [r.others.id(0, 201), r.others.id(2, 202), r.others.id(4, 203), r.others.id(0, 204)];
        let [rules, plan, noise, poll] = ids.map(|(_, name)| name);
        let mine = r.write("mine");
        let mine_item = r.alice.state.pending[0].clone();
        let start = vec![
            item(1, r.others.write(0, "the rules", ids[0].0), 0),
            item(2, r.others.write(2, "the plan", ids[1].0), 0),
            item(3, r.others.write(4, "noise", ids[2].0), 0),
            item(4, r.others.send(0, &AppContent::PollCreate(draft), ids[3].0), 0),
            item(5, (mine_item.label, mine_item.envelope.to_vec()), 0),
        ];
        for c in [&mut r.alice, &mut carol] {
            c.read_until = Some(Some(6));
            done(c.on_verified(start.clone())).unwrap();
        }

        // Alice writes offline, all in the first epoch.
        let a = &mut r.alice;
        done(a.edit_message(room, mine, "mine, edited")).unwrap();
        done(a.pin_message(room, rules)).unwrap();
        done(a.mute_group_member(room, bob, Some(MUTED))).unwrap();
        done(a.vote_poll(room, poll, 1)).unwrap();
        done(a.toggle_reaction(room, plan, thumb.clone())).unwrap();
        let said = r.write("written offline");
        let a = &mut r.alice;
        done(a.edit_message(room, said, "written offline, edited")).unwrap();
        done(a.toggle_reaction(room, plan, thumb.clone())).unwrap();
        done(a.pin_message(room, plan)).unwrap();
        done(a.moderator_delete(room, vec![noise])).unwrap();
        done(a.vote_poll(room, poll, 2)).unwrap();
        let mut own: std::collections::VecDeque<([u8; 32], Vec<u8>)> = a.state.pending.iter().map(|p| (p.label, p.envelope.to_vec())).collect();
        assert_eq!(own.len(), 11);

        // The others go on: three epochs, Dan loses the role in the second.
        let (mut feed, mut bundles) = (Vec::new(), std::collections::BTreeMap::new());
        let mut seq = 10;
        let mut put = |sent: ([u8; 32], Vec<u8>), feed: &mut Vec<crate::feed::VerifiedItem>| {
            feed.push(item(seq, sent, 0));
            seq += 1;
            seq
        };
        let o = &mut r.others;
        let ((short_sent, short), (last_sent, last)) = (o.id(2, 205), o.id(0, 206));
        put(o.send(2, &react(rules, true), fresh()), &mut feed);
        put(o.write(2, "short lived", short_sent), &mut feed);
        (0..4).for_each(|_| { put(own.pop_front().unwrap(), &mut feed); });
        put(o.send(0, &event(GroupEvent::Unpin { target: rules }), fresh()), &mut feed);
        put(o.send(2, &edit(plan, "the new plan"), fresh()), &mut feed);
        put(o.send(2, &AppContent::Delete(Delete { targets: vec![short] }), fresh()), &mut feed);
        // Sealed in the first epoch, ordered after the commit.
        let late = [o.write(4, "too late", fresh()), o.send(4, &event(GroupEvent::Unmute { member: bob }), fresh())];
        let at = put(own.pop_front().unwrap(), &mut feed);
        bundles.insert(at, o.commit(None, at));
        put(o.last_commit.clone(), &mut feed);
        late.into_iter().for_each(|sent| { put(sent, &mut feed); });
        (0..3).for_each(|_| { put(own.pop_front().unwrap(), &mut feed); });
        put(o.send(0, &event(GroupEvent::Unmute { member: bob }), fresh()), &mut feed);
        put(o.send(2, &AppContent::PollVote(crate::model::PollVote { poll, choices: 1 }), fresh()), &mut feed);
        put(o.send(4, &event(GroupEvent::Mute { member: r.me, until_ms: 1 }), fresh()), &mut feed);
        put(o.send(4, &event(GroupEvent::Pin { target: plan }), fresh()), &mut feed);
        let demoted = [o.send(4, &event(GroupEvent::ModeratorDelete { targets: vec![rules] }), fresh()), o.send(4, &event(GroupEvent::Unpin { target: plan }), fresh())];
        put(own.pop_front().unwrap(), &mut feed);
        let at = put(o.write(0, "last", last_sent), &mut feed);
        bundles.insert(at, o.commit(Some((dan, &mut r.alice.held_groups[0].device)), at));
        put(o.last_commit.clone(), &mut feed);
        demoted.into_iter().for_each(|sent| { put(sent, &mut feed); });
        put(o.send(0, &react(last, true), fresh()), &mut feed);
        put(o.send(0, &event(GroupEvent::Mute { member: dan, until_ms: MUTED }), fresh()), &mut feed);
        let at = put(own.pop_front().unwrap(), &mut feed);
        bundles.insert(at, o.commit(None, at));
        put(o.last_commit.clone(), &mut feed);
        put(o.send(0, &AppContent::PollClose(crate::model::PollClose { poll }), fresh()), &mut feed);
        put(o.send(0, &edit(last, "the last"), fresh()), &mut feed);
        put(own.pop_front().unwrap(), &mut feed);
        assert!(own.is_empty());
        put(o.send(0, &event(GroupEvent::Pin { target: last }), fresh()), &mut feed);

        let log = o.log();
        let (alice, carol) = (Saved::of(&mut r.alice), Saved::of(&mut carol));
        // Live: one item after the other.
        let live = |saved: &Saved| read_all(saved, &feed, &log, &bundles, |_| 0);
        let expected = [state_of(&live(&alice), room, &members, false), state_of(&live(&carol), room, &members, false)];
        assert!(expected.iter().all(|s| s.iter().any(|l| l.starts_with("epoch 4"))), "{expected:#?}");
        let mut state = 1u64;
        for round in 0..60 {
            for (saved, expected) in [&alice, &carol].into_iter().zip(&expected) {
                let mut draw = |n: usize| {
                    state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                    (state >> 33) as usize % n
                };
                let read = read_all(saved, &feed, &log, &bundles, &mut draw);
                assert_eq!(&state_of(&read, room, &members, false), expected, "round {round}");
            }
        }

        // Alice sends again what was overtaken; both agree.
        let (mut a, mut c) = (live(&alice), live(&carol));
        done(a.resend_late()).unwrap();
        assert!(!a.state.pending.is_empty());
        let again: Vec<_> = (100..).zip(&a.state.pending).map(|(seq, p)| item(seq, (p.label, p.envelope.to_vec()), 0)).collect();
        for client in [&mut a, &mut c] {
            client.read_until = Some(Some(END));
            done(client.on_verified(again.clone())).unwrap();
            client.confirm_poll_actions(Some(END));
        }
        assert!(a.state.ext.ker_in_flight.is_empty(), "{:?}", a.state.ext.ker_in_flight);
        assert_eq!(state_of(&a, room, &members, true), state_of(&c, room, &members, true));
    }
}

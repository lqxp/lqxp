//! Disappearing messages in one-to-one conversations. The timer is an
//! ordinary application message ordered by the feed: the last change in
//! feed order, from either side, applies to every message the feed orders
//! after it. A message disappears from each device at its start time
//! plus the timer, start time taken by [`expiry_start`]; the store erases
//! it with its edits and reactions and the vault gets the rewritten page.
//! Honest clients only: a modified client can keep a copy.

use super::state::{ConversationTimer, OutgoingMessage};
use super::{Client, ClientEvent};
use crate::content;
use crate::model::{
    Author, ContentType, ConversationId, ExpiryChange, ExpiryTimer, MessageId, MessageRecord, Seq, StoredContent,
};
use crate::{CoreError, Result};

/// Our timer changes waiting for the feed, per conversation.
pub const MAX_PENDING_TIMER_CHANGES: usize = 16;
/// Ordered changes kept per conversation: enough for any message still
/// in flight to find the timer at its position.
pub const MAX_TIMER_CHANGES: usize = 16;

/// How long after a deposit the checkpoint covering it reaches a client
/// that follows the feed live: the Poste signs every 2 s while items come
/// in and pushes a checkpoint covering a client's item at once; the rest
/// is delivery, over Tor too.
pub const LIVE_DELIVERY_MS: u64 = 10_000;

/// When a message's lifetime starts: the sender's clock, held between
/// `floor_ms` and `checkpoint_ms`, the time of the checkpoint the message
/// was proven under. The floor is the earliest time the receiver could
/// have been sent it. A device that was
/// offline thus counts from when the message was sent, and a sender's
/// clock can neither stretch the lifetime past the checkpoint nor shorten
/// it below what the receiver could have seen.
#[must_use]
pub fn expiry_start(sent_at_ms: u64, floor_ms: u64, checkpoint_ms: u64) -> u64 {
    sent_at_ms.clamp(floor_ms.min(checkpoint_ms), checkpoint_ms)
}

impl Client {
    /// The timer of a conversation as shown in its menu: our last change,
    /// even before the feed orders it. `NotFound` for an unknown
    /// conversation.
    pub fn expiry_timer(&self, conversation: ConversationId) -> Result<ExpiryTimer> {
        let contact_id = conversation.to_text();
        if !self.state.contacts.iter().any(|c| c.id == contact_id) {
            return Err(CoreError::NotFound);
        }
        Ok(self.current_timer(conversation))
    }

    /// Sets the timer for the messages that follow, ours and the
    /// contact's; the change shows as a line in the conversation. Rejects
    /// `Invalid` when `timer` is already in force, `TooLarge` with 16
    /// changes still waiting for the feed. Returns the change's id.
    pub async fn set_expiry_timer(&mut self, conversation: ConversationId, timer: ExpiryTimer) -> Result<MessageId> {
        let contact_id = conversation.to_text();
        if self.is_blocked(&contact_id) {
            return Err(CoreError::Blocked);
        }
        let group_id = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .map(|c| c.group_id.clone())
            .ok_or(CoreError::NotFound)?;
        if self.current_timer(conversation) == timer {
            return Err(CoreError::Invalid);
        }
        if self.timer_of(conversation).is_some_and(|t| t.pending.len() >= MAX_PENDING_TIMER_CHANGES) {
            return Err(CoreError::TooLarge);
        }
        let now = self.now();
        let body = content::expiry_change_body(&ExpiryChange { timer });
        let id = MessageId::from_bytes(self.send_app(&contact_id, ContentType::ExpiryChange, body, None).await?);
        self.timer_entry(conversation).pending.push((id, timer));
        self.store_message(MessageRecord {
            id,
            conversation,
            author: Author::Me,
            content: StoredContent::ExpiryChange { timer },
            sent_at_ms: now,
            seq: None,
            status: super::MessageStatus::Pending,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: crate::model::RecordExtras::default(),
        })?;
        self.self_update_if_due(&group_id).await;
        Ok(id)
    }

    /// A new conversation starts with the user's default timer, sent as
    /// an ordinary change so that both sides apply the same one; when both
    /// users have a default, the change the feed orders last wins. A
    /// failure leaves the conversation without a timer, as the menu shows.
    /// None while the profile is still to be chosen: the timer in force is
    /// not one the user picked.
    pub(super) async fn apply_default_timer(&mut self, contact_id: &str) {
        let timer = self.state.ext.settings.default_timer;
        if timer == ExpiryTimer::Off || self.profile_choice_due() {
            return;
        }
        let Ok(conversation) = Self::conversation_of(contact_id) else {
            return;
        };
        if let Err(e) = self.set_expiry_timer(conversation, timer).await {
            self.last_error = Some(format!("default timer not set: {e}"));
        }
    }

    fn timer_of(&self, conversation: ConversationId) -> Option<&ConversationTimer> {
        self.state.ext.timers.iter().find(|t| t.conversation == conversation)
    }

    fn timer_entry(&mut self, conversation: ConversationId) -> &mut ConversationTimer {
        self.dirty = true;
        let timers = &mut self.state.ext.timers;
        let pos = match timers.iter().position(|t| t.conversation == conversation) {
            Some(pos) => pos,
            None => {
                timers.push(ConversationTimer { conversation, changes: Vec::new(), before: ExpiryTimer::Off, pending: Vec::new() });
                timers.len() - 1
            }
        };
        &mut timers[pos]
    }

    /// The timer of a message at feed position `seq`.
    fn timer_at(&self, conversation: ConversationId, seq: Seq) -> ExpiryTimer {
        self.timer_of(conversation).map_or(ExpiryTimer::Off, |t| t.at(seq))
    }

    /// The timer a message we send now will most likely fall under.
    pub(super) fn current_timer(&self, conversation: ConversationId) -> ExpiryTimer {
        self.timer_of(conversation).map_or(ExpiryTimer::Off, |t| t.pending.last().map_or(t.ordered(), |p| p.1))
    }

    /// Provisional expiry of a message we send now; replaced by the one
    /// counted from its checkpoint once the feed orders it.
    pub(super) fn sending_expiry(&self, conversation: ConversationId, now: u64) -> Option<u64> {
        self.current_timer(conversation).duration_ms().map(|d| now.saturating_add(d))
    }

    /// Expiry of a message received at feed position `seq`, proven under
    /// a checkpoint of time `checkpoint_ms`.
    pub(super) fn received_expiry(&self, conversation: ConversationId, seq: Seq, sent_at_ms: u64, checkpoint_ms: u64) -> Option<u64> {
        let start = expiry_start(sent_at_ms, self.lifetime_floor(seq.0, checkpoint_ms), checkpoint_ms);
        self.timer_at(conversation, seq).duration_ms().map(|d| start.saturating_add(d))
    }

    /// Earliest time the item at `seq`, proven under a checkpoint of time
    /// `checkpoint_ms`, can have been deposited as far as this device can
    /// tell. An item that came live was deposited shortly before its
    /// checkpoint; any other one after the newest checkpoint this device
    /// had caught up with. A Poste that holds an item back moves the floor
    /// later, never past the checkpoint: the message then lives longer on
    /// this device, by no more than the delay.
    fn lifetime_floor(&self, seq: u64, checkpoint_ms: u64) -> u64 {
        let caught_up = self.state.ext.caught_up_ms;
        match self.live_from {
            Some(from) if seq >= from => checkpoint_ms.saturating_sub(LIVE_DELIVERY_MS).max(caught_up),
            _ => caught_up,
        }
    }

    /// A timer change from the contact, a line at its feed position. A
    /// change ordered before one already applied still shows, and governs
    /// only the messages between the two.
    pub(super) fn on_expiry_change(&mut self, conversation: ConversationId, mut line: MessageRecord, timer: ExpiryTimer) -> Result<()> {
        let seq = line.seq.ok_or(CoreError::Invalid)?;
        if !self.timer_entry(conversation).record(seq, timer) {
            // The timer already in force at that position.
            self.drops.duplicates += 1;
            return Ok(());
        }
        line.content = StoredContent::ExpiryChange { timer };
        let message_id = line.id.to_text();
        self.store_message(line)?;
        self.push_event(ClientEvent::Message { contact_id: conversation.to_text(), message_id });
        Ok(())
    }

    /// One of our deposits was seen in the verified feed: a timer change
    /// takes effect for what follows it; a message counts its lifetime
    /// from this checkpoint under the timer in force at its position.
    pub(super) fn own_expiry_committed(&mut self, id: &MessageId, seq: u64, checkpoint_ms: u64) {
        let Some(record) = self.messages.own(id) else {
            // A line evicted by the message bound still changes the timer.
            self.own_timer_change_committed(None, id, seq);
            return;
        };
        let (conversation, sent_at_ms) = (record.conversation, record.sent_at_ms);
        if let StoredContent::ExpiryChange { timer } = record.content {
            self.own_timer_change_committed(Some((conversation, timer)), id, seq);
            return;
        }
        let start = expiry_start(sent_at_ms, self.lifetime_floor(seq, checkpoint_ms), checkpoint_ms);
        let expires = self.timer_at(conversation, Seq(seq)).duration_ms().map(|d| start.saturating_add(d));
        self.messages.set_expiry(conversation, id, expires);
        self.dirty = true;
    }

    fn own_timer_change_committed(&mut self, line: Option<(ConversationId, ExpiryTimer)>, id: &MessageId, seq: u64) {
        let found = line.or_else(|| {
            self.state.ext.timers.iter().find_map(|t| t.pending.iter().find(|p| p.0 == *id).map(|p| (t.conversation, p.1)))
        });
        let Some((conversation, timer)) = found else {
            return;
        };
        let entry = self.timer_entry(conversation);
        // Ours are deposited in the order they were made: this one and any
        // made before it are ordered now.
        if let Some(pos) = entry.pending.iter().position(|p| p.0 == *id) {
            entry.pending.drain(..=pos);
        }
        entry.record(Seq(seq), timer);
    }

    /// Erases the messages whose time has come. One of ours still waiting
    /// unencrypted for our self update goes too, never to be sent, with
    /// the edits and reactions waiting for it: the receiver would erase it
    /// on arrival, and the plain text must not outlive it in the state.
    pub(crate) fn purge_expired(&mut self) {
        let now = self.now();
        self.purge_call_log(now);
        if self.messages.purge_gift_codes(now) {
            self.dirty = true;
        }
        let purged = self.messages.purge_expired(now);
        if purged.is_empty() {
            return;
        }
        for (conversation, id) in purged {
            self.erased(conversation, &[id]);
            self.push_event(ClientEvent::MessageExpired { contact_id: conversation.to_text(), message_id: id.to_text() });
        }
    }

    /// Messages erased from the store (expired, deleted for everyone):
    /// ours still waiting unencrypted go with what waits for them, and
    /// their media leaves the cache and the Poste.
    pub(super) fn erased(&mut self, conversation: ConversationId, ids: &[MessageId]) {
        self.dirty = true;
        let gone: std::collections::HashSet<[u8; 16]> = ids.iter().map(|id| *id.as_bytes()).collect();
        self.state.ext.not_sent.retain(|n| !ids.contains(&n.message));
        self.state.ext.held.retain(|h| !gone.contains(&h.msg_id) && !held_target(h).is_some_and(|t| gone.contains(&t)));
        self.forget_in_flight(ids);
        for id in ids {
            self.drop_message_media(conversation, *id);
        }
    }

    /// The feed connections have nothing left to deliver or prove
    /// (`settled`: the live one has every stored item of its entries and
    /// no catch-up runs): the newest verified checkpoint becomes the
    /// earliest start of a lifetime, and items past it come live.
    pub(crate) fn caught_up(&mut self, settled: bool) {
        if !settled || self.verifier.pending_len() > 0 {
            return;
        }
        let Some((time_ms, end)) = self.verifier.state().last.as_ref().map(|cp| (cp.time_ms, cp.first_seq + cp.tree_size)) else {
            return;
        };
        self.live_from = Some(end);
        if time_ms > self.state.ext.caught_up_ms {
            self.state.ext.caught_up_ms = time_ms;
            self.dirty = true;
        }
    }

    pub(super) fn forget_timer(&mut self, conversation: ConversationId) {
        self.state.ext.timers.retain(|t| t.conversation != conversation);
    }
}

/// The message an edit or a reaction waiting to be sent is about.
fn held_target(held: &OutgoingMessage) -> Option<[u8; 16]> {
    let target = match held.content_type {
        ContentType::Edit => crate::proto::decode::<crate::proto::EditBody>(&held.body).ok()?.target,
        ContentType::Reaction => crate::proto::decode::<crate::proto::ReactionBody>(&held.body).ok()?.target,
        _ => return None,
    };
    target.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_761_264_000_000;
    const HOUR: u64 = 3_600_000;
    const DAY: u64 = 24 * HOUR;

    #[test]
    fn a_lifetime_starts_when_the_message_was_sent_within_signed_bounds() {
        // Live receiver: caught up a few seconds before the checkpoint.
        assert_eq!(expiry_start(T0 + 1_000, T0 - 5_000, T0 + 2_000), T0 + 1_000);
        // A sender clock a day ahead cannot stretch past the checkpoint.
        assert_eq!(expiry_start(T0 + DAY, T0 - 5_000, T0 + 2_000), T0 + 2_000);
        // A sender clock behind cannot start before what the receiver had
        // already seen.
        assert_eq!(expiry_start(T0 - DAY, T0 - 5_000, T0 + 2_000), T0 - 5_000);
        // A receiver offline for a day counts from the sending, not from
        // the checkpoint it caught up with.
        assert_eq!(expiry_start(T0 + HOUR, T0, T0 + DAY), T0 + HOUR);
        // Caught up later than the checkpoint (an item delivered late):
        // the checkpoint is the start.
        assert_eq!(expiry_start(T0, T0 + DAY, T0 + 2_000), T0 + 2_000);
        assert_eq!(expiry_start(0, 0, 0), 0);
        assert_eq!(expiry_start(u64::MAX, u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn each_position_has_the_timer_of_the_change_before_it() {
        use crate::client::state::ConversationTimer;
        let mut t = ConversationTimer {
            conversation: ConversationId::from_bytes([1; 16]),
            changes: Vec::new(),
            before: ExpiryTimer::Off,
            pending: Vec::new(),
        };
        assert!(t.record(Seq(20), ExpiryTimer::Day1));
        // Released after a later change: it still governs 11..=20.
        assert!(t.record(Seq(10), ExpiryTimer::Min1));
        assert!(!t.record(Seq(10), ExpiryTimer::Min1), "known");
        assert!(!t.record(Seq(15), ExpiryTimer::Min1), "already in force there");
        assert_eq!([5, 11, 20, 21].map(|s| t.at(Seq(s))), [ExpiryTimer::Off, ExpiryTimer::Min1, ExpiryTimer::Min1, ExpiryTimer::Day1]);
        assert_eq!(t.ordered(), ExpiryTimer::Day1);
        for n in 0..MAX_TIMER_CHANGES as u64 {
            let timer = if n % 2 == 0 { ExpiryTimer::Hour1 } else { ExpiryTimer::Off };
            assert!(t.record(Seq(100 + n), timer));
        }
        assert_eq!(t.changes.len(), MAX_TIMER_CHANGES);
        assert_eq!(t.before, ExpiryTimer::Day1, "the oldest dropped hand over their timer");
        assert_eq!(t.at(Seq(50)), ExpiryTimer::Day1);
    }

    proptest::proptest! {
        #[test]
        fn the_start_stays_within_the_signed_bounds(sent: u64, caught_up: u64, checkpoint: u64) {
            let start = expiry_start(sent, caught_up, checkpoint);
            proptest::prop_assert!(start <= checkpoint);
            proptest::prop_assert!(start >= caught_up.min(checkpoint));
            if (caught_up.min(checkpoint)..=checkpoint).contains(&sent) {
                proptest::prop_assert_eq!(start, sent);
            }
        }
    }
}

//! Pinned messages. A pin or an unpin is a message of the
//! conversation, ordered by the feed: content type `Pin` in a one-to-one
//! conversation, where both sides may pin, `GroupEvent::Pin` and `Unpin`
//! in a group, where the group device lets through only those of a member
//! whose role may delete any message (owner, admin, moderator).
//!
//! For each message the pin or unpin at the highest feed position holds,
//! whatever order a device reads them in: every member ends alike. Our
//! own takes the position where we read it back, never the one the Poste
//! acknowledged; in a group it shows meanwhile. A pin naming a message
//! this device does not have in that conversation, or a deleted one,
//! changes nothing.
//! The record carries the pinned mark (`RecordExtras::pinned`), so pins
//! follow the messages into the vault and the household transfer; the
//! feed positions are in the state (`PinState`).

use core::cmp::Reverse;

use super::super::state::PinMark;
use super::super::{Client, ClientEvent};
use crate::model::{AppContent, ContentType, ConversationId, GroupEvent, MessageId, MessageRecord, MessageView, Permissions, Pin, StoredContent};
use crate::seams::{ContentHandler, IncomingContent};
use crate::{CoreError, Result};

/// Positions kept per conversation, unpins included, so that a pin read
/// late still finds the later unpin of its message.
// a pin read after 40 later pins and unpins of the same
// conversation would apply. Keep a floor position if that ever shows.
const MAX_MARKS: usize = 4 * Client::MAX_PINS;
/// Our pins waiting for the feed; the oldest gives way.
const MAX_PENDING: usize = 16;

pub(super) struct Pins;
pub(super) static FEATURE: Pins = Pins;

impl ContentHandler for Pins {
    fn types(&self) -> &'static [ContentType] {
        &[ContentType::Pin]
    }

    fn receive(&self, client: &mut Client, message: IncomingContent) -> Result<()> {
        let AppContent::Pin(pin) = message.content else {
            return Ok(());
        };
        // In a group only the group event pins: it is the one judged
        // against the roles.
        if client.is_group(message.conversation) {
            client.drops.malformed += 1;
            return Ok(());
        }
        client.apply_pin(message.conversation, pin.target, pin.pinned, message.seq.0);
        Ok(())
    }
}

/// Whether a record can be pinned: a message still there, not a timer
/// line.
fn pinnable(record: &MessageRecord) -> bool {
    !matches!(record.content, StoredContent::Deleted | StoredContent::ExpiryChange { .. })
}

/// Takes `op` unless a later pin or unpin of its message is known.
/// Returns the pinned messages whose mark was dropped to keep the
/// conversation within [`MAX_MARKS`] (they are unpinned), or `None` when
/// `op` changed nothing.
fn merge(marks: &mut Vec<PinMark>, op: PinMark) -> Option<Vec<MessageId>> {
    match marks.iter_mut().find(|m| m.conversation == op.conversation && m.target == op.target) {
        Some(mark) if mark.seq >= op.seq => return None,
        Some(mark) => *mark = op,
        None => marks.push(op),
    }
    let mut dropped = Vec::new();
    while marks.iter().filter(|m| m.conversation == op.conversation).count() > MAX_MARKS {
        let oldest = marks.iter().enumerate().filter(|(_, m)| m.conversation == op.conversation).min_by_key(|(_, m)| m.seq).map(|(i, _)| i)?;
        let mark = marks.remove(oldest);
        if mark.pinned {
            dropped.push(mark.target);
        }
    }
    Some(dropped)
}

impl Client {
    /// Pins a conversation shows; a conversation may hold more for a
    /// moment (pins made at the same time), the newest show.
    pub const MAX_PINS: usize = 10;

    /// Pins a message of a conversation for everyone in it; pinning one
    /// already pinned moves it first. In a one-to-one conversation the
    /// pin shows once the feed ordered it (`MessageChanged`), in a group
    /// at once.
    ///
    /// # Errors
    /// `NotFound` for a conversation or a message this device does not
    /// have, or a deleted message; `TooLarge` with [`Self::MAX_PINS`]
    /// messages pinned; `Conflict` in a group where our role may not pin
    /// (see [`Self::can_pin_messages`]); `Blocked` for a blocked contact.
    pub async fn pin_message(&mut self, conversation: ConversationId, message: MessageId) -> Result<()> {
        self.set_pin(conversation, message, true).await
    }

    /// Unpins a message for everyone in the conversation.
    ///
    /// # Errors
    /// As [`Self::pin_message`], without `TooLarge`.
    pub async fn unpin_message(&mut self, conversation: ConversationId, message: MessageId) -> Result<()> {
        self.set_pin(conversation, message, false).await
    }

    /// The pinned messages of a conversation, the last pinned first, at
    /// most [`Self::MAX_PINS`]. Read it again on `MessageChanged`,
    /// `MessageExpired` and `GroupChanged` of the conversation.
    ///
    /// # Errors
    /// `NotFound` for an unknown conversation.
    pub fn pinned_messages(&self, conversation: ConversationId) -> Result<Vec<MessageView>> {
        if !self.state.contacts.iter().any(|c| c.id == conversation.to_text()) && !self.is_group(conversation) {
            return Err(CoreError::NotFound);
        }
        let position = |r: &MessageRecord| {
            let mark = self.state.ext.pins.marks.iter().find(|m| m.conversation == conversation && m.target == r.id);
            let sent = self.state.ext.pins.pending.iter().filter(|(_, p)| p.conversation == conversation && p.target == r.id);
            // A pin that came with transferred history has no position.
            sent.map(|(_, p)| p.seq).chain(mark.map(|m| m.seq)).max().unwrap_or(0)
        };
        let mut pinned: Vec<MessageRecord> = self.messages.conversation(conversation).rev().filter(|r| r.extras.pinned && pinnable(r)).cloned().collect();
        pinned.sort_by_key(|r| Reverse(position(r)));
        pinned.truncate(Self::MAX_PINS);
        Ok(self.message_views(&pinned))
    }

    /// Whether this user may pin and unpin in a conversation: always in a
    /// one-to-one conversation, in a group with a role that may delete any
    /// message (owner, admin, moderator).
    #[must_use]
    pub fn can_pin_messages(&self, conversation: ConversationId) -> bool {
        match self.held(conversation) {
            Ok(group) => {
                let device = &group.device;
                device.policy().is_ok_and(|policy| device.own_member().is_ok_and(|me| policy.permissions_of(me).contains(Permissions::DELETE_ANY)))
            }
            Err(_) => {
                let contact_id = conversation.to_text();
                self.state.contacts.iter().any(|c| c.id == contact_id) && !self.is_blocked(&contact_id)
            }
        }
    }

    async fn set_pin(&mut self, conversation: ConversationId, target: MessageId, pinned: bool) -> Result<()> {
        let shown = self.pinned_messages(conversation)?;
        if !self.messages.find(conversation, &target).is_some_and(pinnable) {
            return Err(CoreError::NotFound);
        }
        if pinned && !shown.iter().any(|m| m.id == target) {
            let waiting = &self.state.ext.pins.pending;
            let waiting = waiting.iter().filter(|(_, p)| p.conversation == conversation && p.pinned && p.target != target && !shown.iter().any(|m| m.id == p.target));
            if shown.len() + waiting.count() >= Self::MAX_PINS {
                return Err(CoreError::TooLarge);
            }
        }
        if self.is_group(conversation) {
            let event = if pinned { GroupEvent::Pin { target } } else { GroupEvent::Unpin { target } };
            return self.moderate(conversation, event).await;
        }
        if self.is_blocked(&conversation.to_text()) {
            return Err(CoreError::Blocked);
        }
        let id = self.send_app_content(conversation, &AppContent::Pin(Pin { target, pinned })).await?;
        self.await_pin(id, PinMark { conversation, target, seq: 0, pinned });
        Ok(())
    }

    /// `op`, sent as `id`, waits for its place in the feed. Its `seq` is
    /// the place it shows at meanwhile.
    fn await_pin(&mut self, id: MessageId, op: PinMark) {
        let pending = &mut self.state.ext.pins.pending;
        if pending.len() >= MAX_PENDING {
            pending.remove(0);
        }
        pending.push((id, op));
        self.dirty = true;
    }

    /// A group pin of ours shows at once; it holds no position yet, so a
    /// pin of someone else read meanwhile is not measured against it.
    pub(in crate::client) fn await_group_pin(&mut self, id: MessageId, conversation: ConversationId, target: MessageId, pinned: bool) {
        self.await_pin(id, PinMark { conversation, target, seq: u64::MAX, pinned });
        self.show_pin(conversation, target, pinned);
    }

    /// The members refused our group pin sent as `id`: it shows no more,
    /// unless it is sent again.
    pub(in crate::client) fn own_pin_refused(&mut self, id: &MessageId) {
        let pending = &mut self.state.ext.pins.pending;
        if let Some(at) = pending.iter().position(|(sent, _)| sent == id) {
            let (_, op) = pending.remove(at);
            self.dirty = true;
            self.show_pin(op.conversation, op.target, !op.pinned);
        }
    }

    /// Shows `target` as our latest pin or unpin in flight left it, else as
    /// the feed did, else as `otherwise`.
    fn show_pin(&mut self, conversation: ConversationId, target: MessageId, otherwise: bool) {
        let pins = &self.state.ext.pins;
        let of = |m: &&PinMark| m.conversation == conversation && m.target == target;
        let sent = pins.pending.iter().map(|(_, p)| p).rev().find(of);
        let pinned = sent.or_else(|| pins.marks.iter().find(of)).map_or(otherwise, |m| m.pinned);
        if let Some(record) = self.messages.get_mut(conversation, &target).filter(|r| pinnable(r)) {
            record.extras.pinned = pinned;
            self.push_event(ClientEvent::MessageChanged { contact_id: conversation.to_text(), message_id: target.to_text() });
        }
    }

    /// The feed ordered a message of ours at `seq`: applied when it is a
    /// pin or an unpin.
    pub(in crate::client) fn own_pin_ordered(&mut self, id: &MessageId, seq: u64) {
        let pending = &mut self.state.ext.pins.pending;
        if let Some(at) = pending.iter().position(|(sent, _)| sent == id) {
            let (_, op) = pending.remove(at);
            self.dirty = true;
            self.apply_pin(op.conversation, op.target, op.pinned, seq);
            // In a group it showed already, a later one may hold.
            if op.seq == u64::MAX {
                self.show_pin(op.conversation, op.target, op.pinned);
            }
        }
    }

    /// A pin or an unpin the group device let through (its author may).
    pub(in crate::client) fn on_group_pin(&mut self, conversation: ConversationId, event: &GroupEvent, seq: u64) {
        match event {
            GroupEvent::Pin { target } => self.apply_pin(conversation, *target, true, seq),
            GroupEvent::Unpin { target } => self.apply_pin(conversation, *target, false, seq),
            _ => {}
        }
    }

    /// Applies the pin or unpin of `target` ordered at `seq`, from
    /// someone who may.
    fn apply_pin(&mut self, conversation: ConversationId, target: MessageId, pinned: bool, seq: u64) {
        if !self.messages.find(conversation, &target).is_some_and(pinnable) {
            return;
        }
        let Client { state, messages, .. } = self;
        let marks = &mut state.ext.pins.marks;
        // Nothing is kept about messages that are gone.
        marks.retain(|m| messages.find(m.conversation, &m.target).is_some());
        let Some(dropped) = merge(marks, PinMark { conversation, target, seq, pinned }) else {
            return;
        };
        for (id, pinned) in dropped.into_iter().map(|id| (id, false)).chain([(target, pinned)]) {
            if let Some(record) = self.messages.get_mut(conversation, &id) {
                record.extras.pinned = pinned;
            }
            // Drawn again even when only its place among the pins moved.
            self.push_event(ClientEvent::MessageChanged { contact_id: conversation.to_text(), message_id: id.to_text() });
        }
        self.dirty = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(conversation: u8, target: u8, seq: u64, pinned: bool) -> PinMark {
        PinMark { conversation: ConversationId::from_bytes([conversation; 16]), target: MessageId::from_bytes([target; 16]), seq, pinned }
    }

    fn sorted(mut marks: Vec<PinMark>) -> Vec<PinMark> {
        marks.sort_by_key(|m| (*m.conversation.as_bytes(), *m.target.as_bytes()));
        marks
    }

    #[test]
    fn the_later_position_holds_and_a_replay_changes_nothing() {
        let mut marks = Vec::new();
        assert_eq!(merge(&mut marks, op(1, 1, 5, true)), Some(Vec::new()));
        // Read again, or an earlier unpin read late.
        assert_eq!(merge(&mut marks, op(1, 1, 5, true)), None);
        assert_eq!(merge(&mut marks, op(1, 1, 4, false)), None);
        assert_eq!(marks, [op(1, 1, 5, true)]);
        assert_eq!(merge(&mut marks, op(1, 1, 6, false)), Some(Vec::new()));
        assert_eq!(merge(&mut marks, op(1, 1, 5, true)), None, "a pin read after the later unpin");
        // The same message id in another conversation is another message.
        assert_eq!(merge(&mut marks, op(2, 1, 1, true)), Some(Vec::new()));
        assert_eq!(sorted(marks), [op(1, 1, 6, false), op(2, 1, 1, true)]);
    }

    #[test]
    fn the_marks_of_a_conversation_stay_bounded() {
        let mut marks = vec![op(2, 9, 1, true)];
        for n in 0..MAX_MARKS {
            let n = u8::try_from(n).unwrap();
            assert_eq!(merge(&mut marks, op(1, n, 10 + u64::from(n), n != 1)), Some(Vec::new()));
        }
        // One more: the oldest goes, unpinned with it when it was pinned.
        assert_eq!(merge(&mut marks, op(1, 200, 500, true)), Some(vec![MessageId::from_bytes([0; 16])]));
        assert_eq!(merge(&mut marks, op(1, 201, 501, true)), Some(Vec::new()), "the next oldest was an unpin");
        assert_eq!(marks.iter().filter(|m| m.conversation == op(1, 0, 0, true).conversation).count(), MAX_MARKS);
        assert!(marks.contains(&op(2, 9, 1, true)), "another conversation keeps its own");
    }

    proptest::proptest! {
        /// Members read the same pins and unpins in different orders,
        /// some twice: all end with the same marks.
        #[test]
        fn any_order_ends_the_same(
            targets in proptest::collection::vec((0u8..4, proptest::prelude::any::<bool>()), 1..24),
            order in proptest::collection::vec(proptest::prelude::any::<proptest::sample::Index>(), 0..60),
        ) {
            let ops: Vec<PinMark> = targets.iter().zip(1u64..).map(|(&(target, pinned), seq)| op(1, target, seq, pinned)).collect();
            let mut in_feed_order = Vec::new();
            for o in &ops {
                merge(&mut in_feed_order, *o);
            }
            // Any order with repeats, then everything once more.
            let mut shuffled = Vec::new();
            for i in &order {
                merge(&mut shuffled, ops[i.index(ops.len())]);
            }
            for o in ops.iter().rev() {
                merge(&mut shuffled, *o);
            }
            proptest::prop_assert_eq!(sorted(shuffled), sorted(in_feed_order));
        }
    }
}

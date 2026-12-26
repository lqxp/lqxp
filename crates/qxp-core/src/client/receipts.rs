//! Receipts: "delivered" always, "read" only while the user's read
//! receipts are on, and the contacts' read positions shown only while ours
//! are on too. A receipt is an ordinary application message (same
//! envelope, padding, label and send shaping as a text), so the Poste sees
//! one more deposit, never a new kind of traffic. It names the newest
//! message it covers in feed order, so one receipt answers a whole burst,
//! and delivered and read travel in the same receipt when both wait. It
//! rides on our next message of the conversation when there is one (no
//! deposit of its own); otherwise it leaves alone after
//! [`standalone_delay`], at most once per [`receipt_interval`]. Where the
//! Poste can tie deposits to connections it never leaves alone: only our
//! next message carries it, within [`RECEIPT_CARRY_WINDOW_MS`].
//!
//! Groups of at most [`MAX_RECEIPT_DEVICES`] devices use them too: each
//! member's own messages show who has read them ("seen by").

use super::maintenance::random_in;
use super::messaging::is_transient;
use super::state::{DepositKind, DeviceAccepts, DueReceipt, MemberReceipt, MessageStatus, ReceiptState};
use super::{Client, ClientEvent, PrivacyProfile};
use crate::content::{self, Rejected};
use crate::mls::Group;
use crate::model::{
    AppContent, Author, ContentType, ConversationId, MemberRef, MessageId, MessageRecord, MessageState, Receipt, SeenBy,
    Seq,
};
use crate::message_id::NewMessage;
use crate::{kdf, proto, CoreError, Result};

/// Standalone receipts of a conversation with one other device leave at
/// most this often; with `n` other devices the wait is `n` times longer,
/// so a busy group sends a member no more receipts than a busy
/// one-to-one conversation.
pub const RECEIPT_INTERVAL_MS: u64 = 5_000;
/// A receipt that no message of ours carries leaves on its own after at
/// least this long, so that its deposit does not follow the item it
/// answers closely enough for a modified Poste to pair them by time.
pub const RECEIPT_MIN_DELAY_MS: u64 = 20_000;
/// Mean of the exponential wait added to [`RECEIPT_MIN_DELAY_MS`]: memoryless,
/// so having waited tells nothing about when it leaves.
pub const RECEIPT_MEAN_EXTRA_MS: u64 = 120_000;
/// Longest wait of a standalone receipt.
pub const RECEIPT_MAX_DELAY_MS: u64 = 600_000;
/// Where deposits are tied to connections, a receipt waits this long for
/// a message of ours to carry it, then is dropped.
pub const RECEIPT_CARRY_WINDOW_MS: u64 = 7 * 24 * 3_600_000;
/// Conversations with more devices neither send nor accept receipts: each
/// receipt reaches every device, so their cost grows with the square of
/// the size.
pub const MAX_RECEIPT_DEVICES: usize = 32;

/// The wait between two receipts of a conversation of `devices` devices,
/// ours included.
#[must_use]
pub fn receipt_interval(devices: usize) -> u64 {
    let others = u64::try_from(devices.saturating_sub(1).max(1)).unwrap_or(u64::MAX);
    RECEIPT_INTERVAL_MS.saturating_mul(others)
}

/// The wait of a standalone receipt for a uniform draw `u` in (0, 1]:
/// [`RECEIPT_MIN_DELAY_MS`] plus an exponential wait of mean
/// [`RECEIPT_MEAN_EXTRA_MS`], at most [`RECEIPT_MAX_DELAY_MS`].
#[must_use]
pub fn standalone_delay(u: f64) -> u64 {
    let extra = -u.ln() * RECEIPT_MEAN_EXTRA_MS as f64;
    // `as` saturates: a draw near 0 gives a huge wait, clamped below.
    (RECEIPT_MIN_DELAY_MS as f64 + extra).min(RECEIPT_MAX_DELAY_MS as f64) as u64
}

/// A uniform draw in (0, 1] from the OS CSPRNG.
fn unit_draw() -> Result<f64> {
    let bits = u64::from_le_bytes(kdf::random()?) >> 11;
    Ok((bits as f64 + 1.0) / (1u64 << 53) as f64)
}

/// Who sent a receipt.
#[derive(Clone, Copy)]
pub(super) enum ReceiptSender {
    /// The contact of a one-to-one conversation.
    Contact,
    Member(MemberRef),
}

impl Client {
    /// The user has seen the conversation up to `up_to`, a message of
    /// someone else (`NotFound` for an unknown message, `Invalid` for one
    /// of ours): it and what came before stop counting as unread. Call it
    /// only while the conversation is on screen. With read receipts on,
    /// one receipt naming the newest message seen leaves later from
    /// [`Client::maintenance`]; with them off, or where a device of the
    /// others has them off ([`Self::others_accept`]), nothing is sent.
    pub fn mark_read(&mut self, conversation: ConversationId, up_to: MessageId) -> Result<()> {
        if !self.is_group(conversation) {
            let contact_id = conversation.to_text();
            if !self.state.contacts.iter().any(|c| c.id == contact_id) {
                return Err(CoreError::NotFound);
            }
            if self.is_blocked(&contact_id) {
                return Err(CoreError::Blocked);
            }
        }
        let record = self.messages.find(conversation, &up_to).ok_or(CoreError::NotFound)?;
        if record.from_me() {
            return Err(CoreError::Invalid);
        }
        let Some(seq) = record.seq else {
            return Err(CoreError::Invalid);
        };
        self.note_seen(conversation, seq);
        if !self.state.ext.settings.read_receipts || !self.receipts_allowed(conversation) || !self.others_accept(conversation, proto::ACCEPTS_SEEN) {
            return Ok(());
        }
        let at_ms = self.receipt_time(conversation);
        let entry = self.receipts_entry(conversation);
        if entry.sent.is_some_and(|s| s >= seq) || entry.due.is_some_and(|d| d.seq >= seq) {
            return Ok(());
        }
        entry.due = Some(DueReceipt { up_to, seq, at_ms });
        self.dirty = true;
        Ok(())
    }

    /// Moves the read position to `up_to`, a message of someone else,
    /// without a receipt: an app moving to the core a position it kept
    /// itself, where the user may only have marked the chat read.
    pub fn place_read_position(&mut self, conversation: ConversationId, up_to: MessageId) -> Result<()> {
        let record = self.messages.find(conversation, &up_to).ok_or(CoreError::NotFound)?;
        let seq = record.seq.filter(|_| !record.from_me()).ok_or(CoreError::Invalid)?;
        self.note_seen(conversation, seq);
        Ok(())
    }

    /// A message of someone else was stored: a delivered receipt naming it
    /// leaves later from [`Client::maintenance`].
    pub(super) fn note_delivered(&mut self, record: &MessageRecord) {
        let (conversation, up_to) = (record.conversation, record.id);
        let Some(seq) = record.seq.filter(|_| !record.from_me()) else {
            return;
        };
        if !self.receipts_allowed(conversation) {
            return;
        }
        let at_ms = self.receipt_time(conversation);
        let entry = self.receipts_entry(conversation);
        let covered = |s: Option<Seq>| s.is_some_and(|s| s >= seq);
        if covered(entry.delivered_sent) || covered(entry.delivered_due.map(|d| d.seq)) {
            return;
        }
        entry.delivered_due = Some(DueReceipt { up_to, seq, at_ms });
        self.dirty = true;
    }

    #[must_use]
    pub fn deposits_linked(&self) -> bool {
        self.config.deposits_linked
    }

    /// The platform now connects another way (the app's Tor switch); see
    /// [`super::ClientConfig::deposits_linked`]. Receipts that wait get the
    /// time of the new way: the usual wait for one that may leave alone,
    /// the carry window for one that may not.
    pub fn set_deposits_linked(&mut self, linked: bool) {
        self.config.deposits_linked = linked;
        self.redraw_receipt_times();
    }

    /// Draws the times of the waiting receipts again when they were drawn
    /// for the other way to connect, also before a restart.
    fn redraw_receipt_times(&mut self) {
        let linked = Some(self.config.deposits_linked);
        if std::mem::replace(&mut self.state.ext.receipt_times_linked, linked) == linked {
            return;
        }
        self.postpone_receipts(u64::MAX);
    }

    /// Draws a new time for the waiting receipts due at `until_ms`, each
    /// conversation its own: they must not leave together.
    fn postpone_receipts(&mut self, until_ms: u64) {
        let waiting = self.receipts_due_at(until_ms);
        for conversation in waiting {
            let at_ms = self.fresh_receipt_time(conversation);
            let entry = self.receipts_entry(conversation);
            for due in [&mut entry.due, &mut entry.delivered_due].into_iter().flatten() {
                due.at_ms = at_ms;
            }
            self.dirty = true;
        }
    }

    fn receipts_due_at(&self, now: u64) -> Vec<ConversationId> {
        let due = |r: &&ReceiptState| [r.due, r.delivered_due].into_iter().flatten().any(|d| d.at_ms <= now);
        let writable = |r: &&ReceiptState| self.may_write_to(&r.conversation.to_text()).is_ok();
        self.state.ext.receipts.iter().filter(due).filter(writable).map(|r| r.conversation).collect()
    }

    /// When a receipt of `conversation` scheduled now leaves alone (or,
    /// where deposits are linked, is dropped uncarried): with the one
    /// already waiting, else after [`standalone_delay`] and the interval.
    fn receipt_time(&mut self, conversation: ConversationId) -> u64 {
        let entry = self.receipts_entry(conversation);
        let waiting = [entry.due, entry.delivered_due].into_iter().flatten().map(|d| d.at_ms).min();
        waiting.unwrap_or_else(|| self.fresh_receipt_time(conversation))
    }

    fn fresh_receipt_time(&mut self, conversation: ConversationId) -> u64 {
        let interval = receipt_interval(self.conversation_devices(conversation).unwrap_or(2));
        let delay = match self.config.receipt_delay_ms {
            _ if self.config.deposits_linked => RECEIPT_CARRY_WINDOW_MS,
            Some(range) => random_in(range),
            // No randomness from the OS: wait the longest.
            None => unit_draw().map_or(RECEIPT_MAX_DELAY_MS, standalone_delay),
        };
        let now = self.now();
        let last_sent_ms = self.receipts_entry(conversation).last_sent_ms;
        now.saturating_add(delay).max(last_sent_ms.saturating_add(interval))
    }

    fn receipts_entry(&mut self, conversation: ConversationId) -> &mut ReceiptState {
        let entries = &mut self.state.ext.receipts;
        let pos = match entries.iter().position(|r| r.conversation == conversation) {
            Some(pos) => pos,
            None => {
                entries.push(ReceiptState::new(conversation));
                entries.len() - 1
            }
        };
        &mut entries[pos]
    }

    pub(super) fn receipts_of(&self, conversation: ConversationId) -> Option<&ReceiptState> {
        self.state.ext.receipts.iter().find(|r| r.conversation == conversation)
    }

    /// Devices of a conversation, ours included.
    fn conversation_devices(&self, conversation: ConversationId) -> Result<usize> {
        if let Ok(g) = self.held(conversation) {
            return Ok(g.device.devices());
        }
        let contact_id = conversation.to_text();
        let contact = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
        Ok(Group::load(&self.provider, &contact.group_id)?.leaves().len())
    }

    /// The leaves of `conversation` and, in a group, who holds them.
    fn conversation_leaves(&self, conversation: ConversationId) -> Vec<(u32, Option<MemberRef>)> {
        if let Ok(g) = self.held(conversation) {
            return g.device.leaves().into_iter().map(|(leaf, m)| (leaf, Some(m))).collect();
        }
        let contact_id = conversation.to_text();
        let group = self.state.contacts.iter().find(|c| c.id == contact_id).and_then(|c| Group::load(&self.provider, &c.group_id).ok());
        let Some(group) = group else {
            return Vec::new();
        };
        let leaves = group.leaves().into_iter().map(|leaf| (leaf, None)).collect();
        self.provider.keep(group);
        leaves
    }

    /// What this device wants from the others of `conversation` (`None`: a
    /// group), as each of our messages says.
    pub(super) fn own_accepts(&self, conversation: Option<ConversationId>) -> u32 {
        let settings = &self.state.ext.settings;
        let here = conversation.is_none_or(|c| self.conversation_settings(c).is_ok_and(|s| s.typing));
        let mut accepts = proto::ACCEPTS_WRITTEN;
        if settings.read_receipts {
            accepts |= proto::ACCEPTS_SEEN;
        }
        if settings.typing && here && self.privacy_profile() == PrivacyProfile::Standard {
            accepts |= proto::ACCEPTS_TYPING;
        }
        accepts
    }

    /// A message at feed position `seq` said what the device at `leaf`
    /// wants. A read receipt still waiting unencrypted is dropped if it is
    /// not wanted any more.
    pub(super) fn note_accepts(&mut self, conversation: ConversationId, member: Option<MemberRef>, leaf: u32, seq: u64, accepts: u32) {
        let own = self.held(conversation).ok().and_then(|g| g.device.own_member().ok());
        let leaves = self.conversation_leaves(conversation);
        if (member.is_some() && member == own) || leaves.len() > MAX_RECEIPT_DEVICES {
            return;
        }
        let entry = self.receipts_entry(conversation);
        if entry.accepts.iter().any(|a| (a.leaf, a.member) == (leaf, member) && a.seq >= seq) {
            return;
        }
        entry.accepts.retain(|a| a.leaf != leaf);
        entry.accepts.push(DeviceAccepts { member, leaf, seq, accepts });
        entry.accepts.retain(|a| leaves.contains(&(a.leaf, a.member)));
        self.dirty = true;
        if !self.others_accept(conversation, proto::ACCEPTS_SEEN) {
            self.receipts_entry(conversation).due = None;
        }
    }

    /// Whether the others of `conversation` want what `bit` names: a device
    /// of theirs said so and, in a one-to-one conversation, none said
    /// otherwise. One that has not written yet is not counted. A modified
    /// client can say what it likes.
    ///
    /// A group receipt is one item for all: it leaves if one member wants it,
    /// and the devices of those who do not ignore it.
    pub(super) fn others_accept(&self, conversation: ConversationId, bit: u32) -> bool {
        let leaves = self.conversation_leaves(conversation);
        let said = self.receipts_of(conversation).into_iter().flat_map(|r| &r.accepts).filter(|a| leaves.contains(&(a.leaf, a.member)));
        let (yes, no): (Vec<&DeviceAccepts>, Vec<&DeviceAccepts>) = said.partition(|a| a.accepts & bit != 0);
        !yes.is_empty() && (no.is_empty() || self.is_group(conversation))
    }

    /// Whether receipts are exchanged in `conversation` now.
    pub(super) fn receipts_allowed(&self, conversation: ConversationId) -> bool {
        let blocked = !self.is_group(conversation) && self.is_blocked(&conversation.to_text());
        !blocked && self.conversation_devices(conversation).is_ok_and(|n| n <= MAX_RECEIPT_DEVICES)
    }

    /// Sends the receipts whose time has come, delivered and read together.
    /// Turning read receipts off drops the read ones waiting. One is
    /// encrypted only when it can leave at once, so whatever makes it wait
    /// (no network, no token, a deposit ahead) leaves it subject to the
    /// settings and to a block.
    pub(super) async fn receipts_due(&mut self) -> Result<()> {
        self.redraw_receipt_times();
        if !self.state.ext.settings.read_receipts {
            self.drop_due_receipts();
        }
        let now = self.now();
        for conversation in self.receipts_due_at(now) {
            self.drop_unwanted_read(conversation);
            let Some(entry) = self.receipts_of(conversation).cloned() else {
                continue;
            };
            if self.config.deposits_linked {
                // No message of ours carried it in time.
                let entry = self.receipts_entry(conversation);
                (entry.due, entry.delivered_due) = (None, None);
                self.drops.receipts_expired += 1;
                self.dirty = true;
                continue;
            }
            let Some((receipt, read, delivered)) = Self::waiting_receipt(&entry).filter(|_| self.receipts_allowed(conversation)) else {
                let entry = self.receipts_entry(conversation);
                (entry.due, entry.delivered_due) = (None, None);
                self.dirty = true;
                continue;
            };
            let sent = match self.deposit_leaves_now().await {
                Ok(()) => self.send_receipt(conversation, receipt).await,
                Err(e) => Err(e),
            };
            match sent {
                // Refused for good, and counted there.
                Ok(false) => {
                    let entry = self.receipts_entry(conversation);
                    (entry.due, entry.delivered_due) = (None, None);
                }
                Ok(true) => {
                    self.receipts_sent += 1;
                    self.receipt_gone(conversation, read, delivered);
                    self.receipts_entry(conversation).last_sent_ms = now;
                }
                Err(e) if is_transient(&e) => {
                    // What stopped this one stops the others too.
                    self.postpone_receipts(now);
                    return Err(e);
                }
                Err(e) => {
                    let entry = self.receipts_entry(conversation);
                    (entry.due, entry.delivered_due) = (None, None);
                    self.drops.receipts_unsent += 1;
                    self.last_error = Some(format!("receipt dropped: {e}"));
                }
            }
            self.dirty = true;
        }
        Ok(())
    }

    /// Drops the read receipt waiting in `conversation` if nobody there wants
    /// it any more: the last who did may have left the group.
    fn drop_unwanted_read(&mut self, conversation: ConversationId) {
        if self.receipts_of(conversation).is_some_and(|r| r.due.is_some()) && !self.others_accept(conversation, proto::ACCEPTS_SEEN) {
            self.receipts_entry(conversation).due = None;
            self.dirty = true;
        }
    }

    /// The receipt waiting in `entry`, with the read and delivered parts
    /// it covers. A read position covers delivery.
    fn waiting_receipt(entry: &ReceiptState) -> Option<(Receipt, Option<DueReceipt>, Option<DueReceipt>)> {
        let read = entry.due;
        let delivered = entry.delivered_due.filter(|d| read.is_none_or(|r| r.seq < d.seq));
        if read.is_none() && delivered.is_none() {
            return None;
        }
        Some((Receipt { delivered: delivered.map(|d| d.up_to), read: read.map(|d| d.up_to) }, read, delivered))
    }

    /// The waiting receipt left: alone or carried.
    fn receipt_gone(&mut self, conversation: ConversationId, read: Option<DueReceipt>, delivered: Option<DueReceipt>) {
        let entry = self.receipts_entry(conversation);
        if let Some(r) = read {
            entry.sent = Some(r.seq);
        }
        let delivered_seq = delivered.into_iter().chain(read).map(|d| d.seq).max();
        entry.delivered_sent = entry.delivered_sent.max(delivered_seq);
        (entry.due, entry.delivered_due) = (None, None);
        self.dirty = true;
    }

    /// The receipt waiting in `conversation`, taken to ride on a message of
    /// ours being encrypted now: it will not leave alone.
    pub(super) fn take_due_receipt(&mut self, conversation: ConversationId) -> Option<Receipt> {
        if !self.receipts_allowed(conversation) {
            return None;
        }
        self.drop_unwanted_read(conversation);
        let (receipt, read, delivered) = Self::waiting_receipt(self.receipts_of(conversation)?)?;
        self.receipt_gone(conversation, read, delivered);
        self.receipts_carried += 1;
        Some(receipt)
    }

    /// Encrypts and deposits `receipt`; false if it was refused for good.
    /// One that never reached the network waits again unencrypted. One that
    /// may have left stays queued and is sent again as it is, whatever the
    /// user decides since: the Poste may hold it already.
    async fn send_receipt(&mut self, conversation: ConversationId, receipt: Receipt) -> Result<bool> {
        let queued: Vec<[u8; 16]> = self.state.pending.iter().map(|p| p.id).collect();
        let kind = DepositKind::Receipt { conversation };
        if self.is_group(conversation) {
            let NewMessage { sent, .. } = self.new_message(conversation)?;
            let (seal, mls, token) = self.seal_in_group(conversation, &AppContent::Receipt(receipt), false, sent).await?;
            let now = self.now();
            self.queue_deposit(seal, mls, kind.clone(), token, now).await?;
        } else {
            let body = content::receipt_body(&receipt);
            self.send_app(&conversation.to_text(), ContentType::ReadReceipt, body, None).await?;
        }
        let Some(id) = self.state.pending.iter().find(|p| p.kind == kind && !queued.contains(&p.id)).map(|p| p.id) else {
            return Ok(false);
        };
        if self.take_back_unsent(conversation, id) {
            return Err(CoreError::Network("the receipt did not leave"));
        }
        Ok(true)
    }

    /// Drops every receipt that waits for `conversation` (its contact was
    /// blocked): none leaves after an unblock either. None is encrypted,
    /// but one whose sending was cut ([`Self::send_receipt`]).
    pub(super) fn drop_receipts_to(&mut self, conversation: ConversationId) {
        for r in self.state.ext.receipts.iter_mut().filter(|r| r.conversation == conversation) {
            if r.due.take().is_some() | r.delivered_due.take().is_some() {
                self.dirty = true;
            }
        }
    }

    /// Drops the read receipts waiting (read receipts turned off).
    pub(super) fn drop_due_receipts(&mut self) {
        for r in &mut self.state.ext.receipts {
            if r.due.take().is_some() {
                self.dirty = true;
            }
        }
    }

    /// A receipt from the contact of a one-to-one conversation or from a
    /// group member.
    pub(super) fn on_receipt(&mut self, conversation: ConversationId, sender: ReceiptSender, receipt: Receipt) -> Result<()> {
        if !self.receipts_allowed(conversation) {
            self.refused(Rejected::LargeGroup);
            return Ok(());
        }
        if let ReceiptSender::Member(m) = sender {
            if self.held(conversation).ok().and_then(|g| g.device.own_member().ok()) == Some(m) {
                // Another device of ours: nothing to show.
                self.drops.receipts_ignored += 1;
                return Ok(());
            }
        }
        let mut positions = [None, None];
        for (slot, up_to) in positions.iter_mut().zip([receipt.delivered, receipt.read]) {
            let Some(up_to) = up_to else { continue };
            let Some(record) = self.messages.find(conversation, &up_to) else {
                self.refused(Rejected::UnknownTarget);
                return Ok(());
            };
            let by_sender = match (sender, record.author) {
                (ReceiptSender::Contact, author) => author != Author::Me,
                (ReceiptSender::Member(m), Author::Peer { contact_key, .. }) => contact_key == m.0,
                (ReceiptSender::Member(_), Author::Me) => false,
            };
            if by_sender {
                self.refused(Rejected::NotOwnMessage);
                return Ok(());
            }
            // Items are released in feed order: a message named by a later
            // item has its position by now.
            let Some(seq) = record.seq else {
                self.refused(Rejected::UnknownTarget);
                return Ok(());
            };
            *slot = Some((up_to, seq));
        }
        let [delivered, mut read] = positions;
        // Reading covers delivery, even when the read position is not kept.
        let delivered = delivered.into_iter().chain(read).max_by_key(|(_, seq)| *seq);
        let ignored = read.is_some() && !self.state.ext.settings.read_receipts;
        if ignored {
            self.drops.receipts_ignored += 1;
            read = None;
        }
        let current = self.held(conversation).map(|g| g.device.members()).unwrap_or_default();
        let entry = self.receipts_entry(conversation);
        entry.members.retain(|m| current.contains(&m.member));
        let (old_delivered, old_read) = match sender {
            ReceiptSender::Contact => (&mut entry.peer_delivered, &mut entry.peer_read),
            ReceiptSender::Member(member) => {
                let pos = match entry.members.iter().position(|m| m.member == member) {
                    Some(pos) => pos,
                    None => {
                        entry.members.push(MemberReceipt { member, delivered: None, read: None });
                        entry.members.len() - 1
                    }
                };
                let m = &mut entry.members[pos];
                (&mut m.delivered, &mut m.read)
            }
        };
        let advance = |old: &mut Option<Seq>, new: Option<(MessageId, Seq)>| match new {
            Some((id, seq)) if old.is_none_or(|o| o < seq) => {
                *old = Some(seq);
                Some(id)
            }
            _ => None,
        };
        let read_moved = advance(old_read, read);
        let delivered_moved = advance(old_delivered, delivered);
        let member = match sender {
            ReceiptSender::Contact => None,
            ReceiptSender::Member(m) => Some(m),
        };
        for (moved, position, is_read) in [(delivered_moved, delivered, false), (read_moved, read, true)] {
            if let Some((_, seq)) = position.filter(|_| moved.is_some()) {
                self.note_receipt_time(conversation, member, is_read, seq);
            }
        }
        if read_moved.is_none() && delivered_moved.is_none() {
            if !ignored {
                // Repeated, or older than one already applied.
                self.drops.duplicates += 1;
            }
            return Ok(());
        }
        self.dirty = true;
        let contact_id = conversation.to_text();
        if let Some(id) = delivered_moved {
            self.push_event(ClientEvent::MessagesDelivered { contact_id: contact_id.clone(), message_id: id.to_text() });
        }
        if let Some(id) = read_moved {
            self.push_event(ClientEvent::MessagesRead { contact_id, message_id: id.to_text() });
        }
        Ok(())
    }

    /// What the user sees under `r`: sending, sent, delivered or read for
    /// ours (read only while our read receipts are on), and in a group who
    /// has read it.
    pub(crate) fn receipt_state(&self, r: &MessageRecord) -> (MessageState, Option<SeenBy>) {
        let sent = match r.status {
            MessageStatus::Received => return (MessageState::Received, None),
            MessageStatus::Pending => return (MessageState::Sending, None),
            MessageStatus::Acked | MessageStatus::Included => MessageState::Sent,
        };
        let reads = self.state.ext.settings.read_receipts;
        let entry = self.receipts_of(r.conversation);
        let at = |s: Option<Seq>| s.zip(r.seq).is_some_and(|(s, seq)| s >= seq);
        let Ok(group) = self.held(r.conversation) else {
            let Some(e) = entry else { return (sent, None) };
            let state = if reads && at(e.peer_read) {
                MessageState::Read
            } else if at(e.peer_delivered) || at(e.peer_read) {
                MessageState::Delivered
            } else {
                sent
            };
            return (state, None);
        };
        if !self.receipts_allowed(r.conversation) {
            return (sent, None);
        }
        let me = group.device.own_member().ok();
        let others: Vec<MemberRef> = group.device.members().into_iter().filter(|m| Some(*m) != me).collect();
        let member = |m: &MemberRef| entry.and_then(|e| e.members.iter().find(|x| x.member == *m));
        let seen: Vec<MemberRef> =
            if reads { others.iter().copied().filter(|m| member(m).is_some_and(|x| at(x.read))).collect() } else { Vec::new() };
        let delivered_to = |m: &MemberRef| member(m).is_some_and(|x| at(x.delivered) || at(x.read));
        let state = if others.is_empty() {
            sent
        } else if reads && seen.len() == others.len() {
            MessageState::Read
        } else if others.iter().all(delivered_to) {
            MessageState::Delivered
        } else {
            sent
        };
        let count = u32::try_from(seen.len()).unwrap_or(u32::MAX);
        (state, reads.then_some(SeenBy { count, members: seen }))
    }

    pub(super) fn forget_receipts(&mut self, conversation: ConversationId) {
        self.state.ext.receipts.retain(|r| r.conversation != conversation);
        // Nothing of ours follows there: one still queued leaves no gap.
        self.state.pending.retain(|p| p.acked_seq.is_some() || p.kind != DepositKind::Receipt { conversation });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mean of `min(MIN + Exp(MEAN), MAX)`: MIN + MEAN (1 - e^(-(MAX - MIN) / MEAN)).
    fn expected_mean_ms() -> f64 {
        let (min, mean, max) = (RECEIPT_MIN_DELAY_MS as f64, RECEIPT_MEAN_EXTRA_MS as f64, RECEIPT_MAX_DELAY_MS as f64);
        min + mean * (1.0 - (-(max - min) / mean).exp())
    }

    #[test]
    fn standalone_receipts_wait_twenty_seconds_to_ten_minutes() {
        assert_eq!(standalone_delay(1.0), RECEIPT_MIN_DELAY_MS);
        assert_eq!(standalone_delay(f64::MIN_POSITIVE), RECEIPT_MAX_DELAY_MS);
        // The median of the exponential part: ln 2 x 2 min.
        assert_eq!(standalone_delay(0.5), RECEIPT_MIN_DELAY_MS + 83_177);
        const DRAWS: usize = 20_000;
        let draws: Vec<u64> = (0..DRAWS).map(|_| standalone_delay(unit_draw().unwrap())).collect();
        assert!(draws.iter().all(|d| (RECEIPT_MIN_DELAY_MS..=RECEIPT_MAX_DELAY_MS).contains(d)));
        let mean = draws.iter().sum::<u64>() as f64 / DRAWS as f64;
        // Standard deviation of the mean under 1 s at 20 000 draws: 3 % is
        // more than 4 of them.
        let expected = expected_mean_ms();
        assert!((mean - expected).abs() < 0.03 * expected, "mean {mean:.0} ms, expected {expected:.0} ms");
        let under_a_minute = draws.iter().filter(|d| **d < 60_000).count() as f64 / DRAWS as f64;
        // P(Exp(2 min) < 40 s) = 1 - e^(-1/3) = 0.283.
        assert!((under_a_minute - 0.2835).abs() < 0.02, "{under_a_minute}");
        let capped = draws.iter().filter(|d| **d == RECEIPT_MAX_DELAY_MS).count();
        // P = e^(-580/120) = 0.8 %: about 160 of 20 000.
        assert!((80..=260).contains(&capped), "{capped} capped");
        assert!(unit_draw().unwrap() > 0.0);
    }
}

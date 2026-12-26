//! Processing of the verified feed: own deposits included, group items, application messages, gossip of heads.

use std::collections::BTreeMap;

use crate::model::{Alarm, ConversationId};
use super::state::{
    ContactState, DeferredCommit, DepositKind, MessageStatus, PendingDeposit, RetryItem,
};
use super::{Client, ClientEvent, Recipient};
use crate::envelope::{
    open_envelope, open_object, ObjectRef,
};
use crate::feed::{Head, VerifiedItem};
use crate::label::EpochKeys;
use crate::mls::{CommitRefusal, Group, Incoming, Members, PairKeys};
use crate::content::{self, Body};
use crate::model::{AppContent, Author, EditRecord, MessageFlags, MessageId, MessageRecord, RecordExtras, Seq, StoredContent, Text};
use crate::message_id::message_id;
use crate::seams::IncomingContent;
use crate::proto;
use crate::{kdf, CoreError, Result};
use super::messaging::*;

/// Items of Kêr rooms waiting for earlier ones, at most: 8 MB.
pub(crate) const MAX_KER_HELD: usize = crate::feed::HANDLED_KEPT;

impl Client {
    // ---- receiving -----------------------------------------------------------

    /// Processes the items released by a verified checkpoint, after
    /// the items left from earlier transient failures, each with the time
    /// of the checkpoint it was proven under.
    pub(crate) async fn on_verified(&mut self, items: Vec<VerifiedItem>) -> Result<()> {
        let latest_ms = self.verifier.state().last.as_ref().map_or(u64::MAX, |cp| cp.time_ms);
        let epochs = self.ker_epochs();
        let behind = self.rooms_behind();
        // Items of Kêr rooms that waited, now that everything before them
        // was read.
        let held = std::mem::take(&mut self.ker_held);
        let (ready, later) = held.into_iter().partition(|(seq, (room, _))| self.feed_read_until(*room).is_some_and(|until| *seq < until));
        self.ker_held = later;
        let ready: BTreeMap<u64, (ConversationId, VerifiedItem)> = ready;
        let kept = std::mem::take(&mut self.state.ext.retry_times);
        let time_of = |seq: u64| kept.iter().find(|(s, _)| *s == seq).map_or(latest_ms, |(_, ms)| *ms);
        let retry = std::mem::take(&mut self.state.retry).into_iter().filter_map(|r| {
            let envelope = r.envelope.into_boxed_slice().try_into().ok()?;
            Some(VerifiedItem { seq: r.seq, label: r.label, envelope, checkpoint_ms: time_of(r.seq) })
        });
        let mut all: Vec<VerifiedItem> = retry.chain(ready.into_values().map(|(_, item)| item)).chain(items).collect();
        // Feed order: a catch-up brings items from before those kept.
        all.sort_by_key(|item| item.seq);
        all.dedup_by_key(|item| item.seq);
        self.unblock_rooms();
        self.no_answer = None;
        for deferred in std::mem::take(&mut self.state.ext.deferred_commits) {
            let room = super::groups::conversation_of_group(&deferred.group_id);
            if self.is_blocked_room(room) {
                self.state.ext.deferred_commits.push(deferred);
                continue;
            }
            match Box::pin(self.apply_peer_commit(&deferred.group_id, &deferred.reference, deferred.seq, deferred.checkpoint_ms)).await {
                // The entries of the new epoch are watched only now: what
                // the peer wrote there since the pointer's slot is fetched
                // again by a catch-up.
                Ok(()) if deferred.slot < self.slot_now() => self.fetch_again(Some(room), deferred.slot, deferred.seq + 1),
                Ok(()) => {
                    let floor = self.state.ext.watch_from_slot.map_or(deferred.slot, |f| f.min(deferred.slot));
                    self.state.ext.watch_from_slot = Some(floor);
                }
                Err(e) if is_transient(&e) => {
                    self.last_error = Some(format!("item deferred: {e}"));
                    self.block_room(room, deferred.seq);
                    self.state.ext.deferred_commits.push(deferred);
                }
                // Malformed or hostile content, as below.
                Err(e) => {
                    self.drops.items_dropped += 1;
                    self.last_error = Some(format!("item dropped: {e}"));
                }
            }
        }
        // What waits for something not to be had yet, and what follows it
        // in its conversation; the others go on.
        let mut rest: Vec<(Option<ConversationId>, VerifiedItem)> = Vec::new();
        let mut first_slot = u64::MAX;
        for item in all {
            let room = self.room_of_label(&item.label);
            if room.is_some_and(|room| self.is_blocked_room(room)) {
                rest.push((room, item));
                continue;
            }
            if let Some(room) = room.filter(|room| self.waits_for_earlier(*room, &item)) {
                self.hold_ker_item(room, item);
                continue;
            }
            first_slot = first_slot.min(self.slot_of(&item.label));
            // Our commits ordered before this item take effect first.
            self.confirm_group_commits(Some(item.seq));
            self.confirm_poll_actions(Some(item.seq));
            // Boxed: one item's future (content, commits, calls, groups) is
            // large in debug builds; inline it overflows a 2 MiB stack.
            match Box::pin(self.on_item(&item)).await {
                Ok(()) => {}
                Err(e) if is_transient(&e) => {
                    self.last_error = Some(format!("item deferred: {e}"));
                    if let Some(room) = room {
                        self.block_room(room, item.seq);
                    }
                    // A commit pointer is kept as its reference: the item
                    // itself cannot be decrypted twice.
                    if self.state.ext.deferred_commits.last().is_none_or(|d| d.seq != item.seq) {
                        rest.push((room, item));
                    }
                }
                // Malformed or hostile content: dropped.
                Err(e) => {
                    self.drops.items_dropped += 1;
                    self.last_error = Some(format!("item dropped: {e}"));
                }
            }
        }
        // The items of a new epoch of a Kêr room are watched only now:
        // those written since the commit are fetched from its slot on.
        if self.ker_epochs() != epochs {
            let from = if first_slot == u64::MAX { self.slot_now() } else { first_slot };
            self.ker_epoch_from = Some(self.ker_epoch_from.map_or(from, |f| f.min(from)));
            self.state.ext.watch_from_slot = self.state.ext.watch_from_slot.map(|f| f.min(from));
            self.feed_complete = false;
            #[cfg(test)]
            if self.read_until.is_some() {
                self.read_until = Some(None);
            }
        }
        while rest.len() > MAX_RETRY_ITEMS {
            let Some(room) = super::backlog::crowded(rest.iter().map(|(room, _)| *room)) else { break };
            let Some(at) = rest.iter().rposition(|(r, _)| *r == room) else { break };
            let (room, item) = rest.remove(at);
            self.owe(room, &item.label, item.seq);
        }
        self.state.ext.retry_times = rest.iter().map(|(_, item)| (item.seq, item.checkpoint_ms)).collect();
        self.state.retry = rest.into_iter().map(|(_, item)| RetryItem { seq: item.seq, label: item.label, envelope: item.envelope.to_vec() }).collect();
        self.confirm_group_commits(None);
        self.settle_ker_rooms();
        self.confirm_poll_actions(None);
        // A room no longer blocked has the rest of its items fetched.
        self.backlog_changed();
        self.tell_behind(&behind);
        if let Err(e) = self.publish_pending_invitations().await {
            self.last_error = Some(format!("group invitations deferred: {e}"));
        }
        self.dirty = true;
        Ok(())
    }

    /// Whether `item` of `room` must wait: the rooms of a Kêr judge each
    /// item by what the feed put before it (who may write, who is muted,
    /// which message is gone), so every member reads them in feed order,
    /// whichever connection brings them first. Our own deposits only take
    /// their position.
    fn waits_for_earlier(&self, room: ConversationId, item: &VerifiedItem) -> bool {
        self.is_ker_conversation(room) && self.feed_read_until(room).is_none_or(|until| item.seq >= until) && !self.state.pending.iter().any(|p| p.label == item.label)
    }

    /// Keeps `item` until everything before it in `room` was read. With no
    /// place left the last one of the fullest room goes, to be fetched
    /// again.
    pub(super) fn hold_ker_item(&mut self, room: ConversationId, item: VerifiedItem) {
        self.ker_held.insert(item.seq, (room, item));
        while self.ker_held.len() > MAX_KER_HELD {
            let crowded = super::backlog::crowded(self.ker_held.values().map(|(room, _)| *room));
            let last = self.ker_held.iter().rev().find(|(_, (room, _))| Some(*room) == crowded).map(|(seq, _)| *seq);
            let Some((seq, (room, item))) = last.and_then(|seq| self.ker_held.remove_entry(&seq)) else { break };
            self.owe(Some(room), &item.label, seq);
        }
    }

    /// Reads the items that waited, if what was missing came.
    pub(crate) async fn release_ker_held(&mut self) -> Result<()> {
        let mut seen = Vec::new();
        let ready = self.ker_held.iter().any(|(seq, (room, _))| {
            // Only the first of each room.
            if seen.contains(room) {
                return false;
            }
            seen.push(*room);
            self.feed_read_until(*room).is_some_and(|until| *seq < until)
        });
        if ready {
            Box::pin(self.on_verified(Vec::new())).await?;
        }
        Ok(())
    }

    /// Full index of the slot `label` was made in.
    pub(crate) fn slot_of(&self, label: &[u8; 32]) -> u64 {
        crate::label::full_slot(crate::label::label_slot(label), self.slot_now().saturating_add(1))
    }

    pub(super) async fn on_item(&mut self, item: &VerifiedItem) -> Result<()> {
        if let Some(pos) = self
            .state
            .pending
            .iter()
            .position(|p| p.label == item.label && p.envelope[..] == item.envelope[..])
        {
            let pending = self.state.pending.remove(pos);
            self.dirty = true;
            self.on_own_included(pending, item.seq, item.checkpoint_ms)?;
            self.send_reinvites().await;
            return Ok(());
        }
        // Checked against our entries when it arrived; the keys may have
        // been dropped since (epoch retired, invitation expired).
        let Some((recipient, keys)) = self.recipient_of(&item.label)? else {
            self.drops.epoch_keys_expired += 1;
            return Ok(());
        };
        match recipient {
            Recipient::InviteReply { secret } => self.on_invite_reply(secret, &keys, item).await,
            Recipient::Group { group_id, epoch } => self.on_group_item(&group_id, epoch, &keys, item).await,
            Recipient::HeldGroup { conversation, .. } => Box::pin(self.on_held_group_item(conversation, item)).await,
            Recipient::GroupInvite { conversation, .. } => self.on_invite_item(conversation, item).await,
            Recipient::GroupEngine { .. } => {
                self.queue_group_item(item.clone());
                Ok(())
            }
            Recipient::Parcel { .. } | Recipient::Restore { .. } => self.on_parcel(&keys, item),
        }
    }

    pub(super) fn on_own_included(&mut self, pending: PendingDeposit, seq: u64, checkpoint_ms: u64) -> Result<()> {
        self.in_flight_at(&pending.payload, seq);
        match pending.kind {
            DepositKind::Message { msg_id } => {
                self.on_own_call_position(msg_id, seq);
                self.own_delete_committed(msg_id, checkpoint_ms);
                self.state.ext.queued.retain(|q| q.msg_id != msg_id);
                let id = MessageId::from_bytes(msg_id);
                self.set_message_status(&id, MessageStatus::Included, Some(seq));
                self.own_committed(&id, seq, checkpoint_ms);
                self.own_expiry_committed(&id, seq, checkpoint_ms);
                self.own_pin_ordered(&id, seq);
            }
            DepositKind::Commit { group_id } => {
                let ours = self
                    .state
                    .groups
                    .iter()
                    .any(|g| g.group_id == group_id && g.pending_commit_label == Some(pending.label));
                let mut group = Group::load(&self.provider, &group_id)?;
                if ours && group.has_pending_commit() {
                    let epoch_before = group.epoch();
                    group.merge_pending(&self.provider)?;
                    self.on_commit_ordered(&group_id, epoch_before, seq, Some(checkpoint_ms));
                    self.rotation_merged(&group_id)?;
                    self.restore_merged(&group_id)?;
                    let now = self.now();
                    if let Some(meta) = self.state.group_mut(&group_id) {
                        meta.msgs_since_update = 0;
                        meta.last_update_ms = now;
                    }
                    self.on_epoch_change(&group_id, &group)?;
                }
                self.provider.keep(group);
            }
            DepositKind::GroupMessage { msg_id } => {
                let id = MessageId::from_bytes(msg_id);
                self.set_message_status(&id, MessageStatus::Included, Some(seq));
                for g in &mut self.held_groups {
                    g.device.own_mute_at(&id, seq);
                }
                // In a Kêr room once the members are known to have taken it
                // ([`Self::settle_ker_rooms`]).
                if !self.is_in_flight(&id) {
                    self.own_pin_ordered(&id, seq);
                }
            }
            DepositKind::PollAction { conversation, poll, action } => self.own_poll_action_at(conversation, poll, action, (seq, checkpoint_ms)),
            DepositKind::InviteReply | DepositKind::Profile | DepositKind::Parcel | DepositKind::Receipt { .. } => {}
        }
        Ok(())
    }

    pub(super) async fn on_group_item(&mut self, group_id: &[u8], epoch: u64, keys: &EpochKeys, item: &VerifiedItem) -> Result<()> {
        // The MAC matched: only a member can have sealed it.
        let key = keys.envelope_key(&item.label)?;
        let Ok(mls) = open_envelope(&key, &item.label, &item.envelope[..]) else {
            self.drops.wrong_key += 1;
            return Ok(());
        };
        let mut group = Group::load(&self.provider, group_id)?;
        let epoch_before = group.epoch();
        let peer = self.peer_key(group_id)?;
        let (peer_before, own_before, peer_since) = self.rotated_keys_of(group_id);
        let own = self.own_key_of(group_id)?;
        let keys = PairKeys { peer: &peer, own: Some(&own), peer_before: &peer_before, own_before: &own_before, peer_since, today: self.today() };
        let incoming = match group.process(&self.provider, &mls, Members::Pair(keys)) {
            Ok(incoming) => incoming,
            Err(e) => {
                // An authentic envelope that MLS refuses (replay of a
                // consumed generation, too old, forged): never silent.
                self.drops.mls_refused += 1;
                self.last_error = Some(format!("item dropped: {e}"));
                return Ok(());
            }
        };
        // A message of an epoch we already left does not count: another
        // update would not protect it, and leaving epochs faster than the
        // peer reads our commit would cut its old-epoch writes short.
        if epoch == epoch_before && matches!(incoming, Incoming::Application { .. }) {
            if let Some(meta) = self.state.group_mut(group_id) {
                meta.msgs_since_update = meta.msgs_since_update.saturating_add(1);
            }
        }
        match incoming {
            Incoming::Application { sender_leaf, side, data } => {
                let contact_id = self.state.group_mut(group_id).ok_or(CoreError::NotFound)?.contact_id.clone();
                let Ok(author) = self.author_of(&contact_id, side, sender_leaf) else {
                    self.drops.mls_refused += 1;
                    self.last_error = Some("message from a device that is not in the conversation".into());
                    self.alarm_about(Alarm::ConversationForeignMember, &contact_id);
                    return Ok(());
                };
                let slot = crate::label::full_slot(crate::label::label_slot(&item.label), self.slot_now());
                self.provider.keep(group);
                self.on_application(group_id, (epoch, slot, sender_leaf), author, &data, item.seq, item.checkpoint_ms).await
            }
            Incoming::CommitMerged {
                removed_self,
                contact_key,
                own_key,
                ..
            } => {
                // Commits are only accepted through objects; an inline one
                // is still valid MLS and is applied.
                self.on_commit_ordered(group_id, epoch_before, item.seq, Some(item.checkpoint_ms));
                self.after_commit(group_id, &group, epoch_before, removed_self)?;
                self.own_rotated(group_id, own_key)?;
                // Before anything can leave under the new key.
                self.peer_rotated(group_id, contact_key)?;
                self.send_reinvites().await;
                Ok(())
            }
            Incoming::CommitRefused { reason, .. } => self.commit_refused(group_id, reason),
            Incoming::RestorePending { contact_key, staged, .. } => {
                self.restore_followed(group_id, &mut group, epoch_before, contact_key, staged).await
            }
            Incoming::Ignored => Ok(()),
        }
    }

    /// Our side's key holder replaced the contact's leaves by a restored
    /// device: merged only under the same proof the key holder required,
    /// the new key as the contact's next logged generation.
    async fn restore_followed(
        &mut self,
        group_id: &[u8],
        group: &mut Group,
        epoch_before: u64,
        contact_key: [u8; 32],
        staged: Box<openmls::prelude::StagedCommit>,
    ) -> Result<()> {
        let contact_id = self.state.group_mut(group_id).ok_or(CoreError::NotFound)?.contact_id.clone();
        match self.kt_restore_logged(&contact_id, &contact_key).await {
            Ok(crate::translog::KtChain::Proven) => {
                group.merge_restore(&self.provider, *staged)?;
                self.kt.restores_followed += 1;
                self.old_epochs_lost(group_id);
                self.after_commit(group_id, group, epoch_before, false)?;
                self.peer_restored(group_id, contact_key)
            }
            _ => self.commit_refused(group_id, CommitRefusal::ForeignIdentity),
        }
    }

    /// Contact key pinned for the contact of a one-to-one group.
    fn rotated_keys_of(&self, group_id: &[u8]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>, usize) {
        match self.state.groups.iter().find(|g| g.group_id == group_id) {
            Some(meta) => self.rotated_keys(&meta.contact_id),
            None => (Vec::new(), Vec::new(), usize::MAX),
        }
    }

    fn own_key_of(&self, group_id: &[u8]) -> Result<[u8; 32]> {
        let meta = self.state.groups.iter().find(|g| g.group_id == group_id).ok_or(CoreError::NotFound)?;
        self.own_key_for(&meta.contact_id)
    }

    fn peer_key(&self, group_id: &[u8]) -> Result<[u8; 32]> {
        let meta = self.state.groups.iter().find(|g| g.group_id == group_id).ok_or(CoreError::NotFound)?;
        self.state.contacts.iter().find(|c| c.id == meta.contact_id).map(|c| c.peer_ik).ok_or(CoreError::NotFound)
    }

    /// The contact sent a commit that would add a member of another
    /// identity or with a certificate that does not hold, or change what a
    /// one-to-one group never changes. Nothing was merged.
    fn commit_refused(&mut self, group_id: &[u8], reason: CommitRefusal) -> Result<()> {
        let contact_id = self.state.group_mut(group_id).ok_or(CoreError::NotFound)?.contact_id.clone();
        self.drops.mls_refused += 1;
        self.last_error = Some(format!("commit refused: {reason:?}"));
        self.alarm_about(Alarm::ConversationForeignMember, &contact_id);
        Ok(())
    }

    /// A peer's commit was merged. One of ours for the same epoch, if any,
    /// lost (the group gave it up): so did the rotation or the restore it
    /// carried.
    pub(super) fn after_commit(&mut self, group_id: &[u8], group: &Group, epoch_before: u64, removed_self: bool) -> Result<()> {
        if let Some(meta) = self.state.group_mut(group_id) {
            meta.pending_commit_label = None;
        }
        self.rotation_lost(group_id);
        self.state.ext.accepted_restores.retain(|a| a.group_id != group_id);
        if removed_self {
            self.alarm(Alarm::RemovedFromConversation);
            return Ok(());
        }
        if group.epoch() != epoch_before {
            self.on_epoch_change(group_id, group)?;
            self.kt_note_peer_devices(group_id, group)?;
        }
        Ok(())
    }

    /// An application message authenticated by MLS as written by `author`
    /// (from leaf `mls_leaf`) in `epoch`, under a label of `slot`.
    pub(super) async fn on_application(
        &mut self,
        group_id: &[u8],
        (epoch, slot, mls_leaf): (u64, u64, u32),
        author: Author,
        data: &[u8],
        seq: u64,
        checkpoint_ms: u64,
    ) -> Result<()> {
        // Every message moves its leaf's counter (ours too, from another
        // device of the household), whatever happens to it next
        // (malformed, duplicate id, blocked contact, newer schema).
        if let Ok(app) = proto::decode::<proto::AppMessage>(data) {
            self.note_counter(group_id, epoch, mls_leaf, app.counter)?;
        }
        let contact_id = self.state.groups.iter().find(|g| g.group_id == group_id).ok_or(CoreError::NotFound)?.contact_id.clone();
        let side = match self.side_of(&contact_id, author) {
            Ok(side) => side,
            Err(e) => {
                // Dropped: an error here would come back at every read of the feed.
                self.drops.side_unknown += 1;
                self.last_error = Some(format!("application message refused: {e:?}"));
                return Ok(());
            }
        };
        let incoming = match content::decode_as(data, |sent| message_id(group_id, side, sent)) {
            Ok(incoming) => content::Incoming { sent_at_ms: super::message_store::received_date(incoming.sent_at_ms, checkpoint_ms), ..incoming },
            Err(rejected) => {
                self.drops.malformed += 1;
                self.last_error = Some(format!("application message refused: {rejected:?}"));
                return Ok(());
            }
        };
        // Our own messages come from another device of the household.
        let sender_leaf = match author {
            Author::Peer { leaf, .. } => Some(leaf),
            Author::Me => None,
        };
        let msg_id = *incoming.msg_id.as_bytes();
        {
            let meta = self.state.group_mut(group_id).ok_or(CoreError::NotFound)?;
            // `seen_ids` holds the last ones of the peer: any message kept,
            // ours included, holds its id too.
            let taken = Self::conversation_of(&contact_id).is_ok_and(|c| self.messages.find(c, &incoming.msg_id).is_some());
            if taken || meta.seen_ids.contains(&msg_id) {
                self.drops.duplicates += 1;
                return Ok(());
            }
            meta.seen_ids.push_back(msg_id);
            while meta.seen_ids.len() > super::state::MAX_SEEN_IDS {
                meta.seen_ids.pop_front();
            }
        }
        self.dirty = true;
        if let Some(head) = &incoming.feed_head {
            self.gossip(head);
        }
        if let Some(head) = &incoming.log_head {
            self.gossip_log(head);
        }
        // A blocked contact: its commits are still followed (an unblock
        // resumes the conversation), everything else is dropped unseen.
        let blocked = self.is_blocked(&contact_id);
        if let (Some(leaf), Some(accepts)) = (sender_leaf, incoming.accepts) {
            self.note_accepts(Self::conversation_of(&contact_id)?, None, leaf, seq, accepts);
        }
        if blocked && !matches!(incoming.body, Body::Handshake(_)) {
            self.drops.blocked += 1;
            return Ok(());
        }
        if let Some(contact) = self.state.contact_mut(&contact_id) {
            contact.state = ContactState::Active;
        }
        if let (false, false, Some(receipt)) = (blocked, author == Author::Me, incoming.receipt) {
            self.on_receipt(Self::conversation_of(&contact_id)?, super::receipts::ReceiptSender::Contact, receipt)?;
        }
        match incoming.body {
            // Our own profile, sent by another of our devices, is not the
            // contact's.
            Body::Content(AppContent::Profile(_)) if author == Author::Me => Ok(()),
            Body::Content(AppContent::Profile(mut profile)) => {
                let badges = std::mem::take(&mut profile.badges);
                self.apply_peer_profile(&contact_id, seq, checkpoint_ms, profile);
                self.on_peer_badges(&contact_id, badges)
            }
            Body::Content(AppContent::ProfileExtra(_)) if author == Author::Me => Ok(()),
            Body::Content(AppContent::ProfileExtra(extra)) => {
                self.apply_peer_profile_extra(&contact_id, seq, extra);
                Ok(())
            }
            Body::Content(AppContent::Edit(edit)) => {
                let record = EditRecord {
                    id: incoming.msg_id,
                    body: edit.body,
                    sent_at_ms: incoming.sent_at_ms,
                    seq: Some(Seq(seq)),
                    committed_at_ms: Some(checkpoint_ms),
                };
                self.on_edit(&contact_id, author, edit.target, record, checkpoint_ms)
            }
            Body::Content(AppContent::Delete(delete)) => self.on_delete(&contact_id, author, &delete, checkpoint_ms),
            Body::Content(AppContent::Reaction(reaction)) => {
                self.on_reaction(&contact_id, author, &reaction)
            }
            // Our other device's receipt tells the contact what we read,
            // not what the contact read.
            Body::Content(AppContent::Receipt(_)) if author == Author::Me => Ok(()),
            Body::Content(AppContent::Receipt(receipt)) => {
                self.on_receipt(Self::conversation_of(&contact_id)?, super::receipts::ReceiptSender::Contact, receipt)
            }
            Body::Content(AppContent::ExpiryChange(change)) => {
                let conversation = Self::conversation_of(&contact_id)?;
                let line = MessageRecord {
                    id: incoming.msg_id,
                    conversation,
                    author,
                    content: StoredContent::ExpiryChange { timer: change.timer },
                    sent_at_ms: incoming.sent_at_ms,
                    seq: Some(Seq(seq)),
                    status: MessageStatus::Received,
                    committed_at_ms: Some(checkpoint_ms),
                    edits: Vec::new(),
                    reactions: Vec::new(),
                    expires_at_ms: None,
                    extras: RecordExtras::default(),
                };
                self.on_expiry_change(conversation, line, change.timer)
            }
            Body::Attachment(body) => {
                // a sibling device's attachment is not shown here
                // (its keys follow the sender leaf, which Author::Me drops).
                let Some(sender_leaf) = sender_leaf else {
                    self.drops.attachments_refused += 1;
                    return Ok(());
                };
                let incoming = (incoming.msg_id, incoming.sent_at_ms, seq, checkpoint_ms);
                let Some(record) = self.on_attachment(group_id, (sender_leaf, author), &contact_id, incoming, body)? else {
                    return Ok(());
                };
                self.typing_stopped(&contact_id);
                self.push_event(ClientEvent::Message { contact_id, message_id: record.id.to_text() });
                self.on_new_message(&record);
                Ok(())
            }
            Body::Content(AppContent::GroupEvent(crate::model::GroupEvent::Invitation { link, title })) => {
                self.offer_group(&contact_id, link, title);
                Ok(())
            }
            Body::Content(app_content) => {
                let conversation = Self::conversation_of(&contact_id)?;
                let message = IncomingContent {
                    conversation,
                    author,
                    msg_id: incoming.msg_id,
                    sent_at_ms: incoming.sent_at_ms,
                    seq: Seq(seq),
                    checkpoint_ms,
                    content: app_content,
                };
                let Some(IncomingContent { content: app_content, .. }) = self.give_to_feature(message)? else {
                    return Ok(());
                };
                if let AppContent::Text(Text { reply_to: Some(target), thread_root, .. }) = &app_content {
                    // A target this device has fixes the thread; one it does
                    // not have shows as unavailable.
                    if self.thread_of(conversation, target).is_some_and(|root| Some(root) != *thread_root) {
                        self.drops.malformed += 1;
                        self.last_error = Some(format!("application message refused: {:?}", content::Rejected::ThreadMismatch));
                        return Ok(());
                    }
                }
                let Some(mut stored) = StoredContent::of(&app_content) else {
                    return Ok(());
                };
                // The admin's other devices have no use for the codes.
                if let (Author::Me, StoredContent::BadgeGift { items }) = (author, &mut stored) {
                    items.iter_mut().for_each(|(_, code)| *code = None);
                }
                if matches!(stored, StoredContent::Unsupported { .. }) {
                    self.drops.unsupported += 1;
                }
                let expires_at_ms = self.received_expiry(conversation, Seq(seq), incoming.sent_at_ms, checkpoint_ms);
                if expires_at_ms.is_some_and(|t| t <= self.now()) {
                    self.drops.expired_on_arrival += 1;
                    return Ok(());
                }
                let flags = match &app_content {
                    AppContent::Text(t) => t.flags,
                    _ => MessageFlags::default(),
                };
                let record = MessageRecord {
                    id: incoming.msg_id,
                    conversation,
                    author,
                    content: stored,
                    sent_at_ms: incoming.sent_at_ms,
                    seq: Some(Seq(seq)),
                    status: if author == Author::Me { MessageStatus::Included } else { MessageStatus::Received },
                    committed_at_ms: Some(checkpoint_ms),
                    edits: Vec::new(),
                    reactions: Vec::new(),
                    expires_at_ms,
                    extras: RecordExtras { flags, ..RecordExtras::default() },
                };
                let from_contact = record.author != Author::Me;
                self.store_message(record.clone())?;
                // written before a household device's add.
                self.note_late_message(group_id, epoch);
                if from_contact {
                    self.typing_stopped(&contact_id);
                }
                self.push_event(ClientEvent::Message {
                    contact_id,
                    message_id: incoming.msg_id.to_text(),
                });
                self.on_new_message(&record);
                Ok(())
            }
            Body::Call(control) => {
                // A call another of our devices places or answers does not
                // ring here.
                let Some(sender_leaf) = sender_leaf else {
                    self.drops.signals_refused += 1;
                    return Ok(());
                };
                self.on_call_message(&contact_id, sender_leaf, seq, incoming.sent_at_ms, control).await;
                Ok(())
            }
            Body::HandshakeBundle(_) => {
                // Chunked commits belong to larger groups; a 1:1 commit
                // always fits one object.
                self.drops.malformed += 1;
                Ok(())
            }
            Body::Handshake(reference) => {
                self.reaction_delay().await;
                match Box::pin(self.apply_peer_commit(group_id, &reference, seq, Some(checkpoint_ms))).await {
                    Err(e) if is_transient(&e) => {
                        self.state.ext.deferred_commits.push(DeferredCommit {
                            group_id: group_id.to_vec(),
                            seq,
                            slot,
                            reference,
                            checkpoint_ms: Some(checkpoint_ms),
                        });
                        Err(e)
                    }
                    other => other,
                }
            }
        }
    }

    /// Fetches the commit a peer's pointer (at `seq`) refers to and applies
    /// it, unless our own commit for the epoch came first in the feed.
    async fn apply_peer_commit(&mut self, group_id: &[u8], reference: &ObjectRef, seq: u64, checkpoint_ms: Option<u64>) -> Result<()> {
        if let Some(e) = self.no_answer.clone() {
            return Err(e);
        }
        let fetched = self.object_get(&reference.id, &reference.read_cap).await;
        if let Err(e) = &fetched {
            self.note_no_answer(e);
        }
        let (class, content) = fetched?;
        let commit = open_object(reference, class, &content)?;
        let mut group = Group::load(&self.provider, group_id)?;
        let epoch_before = group.epoch();
        if group.has_pending_commit() {
            // Two commits for one epoch: the first in feed order
            // wins, on both sides (each knows both sequence
            // numbers: its own from the acknowledgement).
            let label = self.state.group_mut(group_id).and_then(|m| m.pending_commit_label);
            let ours_first = self
                .state
                .pending
                .iter()
                .find(|p| Some(p.label) == label && matches!(p.kind, DepositKind::Commit { .. }))
                .and_then(|p| p.acked_seq)
                .is_some_and(|own| own < seq);
            if ours_first {
                return Ok(());
            }
            // The feed ordered the peer's commit first: ours lost, once
            // this one passed every check (`Self::after_commit`).
        }
        let peer = self.peer_key(group_id)?;
        let (peer_before, own_before, peer_since) = self.rotated_keys_of(group_id);
        let own = self.own_key_of(group_id)?;
        let keys = PairKeys { peer: &peer, own: Some(&own), peer_before: &peer_before, own_before: &own_before, peer_since, today: self.today() };
        let outcome = match group.process(&self.provider, &commit, Members::Pair(keys)) {
            Ok(Incoming::CommitMerged {
                removed_self, contact_key, own_key, ..
            }) => {
                self.on_commit_ordered(group_id, epoch_before, seq, checkpoint_ms);
                self.after_commit(group_id, &group, epoch_before, removed_self)?;
                self.own_rotated(group_id, own_key)?;
                // Before anything can leave under the new key.
                self.peer_rotated(group_id, contact_key)?;
                self.send_reinvites().await;
                Ok(())
            }
            Ok(Incoming::CommitRefused { reason, .. }) => self.commit_refused(group_id, reason),
            Ok(Incoming::RestorePending { contact_key, staged, .. }) => {
                self.restore_followed(group_id, &mut group, epoch_before, contact_key, staged).await
            }
            // A stale commit (it lost a race) or not a commit.
            _ => Ok(()),
        };
        self.provider.keep(group);
        outcome
    }

    /// Compares the feed head a contact reported with ours.
    pub(super) fn gossip(&mut self, head: &proto::FeedHead) {
        if head.feed_id != self.config.feed_id {
            return;
        }
        let Ok(root) = <[u8; 32]>::try_from(head.root.as_slice()) else {
            return;
        };
        let theirs = Head {
            epoch: head.epoch,
            tree_size: head.tree_size,
            root,
        };
        match self.verifier.compare_head(&theirs) {
            Err(CoreError::MerkleMismatch) => self.split_view_seen(),
            // Another size: proven later, at a random time.
            Ok(crate::feed::GossipVerdict::NeedsConsistencyProof) => self.queue_feed_gossip(theirs),
            _ => {}
        }
    }

    /// Compares the transparency log head a contact reported with our
    /// view.
    pub(super) fn gossip_log(&mut self, head: &proto::LogHeadMsg) {
        let Ok(root) = <[u8; 32]>::try_from(head.root.as_slice()) else {
            return;
        };
        let view = &self.state.ext.log;
        if head.tree_size == 0 || view.size() == 0 {
            return;
        }
        if head.tree_size == view.size() {
            if !kdf::ct_eq(&root, &view.range.root()) {
                self.alarm(Alarm::TransparencyLogSplitView);
            }
            return;
        }
        self.queue_log_gossip(head.tree_size, root);
    }

    pub(super) fn log_head_msg(&self) -> Option<proto::LogHeadMsg> {
        let view = &self.state.ext.log;
        (view.size() > 0).then(|| proto::LogHeadMsg {
            tree_size: view.size(),
            root: view.range.root().to_vec(),
        })
    }
}

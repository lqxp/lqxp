//! Contacts (CON): blocking, removal, safety-number QR codes.
//!
//! Blocking is a local trust anchor keyed by the peer's
//! key in the conversation: the conversation keeps following the peer's
//! commits (so an unblock resumes it), but its messages and profile are
//! dropped without trace, nothing is sent back (the blocked person sees no
//! difference: no signal leaks), and invitations carrying that key are
//! refused. With per-conversation contact keys a new invitation
//! from the same person carries a new key: nothing links it to the
//! blocked conversation, by design.

use super::state::{BlockedPeer, DepositKind, EpochReplaced, KeyApproval, OutgoingMessage, PendingDeposit, SealRef};
use super::Client;
use crate::household::sync::latest::{CHECK_FAILED, CHECK_MATCHED, KIND_CHECK};
use crate::qr::{self, QrPayload};
use crate::model::{ContactKeyId, ContentType, Edit, MessageId, MessageRecord, NotSent, SentId, StoredContent, Text};
use crate::{content, kdf, CoreError, Result};

/// Age from which what was sealed in a replaced epoch is encrypted again
/// instead of sent as it is: the contact reads it for
/// [`super::messaging::OLD_EPOCH_TTL_MS`], the hour is for the way there.
const RESEAL_AFTER_MS: u64 = super::messaging::OLD_EPOCH_TTL_MS - 3_600_000;

fn message_of(deposit: &PendingDeposit) -> Option<MessageId> {
    if let DepositKind::Message { msg_id } = deposit.kind { Some(MessageId::from_bytes(msg_id)) } else { None }
}

/// The message of a text as first written, under the id it was `sent`
/// under, or the contact would give it another name; `None` for other
/// content.
fn text_again(record: &MessageRecord, group_id: &[u8], sent: Option<SentId>) -> Option<OutgoingMessage> {
    let StoredContent::Text { body, format, reply_to, thread_root, mentions, everyone } = &record.content else { return None };
    let text = Text {
        body: body.clone(),
        format: *format,
        reply_to: *reply_to,
        thread_root: *thread_root,
        mentions: mentions.clone(),
        everyone: *everyone,
        flags: record.extras.flags,
    };
    Some(OutgoingMessage {
        group_id: group_id.to_vec(),
        contact_id: record.conversation.to_text(),
        content_type: ContentType::Text,
        content_schema: content::text_schema(&text),
        body: content::text_body(&text),
        msg_id: *record.id.as_bytes(),
        sent,
        sent_at_ms: record.sent_at_ms,
    })
}

/// Result of comparing a scanned safety-number code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrCheck {
    /// Both keys match: the contact is now verified.
    Match,
    /// Another key: not verified (possible interception, or another
    /// conversation).
    Mismatch,
}

/// The safety number of a conversation in its three forms, and the
/// contact's key it was computed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Safety {
    pub key: ContactKeyId,
    /// 60 digits.
    pub digits: String,
    /// 8 words.
    pub words: Vec<String>,
    /// Text of the QR code.
    pub qr: String,
}

impl Client {
    /// Key hashes of a conversation: ours as the peer sees it, the peer's
    /// as we see it (per-conversation contact keys).
    pub(crate) fn conversation_keys(&self, contact_id: &str) -> Result<([u8; 32], [u8; 32])> {
        let contact = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
        let own = kdf::sha256(&[&self.own_key_for(contact_id)?]);
        Ok((own, kdf::sha256(&[&contact.peer_ik])))
    }

    /// Key that a block applies to.
    pub(crate) fn peer_key_of(&self, contact_id: &str) -> Result<[u8; 32]> {
        Ok(self.conversation_keys(contact_id)?.1)
    }

    /// Whether a peer key is blocked.
    pub(crate) fn key_blocked(&self, peer_key: &[u8; 32]) -> bool {
        self.state.ext.blocked.iter().any(|b| &b.peer_key == peer_key)
    }

    /// Whether this contact is blocked.
    #[must_use]
    pub fn is_blocked(&self, contact_id: &str) -> bool {
        self.peer_key_of(contact_id).is_ok_and(|k| self.key_blocked(&k)) || self.kt_state(contact_id) == Some(super::state::KtState::Revoked)
    }

    /// The new key (its SHA-256) of a contact that was verified before its
    /// key changed, until the user verifies it or confirms that key
    /// ([`Self::confirm_key`]): meanwhile nothing leaves for the contact.
    #[must_use]
    pub fn unconfirmed_key(&self, contact_id: &str) -> Option<ContactKeyId> {
        let contact = self.state.contacts.iter().find(|c| c.id == contact_id)?;
        let approved = match &self.state.ext.key_approvals {
            Some(approvals) => approvals.iter().find(|a| a.contact_id == contact_id)?.key == Some(contact.peer_ik),
            None => !self.key_changed(contact_id),
        };
        (!approved).then(|| ContactKeyId::from_bytes(kdf::sha256(&[&contact.peer_ik])))
    }

    /// The guard of everything sent in a 1:1: messages of any type,
    /// receipts, profiles and call control (`seal_app`), deposits already
    /// sealed (`send_deposit`), uploads and typing. Our MLS commits pass:
    /// they carry nothing the user wrote and heal the conversation.
    pub(super) fn may_write_to(&self, contact_id: &str) -> Result<()> {
        match self.unconfirmed_key(contact_id) {
            Some(key) => Err(CoreError::KeyUnconfirmed { contact: Self::conversation_of(contact_id)?, key }),
            None => Ok(()),
        }
    }

    /// The contact whose new key a queued deposit waits for the user to
    /// confirm, if it does.
    pub(super) fn waits_for_key(&self, deposit: &PendingDeposit) -> Option<String> {
        let SealRef::Group { group_id, .. } = &deposit.seal else {
            return None;
        };
        if matches!(deposit.kind, DepositKind::Commit { .. }) {
            return None;
        }
        let contact = self.state.contacts.iter().find(|c| &c.group_id == group_id)?;
        self.unconfirmed_key(&contact.id).map(|_| contact.id.clone())
    }

    /// The user accepts to write to this contact under `key`, the one
    /// [`Self::unconfirmed_key`] gave, without comparing the safety number:
    /// the contact stays unverified and marked changed. For this contact
    /// and this key only: `Conflict` when the key changed again meanwhile.
    pub fn confirm_key(&mut self, contact_id: &str, key: &ContactKeyId) -> Result<()> {
        let current = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?.peer_ik;
        if *key != ContactKeyId::from_bytes(kdf::sha256(&[&current])) {
            return Err(CoreError::Conflict("the contact's key changed again"));
        }
        if self.unconfirmed_key(contact_id).is_some() {
            self.approve_key(contact_id, Some(current));
        }
        Ok(())
    }

    /// The user compared what [`Self::safety`] gave with `key` and it did
    /// not match: the contact, verified before or never, is
    /// marked as if its key had changed, and nothing leaves for it until a
    /// check succeeds or the user confirms the key. `Conflict` when the key
    /// changed since.
    pub fn check_failed(&mut self, contact_id: &str, key: &ContactKeyId) -> Result<()> {
        if *key != ContactKeyId::from_bytes(self.peer_key_of(contact_id)?) {
            return Err(CoreError::Conflict("the contact's key changed again"));
        }
        self.hold_after_failure(contact_id);
        self.note_check(key.as_bytes(), CHECK_FAILED);
        Ok(())
    }

    pub(super) fn hold_after_failure(&mut self, contact_id: &str) {
        self.state.adopt_key_approvals();
        if let Some(contact) = self.state.contact_mut(contact_id) {
            contact.verified = false;
        }
        self.approve_key(contact_id, None);
        self.mark_key_changed(contact_id);
    }

    /// Records what a check of the key with this SHA-256 said, for the
    /// devices set up from this one and for the backup.
    pub(super) fn note_check(&mut self, key: &[u8; 32], result: &[u8]) {
        let now = self.entries_now_ms();
        self.dirty = true;
        if let Err(e) = self.state.ext.latest.set(KIND_CHECK, key, result.to_vec(), now) {
            // Holds here all the same.
            self.last_error = Some(format!("check of a contact not recorded: {e}"));
        }
    }

    /// Whether the last check of the key with this SHA-256 failed. A result
    /// of a later version counts as a failure: the user is asked.
    pub(super) fn key_failed(&self, key: &[u8; 32]) -> bool {
        self.state.ext.latest.get(KIND_CHECK, key).is_some_and(|e| e.value != CHECK_MATCHED)
    }

    /// Records the key the user verified or confirmed (`None`: unknown),
    /// and lets what was held back leave.
    pub(super) fn approve_key(&mut self, contact_id: &str, key: Option<[u8; 32]>) {
        let held = self.unconfirmed_key(contact_id).is_some();
        self.state.adopt_key_approvals();
        let approvals = self.state.ext.key_approvals.get_or_insert_default();
        approvals.retain(|a| a.contact_id != contact_id);
        approvals.push(KeyApproval { contact_id: contact_id.to_owned(), key });
        self.dirty = true;
        if held && self.unconfirmed_key(contact_id).is_none() {
            let current = self.epoch_of(contact_id);
            self.take_back_held_texts(contact_id, |epoch| epoch < current);
            self.take_back_unreadable(contact_id);
            self.mark_late_changes(contact_id);
        }
    }

    /// A contact this device takes from a backup or from another device of
    /// the household, which say whether it is verified now, not whether it
    /// was before its key changed. Unknown counts as verified: a contact
    /// not verified whose key ever changed (`generations`) asks before the
    /// first send, any other one at its next change. One whose last check
    /// failed always asks, and so does one not known verified while the
    /// history, which says so, is still on its way
    /// ([`Self::judge_brought_keys`]).
    pub(super) fn approve_brought_key(&mut self, contact_id: &str, peer: &[u8; 32], generations: usize) {
        let verified = self.state.ext.restored_contacts.iter().any(|c| c.peer_key == *peer && c.verified);
        let failed = self.key_failed(&kdf::sha256(&[peer]));
        self.approve_key(contact_id, (!failed && (verified || (generations <= 1 && !self.state.ext.history_wanted))).then_some(*peer));
        if failed {
            self.mark_key_changed(contact_id);
        }
    }

    /// The history came: the contacts joined before it are judged again.
    /// One whose key changed or whose check failed is marked, and stays held.
    pub(super) fn judge_brought_keys(&mut self) {
        let unknown: Vec<(String, [u8; 32])> =
            self.state.contacts.iter().filter(|c| self.unconfirmed_key(&c.id).is_some() && !self.key_changed(&c.id)).map(|c| (c.id.clone(), c.peer_ik)).collect();
        for (id, peer) in unknown {
            let generations = self.state.ext.kt.iter().find(|k| k.contact_id == id).map_or(usize::MAX, |k| k.peer_keys.len());
            self.approve_brought_key(&id, &peer, generations);
        }
    }

    fn epoch_of(&self, contact_id: &str) -> u64 {
        self.state.groups.iter().find(|g| g.contact_id == contact_id).map_or(0, |g| g.epoch)
    }

    /// A commit of ours passes the deposits held for the contact's new
    /// key. Those of the epoch it is written in would leave a hole in its
    /// counters, which alarms the contact ("message withheld"): the texts
    /// are taken back, their numbers with them. Only a state written
    /// before the hold existed has any (a change opens a new epoch, where
    /// nothing is sealed until the answer). With anything else held there,
    /// the commit waits for the answer, unless it is `urgent`.
    ///
    /// Once it passes, the contact may forget the epochs before it at once,
    /// for it sees us write in a newer one: what is held there is no longer
    /// readable, whatever its age.
    pub(super) fn make_way_for_commit(&mut self, contact_id: &str, urgent: bool) -> Result<()> {
        let Err(refused) = self.may_write_to(contact_id) else {
            return Ok(());
        };
        let current = self.epoch_of(contact_id);
        let taken = self.take_back_held_texts(contact_id, |epoch| epoch == current);
        let Some(meta) = self.state.groups.iter_mut().find(|g| g.contact_id == contact_id) else {
            return Err(CoreError::NotFound);
        };
        meta.sent = meta.sent.saturating_sub(taken);
        let here = |p: &PendingDeposit| matches!(&p.seal, SealRef::Group { group_id, epoch } if *group_id == meta.group_id && *epoch == current);
        let overtaken = self.state.pending.iter().any(|p| p.acked_seq.is_none() && !matches!(p.kind, DepositKind::Commit { .. }) && here(p));
        if overtaken && !urgent {
            return Err(refused);
        }
        let group_id = meta.group_id.clone();
        self.note_replaced(&group_id, |epoch| epoch < current, 0);
        Ok(())
    }

    /// Takes the texts at the end of the contact's queue, sealed in an
    /// epoch `of` names, back out of it: the next maintenance encrypts
    /// them again in the current epoch, once the contact may be written
    /// to. The contact stops reading an old epoch after a day
    /// ([`super::messaging::OLD_EPOCH_TTL_MS`]), and the answer may come
    /// later. Returns how many.
    ///
    /// Only the texts nothing else follows in the queue, since a hole in
    /// the counters would alarm the contact: the rest leaves as it was
    /// sealed while the contact reads it ([`Self::take_back_unreadable`]).
    fn take_back_held_texts(&mut self, contact_id: &str, of: impl Fn(u64) -> bool) -> u64 {
        let Some(group_id) = self.state.contacts.iter().find(|c| c.id == contact_id).map(|c| c.group_id.clone()) else {
            return 0;
        };
        let Ok(conversation) = Self::conversation_of(contact_id) else {
            return 0;
        };
        let mut again = Vec::new();
        for p in self.state.pending.iter().rev() {
            let SealRef::Group { group_id: to, epoch } = &p.seal else { continue };
            if *to != group_id || matches!(p.kind, DepositKind::Commit { .. }) {
                continue;
            }
            let DepositKind::Message { msg_id } = p.kind else { break };
            if p.sends > 0 || !of(*epoch) {
                break;
            }
            let Some(record) = self.messages.find(conversation, &MessageId::from_bytes(msg_id)) else { break };
            if !record.edits.is_empty() {
                break;
            }
            let Some(text) = text_again(record, &group_id, self.sent_of(&msg_id)) else { break };
            again.push((p.id, text));
        }
        self.state.pending.retain(|p| again.iter().all(|(id, _)| *id != p.id));
        let taken = again.len() as u64;
        // Before the ones already waiting there: these were written first.
        self.state.ext.held.splice(0..0, again.into_iter().rev().map(|(_, m)| m));
        taken
    }

    /// The contact came back on a device that has none of the epochs so
    /// far: nothing sealed in them can be read any more.
    pub(super) fn old_epochs_lost(&mut self, group_id: &[u8]) {
        self.note_replaced(group_id, |_| true, 0);
    }

    /// Records when the epochs `which` of a group were replaced, and
    /// forgets those of epochs no longer kept.
    pub(super) fn note_replaced(&mut self, group_id: &[u8], which: impl Fn(u64) -> bool, at_ms: u64) {
        let groups = &self.state.groups;
        let kept = |group: &[u8], epoch: u64| groups.iter().any(|g| g.group_id == group && g.epochs.iter().any(|r| r.keys.epoch == epoch));
        let replaced = &mut self.state.ext.epochs_replaced;
        replaced.retain(|r| kept(&r.group_id, r.epoch) && !(r.group_id == group_id && which(r.epoch)));
        let epochs = groups.iter().filter(|g| g.group_id == group_id).flat_map(|g| &g.epochs).map(|r| r.keys.epoch);
        replaced.extend(epochs.filter(|e| which(*e)).map(|epoch| EpochReplaced { group_id: group_id.to_vec(), epoch, at_ms }));
    }

    /// Takes out of the queue everything sealed for the contact in an
    /// epoch it no longer reads. All of an epoch goes, so its counters
    /// have no hole. What this device still has is encrypted again, in
    /// order, under the same message ids (one the contact did get is a
    /// duplicate there); the rest is marked not sent.
    ///
    /// a file, and an edit or a delete past its 24 hours, are not
    /// sent again by themselves; keeping the body of every queued deposit
    /// will bring the files back.
    fn take_back_unreadable(&mut self, contact_id: &str) {
        let now = self.now();
        let Some(meta) = self.state.groups.iter().find(|g| g.contact_id == contact_id) else { return };
        let Ok(conversation) = Self::conversation_of(contact_id) else { return };
        let group_id = meta.group_id.clone();
        let unreadable = |epoch: u64| {
            meta.epochs.iter().find(|r| r.keys.epoch == epoch).is_none_or(|r| {
                let ordered = self.state.ext.epochs_replaced.iter().find(|r| r.group_id == group_id && r.epoch == epoch).map(|r| r.at_ms);
                ordered.into_iter().chain(r.replaced_ms).any(|at| now.saturating_sub(at) >= RESEAL_AFTER_MS)
            })
        };
        // Without an attempt to send it, the contact cannot have it.
        let never_left: Vec<MessageId> = self.state.pending.iter().filter(|p| p.sends == 0 && p.acked_seq.is_none()).filter_map(message_of).collect();
        let (old, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.pending).into_iter().partition(|p| {
            p.acked_seq.is_none()
                && matches!(p.kind, DepositKind::Message { .. } | DepositKind::Profile | DepositKind::Receipt { .. })
                && matches!(&p.seal, SealRef::Group { group_id: to, epoch } if *to == group_id && unreadable(*epoch))
        });
        self.state.pending = kept;
        self.state.ext.send_at.retain(|(id, _)| old.iter().all(|p| p.id != *id));
        let here: Vec<MessageId> = old.iter().filter_map(message_of).collect();
        if old.iter().any(|p| p.kind == DepositKind::Profile) {
            self.state.ext.profile_due.retain(|(c, _)| c != contact_id);
            self.state.ext.profile_due.push((contact_id.to_owned(), now));
        }
        let mut again = Vec::new();
        let mut lost = Vec::new();
        for id in &here {
            let known = self.state.ext.queued.iter().find(|q| q.msg_id == *id.as_bytes()).cloned();
            // Whether the contact would refuse a change to `target` by now.
            let late = |target: &MessageId| {
                !never_left.contains(target) && self.messages.find(conversation, target).is_some_and(|r| super::message_store::window_closed(r, now))
            };
            if let Some(q) = known.as_ref().filter(|q| !q.body.is_empty()) {
                if q.content_type == ContentType::Delete {
                    let targets = content::delete_targets(&q.body);
                    lost.extend(targets.iter().filter(|t| late(t)).map(|t| (*t, NotSent::Delete)));
                    // One of a message that never left either has nothing to do.
                    if targets.iter().all(|t| late(t) || never_left.contains(t)) {
                        continue;
                    }
                }
                again.push(q.clone());
            } else if let Some(record) = self.messages.find(conversation, id) {
                match text_again(record, &group_id, self.sent_of(id.as_bytes())) {
                    Some(text) => again.push(text),
                    None if record.content == StoredContent::Deleted => {}
                    None => lost.push((*id, if never_left.contains(id) { NotSent::Message } else { NotSent::MaybeMessage })),
                }
            } else if let Some((target, edit)) = self.messages.conversation(conversation).find_map(|r| r.edits.iter().find(|e| e.id == *id).map(|e| (r.id, e))) {
                if late(&target) {
                    lost.push((target, NotSent::Edit));
                } else {
                    again.push(OutgoingMessage {
                        group_id: group_id.clone(),
                        contact_id: contact_id.to_owned(),
                        content_type: ContentType::Edit,
                        content_schema: 1,
                        body: content::edit_body(&Edit { target, body: edit.body.clone() }),
                        msg_id: *id.as_bytes(),
                        sent: self.sent_of(id.as_bytes()),
                        sent_at_ms: edit.sent_at_ms,
                    });
                }
            } else if known.is_none() {
                // Queued by a version that did not say what it was.
                self.last_error = Some("an old change to a conversation could not be sent again".into());
            }
            // Otherwise a receipt or a call of then, or a message whose time
            // is over: nobody misses it.
        }
        self.state.ext.queued.retain(|q| here.iter().all(|id| *id.as_bytes() != q.msg_id));
        // Before the texts already taken back: these were written first.
        self.state.ext.held.splice(0..0, again);
        for (id, what) in lost {
            self.mark_not_sent(conversation, id, what);
        }
        self.dirty = true;
    }

    /// Marks the edits and deletes still queued for the contact that it
    /// will refuse, for their 24 hours ended during the hold. They leave
    /// all the same: taken out, they would leave a hole in the counters.
    /// Those that only become late on the way are marked when they come
    /// back in the feed.
    fn mark_late_changes(&mut self, contact_id: &str) {
        let now = self.now();
        let Some(group_id) = self.state.groups.iter().find(|g| g.contact_id == contact_id).map(|g| &g.group_id) else { return };
        let Ok(conversation) = Self::conversation_of(contact_id) else { return };
        let queued = |p: &&PendingDeposit| p.acked_seq.is_none() && matches!(&p.seal, SealRef::Group { group_id: to, .. } if to == group_id);
        let waiting: Vec<(MessageId, u32)> = self.state.pending.iter().filter(queued).filter_map(|p| Some((message_of(p)?, p.sends))).collect();
        let late = |target: &MessageId| {
            !waiting.contains(&(*target, 0)) && self.messages.find(conversation, target).is_some_and(|r| super::message_store::window_closed(r, now))
        };
        let mut lost = Vec::new();
        for (id, _) in &waiting {
            if let Some(q) = self.state.ext.queued.iter().find(|q| q.msg_id == *id.as_bytes() && q.content_type == ContentType::Delete) {
                lost.extend(content::delete_targets(&q.body).into_iter().filter(late).map(|t| (t, NotSent::Delete)));
            } else if let Some(target) = self.messages.conversation(conversation).find(|r| r.edits.iter().any(|e| e.id == *id)).map(|r| r.id) {
                lost.extend(late(&target).then_some((target, NotSent::Edit)));
            }
        }
        for (id, what) in lost {
            self.mark_not_sent(conversation, id, what);
        }
    }

    /// What is marked as not sent of a message of ours.
    pub(super) fn not_sent(&self, id: &MessageId) -> Option<NotSent> {
        self.state.ext.not_sent.iter().find(|n| n.message == *id).map(|n| n.what.view())
    }

    /// The id our queued message `msg_id` was sent under; `None` when an
    /// older build queued it.
    fn sent_of(&self, msg_id: &[u8; 16]) -> Option<SentId> {
        self.state.ext.queued.iter().find(|q| q.msg_id == *msg_id)?.sent
    }

    /// Notes what the deposit about to be queued says, until it is seen in
    /// the feed.
    pub(super) fn note_queued(&mut self, mut msg: OutgoingMessage) {
        let waiting: Vec<[u8; 16]> = self.state.pending.iter().filter_map(|p| if let DepositKind::Message { msg_id } = p.kind { Some(msg_id) } else { None }).collect();
        self.state.ext.queued.retain(|q| waiting.contains(&q.msg_id));
        if matches!(msg.content_type, ContentType::Profile | ContentType::ProfileExtra | ContentType::ReadReceipt) {
            return;
        }
        // The first three are in the message store, the others mean nothing later.
        if matches!(msg.content_type, ContentType::Text | ContentType::Edit | ContentType::Attachment | ContentType::CallEvent) {
            msg.body.clear();
        }
        self.state.ext.queued.push(msg);
    }

    /// Blocks a contact (idempotent).
    pub fn block(&mut self, contact_id: &str) -> Result<()> {
        let peer_key = self.peer_key_of(contact_id)?;
        if !self.key_blocked(&peer_key) {
            let since_ms = self.now();
            self.state.ext.blocked.push(BlockedPeer { peer_key, since_ms });
            self.dirty = true;
        }
        self.drop_receipts_to(Self::conversation_of(contact_id)?);
        self.typing_stopped(contact_id);
        Ok(())
    }

    /// Unblocks a contact: later messages show again (those received while
    /// blocked are gone).
    pub fn unblock(&mut self, contact_id: &str) -> Result<()> {
        let peer_key = self.peer_key_of(contact_id)?;
        let before = self.state.ext.blocked.len();
        self.state.ext.blocked.retain(|b| b.peer_key != peer_key);
        if self.state.ext.blocked.len() != before {
            self.dirty = true;
        }
        Ok(())
    }

    /// Removes a contact and its conversation from this device (messages,
    /// labels, MLS state stay unreadable for us afterwards). A block on
    /// its key stays in place.
    pub fn remove_contact(&mut self, contact_id: &str) -> Result<()> {
        let pos = self.state.contacts.iter().position(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
        let contact = self.state.contacts.remove(pos);
        self.state.ext.latest.remove(KIND_CHECK, &kdf::sha256(&[&contact.peer_ik]));
        if let Ok(conversation) = Self::conversation_of(contact_id) {
            self.drop_conversation_media(conversation);
            self.messages.remove_conversation(conversation);
            self.forget_conversation_settings(conversation);
            self.forget_receipts(conversation);
            self.forget_timer(conversation);
            self.forget_seen(conversation);
            self.forget_call_log(conversation);
        }
        self.forget_profile_of(contact_id);
        self.forget_sharing(&contact.peer_ik);
        self.state.groups.retain(|g| g.group_id != contact.group_id);
        self.state.ext.group_offers.retain(|o| o.from != contact_id);
        // What still waited goes with it: without the contact, nothing
        // would say any more that its key is not confirmed.
        self.state.pending.retain(|p| !matches!(&p.seal, SealRef::Group { group_id, .. } if *group_id == contact.group_id));
        self.state.ext.held.retain(|m| m.group_id != contact.group_id);
        self.state.ext.queued.retain(|m| m.group_id != contact.group_id);
        self.state.ext.not_sent.retain(|n| n.conversation.to_text() != contact_id);
        let left: Vec<[u8; 16]> = self.state.pending.iter().map(|p| p.id).collect();
        self.state.ext.send_at.retain(|(id, _)| left.contains(id));
        self.state.ext.key_changed.retain(|c| c != contact_id);
        self.state.ext.key_changed_at.retain(|(c, _)| c != contact_id);
        self.state.ext.key_approvals.iter_mut().for_each(|a| a.retain(|a| a.contact_id != contact_id));
        self.prune_personas();
        self.state.ext.counter_gaps.retain(|g| g.group_id != contact.group_id);
        self.entry_maps.clear();
        self.dirty = true;
        Ok(())
    }

    /// Everything the user compares with a contact, and the key it is of:
    /// one read, so what is on screen and what
    /// [`Client::set_verified`] approves cannot differ.
    pub fn safety(&self, contact_id: &str) -> Result<Safety> {
        let (own, peer) = self.conversation_keys(contact_id)?;
        Ok(Safety {
            key: ContactKeyId::from_bytes(peer),
            digits: self.safety_number(contact_id)?,
            words: self.safety_words(contact_id)?,
            qr: qr::encode_safety(&own, &peer),
        })
    }

    /// Text of the safety-number QR code of a conversation (to show).
    pub fn safety_qr(&self, contact_id: &str) -> Result<String> {
        let (own, peer) = self.conversation_keys(contact_id)?;
        Ok(qr::encode_safety(&own, &peer))
    }

    /// Compares a scanned safety-number code with this conversation; a
    /// match marks the contact verified, a mismatch is a failed check
    /// ([`Self::check_failed`]). A code that is no safety number is
    /// `Invalid` and changes nothing.
    pub fn verify_qr(&mut self, contact_id: &str, scanned: &str) -> Result<QrCheck> {
        let (own, peer) = self.conversation_keys(contact_id)?;
        let QrPayload::SafetyNumber { shower, scanner, .. } = qr::decode(scanned)? else {
            return Err(CoreError::Invalid);
        };
        let ok = kdf::ct_eq(&shower, &peer) & kdf::ct_eq(&scanner, &own);
        let key = ContactKeyId::from_bytes(peer);
        if ok {
            self.set_verified(contact_id, Some(&key))?;
        } else {
            self.check_failed(contact_id, &key)?;
        }
        Ok(if ok { QrCheck::Match } else { QrCheck::Mismatch })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::client::bench;

    /// A receipt that may have left goes with the epoch the contact no
    /// longer reads: sent after the rest was taken out, it would leave a
    /// hole in the counters. The profile was not in the queue and is not
    /// sent again for it.
    #[test]
    fn a_receipt_goes_with_the_epoch_the_contact_no_longer_reads() {
        let mut c = bench::client().unwrap();
        let open = c.bench_conversation(1).unwrap();
        let contact_id = open.conversation.to_text();
        c.state.pending.push(PendingDeposit {
            id: [7; 16],
            label: [7; 32],
            envelope: vec![7],
            generation_id: [7; 32],
            token: vec![7],
            kind: DepositKind::Receipt { conversation: open.conversation },
            created_ms: 0,
            acked_seq: None,
            sends: 1,
            seal: SealRef::Group { group_id: open.group_id.clone(), epoch: 99 },
            payload: vec![7],
        });
        c.take_back_unreadable(&contact_id);
        assert!(c.state.pending.is_empty(), "the receipt stayed");
        assert!(c.state.ext.profile_due.iter().all(|(id, _)| *id != contact_id));
    }
}

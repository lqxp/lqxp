//! Deposits: queued with their token, sent, acknowledged, retried and checked for omission against the verified feed.

use qxp_wire::body::{
    DepositAck, Deposit, ErrorCode, DEPOSIT_LEN,
};
use qxp_wire::op;

use super::state::{
    DepositKind, MessageStatus, PendingDeposit, SealRef,
};
use super::Client;
use crate::model::{ConversationId, MessageId};
#[cfg(feature = "hostile")]
use crate::model::AppContent;
use crate::tokens::Context;
use crate::{kdf, CoreError, Result};
use super::messaging::*;

impl Client {
    // ---- deposits ------------------------------------------------------------

    /// Deposits `content` in a conversation as its member does, but with
    /// `epoch` named in the MLS header (tests: a hostile member).
    #[cfg(feature = "hostile")]
    pub async fn send_in_false_epoch(&mut self, conversation: ConversationId, content: &AppContent, epoch: u64) -> Result<()> {
        let (seal, mut mls, token) = if self.is_group(conversation) {
            let sent = self.new_message(conversation)?.sent;
            self.seal_in_group(conversation, content, false, sent).await?
        } else {
            let contact_id = conversation.to_text();
            let token = self.take_token_entry(Context::Deposit).await?.token;
            let mut group = self.direct_group(&contact_id)?;
            let mls = group.encrypt(&self.provider, self.leaf_signer_for(&contact_id)?, b"")?;
            let group_id = group.id();
            let epoch = self.current_keys(&group_id, &group)?.epoch;
            (SealRef::Group { group_id, epoch }, mls, token)
        };
        crate::mls::name_epoch(&mut mls, epoch);
        let now = self.now();
        self.queue_deposit(seal, mls, DepositKind::Parcel, token, now).await.map(drop)
    }

    /// Seals `payload` under a label of the current slot of `seal`'s keys,
    /// queues the deposit (persisted first) and tries to send it.
    /// Transient failures leave it queued for [`Client::flush_pending`].
    /// `created_ms`: when the user sent it; the shaping delay counts from
    /// there (a message held for a self update has already waited).
    pub(super) async fn queue_deposit(
        &mut self,
        seal: SealRef,
        payload: Vec<u8>,
        kind: DepositKind,
        token: Vec<u8>,
        created_ms: u64,
    ) -> Result<[u8; 16]> {
        match self.enqueue_deposit(seal, payload, kind, token, created_ms)? {
            (id, true) => Ok(id),
            (id, false) => self.send_queued(id).await,
        }
    }

    /// Seals and queues a deposit without sending anything; an error means
    /// that it was not queued. Returns its id, and whether send-time
    /// shaping holds it for the maintenance.
    pub(super) fn enqueue_deposit(&mut self, seal: SealRef, payload: Vec<u8>, kind: DepositKind, token: Vec<u8>, created_ms: u64) -> Result<([u8; 16], bool)> {
        #[cfg(test)]
        if self.queue_refuses {
            return Err(CoreError::TooLarge);
        }
        let (label, envelope) = self.seal_now(&seal, &payload)?;
        if let DepositKind::Commit { group_id } = &kind {
            if let Some(meta) = self.state.group_mut(group_id) {
                meta.pending_commit_label = Some(label);
            }
        }
        let pending = PendingDeposit {
            id: kdf::random()?,
            label,
            envelope,
            // Random (as amended: no virtual clients);
            // its uniqueness is enforced by the Poste.
            generation_id: kdf::random()?,
            token,
            kind,
            created_ms: self.now(),
            acked_seq: None,
            sends: 0,
            seal,
            payload,
        };
        let id = pending.id;
        // Not a receipt: the time it leaves was drawn when it was planned.
        let shaped = matches!(pending.kind, DepositKind::Message { .. });
        self.state.pending.push(pending);
        self.dirty = true;
        if shaped {
            // Send-time shaping: the maintenance deposits it later.
            let (lo, hi) = self.config.send_delay_under(self.privacy_profile());
            if hi > 0 {
                let at = created_ms.saturating_add(super::maintenance::random_in((lo, hi))).max(self.now());
                self.state.ext.send_at.push((id, at));
                return Ok((id, true));
            }
        }
        Ok((id, false))
    }

    /// Sends the queue, deposit `id` just added to it included.
    pub(super) async fn send_queued(&mut self, id: [u8; 16]) -> Result<[u8; 16]> {
        // In creation order (the receiver's labels and MLS generations
        // follow it): this deposit leaves behind the ones still queued.
        match self.flush_pending().await {
            Ok(()) => Ok(id),
            Err(e) if is_transient(&e) => {
                // Sent again by the maintenance (backoff), even while the
                // feed stays connected.
                let retry = self.now().saturating_add(super::maintenance::RETRY_BASE_MS);
                if self.state.ext.flush_at < retry {
                    self.state.ext.flush_at = retry;
                }
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    pub(super) async fn send_deposit(&mut self, id: [u8; 16]) -> Result<()> {
        let mut retried_token = false;
        let mut resealed = false;
        loop {
            let mut pending = self
                .state
                .pending
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or(CoreError::NotFound)?;
            if let Some(contact_id) = self.waits_for_key(&pending) {
                self.may_write_to(&contact_id)?;
            }
            if !pending.token.is_empty() {
                // Taken before a rotation (queued, shaped or offline): it
                // must not leave under the old generation.
                self.fresh_token_keys().await?;
                if !self.token_key_current(Context::Deposit, &pending.token) {
                    pending.token.clear();
                    if let Some(p) = self.state.pending.iter_mut().find(|p| p.id == id) {
                        p.token.clear();
                    }
                    self.stale_tokens_dropped += 1;
                    self.dirty = true;
                }
            }
            if pending.token.is_empty() {
                // Queued while the wallet was empty: it takes a
                // token only after the random delay that follows the refill.
                if self.now() < self.state.ext.flush_at {
                    return Err(CoreError::NoToken);
                }
                let token = self.take_token(Context::Deposit).await?;
                if let Some(p) = self.state.pending.iter_mut().find(|p| p.id == id) {
                    p.token.clone_from(&token);
                }
                pending.token = token;
                self.dirty = true;
            }
            let mut body = vec![0u8; DEPOSIT_LEN];
            let body_arr: &mut [u8; DEPOSIT_LEN] = body.as_mut_slice().try_into().map_err(|_| CoreError::Invalid)?;
            Deposit {
                id: &pending.id,
                label: &pending.label,
                envelope: &pending.envelope,
                token: &pending.token,
                generation_id: &pending.generation_id,
            }
            .encode(body_arr)?;
            if let Some(p) = self.state.pending.iter_mut().find(|p| p.id == id) {
                p.sends += 1;
            }
            self.dirty = true;
            match self.poste_call(op::DEPOSIT, &body).await {
                Ok(response) => {
                    if response.op != op::DEPOSIT_ACK {
                        return Err(CoreError::Invalid);
                    }
                    let ack = DepositAck::decode(&response.body)?;
                    if ack.id != id {
                        return Err(CoreError::Invalid);
                    }
                    self.on_deposit_acked(id, ack.seq);
                    return Ok(());
                }
                Err(CoreError::Remote(code)) if !resealed && code == ErrorCode::WrongSlot as u16 => {
                    // Sealed in a slot the Poste no longer takes (held past
                    // its window, or our clock moved since the last
                    // WELCOME): a new request channel brings the server's
                    // clock, and the deposit is sealed again under the
                    // current slot, same id and token (nothing was written
                    // or spent).
                    resealed = true;
                    self.reopen_poste().await?;
                    self.reseal(id)?;
                }
                Err(CoreError::Remote(code))
                    if !retried_token
                        && (code == ErrorCode::DoubleSpend as u16
                            || code == ErrorCode::Expired as u16
                            || code == ErrorCode::Unauthorized as u16) =>
                {
                    // The token was refused (spent elsewhere after a state
                    // rollback, expired while queued, or issued under a key
                    // rotated since): one fresh token.
                    retried_token = true;
                    if code == ErrorCode::Unauthorized as u16 {
                        // Public log read only, never the Guichet.
                        if Box::pin(self.sync_log()).await.is_ok() {
                            self.drop_stale_tokens();
                        }
                    }
                    let token = self.take_token(Context::Deposit).await?;
                    if let Some(p) = self.state.pending.iter_mut().find(|p| p.id == id) {
                        p.token = token;
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The Poste says it put our deposit `id` at `seq`. That is its word:
    /// what depends on the order (our votes, the messages a commit
    /// overtook) waits for the item itself ([`Self::on_own_included`]).
    pub(super) fn on_deposit_acked(&mut self, id: [u8; 16], seq: u64) {
        let now = self.now();
        self.acked_at.entry(id).or_insert(now);
        let Some(p) = self.state.pending.iter_mut().find(|p| p.id == id) else { return };
        p.acked_seq = Some(seq);
        if let DepositKind::Message { msg_id } | DepositKind::GroupMessage { msg_id } = p.kind {
            self.on_own_call_position(msg_id, seq);
            self.set_message_status(&MessageId::from_bytes(msg_id), MessageStatus::Acked, Some(seq));
        }
    }

    /// Returns an unused token to the wallet.
    pub(super) fn give_back_token(&mut self, entry: super::state::StoredToken) {
        if !entry.token.is_empty() {
            self.state.tokens.insert(0, entry);
            self.dirty = true;
        }
    }

    /// Sends deposits that were never acknowledged (after a network error).
    /// Sends the queued deposits strictly in creation order, stopping at
    /// the first one that cannot leave yet (held by send-time shaping, or a
    /// failure): a later deposit never overtakes an earlier one, so the
    /// feed carries each conversation's messages in counter order (an old bug:
    /// a deposit queued for a token landed after later ones, beyond the
    /// receiver's label window and MLS tolerance, and was lost). A receipt
    /// that may not leave alone ([`Self::holds_receipt`]) is passed over; it
    /// leaves just before the next deposit of its conversation, whatever
    /// that is: its counter comes first. One the Poste refuses for good,
    /// or whose keys are gone, is dropped.
    pub async fn flush_pending(&mut self) -> Result<()> {
        let now = self.now();
        let ids: Vec<[u8; 16]> = self.state.pending.iter().filter(|p| p.acked_seq.is_none()).map(|p| p.id).collect();
        for id in ids {
            // Held back for its contact's new key: the others go on.
            // Before anything that can fail: its refusal is not transient.
            if self.holds_receipt(id) || self.state.pending.iter().any(|p| p.id == id && self.waits_for_key(p).is_some()) {
                continue;
            }
            if self.state.ext.send_at.iter().any(|(held, at)| *held == id && *at > now) {
                break;
            }
            let mut leaving = self.receipts_held_before(id);
            leaving.push(id);
            // A receipt whose message then lacks a token would be alone.
            let missing = self.state.pending.iter().filter(|p| leaving.contains(&p.id) && p.token.is_empty()).count();
            if leaving.len() > 1 && missing > 0 && (now < self.state.ext.flush_at || self.token_count(Context::Deposit) < missing) {
                return Err(CoreError::NoToken);
            }
            for id in leaving {
                self.lend_token(id);
                let sent = match self.reseal_if_stale(id) {
                    Ok(()) => self.send_deposit(id).await,
                    Err(e) => Err(e),
                };
                match sent {
                    Err(e) if !is_transient(&e) && self.drop_receipt(id) => {
                        self.drops.receipts_unsent += 1;
                        self.last_error = Some(format!("receipt dropped: {e}"));
                    }
                    other => other?,
                }
            }
        }
        Ok(())
    }

    /// Drops queued receipt `id`, refused for good; false for any other
    /// deposit. The Poste may hold it all the same, so its counter stays
    /// used: if it does not, and we write again in the same epoch, the
    /// contact is warned of a missing item (`Alarm::MessageWithheld`).
    fn drop_receipt(&mut self, id: [u8; 16]) -> bool {
        let before = self.state.pending.len();
        self.state.pending.retain(|p| p.id != id || !matches!(p.kind, DepositKind::Receipt { .. }));
        let dropped = self.state.pending.len() != before;
        self.dirty |= dropped;
        dropped
    }

    /// Takes back receipt `id` of `conversation`, the last deposit queued,
    /// sealed by the caller and never passed to the network: the next
    /// message takes its counter, so the receiver sees no gap; the MLS
    /// generation stays used. Never for one that may have left: two items
    /// would have the same counter, and the Poste could withhold one unseen.
    pub(super) fn take_back_unsent(&mut self, conversation: ConversationId, id: [u8; 16]) -> bool {
        let Some(p) = self.state.pending.pop_if(|p| p.id == id && p.sends == 0) else {
            return false;
        };
        match &p.seal {
            SealRef::Group { group_id, epoch } => {
                if let Some(meta) = self.state.group_mut(group_id).filter(|m| m.epoch == *epoch) {
                    meta.sent = meta.sent.saturating_sub(1);
                }
            }
            SealRef::Parcel { keys } => {
                if let Some(g) = self.held_groups.iter_mut().find(|g| g.conversation == conversation) {
                    g.device.unsend(keys.epoch);
                }
            }
            SealRef::InviteReply { .. } => {}
        }
        self.forget_deposit(&p.payload);
        self.dirty = true;
        true
    }

    /// Fails unless a deposit made now leaves now: nothing is queued
    /// ahead but what waits for a contact's new key, the wallet holds a
    /// token and the Poste answers.
    pub(super) async fn deposit_leaves_now(&mut self) -> Result<()> {
        if self.state.pending.iter().any(|p| p.acked_seq.is_none() && self.waits_for_key(p).is_none()) {
            return Err(CoreError::Timeout);
        }
        self.fresh_token_keys().await?;
        if self.now() < self.state.ext.flush_at || self.token_count(Context::Deposit) == 0 {
            return Err(CoreError::NoToken);
        }
        self.ready_poste().await
    }

    /// Whether deposit `id` is a receipt that may not leave alone: the
    /// server can tie deposits to connections. It was sealed while
    /// it could not (Tor on). Kept: its counter is taken.
    pub(super) fn holds_receipt(&self, id: [u8; 16]) -> bool {
        self.config.deposits_linked && self.state.pending.iter().any(|p| p.id == id && matches!(p.kind, DepositKind::Receipt { .. }))
    }

    /// The receipts held in the conversation of deposit `id`, queued before
    /// it, but those that wait for the contact's new key: a commit passes them.
    fn receipts_held_before(&self, id: [u8; 16]) -> Vec<[u8; 16]> {
        if !self.config.deposits_linked {
            return Vec::new();
        }
        let before = self.state.pending.iter().take_while(|p| p.id != id);
        let Some(conversation) = self.state.pending.iter().find(|p| p.id == id).and_then(|p| self.deposit_conversation(p)) else {
            return Vec::new();
        };
        before.filter(|p| p.acked_seq.is_none() && p.kind == DepositKind::Receipt { conversation } && self.waits_for_key(p).is_none()).map(|p| p.id).collect()
    }

    fn deposit_conversation(&self, p: &PendingDeposit) -> Option<ConversationId> {
        match (&p.kind, &p.seal) {
            (DepositKind::Receipt { conversation } | DepositKind::PollAction { conversation, .. }, _) => Some(*conversation),
            (_, SealRef::Group { group_id, .. }) => {
                self.state.contacts.iter().find(|c| c.group_id == *group_id).and_then(|c| Self::conversation_of(&c.id).ok())
            }
            (DepositKind::GroupMessage { .. }, SealRef::Parcel { keys }) => {
                let now = self.now();
                self.held_groups.iter().find(|g| g.device.watched_keys(now).contains(keys)).map(|g| g.conversation)
            }
            _ => None,
        }
    }

    /// A deposit never sent whose label is of a slot the Poste no longer
    /// takes (before the current one, once the rotation window after its
    /// start is over: receivers no longer watch it live) is sealed again
    /// under the current one. Same id and generation: the Poste never saw
    /// it.
    fn reseal_if_stale(&mut self, id: [u8; 16]) -> Result<()> {
        let server_ms = self.server_now_ms();
        let now = self.slot_now();
        let Some(p) = self.state.pending.iter().find(|p| p.id == id && p.sends == 0) else {
            return Ok(());
        };
        let slot = crate::label::full_slot(crate::label::label_slot(&p.label), now.saturating_add(1));
        let window_open = server_ms < self.slots.slot_start_ms(now).saturating_add(self.slots.rotation_window_ms());
        if slot >= now || (slot.saturating_add(1) == now && window_open) {
            return Ok(());
        }
        self.reseal(id)
    }

    /// Seals deposit `id` again under the current slot, keeping its id,
    /// generation and token.
    fn reseal(&mut self, id: [u8; 16]) -> Result<()> {
        let Some(p) = self.state.pending.iter().find(|p| p.id == id) else {
            return Ok(());
        };
        let (old, seal, payload) = (p.label, p.seal.clone(), p.payload.clone());
        let (label, envelope) = match self.seal_now(&seal, &payload) {
            Ok(sealed) => sealed,
            // A receipt under keys that are gone: nobody would take it.
            Err(CoreError::NotFound) if matches!(p.kind, DepositKind::Receipt { .. }) => return Err(CoreError::NotFound),
            // The conversation and its keys are gone: sent as it is.
            Err(CoreError::NotFound) => return Ok(()),
            Err(e) => return Err(e),
        };
        if let Some(p) = self.state.pending.iter_mut().find(|p| p.id == id) {
            p.label = label;
            p.envelope = envelope;
        }
        for meta in &mut self.state.groups {
            if meta.pending_commit_label == Some(old) {
                meta.pending_commit_label = Some(label);
            }
        }
        self.dirty = true;
        Ok(())
    }

    /// A fresh label of the current slot under the keys of `seal`, and
    /// `payload` sealed under it.
    fn seal_now(&self, seal: &SealRef, payload: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
        let recipient = match seal {
            SealRef::Group { group_id, epoch } => super::Recipient::Group { group_id: group_id.clone(), epoch: *epoch },
            SealRef::InviteReply { secret } => super::Recipient::InviteReply { secret: *secret },
            SealRef::Parcel { keys } => return self.seal_with(keys, payload),
        };
        let keys = self.keys_of(&recipient)?.ok_or(CoreError::NotFound)?;
        self.seal_with(&keys, payload)
    }

    fn seal_with(&self, keys: &crate::label::EpochKeys, payload: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
        let slot = self.slot_now();
        let label = keys.make_label(slot, self.slots.tag_bits(slot, keys.class))?;
        let envelope = crate::envelope::seal_envelope(&*keys.envelope_key(&label)?, &label, payload)?;
        Ok((label, envelope))
    }

    /// The head of the queue has no token and the wallet is empty: it
    /// takes the token of the last queued deposit that has one (tokens are
    /// interchangeable), which waits for the next refill instead.
    fn lend_token(&mut self, id: [u8; 16]) {
        let needs = self.state.pending.iter().any(|p| p.id == id && p.token.is_empty());
        if !needs || self.token_count(Context::Deposit) > 0 {
            return;
        }
        let Some(from) = self
            .state
            .pending
            .iter()
            .rposition(|p| p.acked_seq.is_none() && p.id != id && !p.token.is_empty())
        else {
            return;
        };
        let token = std::mem::take(&mut self.state.pending[from].token);
        if let Some(head) = self.state.pending.iter_mut().find(|p| p.id == id) {
            head.token = token;
            self.dirty = true;
        }
    }
}

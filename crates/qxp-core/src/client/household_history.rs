//! The history transfer to a new household device as a
//! background job of its own, one step per maintenance round, never a
//! wait: the device of the account seals the transfer
//! ([`Client::household_transfer`]'s content), puts one chunk when it is
//! due (a random start within ten minutes, then 2 MiB a minute), and once
//! every chunk is up sends the household message that carries its key.
//! The new device fetches it when the message arrives, again later after a
//! network error, and drops it when a chunk does not open.
//!
//! Both jobs are saved with the state. The chunks are not: after a restart
//! the sender seals the transfer again under a fresh key and starts over
//! at the saved due time (the chunks already up expire on the Poste).
//!
//! Only the device of the account sends a transfer, to a device it just
//! added, named in the household message: only that device takes it (its
//! chunks serve two reads, not every device linked in the same minutes). Once it added the device to a 1:1 (each at its own random
//! time, hours after the history), it sends that 1:1 again, sealed after
//! the add: what was written there in between would otherwise reach the
//! device neither as history nor live. That catch-up names the device it
//! is for, which alone takes it; the copies of messages it has are
//! skipped. A revoked device has no household, so neither job runs on
//! it, and the key never reaches it.

use serde::{Deserialize, Serialize};

use super::maintenance::{backoff, random_in};
use super::Client;
use crate::bundle::{self, Audience, BundleKind, ReplicaCount, ReplicaIndex, SealedBundle};
use crate::household::sync::{SyncMessage, MAX_TRANSFER_CONVERSATIONS, MAX_TRANSFER_MESSAGES, TRANSFER_BYTES_PER_MINUTE, TRANSFER_DELAY_MAX_MS, TRANSFER_TTL_HOURS};
use crate::model::{ConversationId, ImportedHistoryView, MessageId, MessageRecord};
use crate::{CoreError, Result};

/// The transfer this device owes a new household device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryOut {
    /// When the next chunk goes up.
    pub due_ms: u64,
    pub failures: u32,
    /// Only the 1:1s with these contact keys (a catch-up after the new
    /// device was added to them); empty: everything.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<[u8; 32]>,
    /// The device it is for (`SHA-256` of its household key): it alone
    /// fetches it. `None` only in a job saved before transfers named their
    /// device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<[u8; 32]>,
}

/// A transfer another household device sent this one, to fetch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryIn {
    /// The household message as it arrived.
    pub message: Vec<u8>,
    pub due_ms: u64,
    pub failures: u32,
    /// The chunks are gone from the Poste after this.
    pub until_ms: u64,
}

/// The messages of one 1:1 that came from a history transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedMark {
    pub conversation: ConversationId,
    /// The device they came from.
    pub source: String,
    pub ids: Vec<MessageId>,
}

/// Least wait before a catch-up is sealed (`ClientConfig::household_catch_up_floor_ms` in tests).
const CATCH_UP_FLOOR_MS: u64 = 60_000;
/// Transfers waiting for the one being fetched.
const MAX_QUEUED: usize = 64;

/// The sealed transfer being uploaded (memory only).
pub(crate) struct Uploading {
    sealed: SealedBundle,
    next: usize,
}

impl Client {
    /// Device of the account, once a new device (`device`, the `SHA-256` of
    /// its household key) is in the household: plans its transfer, sealed
    /// when its first chunk is due so it carries the history of that time.
    /// A transfer under way for another device is followed by this one:
    /// each names its device, which alone fetches it, so devices linked in
    /// the same minutes each get their own.
    pub(super) fn plan_history_transfer(&mut self, device: [u8; 32]) {
        let ext = &mut self.state.ext;
        if ext.history_out.is_none() {
            let delay = self.config.history_delay_ms.unwrap_or((0, TRANSFER_DELAY_MAX_MS));
            self.state.ext.history_out = Some(HistoryOut { due_ms: self.now().saturating_add(random_in(delay)), failures: 0, peers: Vec::new(), to: Some(device) });
        } else if !ext.history_full.contains(&device) && ext.history_full.len() < MAX_QUEUED {
            ext.history_full.push(device);
        }
        self.dirty = true;
    }

    /// Device of the account, once it added a household device to the 1:1
    /// with `peer`: what was written there since the history left (or
    /// while it waited) reaches that device neither as history nor live,
    /// so the 1:1 goes again, sealed after the add, at a random time like
    /// the history. Waits for the transfer under way, if any.
    pub(super) fn plan_history_catch_up(&mut self, peer: [u8; 32], device: [u8; 32]) {
        let ext = &mut self.state.ext;
        if !ext.history_catch_up.contains(&(peer, device)) && ext.history_catch_up.len() < MAX_TRANSFER_CONVERSATIONS {
            ext.history_catch_up.push((peer, device));
        }
        if ext.history_out.is_none() {
            self.start_catch_up();
        }
        self.dirty = true;
    }

    /// The catch-up of the first device waiting, with all its 1:1s.
    fn start_catch_up(&mut self) {
        let ext = &mut self.state.ext;
        let Some(&(_, device)) = ext.history_catch_up.first() else {
            return;
        };
        let peers = ext.history_catch_up.iter().filter(|(_, d)| *d == device).map(|(p, _)| *p).collect();
        ext.history_catch_up.retain(|(_, d)| *d != device);
        // Not before the contact had time to read the add: what it writes
        // until then is in the epoch before it, which the new device cannot
        // read, so it must be in the catch-up.
        let floor = self.config.household_catch_up_floor_ms.unwrap_or(CATCH_UP_FLOOR_MS);
        let (lo, hi) = self.config.history_delay_ms.unwrap_or((0, TRANSFER_DELAY_MAX_MS));
        let due_ms = self.now().saturating_add(random_in((lo.saturating_add(floor), hi.saturating_add(floor))));
        self.state.ext.history_out = Some(HistoryOut { due_ms, failures: 0, peers, to: Some(device) });
    }

    /// A transfer arrived from another household device: fetched by the
    /// job when this device waits for one, ignored otherwise (the device
    /// of the account, and devices that imported one already).
    pub(super) fn take_history_message(&mut self, message: &[u8]) {
        if !self.state.ext.history_wanted || self.household_authority() {
            return;
        }
        self.queue_history_in(message);
    }

    /// A transfer or a catch-up for this device (`own`: the hash of its
    /// household key) arrived: fetched; one for another device is left to
    /// it.
    pub(super) fn take_catch_up_message(&mut self, device: &[u8; 32], own: &[u8; 32], message: &[u8]) {
        if device == own && !self.household_authority() {
            self.queue_history_in(message);
        }
    }

    fn queue_history_in(&mut self, message: &[u8]) {
        let now = self.now();
        let until_ms = now.saturating_add(u64::from(TRANSFER_TTL_HOURS) * 3_600_000);
        let job = HistoryIn { message: message.to_vec(), due_ms: now, failures: 0, until_ms };
        // One at a time; a catch-up arriving meanwhile waits its turn.
        if self.state.ext.history_in.is_none() {
            self.state.ext.history_in = Some(job);
        } else if self.state.ext.history_queue.len() < MAX_QUEUED {
            self.state.ext.history_queue.push(job);
        }
        self.dirty = true;
    }

    /// The fetch of `history_in` ended: the next one waiting starts.
    fn next_history_in(&mut self) {
        let ext = &mut self.state.ext;
        ext.history_in = if ext.history_queue.is_empty() { None } else { Some(ext.history_queue.remove(0)) };
        self.dirty = true;
    }

    pub(super) fn history_due_at(&self, due: &mut impl FnMut(u64)) {
        let ext = &self.state.ext;
        if let Some(job) = &ext.history_out {
            due(job.due_ms);
        }
        if let Some(job) = &ext.history_in {
            due(job.due_ms);
        }
    }

    /// Maintenance step: at most one chunk up, or one fetch.
    pub(super) async fn history_due(&mut self) -> Result<()> {
        if self.state.ext.household_seat.is_none() {
            // Revoked or never paired: nothing to send or take.
            let ext = &mut self.state.ext;
            if ext.history_out.take().is_some() | ext.history_in.take().is_some() | !ext.history_queue.is_empty() | !ext.history_catch_up.is_empty() | !ext.history_full.is_empty() {
                ext.history_queue.clear();
                ext.history_catch_up.clear();
                ext.history_full.clear();
                self.dirty = true;
            }
            self.household_live.uploading = None;
            return Ok(());
        }
        let now = self.now();
        let out = match self.state.ext.history_out.as_ref().filter(|j| j.due_ms <= now) {
            Some(_) => Box::pin(self.history_send_step()).await,
            None => Ok(()),
        };
        let fetch = match self.state.ext.history_in.as_ref().filter(|j| j.due_ms <= now) {
            Some(_) => Box::pin(self.history_fetch_step()).await,
            None => Ok(()),
        };
        out.and(fetch)
    }

    async fn history_send_step(&mut self) -> Result<()> {
        let result = Box::pin(self.history_put_next()).await;
        let now = self.now();
        let Some(job) = self.state.ext.history_out.as_mut() else {
            return result;
        };
        match &result {
            Ok(()) => {
                job.failures = 0;
                // One chunk's share of the rate since this one.
                let gap = u64::try_from(bundle::CHUNK_LEN).unwrap_or(u64::MAX).saturating_mul(60_000).div_ceil(TRANSFER_BYTES_PER_MINUTE);
                job.due_ms = now.saturating_add(gap);
            }
            Err(_) => {
                job.failures = job.failures.saturating_add(1);
                job.due_ms = now.saturating_add(backoff(job.failures));
            }
        }
        self.dirty = true;
        result
    }

    /// Puts the next chunk; after the last one, sends the household
    /// message and ends the job.
    async fn history_put_next(&mut self) -> Result<()> {
        if self.household_live.uploading.is_none() {
            let sealed = self.seal_transfer()?;
            self.household_live.uploading = Some(Uploading { sealed, next: 0 });
        }
        let up = self.household_live.uploading.take().ok_or(CoreError::Invalid)?;
        if let Some(chunk) = up.sealed.chunks.get(up.next) {
            let put = crate::seams::Poste::chunk_put(self, chunk, up.sealed.ttl_hours).await;
            let next = if put.is_ok() { up.next + 1 } else { up.next };
            self.household_live.uploading = Some(Uploading { sealed: up.sealed, next });
            return put;
        }
        let carried = up.sealed.carried(ReplicaIndex::new(0)).map_err(CoreError::from)?;
        let message = match self.state.ext.history_out.as_ref().and_then(|j| j.to) {
            Some(device) => SyncMessage::TransferTo { device, carried },
            None => SyncMessage::Transfer(carried),
        }
        .encode()?;
        let Some((mut group, leaf)) = self.load_household()? else {
            return Ok(());
        };
        if let Err(e) = self.household_send(&mut group, &leaf, &message).await {
            self.household_live.uploading = Some(up);
            return Err(e);
        }
        self.save_household(&group);
        self.state.ext.history_out = None;
        // The next device's history first, then the catch-ups.
        if self.state.ext.history_full.is_empty() {
            self.start_catch_up();
        } else {
            let device = self.state.ext.history_full.remove(0);
            self.plan_history_transfer(device);
        }
        self.dirty = true;
        Ok(())
    }

    /// The transfer as [`Client::household_transfer`] makes it, sealed for
    /// one device.
    pub(super) fn seal_transfer(&self) -> Result<SealedBundle> {
        let source = self.state.ext.household_devices.iter().find(|d| d.this_device).map(|d| d.name.clone()).unwrap_or_default();
        let mut transfer = self.transfer_content(&source)?;
        if let Some(job) = self.state.ext.history_out.as_ref().filter(|j| !j.peers.is_empty()) {
            transfer.history.retain(|h| job.peers.contains(&h.peer_key));
        }
        let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: TRANSFER_TTL_HOURS };
        bundle::seal(BundleKind::History, &transfer.encode()?, audience, self.now()).map_err(CoreError::from)
    }

    async fn history_fetch_step(&mut self) -> Result<()> {
        let Some(job) = self.state.ext.history_in.clone() else {
            return Ok(());
        };
        let now = self.now();
        if now > job.until_ms {
            self.next_history_in();
            return Ok(());
        }
        match Box::pin(self.household_import(&job.message)).await {
            Ok(_) => {
                self.next_history_in();
                self.state.ext.history_wanted = false;
                self.judge_brought_keys();
                Ok(())
            }
            Err(e) if super::messaging::is_transient(&e) || e == CoreError::NotFound => {
                let failures = job.failures.saturating_add(1);
                self.state.ext.history_in = Some(HistoryIn { due_ms: now.saturating_add(backoff(failures)), failures, ..job });
                self.dirty = true;
                Err(e)
            }
            // A chunk that does not open, or content that does not
            // decode: refused and counted; a later transfer may follow.
            Err(e) => {
                self.next_history_in();
                self.drops.items_dropped += 1;
                self.last_error = Some(format!("household transfer refused: {e:?}"));
                self.dirty = true;
                Ok(())
            }
        }
    }
}

impl Client {
    /// Moves the history imported for each 1:1 this device has joined into
    /// the conversation's messages, in feed order with what it received
    /// itself, and marks it as imported. A message already here is kept as
    /// it is. From then on the imported messages are ordinary ones: they
    /// disappear at their own expiry time, and a deletion, an edit or a
    /// reaction reaches them. History of a 1:1 not joined yet waits.
    pub(super) fn merge_imported_history(&mut self) -> Result<()> {
        let mut i = 0;
        while let Some(kept) = self.state.ext.imported_history.get(i) {
            let Some(contact_id) = self.state.contacts.iter().find(|c| c.peer_ik == kept.peer_key).map(|c| c.id.clone()) else {
                i += 1;
                continue;
            };
            let kept = self.state.ext.imported_history.remove(i);
            let conversation = Self::conversation_of(&contact_id)?;
            let mut all: Vec<MessageRecord> = self.messages.conversation(conversation).cloned().collect();
            let mut ids = Vec::new();
            for mut m in kept.messages {
                if all.iter().any(|a| a.id == m.id) {
                    continue;
                }
                m.conversation = conversation;
                // Written by another version, perhaps an older one: the
                // same rules as our own pages.
                let Some(m) = super::message_store::mended(m) else {
                    self.drops.malformed += 1;
                    continue;
                };
                ids.push(m.id);
                all.push(m);
            }
            self.dirty = true;
            if ids.is_empty() {
                continue;
            }
            // Stable: what this device received keeps its order.
            all.sort_by_key(|m| m.committed_at_ms.unwrap_or(m.sent_at_ms));
            self.messages.clear_pages(conversation);
            for m in all {
                self.messages.push(m)?;
            }
            let marks = &mut self.state.ext.imported_marks;
            if let Some(mark) = marks.iter_mut().find(|m| m.conversation == conversation) {
                mark.source = kept.source;
                mark.ids.extend(ids);
                let extra = mark.ids.len().saturating_sub(MAX_TRANSFER_MESSAGES);
                mark.ids.drain(..extra);
            } else if marks.len() < MAX_TRANSFER_CONVERSATIONS {
                marks.push(ImportedMark { conversation, source: kept.source, ids });
            }
        }
        Ok(())
    }

    /// The messages of `conversation` imported from another household
    /// device and still kept here; `None` when there are none.
    #[must_use]
    pub fn imported_history_view(&self, conversation: ConversationId) -> Option<ImportedHistoryView> {
        let mark = self.state.ext.imported_marks.iter().find(|m| m.conversation == conversation)?;
        let kept: Vec<&MessageRecord> = mark.ids.iter().filter_map(|id| self.messages.find(conversation, id)).collect();
        let until_ms = kept.iter().map(|m| m.sent_at_ms).max()?;
        Some(ImportedHistoryView { source: mark.source.clone(), count: u32::try_from(kept.len()).unwrap_or(u32::MAX), until_ms })
    }
}

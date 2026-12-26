//! Epochs of the conversations and the watch entries of the slots the feed
//! connections serve (`crate::label`).

use std::collections::HashMap;
use std::ops::RangeInclusive;

use qxp_wire::body::WatchEntry;

use super::messaging::{INVITE_LIFETIME_MS, MAX_COUNTER_GAPS, MAX_LIVE_ENTRIES, OLD_EPOCH_TTL_MS};
use super::state::{CounterGap, EpochRecord, SealRef};
use super::{Client, EntryMap, Recipient};
use crate::envelope::invite_keys;
use crate::label::{self, EpochKeys};
use crate::mls::{Group, MAX_PAST_EPOCHS};
use crate::{CoreError, Result};

impl Client {
    /// Startup: drops expired invitations and unused personas, and gives
    /// every conversation the keys of its current epoch.
    pub(crate) fn load_epochs(&mut self) -> Result<()> {
        let now = self.now();
        self.state
            .invites
            .retain(|i| !i.used && i.created_ms.saturating_add(INVITE_LIFETIME_MS) > now);
        self.prune_personas();
        let ids: Vec<Vec<u8>> = self.state.groups.iter().map(|g| g.group_id.clone()).collect();
        self.state.ext.counter_gaps.retain(|g| ids.contains(&g.group_id));
        for id in ids {
            let group = Group::load(&self.provider, &id)?;
            self.ensure_epoch(&id, &group)?;
        }
        self.entry_maps.clear();
        Ok(())
    }

    /// Records the label keys of the group's current epoch if they are new.
    /// Older epochs stay (marked replaced) as long as MLS can decrypt them.
    pub(super) fn ensure_epoch(&mut self, group_id: &[u8], group: &Group) -> Result<()> {
        let epoch = group.epoch();
        let meta = self.state.groups.iter().find(|g| g.group_id == group_id).ok_or(CoreError::NotFound)?;
        if meta.epochs.iter().any(|r| r.keys.epoch == epoch) {
            return Ok(());
        }
        let keys = group.epoch_keys(&self.provider, self.slots.large_class_devices())?;
        let now = self.now();
        let epochs = &mut self.state.group_mut(group_id).ok_or(CoreError::NotFound)?.epochs;
        for old in epochs.iter_mut() {
            old.replaced_ms.get_or_insert(now);
        }
        epochs.push(EpochRecord { keys, replaced_ms: None, next_recv: std::collections::BTreeMap::new() });
        // OpenMLS keeps the secrets of MAX_PAST_EPOCHS past epochs only.
        epochs.retain(|r| r.keys.epoch.saturating_add(MAX_PAST_EPOCHS as u64) >= epoch);
        self.entry_maps.clear();
        self.dirty = true;
        Ok(())
    }

    /// The epoch of a group changed: its new keys are watched along with
    /// the old ones, and our counter restarts.
    pub(super) fn on_epoch_change(&mut self, group_id: &[u8], group: &Group) -> Result<()> {
        self.ensure_epoch(group_id, group)?;
        let meta = self.state.group_mut(group_id).ok_or(CoreError::NotFound)?;
        meta.epoch = group.epoch();
        meta.sent = 0;
        meta.pending_commit_label = None;
        self.dirty = true;
        Ok(())
    }

    /// Drops replaced epochs older than [`OLD_EPOCH_TTL_MS`], except those
    /// an own deposit still waits to be sealed again with.
    pub(super) fn prune_epochs(&mut self) {
        let now = self.now();
        let mut changed = false;
        let sealing = self.sealing_epochs();
        for g in &mut self.state.groups {
            let before = g.epochs.len();
            let id = &g.group_id;
            g.epochs.retain(|r| {
                r.replaced_ms.is_none_or(|at| now.saturating_sub(at) < OLD_EPOCH_TTL_MS)
                    || sealing.iter().any(|(s, e)| s == id && *e == r.keys.epoch)
            });
            changed |= g.epochs.len() != before;
        }
        if changed {
            self.entry_maps.clear();
            self.dirty = true;
        }
    }

    /// Message `n` of `leaf` in `epoch` was authenticated by MLS. Counters
    /// it skips are tracked: one that never comes is an item withheld from
    /// this client. Once every peer wrote in the newest epoch, the older
    /// ones are no longer watched (each peer deposits in creation order, so
    /// its old-epoch items came first).
    pub(super) fn note_counter(&mut self, group_id: &[u8], epoch: u64, leaf: u32, n: u64) -> Result<()> {
        let now = self.now();
        let Some(meta) = self.state.groups.iter_mut().find(|g| g.group_id == group_id) else {
            return Ok(());
        };
        let newest = meta.epochs.last().map(|r| r.keys.epoch);
        let Some(record) = meta.epochs.iter_mut().find(|r| r.keys.epoch == epoch) else {
            return Ok(());
        };
        let next = record.next_recv.entry(leaf).or_insert(0);
        self.dirty = true;
        if n < *next {
            self.state
                .ext
                .counter_gaps
                .retain(|g| !(g.group_id == group_id && g.epoch == epoch && g.leaf == leaf && g.n == n));
            return Ok(());
        }
        let skipped = *next..n;
        *next = n.saturating_add(1);
        let gaps = &mut self.state.ext.counter_gaps;
        let room = MAX_COUNTER_GAPS.saturating_sub(gaps.len());
        let count = n - skipped.start;
        for c in skipped.take(room) {
            gaps.push(CounterGap { group_id: group_id.to_vec(), epoch, leaf, n: c, since_ms: now, alarmed: false });
        }
        self.drops.counter_gaps_dropped += count.saturating_sub(room as u64);
        if newest == Some(epoch) {
            self.retire_epochs_before(group_id, epoch)?;
        }
        Ok(())
    }

    fn retire_epochs_before(&mut self, group_id: &[u8], epoch: u64) -> Result<()> {
        let Some(meta) = self.state.groups.iter().find(|g| g.group_id == group_id) else {
            return Ok(());
        };
        if meta.epochs.len() < 2 {
            return Ok(());
        }
        let group = Group::load(&self.provider, group_id)?;
        let own = group.own_leaf();
        let Some(newest) = meta.epochs.iter().find(|r| r.keys.epoch == epoch) else {
            return Ok(());
        };
        if !group.leaves().iter().all(|l| *l == own || newest.next_recv.contains_key(l)) {
            return Ok(());
        }
        let sealing = self.sealing_epochs();
        if let Some(meta) = self.state.group_mut(group_id) {
            let id = meta.group_id.clone();
            meta.epochs.retain(|r| r.keys.epoch >= epoch || sealing.contains(&(id.clone(), r.keys.epoch)));
        }
        self.entry_maps.clear();
        Ok(())
    }

    /// Keys of every conversation epoch and invitation, with whose they
    /// are. Used invitations are included (a second reply raises an alarm)
    /// when `with_used` is set.
    pub(crate) fn label_keys(&self, with_used: bool) -> Result<Vec<(Recipient, EpochKeys)>> {
        let mut out = Vec::new();
        for invite in self.state.invites.iter().filter(|i| with_used || !i.used) {
            out.push((Recipient::InviteReply { secret: invite.secret }, invite_keys(&invite.secret)?.reply));
        }
        for g in &self.state.groups {
            for r in &g.epochs {
                out.push((Recipient::Group { group_id: g.group_id.clone(), epoch: r.keys.epoch }, r.keys.clone()));
            }
        }
        let now = self.now();
        for g in &self.held_groups {
            for keys in g.device.watched_keys(now) {
                out.push((Recipient::HeldGroup { conversation: g.conversation, epoch: keys.epoch }, keys));
            }
        }
        for (index, keys) in self.group_watch.iter().enumerate() {
            out.push((Recipient::GroupEngine { index }, keys.clone()));
        }
        for (index, (keys, conversation)) in self.invite_keys().into_iter().enumerate() {
            out.push((Recipient::GroupInvite { conversation, index }, keys));
        }
        for (index, keys) in self.parcel_watch.iter().enumerate() {
            out.push((Recipient::Parcel { index }, keys.clone()));
        }
        for (index, keys) in self.restore_keys().into_iter().enumerate() {
            out.push((Recipient::Restore { index }, keys));
        }
        Ok(out)
    }

    /// Epochs of own deposits not sent yet, which may be sealed again.
    pub(super) fn sealing_epochs(&self) -> Vec<(Vec<u8>, u64)> {
        self.state
            .pending
            .iter()
            .filter(|p| p.sends == 0)
            .filter_map(|p| match &p.seal {
                SealRef::Group { group_id, epoch } => Some((group_id.clone(), *epoch)),
                SealRef::InviteReply { .. } | SealRef::Parcel { .. } => None,
            })
            .collect()
    }

    /// Watch entry of `keys` for `slot`.
    pub(crate) fn entry_of(&self, keys: &EpochKeys, slot: u64) -> Result<WatchEntry> {
        let (bits, prefix) = keys.entry(slot, self.slots.tag_bits(slot, keys.class))?;
        WatchEntry::new(bits, prefix).map_err(|_| CoreError::Invalid)
    }

    /// The conversation epoch or invitation whose keys made `label`.
    pub(crate) fn recipient_of(&self, label: &[u8; 32]) -> Result<Option<(Recipient, EpochKeys)>> {
        let slot = label::full_slot(label::label_slot(label), self.slot_now().saturating_add(1));
        for (recipient, keys) in self.label_keys(true)? {
            let entry = self.entry_of(&keys, slot)?;
            if WatchEntry::of_label(label, entry.bits()).is_ok_and(|e| e == entry) && keys.matches(label) {
                return Ok(Some((recipient, keys)));
            }
        }
        Ok(None)
    }

    /// Server time from which the Poste takes no deposit for the slot
    /// before `slot`: its window closed, by a margin of half a window for
    /// our clock offset (the Poste serves its entries a whole window
    /// longer).
    pub(crate) fn previous_slot_closes_at(&self, slot: u64) -> u64 {
        let margin = self.slots.rotation_window_ms() / 2;
        self.slots.live_close_ms(slot.saturating_sub(1)).saturating_add(margin)
    }

    pub(crate) fn previous_slot_closed(&self, slot: u64) -> bool {
        self.server_now_ms() >= self.previous_slot_closes_at(slot)
    }

    /// The entries of `slots`, rebuilt when an epoch or an invitation
    /// changed. Beyond [`MAX_LIVE_ENTRIES`] the oldest slots are left out
    /// (counted).
    pub(crate) fn entries_for(&mut self, slots: RangeInclusive<u64>) -> Result<&EntryMap> {
        if let Some(i) = self.entry_maps.iter().position(|m| m.slots == slots) {
            return self.entry_maps.get(i).ok_or(CoreError::State("entries"));
        }
        // The restore drops of today, in every first watch set already: a
        // set that grows after the first maintenance would set apart a
        // client that just made a contact.
        self.rejoin_targets()?;
        let keys = self.label_keys(false)?;
        let mut entries: HashMap<WatchEntry, Vec<Recipient>> = HashMap::new();
        let mut placed: u64 = 0;
        // Nothing watched: the slot range may span far back.
        let slot_range = slots.clone().rev().take(if keys.is_empty() { 0 } else { usize::MAX });
        'slots: for slot in slot_range {
            for (recipient, k) in &keys {
                let entry = self.entry_of(k, slot)?;
                if !entries.contains_key(&entry) && entries.len() >= MAX_LIVE_ENTRIES {
                    break 'slots;
                }
                entries.entry(entry).or_default().push(recipient.clone());
                placed += 1;
            }
        }
        let span = slots.end().saturating_sub(*slots.start()).saturating_add(1);
        let wanted = span.saturating_mul(keys.len() as u64);
        let left_out = usize::try_from(wanted.saturating_sub(placed)).unwrap_or(usize::MAX);
        if left_out > 0 {
            self.last_error = Some("more watch entries than one feed connection holds: the oldest slots are not watched".into());
        }
        // Two connections at most, one range each, plus the one being
        // replaced.
        if self.entry_maps.len() >= 3 {
            self.entry_maps.remove(0);
        }
        self.entry_maps.push(EntryMap { slots, entries, left_out });
        self.entry_maps.last().ok_or(CoreError::State("entries"))
    }

    /// Keys behind `recipient`, if still held.
    pub(crate) fn keys_of(&self, recipient: &Recipient) -> Result<Option<EpochKeys>> {
        Ok(match recipient {
            Recipient::InviteReply { secret } => Some(invite_keys(secret)?.reply),
            Recipient::Group { group_id, epoch } => self
                .state
                .groups
                .iter()
                .find(|g| &g.group_id == group_id)
                .and_then(|g| g.epochs.iter().find(|r| r.keys.epoch == *epoch))
                .map(|r| r.keys.clone()),
            Recipient::HeldGroup { conversation, epoch } => self
                .held_groups
                .iter()
                .find(|g| g.conversation == *conversation)
                .and_then(|g| g.device.watched_keys(self.now()).into_iter().find(|k| k.epoch == *epoch)),
            Recipient::GroupEngine { index } => self.group_watch.get(*index).cloned(),
            Recipient::GroupInvite { conversation, index } => {
                self.invite_keys().into_iter().nth(*index).filter(|(_, c)| c == conversation).map(|(k, _)| k)
            }
            Recipient::Restore { index } => self.restore_keys().into_iter().nth(*index),
            Recipient::Parcel { index } => self.parcel_watch.get(*index).cloned(),
        })
    }

    /// Label keys of the group's current epoch.
    pub(super) fn current_keys(&mut self, group_id: &[u8], group: &Group) -> Result<EpochKeys> {
        self.ensure_epoch(group_id, group)?;
        let epoch = group.epoch();
        self.state
            .groups
            .iter()
            .find(|g| g.group_id == group_id)
            .and_then(|g| g.epochs.iter().find(|r| r.keys.epoch == epoch))
            .map(|r| r.keys.clone())
            .ok_or(CoreError::NotFound)
    }
}

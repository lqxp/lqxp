//! A linked device in the user's conversations.
//! The device of the account offers each 1:1 and each group whose
//! per-group contact key it holds; the new device asks for a leaf key
//! in each, gets it certified under that conversation's key (an ordinary
//! device of the same member), and sends a KeyPackage. The device of the
//! account adds it to each conversation in a commit of its own, at a
//! random time within [`ADD_JITTER_MS`] of the request, drawn for that
//! conversation alone, so that contacts in two 1:1s, or members of two
//! groups, cannot match the add times. It then sends the device, through
//! the household, the 1:1's Welcome with its key-transparency state, or
//! the group's invitation once the feed ordered the commit. A revoked
//! device is removed from every group it was added to.
//!
//! What a member sees: the member it knows gets one more device under
//! the same per-conversation key. The new leaf key is drawn for this
//! conversation only and its certificate names this conversation only, so
//! nothing ties the member of one conversation to the member of another.
//! The group policy applies as for any add (adding one's own device needs
//! no right; the cap counts people; the device cap of the group holds).

use serde::{Deserialize, Serialize};

use super::groups::conversation_of_group;
use super::maintenance::{backoff, random_in};
use super::Client;
use crate::bundle::{self, Audience, BundleKind, ReplicaCount, ReplicaIndex};
use crate::household::enrol::{GroupId, KeyPackageEntry, Payload, WelcomeEntry, ADD_JITTER_MS};
use crate::household::group::{DeviceGroup, DeviceLeaf};
use crate::household::sync::HISTORY_DAYS;
use crate::household::sync::SyncMessage;
use crate::model::ConversationId;
use crate::{CoreError, Result};

/// An add of a household device to a 1:1 or a group, waiting for its
/// time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAdd {
    pub conversation: ConversationId,
    pub key_package: Vec<u8>,
    pub due_ms: u64,
    pub failures: u32,
    /// A 1:1 whose commit is made: its Welcome, still to send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome: Option<Vec<u8>>,
    /// The device added (`SHA-256` of its household key), for the 1:1's
    /// catch-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<[u8; 32]>,
}

/// A group invitation a household device waits to join with: its fetch
/// failed (chunks not reachable yet, no network), so it is tried again with
/// the same leaf until it works or `until_ms` passes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteIn {
    pub name: String,
    pub invitation: Vec<u8>,
    pub due_ms: u64,
    pub failures: u32,
    pub until_ms: u64,
}

/// A household device the device of the account added to a 1:1: a
/// message of that 1:1 from `before_epoch` or earlier, stored until
/// `until_ms` (the history's retention), goes to it in a catch-up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectAdd {
    pub group_id: Vec<u8>,
    pub peer: [u8; 32],
    pub device: [u8; 32],
    pub before_epoch: u64,
    pub until_ms: u64,
}

/// Most invitations waiting (one per group).
const MAX_INVITES_IN: usize = 1_024;
/// An invitation is tried for a day, as long as its Welcome is kept.
const INVITE_RETRY_MS: u64 = 24 * 3_600_000;

/// Most adds waiting (one per conversation and device).
const MAX_GROUP_ADDS: usize = 2_048;
/// Welcomes are kept on the Poste for a day.
const WELCOME_TTL_HOURS: u16 = 24;

impl Client {
    /// Device of the account: plans the add of each KeyPackage of
    /// `entries` to its 1:1 or to its group, each at its own random time.
    /// A KeyPackage for a conversation it cannot add to (a group whose key
    /// it does not hold, or none of its own), or one planned already, is
    /// left out.
    pub(super) fn plan_household_adds(&mut self, entries: Vec<KeyPackageEntry>, device: Option<[u8; 32]>) {
        let now = self.now();
        let delay = self.config.household_add_delay_ms.unwrap_or((0, ADD_JITTER_MS));
        for e in entries {
            let raw = e.group_id.as_bytes();
            let conversation = match self.state.contacts.iter().find(|c| c.group_id == raw) {
                Some(c) => match Self::conversation_of(&c.id) {
                    Ok(id) => id,
                    Err(_) => continue,
                },
                None => {
                    let group = conversation_of_group(raw);
                    if !self.is_group(group) || self.held(group).is_ok_and(|g| g.contact_key.is_empty()) {
                        continue;
                    }
                    group
                }
            };
            let adds = &self.state.ext.group_adds;
            if adds.iter().any(|a| a.conversation == conversation && a.key_package == e.key_package) {
                continue;
            }
            if adds.len() >= MAX_GROUP_ADDS {
                self.last_error = Some("too many household adds waiting".into());
                continue;
            }
            let due_ms = now.saturating_add(random_in(delay));
            self.state.ext.group_adds.push(GroupAdd { conversation, key_package: e.key_package, due_ms, failures: 0, welcome: None, device });
            self.dirty = true;
        }
    }

    pub(super) fn group_adds_due_at(&self, due: &mut impl FnMut(u64)) {
        self.state.ext.group_adds.iter().for_each(|a| due(a.due_ms));
        self.state.ext.group_invites_in.iter().for_each(|i| due(i.due_ms));
        if !self.state.ext.group_invites_due.is_empty() {
            due(self.now());
        }
    }

    /// Household step of the device of the account: commits the adds that
    /// are due, and sends the invitations of those the feed ordered.
    pub(super) async fn household_groups_step(&mut self, group: &mut DeviceGroup, leaf: &DeviceLeaf) -> Result<()> {
        let now = self.now();
        let due: Vec<GroupAdd> = self.state.ext.group_adds.iter().filter(|a| a.due_ms <= now).cloned().collect();
        let mut result = Ok(());
        for add in due {
            self.state.ext.group_adds.retain(|a| *a != add);
            self.dirty = true;
            let outcome = if self.is_group(add.conversation) {
                let added = Box::pin(self.add_group_members(add.conversation, std::slice::from_ref(&add.key_package))).await;
                added.map(|()| self.state.ext.group_invites_due.push(add.conversation)).map_err(|e| (e, None))
            } else {
                Box::pin(self.add_to_direct(group, leaf, &add)).await
            };
            let Err((e, welcome)) = outcome else {
                continue;
            };
            if super::messaging::is_transient(&e) || matches!(e, CoreError::Conflict(_) | CoreError::State(_)) {
                // A commit of ours in flight, or no network: later.
                let failures = add.failures.saturating_add(1);
                self.state.ext.group_adds.push(GroupAdd { due_ms: now.saturating_add(backoff(failures)), failures, welcome, ..add });
            } else {
                self.last_error = Some(format!("household device not added: {e:?}"));
                result = result.and(Err(e));
            }
        }
        let waiting = std::mem::take(&mut self.state.ext.group_invites_due);
        for conversation in waiting {
            let Ok(held) = self.held(conversation) else {
                continue;
            };
            if held.invitations.is_empty() {
                // Not ordered yet (or lost to a concurrent commit, and made
                // again by the group's own retry).
                self.state.ext.group_invites_due.push(conversation);
                continue;
            }
            let name = held.name.clone();
            let invitations = self.group_invitations(conversation)?;
            for invitation in invitations {
                let message = SyncMessage::GroupInvite { name: name.clone(), invitation }.encode()?;
                if let Err(e) = self.household_send(group, leaf, &message).await {
                    result = result.and(Err(e));
                }
            }
        }
        result
    }

    /// Device of the account: adds the household device to the 1:1 of
    /// `add` (unless its commit is made already), then sends it the
    /// Welcome with the key-transparency state, and later the chat flags.
    /// A failure after the commit gives back the Welcome, so that a retry
    /// only sends it.
    async fn add_to_direct(&mut self, group: &mut DeviceGroup, leaf: &DeviceLeaf, add: &GroupAdd) -> std::result::Result<(), (CoreError, Option<Vec<u8>>)> {
        let contact_id = add.conversation.to_text();
        let welcome = match &add.welcome {
            Some(w) => w.clone(),
            None => {
                let before = self.state.groups.iter().find(|g| g.contact_id == contact_id).map(|g| g.epoch);
                let welcome = self.household_add_device(&contact_id, &add.key_package).await.map_err(|e| (e, None))?;
                if let (Some(device), Some(before)) = (add.device, before) {
                    self.note_direct_add(&contact_id, device, before);
                }
                welcome
            }
        };
        self.send_direct_welcome(group, leaf, &contact_id, &welcome).await.map_err(|e| (e, Some(welcome)))?;
        if let Some(device) = add.device {
            let peer = self.state.contacts.iter().find(|c| c.id == contact_id).map(|c| c.peer_ik);
            if let Some(peer) = peer {
                self.plan_history_catch_up(peer, device);
            }
        }
        Ok(())
    }

    /// Device of the account: keeps, for the retention of the history,
    /// that `device` was added to the 1:1 `contact_id` by a commit on epoch
    /// `before` ([`Self::note_late_message`]).
    fn note_direct_add(&mut self, contact_id: &str, device: [u8; 32], before: u64) {
        let Some(contact) = self.state.contacts.iter().find(|c| c.id == contact_id) else {
            return;
        };
        let (group_id, peer) = (contact.group_id.clone(), contact.peer_ik);
        let now = self.now();
        let until_ms = now.saturating_add(HISTORY_DAYS * 86_400_000);
        let adds = &mut self.state.ext.direct_adds;
        adds.retain(|a| a.until_ms > now && !(a.group_id == group_id && a.device == device));
        if adds.len() < MAX_GROUP_ADDS {
            adds.push(DirectAdd { group_id, peer, device, before_epoch: before, until_ms });
        }
        self.dirty = true;
    }

    /// Device of the account, on a 1:1 message stored from `epoch`: one
    /// written in or before the epoch a household device was added from
    /// (a contact that wrote before it read the add, even long after) is
    /// one that device cannot read, so that 1:1 goes to it again in a
    /// catch-up. Only this device, which still reads that epoch, can.
    pub(super) fn note_late_message(&mut self, group_id: &[u8], epoch: u64) {
        if self.state.ext.direct_adds.is_empty() || !self.household_authority() {
            return;
        }
        let now = self.now();
        let before = self.state.ext.direct_adds.len();
        self.state.ext.direct_adds.retain(|a| a.until_ms > now);
        if self.state.ext.direct_adds.len() != before {
            self.dirty = true;
        }
        let late: Vec<([u8; 32], [u8; 32])> =
            self.state.ext.direct_adds.iter().filter(|a| a.group_id == group_id && epoch <= a.before_epoch).map(|a| (a.peer, a.device)).collect();
        for (peer, device) in late {
            self.plan_history_catch_up(peer, device);
        }
    }

    async fn send_direct_welcome(&mut self, group: &mut DeviceGroup, leaf: &DeviceLeaf, contact_id: &str, welcome: &[u8]) -> Result<()> {
        let raw = self.state.contacts.iter().find(|c| c.id == contact_id).map(|c| c.group_id.clone()).ok_or(CoreError::NotFound)?;
        let group_id = GroupId::from_bytes(raw.as_slice().try_into().map_err(|_| CoreError::Invalid)?);
        let transparency = self.household_transparency(contact_id)?;
        let now = self.now();
        let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: WELCOME_TTL_HOURS };
        let sealed = bundle::seal(BundleKind::Welcome, welcome, audience, now)?;
        bundle::upload(self, &sealed).await?;
        let entry = WelcomeEntry { group_id, welcome: sealed.carried(ReplicaIndex::new(0))? };
        self.household_send(group, leaf, &transparency).await?;
        self.household_send(group, leaf, &Payload::Welcomes(vec![entry]).encode()?).await?;
        // The flags of the conversation it joins, after it.
        self.household_live.flags_changed = true;
        Ok(())
    }

    /// Household device: keeps an invitation of the device of the account
    /// to a group it asked a leaf for, to join with it at once and again
    /// after a failure. An invitation for another device, for a group it
    /// holds or waits to join already (a replay), changes nothing.
    pub(super) fn take_group_invite(&mut self, name: &str, invitation: &[u8]) -> Result<()> {
        let group_id = invitation.get(..32).ok_or(CoreError::Invalid)?;
        let gid = GroupId::from_bytes(group_id.try_into().map_err(|_| CoreError::Invalid)?);
        let waiting = &self.state.ext.group_invites_in;
        if self.is_group(conversation_of_group(group_id))
            || self.enrollee.as_ref().is_none_or(|e| e.leaf(&gid).is_none())
            || waiting.iter().any(|i| i.invitation.get(..32) == Some(group_id))
        {
            return Ok(());
        }
        if waiting.len() >= MAX_INVITES_IN {
            return Err(CoreError::TooLarge);
        }
        let now = self.now();
        let (name, invitation) = (name.to_owned(), invitation.to_vec());
        self.state.ext.group_invites_in.push(InviteIn { name, invitation, due_ms: now, failures: 0, until_ms: now.saturating_add(INVITE_RETRY_MS) });
        self.dirty = true;
        Ok(())
    }

    /// Household step of a household device: joins with the invitations
    /// that are due. A network error or a chunk not there yet tries again
    /// later with the same leaf; any other failure, or a day of them,
    /// drops the invitation and its leaf.
    pub(super) async fn group_invites_in_step(&mut self) -> Result<()> {
        let now = self.now();
        let due: Vec<InviteIn> = self.state.ext.group_invites_in.iter().filter(|i| i.due_ms <= now).cloned().collect();
        let mut result = Ok(());
        for invite in due {
            self.state.ext.group_invites_in.retain(|i| *i != invite);
            self.dirty = true;
            let Err(e) = Box::pin(self.join_with_invite(&invite)).await else {
                continue;
            };
            if (super::messaging::is_transient(&e) || e == CoreError::NotFound) && now < invite.until_ms {
                let failures = invite.failures.saturating_add(1);
                self.state.ext.group_invites_in.push(InviteIn { due_ms: now.saturating_add(backoff(failures)), failures, ..invite });
            } else {
                let gid = invite.invitation.get(..32).and_then(|g| <[u8; 32]>::try_from(g).ok()).map(GroupId::from_bytes);
                if let Some(leaf) = gid.and_then(|g| self.enrollee.as_mut().and_then(|en| en.take_leaf(&g))) {
                    let _ = leaf.erase(&self.provider);
                    self.save_enrolment()?;
                }
                self.last_error = Some(format!("group invitation from the household dropped: {e:?}"));
                result = result.and(Err(e));
            }
        }
        result
    }

    /// Joins with the leaf asked for the group, which leaves the enrolment
    /// only once the join worked: a failed one keeps it for the next try.
    async fn join_with_invite(&mut self, invite: &InviteIn) -> Result<()> {
        let group_id: [u8; 32] = invite.invitation.get(..32).and_then(|g| g.try_into().ok()).ok_or(CoreError::Invalid)?;
        let gid = GroupId::from_bytes(group_id);
        if self.is_group(conversation_of_group(&group_id)) {
            return Ok(());
        }
        let leaf = self.enrollee.as_ref().and_then(|e| e.leaf(&gid)).ok_or(CoreError::State("no leaf asked for"))?;
        leaf.store(&self.provider)?;
        let copy = DeviceLeaf::restore(&self.provider, leaf.signature_public(), leaf.identity().to_vec())?;
        Box::pin(self.join_group_as(&invite.invitation, &invite.name, copy, Vec::new())).await?;
        if let Some(e) = self.enrollee.as_mut() {
            drop(e.take_leaf(&gid));
        }
        self.save_enrolment()
    }

    /// Device of the account: removes a revoked device's leaf from a group.
    pub(super) async fn remove_group_device(&mut self, group_id: &GroupId, key_hash: &[u8; 32]) -> Result<()> {
        let conversation = conversation_of_group(group_id.as_bytes());
        let i = self.held_index(conversation)?;
        let today = self.today();
        let Client { provider, held_groups, .. } = self;
        let out = held_groups[i].device.remove_own_device(provider, key_hash, today).map_err(super::groups::group_error)?;
        Box::pin(self.send_commit(conversation, out, None)).await
    }
}

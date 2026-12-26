//! A 1:1 brought back from the 24 words as a contact-key rotation the
//! contact checks in key transparency.
//!
//! Our contact key in a 1:1 is drawn at random, so a device restored from
//! the backup cannot sign with it and no commit signed by it can announce
//! a new one. The backup keeps the conversation id, its KT key and both
//! sides' generations. The restored device draws a new contact key, logs
//! it as our next generation, and asks under
//! [`restore::request_drop_to`] (the contact's side) for its KeyPackage to replace our lost
//! leaves. The contact accepts only when its walk of our series ends at
//! that key (the log is what authenticates the request once the old key
//! is gone), commits the Remove of every leaf of our side and the Add of
//! the new one, raises `contact-key-changed` and answers under
//! [`restore::reply_drop`] with the Welcome.
//!
//! Whoever holds the invitation key can do the same; our devices that
//! still exist see a generation they never made (`contact-key-conflict`).

use serde::{Deserialize, Serialize};

use super::direct::OwnCommit;
use super::messaging::{msg_to_ref, ref_to_msg, COMMIT_MAX_READS, OBJECT_TTL_HOURS};
use super::parcel::ReceivedParcel;
use super::state::{Contact, ContactState, GroupMeta};
use super::{Client, ClientEvent};
use crate::label::EpochKeys;
use crate::backup::BackupContact;
use crate::envelope::{open_object, seal_object};
use crate::household::enrol::GroupId;
use crate::household::post::Parcel;
use crate::household::restore::{reply_drop, request_drop_to};
use crate::mls::{validate_key_package, CheckedWelcome, Group, PairKeys};
use crate::proto;
use crate::translog::{KtChain, KtRole};
use crate::{kdf, CoreError, Result};

/// Restore requests kept until the contact's entry is in the map.
const MAX_WAITING_REQUESTS: usize = 16;
/// First wait before a request whose key is not in the map is checked
/// again; it doubles up to an hour, and the request is dropped after two
/// days (its label is not watched beyond).
const WAIT_FIRST_MS: u64 = 5_000;
const WAIT_MAX_MS: u64 = 3_600_000;
const WAIT_LIMIT_MS: u64 = 2 * 86_400_000;

/// A restore request read, whose key the map does not hold yet.
pub(crate) struct WaitingRestore {
    contact_id: String,
    key_package: Vec<u8>,
    since: u64,
    next_at: u64,
    delay: u64,
}

/// A restore this device asked for, waiting for the contact's Welcome.
#[derive(Clone, Serialize, Deserialize)]
pub struct Rejoin {
    pub peer_key: [u8; 32],
    /// Our new contact key (a persona of this device).
    pub persona: [u8; 32],
    /// Label keys of the contact's answer.
    pub reply: EpochKeys,
}

/// A restore of the contact's side we committed, applied once the feed
/// orders the commit.
#[derive(Clone, Serialize, Deserialize)]
pub struct AcceptedRestore {
    pub group_id: Vec<u8>,
    pub contact_key: [u8; 32],
}

impl Client {
    /// Asks the contact `peer_key` of a restored backup to take us back in
    /// the 1:1: logs a new contact key as our next generation and sends
    /// the request. The conversation comes back when the contact answers
    /// (maintenance reads the answer).
    pub async fn rejoin(&mut self, peer_key: &[u8; 32]) -> Result<()> {
        let contact = self.state.ext.restored_contacts.iter().find(|c| c.peer_key == *peer_key).cloned().ok_or(CoreError::NotFound)?;
        let kt = contact.kt.clone().ok_or(CoreError::State("no key transparency in the backup for this contact"))?;
        let role = KtRole::from_code(kt.role).ok_or(CoreError::Invalid)?;
        if self.state.ext.rejoins.iter().any(|r| r.peer_key == *peer_key) {
            return Err(CoreError::State("a restore is already asked for"));
        }
        let persona = self.persona_for_rejoin()?;
        let generation = u32::try_from(kt.own.len()).map_err(|_| CoreError::Invalid)?;
        if let Err(e) = self.kt_log_generation(&kt.key, role, generation, &persona).await {
            self.forget_rejoin_persona(&persona);
            return Err(e);
        }
        let key_package = self.personas.get(&persona).ok_or(CoreError::State("persona"))?.key_package(&self.provider)?;
        let sealed = seal_object(&key_package)?;
        self.object_put(&sealed, OBJECT_TTL_HOURS, COMMIT_MAX_READS).await?;
        let group_id = GroupId::from_bytes(kt.group_id);
        let keys = request_drop_to(&group_id, role.peer(), self.today())?;
        let reply = reply_drop(&group_id, &key_package)?;
        self.state.ext.rejoins.push(Rejoin { peer_key: *peer_key, persona, reply });
        self.entry_maps.clear();
        self.dirty = true;
        self.kt.restores_asked += 1;
        self.post_parcel(&Parcel { keys, payload: proto::encode(&ref_to_msg(&sealed.reference)) }).await
    }

    /// Keys of the restore requests watched and of the answers we wait
    /// for, in that order.
    pub(crate) fn restore_keys(&self) -> Vec<EpochKeys> {
        self.restore_drops.iter().map(|(k, _)| k.clone()).chain(self.state.ext.rejoins.iter().map(|r| r.reply.clone())).collect()
    }

    /// The restore request keys watched on the feed: today's and
    /// yesterday's of every 1:1 we can check in key transparency, on our
    /// side only (the answers we wait for are watched from the state). A
    /// device joined from the household does not watch them: its set grows
    /// by no entry shared with our other devices.
    pub(super) fn rejoin_targets(&mut self) -> Result<()> {
        let before = std::mem::take(&mut self.restore_drops);
        let today = self.today();
        for k in self.state.ext.kt.iter().filter(|k| !k.joined) {
            let Some(group_id) = self.state.contacts.iter().find(|c| c.id == k.contact_id).and_then(|c| <[u8; 32]>::try_from(c.group_id.as_slice()).ok()) else {
                continue;
            };
            for day in [today, today.saturating_sub(1)] {
                self.restore_drops.push((request_drop_to(&GroupId::from_bytes(group_id), k.role, day)?, k.contact_id.clone()));
            }
        }
        if self.restore_drops != before {
            self.entry_maps.clear();
        }
        Ok(())
    }

    /// Takes the restore requests and answers out of the parcels received;
    /// the others stay for [`Self::take_parcels`].
    fn take_restore_parcels(&mut self) -> Vec<ReceivedParcel> {
        let ours = |p: &ReceivedParcel| {
            self.restore_drops.iter().any(|(k, _)| k.matches(&p.label)) || self.state.ext.rejoins.iter().any(|r| r.reply.matches(&p.label))
        };
        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.parcels).into_iter().partition(|p| ours(p));
        self.parcels = rest;
        mine
    }

    /// When [`Self::rejoin_targets`] and [`Self::rejoin_due`] have work: a
    /// conversation whose restore keys are not watched yet (a new day is
    /// the midnight deadline of the refills), a restore parcel, a request
    /// waiting for its next try.
    pub(super) fn rejoin_due_at(&self, due: &mut impl FnMut(u64)) {
        let now = self.now();
        let checked = self
            .state
            .ext
            .kt
            .iter()
            .filter(|k| !k.joined)
            .filter(|k| self.state.contacts.iter().any(|c| c.id == k.contact_id && c.group_id.len() == 32))
            .count();
        if self.restore_drops.len() != 2 * checked {
            due(now);
        }
        let ours = |p: &ReceivedParcel| {
            self.restore_drops.iter().any(|(k, _)| k.matches(&p.label)) || self.state.ext.rejoins.iter().any(|r| r.reply.matches(&p.label))
        };
        if self.parcels.iter().any(ours) {
            due(now);
        }
        self.restore_waiting.iter().for_each(|w| due(w.next_at));
    }

    /// Maintenance step: answers the restore requests whose key is in the
    /// map, and joins the conversations whose answer came.
    pub(super) async fn rejoin_due(&mut self) -> Result<()> {
        let mut result = Ok(());
        let now = self.now();
        let mut waiting = Vec::new();
        for parcel in self.take_restore_parcels() {
            let fetched = match self.state.ext.rejoins.iter().position(|r| r.reply.matches(&parcel.label)) {
                Some(at) => self.rejoin_answered(at, &parcel.payload).await.map(|()| None),
                None => match self.restore_drops.iter().find(|(k, _)| k.matches(&parcel.label)).map(|(_, c)| c.clone()) {
                    Some(contact_id) => self.fetch_object_ref(&parcel.payload).await.map(|kp| Some((contact_id, kp))),
                    None => Ok(None),
                },
            };
            match fetched {
                Ok(Some((contact_id, key_package))) => {
                    waiting.push(WaitingRestore { contact_id, key_package, since: now, next_at: now, delay: WAIT_FIRST_MS });
                }
                Ok(None) => {}
                Err(e) => result = Err(self.restore_refused(e)),
            }
        }
        waiting.extend(std::mem::take(&mut self.restore_waiting));
        for mut w in waiting {
            if w.next_at > now {
                self.restore_waiting.push(w);
                continue;
            }
            match self.restore_requested(&w.contact_id, &w.key_package).await {
                Ok(true) => {}
                Ok(false) if now.saturating_sub(w.since) < WAIT_LIMIT_MS && self.restore_waiting.len() < MAX_WAITING_REQUESTS => {
                    self.kt.restores_delayed += 1;
                    w.next_at = now + w.delay;
                    w.delay = (w.delay * 2).min(WAIT_MAX_MS);
                    self.restore_waiting.push(w);
                }
                Ok(false) => self.kt.restores_refused += 1,
                Err(e) => result = Err(self.restore_refused(e)),
            }
        }
        result
    }

    fn restore_refused(&mut self, e: CoreError) -> CoreError {
        self.kt.restores_refused += 1;
        self.last_error = Some(format!("restore not taken: {e}"));
        e
    }

    /// The object a parcel points to, opened.
    async fn fetch_object_ref(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let reference = msg_to_ref(&proto::decode(payload)?)?;
        let (class, content) = self.object_get(&reference.id, &reference.read_cap).await?;
        open_object(&reference, class, &content)
    }

    /// The contact's side asks to replace its leaves by a restored device.
    /// `Ok(false)`: its key is not in the map yet, ask again later.
    async fn restore_requested(&mut self, contact_id: &str, key_package: &[u8]) -> Result<bool> {
        let (kp, identity) = validate_key_package(&self.provider, key_package)?;
        if identity.role != crate::identity::ROLE_AUTHORITY {
            return Err(CoreError::UntrustedKey);
        }
        match self.kt_restore_logged(contact_id, &identity.ik_public).await? {
            KtChain::Proven => {}
            KtChain::Behind => return Ok(false),
            KtChain::Mismatch(_) | KtChain::Ahead => return Err(CoreError::UntrustedKey),
        }
        let contact = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
        let group_id = contact.group_id.clone();
        let peer = contact.peer_ik;
        let group = Group::load(&self.provider, &group_id)?;
        let (peer_before, own_before, peer_since) = self.rotated_keys(contact_id);
        let own = self.own_key_for(contact_id)?;
        let keys = PairKeys { peer: &peer, own: Some(&own), peer_before: &peer_before, own_before: &own_before, peer_since, today: self.today() };
        let lost = group.peer_leaves(&keys);
        let welcome = self
            .commit_own_leaf(contact_id, OwnCommit::Restore(Box::new(kp), lost))
            .await?
            .ok_or(CoreError::Invalid)?;
        self.state.ext.accepted_restores.retain(|a| a.group_id != group_id);
        self.state.ext.accepted_restores.push(AcceptedRestore { group_id: group_id.clone(), contact_key: identity.ik_public });
        self.dirty = true;
        let sealed = seal_object(&welcome)?;
        self.object_put(&sealed, OBJECT_TTL_HOURS, COMMIT_MAX_READS).await?;
        let raw_id = <[u8; 32]>::try_from(group_id.as_slice()).map_err(|_| CoreError::Invalid)?;
        let keys = reply_drop(&GroupId::from_bytes(raw_id), key_package)?;
        self.kt.restores_accepted += 1;
        self.post_parcel(&Parcel { keys, payload: proto::encode(&ref_to_msg(&sealed.reference)) }).await?;
        Ok(true)
    }

    /// Our commit replacing the contact's leaves was ordered: the contact
    /// talks with its new key from now on.
    pub(super) fn restore_merged(&mut self, group_id: &[u8]) -> Result<()> {
        let Some(at) = self.state.ext.accepted_restores.iter().position(|a| a.group_id == group_id) else {
            return Ok(());
        };
        let accepted = self.state.ext.accepted_restores.remove(at);
        self.dirty = true;
        self.old_epochs_lost(group_id);
        self.peer_restored(group_id, accepted.contact_key)
    }

    /// The contact's Welcome came: join with the new contact key.
    async fn rejoin_answered(&mut self, at: usize, payload: &[u8]) -> Result<()> {
        let rejoin = self.state.ext.rejoins[at].clone();
        let contact = self
            .state
            .ext
            .restored_contacts
            .iter()
            .find(|c| c.peer_key == rejoin.peer_key)
            .cloned()
            .ok_or(CoreError::NotFound)?;
        let kt = contact.kt.clone().ok_or(CoreError::Invalid)?;
        let welcome = self.fetch_object_ref(payload).await?;
        let checked = CheckedWelcome::new(&self.provider, &welcome, self.today())?;
        let device_id = self.personas.get(&rejoin.persona).ok_or(CoreError::State("persona"))?.record.device_id;
        let peer = *kt.peer.last().ok_or(CoreError::Invalid)?;
        let ours = |id: &crate::identity::VerifiedIdentity| id.ik_public == rejoin.persona && id.device_id == device_id;
        if checked.group_id() != kt.group_id
            || checked.members.len() != 2
            || !checked.members.iter().any(|(_, id)| ours(id))
            || !checked.members.iter().any(|(_, id)| kdf::ct_eq(&id.ik_public, &peer))
        {
            return Err(CoreError::UntrustedKey);
        }
        let role = KtRole::from_code(kt.role).ok_or(CoreError::Invalid)?;
        let group = checked.join(&self.provider)?;
        let group_id = group.id();
        let contact_id = super::messaging::message_id(&kdf::random()?);
        let now = self.now();
        self.approve_brought_key(&contact_id, &peer, kt.peer.len());
        self.state.contacts.push(Contact {
            id: contact_id.clone(),
            group_id: group_id.clone(),
            peer_ik: peer,
            display_name: contact.display_name.clone(),
            verified: false,
            state: ContactState::Active,
            created_ms: now,
        });
        self.state.groups.push(GroupMeta {
            group_id: group_id.clone(),
            contact_id: contact_id.clone(),
            epoch: group.epoch(),
            sent: 0,
            pending_commit_label: None,
            msgs_since_update: 0,
            last_update_ms: now,
            seen_ids: std::collections::VecDeque::new(),
            epochs: Vec::new(),
        });
        for p in self.state.ext.personas.iter_mut() {
            if super::personas::decode_record(p).is_ok_and(|r| r.identity_public == rejoin.persona) {
                p.contact = Some(contact_id.clone());
            }
        }
        let mut own = kt.own.clone();
        own.push(rejoin.persona);
        self.kt_track_restored(&contact_id, &kt.key, role, own, kt.peer.clone())?;
        self.state.ext.rejoins.remove(at);
        self.state.ext.restored_contacts.retain(|c| c.peer_key != rejoin.peer_key);
        self.ensure_epoch(&group_id, &group)?;
        self.entry_maps.clear();
        self.dirty = true;
        self.kt.restores_joined += 1;
        self.push_event(ClientEvent::ContactAdded { contact_id });
        Ok(())
    }

    /// The contacts of a restored backup this device can ask to rejoin.
    #[must_use]
    pub fn rejoinable(&self) -> Vec<BackupContact> {
        self.state.ext.restored_contacts.iter().filter(|c| c.kt.is_some()).cloned().collect()
    }

    /// [`Self::rejoin`] for every contact of the restored backup not asked
    /// yet; returns how many requests went out. Stops at the first error.
    pub async fn rejoin_all(&mut self) -> Result<usize> {
        let keys: Vec<[u8; 32]> = self
            .rejoinable()
            .iter()
            .map(|c| c.peer_key)
            .filter(|k| !self.state.ext.rejoins.iter().any(|r| r.peer_key == *k))
            .collect();
        for key in &keys {
            self.rejoin(key).await?;
        }
        Ok(keys.len())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::{BTreeMap, HashSet, VecDeque};

    use super::*;
    use crate::client::bench;
    use crate::client::state::EpochRecord;
    use crate::label::Class;
    use qxp_wire::body::WatchEntry;

    const GROUP: [u8; 32] = [5; 32];
    const SLOT: u64 = 489_240;

    /// A device of side `role` in the 1:1 `GROUP`; `joined`: it came from
    /// the household. The keys are fixed, so the 14-bit tags are too.
    fn side(role: KtRole, joined: bool) -> Client {
        let mut c = bench::client().unwrap();
        let now = c.now();
        c.state.contacts.push(Contact {
            id: "contact".into(),
            group_id: GROUP.to_vec(),
            peer_ik: [role.code(); 32],
            display_name: String::new(),
            verified: false,
            state: ContactState::Active,
            created_ms: now,
        });
        c.state.groups.push(GroupMeta {
            group_id: GROUP.to_vec(),
            contact_id: "contact".into(),
            epoch: 1,
            sent: 0,
            pending_commit_label: None,
            msgs_since_update: 0,
            last_update_ms: now,
            seen_ids: VecDeque::new(),
            epochs: vec![EpochRecord { keys: EpochKeys::from_secrets(1, Class::Small, [1; 32], [2; 32], [3; 32]), replaced_ms: None, next_recv: BTreeMap::new() }],
        });
        let (own, peer) = (vec![[role.peer().code(); 32]], vec![[role.code(); 32]]);
        if joined {
            c.kt_track_joined("contact", &[9; 32], role, own, peer).unwrap();
        } else {
            c.kt_track_restored("contact", &[9; 32], role, own, peer).unwrap();
        }
        c
    }

    fn since(c: &Client) -> Option<u32> {
        c.state.ext.kt[0].peer_since
    }

    /// The stored index of the last restore: a rotation leaves it, a
    /// restore moves it to the new key, and it goes through the stored
    /// form.
    #[test]
    fn the_index_of_the_last_restore_is_stored() {
        let mut c = side(KtRole::Inviter, false);
        let k0 = c.state.ext.kt[0].peer_keys[0];
        assert_eq!(since(&c), Some(0));
        c.peer_rotated(&GROUP, Some([21; 32])).unwrap();
        assert_eq!((since(&c), c.rotated_keys("contact").0, c.rotated_keys("contact").2), (Some(0), vec![k0], 0));
        c.peer_restored(&GROUP, [22; 32]).unwrap();
        c.peer_rotated(&GROUP, Some([23; 32])).unwrap();
        assert_eq!(since(&c), Some(2));
        let json = serde_json::to_value(&c.state.ext.kt[0]).unwrap();
        assert_eq!(json["peer_since"], 2);
        c.state.ext.kt[0] = serde_json::from_value(json).unwrap();
        let (before, _, at) = c.rotated_keys("contact");
        assert_eq!((before, at), (vec![k0, [21; 32], [22; 32]], 2));
    }

    /// Frozen form of the index: absent, 0, N and beyond the list, with the
    /// earlier keys each accepts, and written back as it was read.
    #[test]
    fn the_stored_forms_of_the_index_are_frozen() {
        const FIXTURE: &str = include_str!("../../tests/data/v1/kt-peer-since-v1.json");
        assert_eq!(kdf::sha256(&[FIXTURE.as_bytes()]).map(|b| format!("{b:02x}")).concat(), "03d10eefbab53708dbc16968baaa2360ecdb3fc90785a2c021cd7425c6873592");
        let file: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let cases = file["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        for case in cases {
            let name = &case["name"];
            let mut c = side(KtRole::Inviter, false);
            c.state.ext = serde_json::from_value(case["state"].clone()).unwrap();
            let (before, _, at) = c.rotated_keys("contact");
            let accepted: Vec<u8> = before.get(at..).unwrap_or_default().iter().map(|k| k[0]).collect();
            assert_eq!(serde_json::json!(accepted), case["accepts"], "{name}");
            let (read, written) = (&case["state"]["kt"][0], serde_json::to_value(&c.state.ext.kt[0]).unwrap());
            for (field, value) in read.as_object().unwrap() {
                assert_eq!(&written[field], value, "{name}: {field}");
            }
            assert_eq!(written.get("peer_since"), read.get("peer_since"), "{name}");
        }
    }

    /// A device that joins later holds none of the earlier epochs: the
    /// index is that of the key in use.
    #[test]
    fn a_device_that_joins_later_accepts_no_earlier_key() {
        let mut c = side(KtRole::Inviter, false);
        let keys = || vec![[1; 32], [2; 32], [3; 32]];
        c.kt_track_joined("contact", &[9; 32], KtRole::Inviter, vec![[4; 32]], keys()).unwrap();
        assert_eq!(since(&c), Some(2));
        c.kt_track_restored("contact", &[9; 32], KtRole::Inviter, vec![[4; 32]], keys()).unwrap();
        assert_eq!(since(&c), Some(2));
    }

    /// The list is full (64 keys): the restored key is not stored, and the
    /// index still leaves the old one, beyond the list. A conversation
    /// with that many keys raises its alarm as before.
    #[test]
    fn a_restore_beyond_the_last_generation_accepts_no_earlier_key() {
        let mut c = side(KtRole::Inviter, false);
        c.state.ext.kt[0].peer_keys = (0..64).map(|i| [i; 32]).collect();
        let _ = c.peer_restored(&GROUP, [99; 32]);
        assert_eq!(c.state.ext.kt[0].peer_keys.len(), 64);
        assert_eq!(since(&c), Some(64));
        let (before, _, at) = c.rotated_keys("contact");
        assert!(before.get(at..).unwrap_or_default().is_empty());
    }

    /// Absent, null or beyond the list: no earlier key counts, and a
    /// rotation does not guess; the next restore writes the index again.
    #[test]
    fn a_record_without_the_index_accepts_no_earlier_key() {
        let mut c = side(KtRole::Inviter, false);
        c.peer_rotated(&GROUP, Some([21; 32])).unwrap();
        let written = serde_json::to_value(&c.state.ext.kt[0]).unwrap();
        for index in [None, Some(serde_json::Value::Null), Some(u32::MAX.into())] {
            let mut json = written.clone();
            match index {
                None => drop(json.as_object_mut().unwrap().remove("peer_since")),
                Some(v) => json["peer_since"] = v,
            }
            c.state.ext.kt[0] = serde_json::from_value(json).unwrap();
            for _ in 0..2 {
                let (before, _, at) = c.rotated_keys("contact");
                assert!(!before.is_empty() && before.get(at..).unwrap_or_default().is_empty());
                c.peer_rotated(&GROUP, Some([22; 32])).unwrap();
            }
            let n = c.state.ext.kt[0].peer_keys.len();
            c.peer_restored(&GROUP, [23; 32]).unwrap();
            assert_eq!(since(&c), u32::try_from(n).ok());
        }
        // Not written at all while unknown.
        c.state.ext.kt[0].peer_since = None;
        assert!(serde_json::to_value(&c.state.ext.kt[0]).unwrap().get("peer_since").is_none());
    }

    fn watched(c: &mut Client) -> HashSet<WatchEntry> {
        c.entries_for(SLOT..=SLOT).unwrap().entries.keys().copied().collect()
    }

    /// Two contacts have one watch entry in common, their epoch's.
    #[test]
    fn two_contacts_share_one_watch_entry_only() {
        let (mut alice, mut bob) = (side(KtRole::Inviter, false), side(KtRole::Accepter, false));
        let (a, b) = (watched(&mut alice), watched(&mut bob));
        assert_eq!((a.len(), b.len()), (2, 2), "the epoch and our own restore drop");
        let epoch = alice.entry_of(&alice.state.groups[0].epochs[0].keys, SLOT).unwrap();
        assert_eq!(a.intersection(&b).copied().collect::<Vec<_>>(), [epoch]);
        // Two devices of one side derive the same bucket, and one joined
        // from the household shares the epoch entry alone with the other.
        assert_eq!(watched(&mut side(KtRole::Accepter, false)), b);
        assert_eq!(watched(&mut side(KtRole::Accepter, true)), HashSet::from([epoch]));
    }

    /// A request to the contact is not one of ours, by its bucket and by
    /// its MAC: with 8-bit tags the buckets of the two sides can be equal.
    #[test]
    fn our_own_restore_bucket_is_not_the_contacts() {
        let (mut alice, mut bob) = (side(KtRole::Inviter, false), side(KtRole::Accepter, false));
        alice.rejoin_targets().unwrap();
        bob.rejoin_targets().unwrap();
        let today = alice.today();
        for day in [today, today - 1] {
            let sent = request_drop_to(&GroupId::from_bytes(GROUP), KtRole::Inviter.peer(), day).unwrap();
            let label = sent.make_label(SLOT, 14).unwrap();
            let takes = |c: &Client| c.restore_drops.iter().filter(|(k, _)| k.matches(&label)).count();
            assert_eq!((takes(&alice), takes(&bob)), (0, 1));
            let entry = sent.entry(SLOT, 14).unwrap();
            assert!(bob.restore_drops.iter().all(|(k, _)| k.entry(SLOT, 14).unwrap() == entry));
            assert!(alice.restore_drops.iter().all(|(k, _)| k.entry(SLOT, 14).unwrap() != entry));
        }
    }
}

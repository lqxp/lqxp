//! Key transparency of 1:1 conversations.
//!
//! Both sides derive the same key from the invitation secret. Each logs a
//! commitment to its own contact key under its own label, on the anonymous
//! Poste; at a random later time it looks up the peer's label and its own
//! in the key-transparency map, also on the anonymous Poste. A peer
//! commitment that is not the key this device talks to, or another
//! commitment under its own label, means someone sat in the middle of the
//! invitation: the alarm is raised and the contact is no longer verified.
//!
//! The map holds one value per label and its root is in the witnessed
//! log, where witnesses check that a label never changes: both sides of a
//! conversation see the same commitment under each label, or an alarm.
//!
//! A contact key that rotates is logged as the next generation of its
//! side's labels. A check reads generations `0, 1, …` under one map root
//! up to the first absent one: every generation must be a key this device
//! accepted, in order, and nothing may follow the last one. The device
//! certificates of a household are a second series under the same key.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use qxp_wire::body::{ErrorCode, KeyRevoke, KeyRevokeAck, KtLookup, KtProof, KtPut, KtPutAck, KEY_REVOKE_LEN, KT_PUT_LEN};
use qxp_wire::op;
use zeroize::Zeroizing;

use super::messaging::{is_transient, is_transport};
use super::personas::SecretText;
use super::state::{KtContact, KtState, PeerDevice, PeerDeviceState, PendingRevocation};
use super::Client;
use crate::ktmap::MapProof;
use crate::mls::Group;
use crate::model::{Alarm, PeerDevices};
use crate::tokens::Context;
use crate::translog::{contact_key_revocation, kt_chain, kt_commitment, kt_device_label, kt_label, kt_put_label, sign_contact_key_revocation, KeyRevocation, KtChain, KtRole, StoredLabel};
use crate::{kdf, CoreError, Result};

/// First check of the peer's entry: between 10 minutes and 6 hours after
/// the conversation starts, so the time of a lookup says little about the
/// time of the invitation.
const FIRST_CHECK_MS: (u64, u64) = (600_000, 6 * 3_600_000);
/// Next try when the peer's entry is not logged yet or the log was out of
/// reach: within 1 to 6 hours.
const RETRY_MS: (u64, u64) = (3_600_000, 6 * 3_600_000);
/// Conversations handled per maintenance run.
const MAX_PER_RUN: usize = 4;
/// Epochs closed after the own entry was taken before its absence from
/// the map is an alarm (an epoch takes at most 50 000 labels, so honest
/// delays stay well below this under any load we plan for).
const WITHHELD_AFTER_EPOCHS: u64 = 3;
/// Contact keys a side may hold in one conversation; a check reads one
/// more generation than it expects, so this bounds its lookups.
pub const MAX_KT_GENERATIONS: usize = 64;
/// Device certificates logged per conversation and side.
pub const MAX_KT_DEVICE_CERTS: usize = 256;
/// Own revocations are logged one by one within this time, each at its
/// own random moment.
const REVOCATION_SPREAD_MS: u64 = 4 * 3_600_000;
/// Revocations waiting to be logged or found in the map.
pub const MAX_PENDING_REVOCATIONS: usize = 1_024;
/// Peer keys looked up among the revocations per check (about every 3.5
/// hours): each lookup costs about 5 KB, so 8 keep these checks near
/// 9 MB a month, whatever the number of contacts.
const REVOCATION_CHECKS_PER_RUN: usize = 8;
/// Epochs a device of the peer may stay unlogged after it was first
/// looked up. Its household logs the certificate when it issues it, but
/// the authority device may be offline and retry hours later; an epoch
/// closes at most hourly, so this leaves about a day.
const PEER_DEVICE_GRACE_EPOCHS: u64 = 24;

/// Which series of labels a walk reads.
#[derive(Clone, Copy)]
enum Series {
    ContactKeys(KtRole),
    DeviceCerts(KtRole),
}

impl Series {
    fn label(self, key: &[u8; 32], n: u32) -> Result<[u8; 32]> {
        match self {
            Self::ContactKeys(role) => kt_label(key, role, n),
            Self::DeviceCerts(role) => kt_device_label(key, role, n),
        }
    }
}

pub(super) fn decode_key(entry: &KtContact) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(B64URL.decode(entry.key.expose()).map_err(|_| CoreError::Serialization)?);
    Ok(Zeroizing::new(bytes.as_slice().try_into().map_err(|_| CoreError::Serialization)?))
}

/// Commitments of `values` as generations `0, 1, …` of a series.
fn commitments(key: &[u8; 32], series: Series, values: &[[u8; 32]]) -> Result<Vec<[u8; 32]>> {
    (0u32..)
        .zip(values)
        .map(|(n, value)| kt_commitment(key, &series.label(key, n)?, value))
        .collect()
}

/// Index of the last of `keys`, the one in use: a device that joins now
/// holds no epoch of the others.
fn last_index(keys: &[[u8; 32]]) -> Option<u32> {
    u32::try_from(keys.len().checked_sub(1)?).ok()
}

impl Client {
    fn kt_delay(&self, (lo, hi): (u64, u64)) -> Result<u64> {
        Ok(self.now() + lo + kdf::random_below(hi - lo)?)
    }

    /// Starts key transparency for a new 1:1. The own entry is appended
    /// at the first check, not at once, so its time in the log is not the
    /// time of the invitation.
    pub(super) fn kt_track(&mut self, contact_id: &str, key: &[u8; 32], role: KtRole) -> Result<()> {
        let check_at = self.kt_delay(FIRST_CHECK_MS)?;
        let own = self.own_key_for(contact_id)?;
        let peer = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?.peer_ik;
        self.state.ext.kt.retain(|k| k.contact_id != contact_id);
        self.state.ext.kt.push(KtContact {
            contact_id: contact_id.to_owned(),
            key: SecretText::new(B64URL.encode(key)),
            role,
            logged: 0,
            state: KtState::Pending,
            check_at,
            put_epoch: None,
            own_keys: vec![own],
            peer_keys: vec![peer],
            peer_since: Some(0),
            device_certs: Vec::new(),
            devices_logged: 0,
            devices_check_at: 0,
            revocation_checked: 0,
            peer_devices: Vec::new(),
            peer_devices_check_at: 0,
            joined: false,
        });
        self.dirty = true;
        Ok(())
    }

    /// Key-transparency state of a conversation, if it has one.
    #[must_use]
    pub fn kt_state(&self, contact_id: &str) -> Option<KtState> {
        self.state.ext.kt.iter().find(|k| k.contact_id == contact_id).map(|k| k.state)
    }

    /// Checks a conversation now (the user asked, or a test): appends the
    /// own entry if needed and looks up both labels. Returns the state.
    pub async fn kt_check_now(&mut self, contact_id: &str) -> Result<KtState> {
        let now = self.now();
        self.kt_update(contact_id, |k| k.check_at = now);
        Box::pin(self.kt_step(contact_id)).await?;
        self.kt_state(contact_id).ok_or(CoreError::NotFound)
    }

    /// When [`Self::kt_due`] and [`Self::revocations_due`] have work.
    pub(crate) fn kt_due_at(&self, due: &mut impl FnMut(u64)) {
        let now = self.now();
        for k in &self.state.ext.kt {
            if !self.state.contacts.iter().any(|c| c.id == k.contact_id) || (k.devices_logged as usize) < k.device_certs.len() {
                due(now);
            }
            if (k.logged as usize) < k.own_keys.len().max(1) || k.state == KtState::Pending {
                due(k.check_at);
            }
            if !k.device_certs.is_empty() && k.state != KtState::Mismatch {
                due(k.devices_check_at);
            }
            if k.peer_devices.iter().any(|d| d.state.is_open()) {
                due(k.peer_devices_check_at);
            }
        }
        self.state.ext.revocations_out.iter().for_each(|r| due(r.send_at));
        due(self.state.ext.revoked_check_at);
    }

    /// Maintenance step: appends own entries not yet logged and checks the
    /// conversations whose time has come.
    pub(crate) async fn kt_due(&mut self) -> Result<()> {
        let now = self.now();
        self.state.ext.kt.retain(|k| self.state.contacts.iter().any(|c| c.id == k.contact_id));
        let due: Vec<String> = self
            .state
            .ext
            .kt
            .iter()
            .filter(|k| k.check_at <= now && ((k.logged as usize) < k.own_keys.len().max(1) || k.state == KtState::Pending))
            .take(MAX_PER_RUN)
            .map(|k| k.contact_id.clone())
            .collect();
        let devices: Vec<String> = self
            .state
            .ext
            .kt
            .iter()
            .filter(|k| !k.device_certs.is_empty() && k.devices_check_at <= now && k.state != KtState::Mismatch)
            .take(MAX_PER_RUN)
            .map(|k| k.contact_id.clone())
            .collect();
        for contact_id in devices {
            let next = match Box::pin(self.kt_check_device_certs(&contact_id)).await {
                // Alarmed once; the user acts on it.
                Ok(KtChain::Ahead | KtChain::Mismatch(_)) => u64::MAX,
                Ok(KtChain::Proven | KtChain::Behind) => self.kt_delay(RETRY_MS)?,
                Err(e) if is_transport(&e) || is_transient(&e) => self.kt_delay(RETRY_MS)?,
                Err(e) => return Err(e),
            };
            self.kt_update(&contact_id, |k| k.devices_check_at = next);
        }
        let unlogged: Vec<String> = self
            .state
            .ext
            .kt
            .iter()
            .filter(|k| (k.devices_logged as usize) < k.device_certs.len())
            .take(MAX_PER_RUN)
            .map(|k| k.contact_id.clone())
            .collect();
        for contact_id in unlogged {
            match self.kt_append_device_certs(&contact_id).await {
                // Counted and alarmed; the remaining entries are tried at
                // the next run.
                Ok(()) | Err(CoreError::Remote(_)) => {}
                Err(e) if is_transport(&e) || is_transient(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let peers: Vec<String> = self
            .state
            .ext
            .kt
            .iter()
            .filter(|k| k.peer_devices_check_at <= now && k.peer_devices.iter().any(|d| d.state.is_open()))
            .take(MAX_PER_RUN)
            .map(|k| k.contact_id.clone())
            .collect();
        for contact_id in peers {
            match self.kt_check_peer_devices(&contact_id).await {
                Ok(_) => {}
                Err(e) if is_transport(&e) || is_transient(&e) => {}
                Err(e) => return Err(e),
            }
            let next = self.kt_delay(RETRY_MS)?;
            self.kt_update(&contact_id, |k| k.peer_devices_check_at = next);
        }
        for contact_id in due {
            match Box::pin(self.kt_step(&contact_id)).await {
                Ok(()) => {}
                Err(e) if is_transport(&e) || is_transient(&e) => {
                    let next = self.kt_delay(RETRY_MS)?;
                    if let Some(k) = self.state.ext.kt.iter_mut().find(|k| k.contact_id == contact_id) {
                        k.check_at = next;
                    }
                    self.dirty = true;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Queues revocations to log, each at a random time within
    /// [`REVOCATION_SPREAD_MS`].
    pub(super) fn queue_revocations(&mut self, revocations: Vec<KeyRevocation>) -> Result<usize> {
        if self.state.ext.revocations_out.len() + revocations.len() > MAX_PENDING_REVOCATIONS {
            return Err(CoreError::State("too many revocations waiting"));
        }
        let n = revocations.len();
        for revocation in revocations {
            let send_at = self.kt_delay((0, REVOCATION_SPREAD_MS))?;
            self.state.ext.revocations_out.push(PendingRevocation { revocation, send_at, taken_epoch: None });
        }
        self.dirty = true;
        Ok(n)
    }

    /// Revokes this device's contact key of a conversation in the log: the
    /// contact refuses it from then on and must invite again (a key that
    /// left the device, or a conversation to end for good).
    pub fn revoke_contact_key(&mut self, contact_id: &str) -> Result<()> {
        let device = self.signer_for(contact_id)?;
        let key = crate::sig::IdentityKey::from_bytes(&device.record.identity_secret)?;
        let revocation = sign_contact_key_revocation(&key)?;
        self.queue_revocations(vec![revocation]).map(|_| ())
    }

    /// Logs every waiting revocation now (the user asked, or a test).
    /// Returns how many were sent.
    pub async fn send_revocations_now(&mut self) -> Result<usize> {
        let now = self.now();
        let mut sent = 0;
        for r in self.state.ext.revocations_out.iter_mut().filter(|r| r.taken_epoch.is_none()) {
            r.send_at = now;
            sent += 1;
        }
        while self.state.ext.revocations_out.iter().any(|r| r.taken_epoch.is_none() && r.send_at <= now) {
            self.send_revocations(now).await?;
        }
        Ok(sent)
    }

    /// Looks up every own revocation taken but not yet seen in the map
    /// (the user asked, or a test).
    pub async fn find_revocations_now(&mut self) -> Result<()> {
        let now = self.now();
        for r in self.state.ext.revocations_out.iter_mut().filter(|r| r.taken_epoch.is_some()) {
            r.send_at = now;
        }
        self.find_revocations(now).await
    }

    /// Maintenance step: logs the revocations whose time has come, looks
    /// up those taken, then, about every 3.5 hours, looks up a few peer
    /// keys among the revocations.
    pub(crate) async fn revocations_due(&mut self) -> Result<()> {
        let now = self.now();
        self.send_revocations(now).await?;
        match self.find_revocations(now).await {
            Err(e) if is_transport(&e) || is_transient(&e) => {}
            other => other?,
        }
        if self.state.ext.revoked_check_at > now {
            return Ok(());
        }
        self.state.ext.revoked_check_at = self.kt_delay(RETRY_MS)?;
        self.dirty = true;
        match self.check_revocations_now().await {
            Err(e) if is_transport(&e) || is_transient(&e) => Ok(()),
            other => other,
        }
    }

    async fn send_revocations(&mut self, now: u64) -> Result<()> {
        let due: Vec<usize> = (0..self.state.ext.revocations_out.len())
            .filter(|&i| self.state.ext.revocations_out[i].taken_epoch.is_none() && self.state.ext.revocations_out[i].send_at <= now)
            .take(MAX_PER_RUN)
            .collect();
        for i in due.into_iter().rev() {
            let revocation = self.state.ext.revocations_out[i].revocation.clone();
            match self.log_revocation(&revocation).await {
                Ok(epoch) => {
                    self.kt.revocations_logged += 1;
                    let check_at = self.kt_delay(RETRY_MS)?;
                    let r = &mut self.state.ext.revocations_out[i];
                    r.taken_epoch = Some(epoch);
                    r.send_at = check_at;
                }
                Err(e) if is_transport(&e) || is_transient(&e) => {
                    self.kt.revocation_failures += 1;
                    self.state.ext.revocations_out[i].send_at = self.kt_delay(RETRY_MS)?;
                }
                Err(e) => {
                    // Refused by the Vitrine: a signature that never verifies.
                    self.kt.revocation_failures += 1;
                    self.state.ext.revocations_out.remove(i);
                    self.dirty = true;
                    return Err(e);
                }
            }
            self.dirty = true;
        }
        Ok(())
    }

    /// Own revocations taken by the Poste must reach the map: one still
    /// absent [`WITHHELD_AFTER_EPOCHS`] epochs later was kept out of it
    /// (the contacts would never learn of it).
    async fn find_revocations(&mut self, now: u64) -> Result<()> {
        let due: Vec<(KeyRevocation, u64)> = self
            .state
            .ext
            .revocations_out
            .iter()
            .filter_map(|r| r.taken_epoch.filter(|_| r.send_at <= now).map(|e| (r.revocation.clone(), e)))
            .take(MAX_PER_RUN)
            .collect();
        for (revocation, taken) in due {
            let (epoch, found) = self.kt_lookup(&contact_key_revocation(&revocation.contact_key)).await?;
            let withheld = found.is_none() && epoch > taken + WITHHELD_AFTER_EPOCHS;
            if found.is_some() || withheld {
                self.state.ext.revocations_out.retain(|r| r.revocation != revocation);
            } else {
                let next = self.kt_delay(RETRY_MS)?;
                if let Some(r) = self.state.ext.revocations_out.iter_mut().find(|r| r.revocation == revocation) {
                    r.send_at = next;
                }
            }
            if withheld {
                self.kt.withheld += 1;
                self.alarm(Alarm::ContactKeyWithheld);
            }
            self.dirty = true;
        }
        Ok(())
    }

    /// Whether the latest witnessed map revokes `contact_key`: any value
    /// under its revocation label does.
    pub(super) async fn key_revoked(&mut self, contact_key: &[u8; 32]) -> Result<bool> {
        Ok(self.kt_lookup(&contact_key_revocation(contact_key)).await?.1.is_some())
    }

    /// Looks up the peer keys checked least recently (at most
    /// [`REVOCATION_CHECKS_PER_RUN`]) among the revocations and stops each
    /// conversation whose peer key is revoked (alarm once each).
    pub async fn check_revocations_now(&mut self) -> Result<()> {
        let mut candidates: Vec<(u64, String, [u8; 32])> = self
            .state
            .ext
            .kt
            .iter()
            .filter(|k| k.state != KtState::Revoked)
            .filter_map(|k| {
                let c = self.state.contacts.iter().find(|c| c.id == k.contact_id)?;
                Some((k.revocation_checked, c.id.clone(), c.peer_ik))
            })
            .collect();
        candidates.sort_unstable_by_key(|(at, _, _)| *at);
        for (_, contact_id, peer_key) in candidates.into_iter().take(REVOCATION_CHECKS_PER_RUN) {
            let revoked = self.key_revoked(&peer_key).await?;
            let now = self.now();
            self.kt_update(&contact_id, |k| k.revocation_checked = now);
            if revoked {
                self.kt.revoked += 1;
                self.kt_update(&contact_id, |k| k.state = KtState::Revoked);
                self.alarm_about(Alarm::ContactKeyRevoked, &contact_id);
                self.set_verified(&contact_id, None)?;
            }
        }
        Ok(())
    }

    async fn log_revocation(&mut self, revocation: &KeyRevocation) -> Result<u64> {
        let token = self.take_token(Context::ObjectPut).await?;
        let mut body = [0u8; KEY_REVOKE_LEN];
        KeyRevoke {
            token: &token,
            contact_key: revocation.contact_key,
            signature: &revocation.signature,
        }
        .encode(&mut body)?;
        let response = self.poste_call_once(op::KEY_REVOKE, &body).await?;
        if response.op != op::KEY_REVOKE_ACK {
            return Err(CoreError::Invalid);
        }
        Ok(KeyRevokeAck::decode(&response.body)?.epoch)
    }

    async fn kt_step(&mut self, contact_id: &str) -> Result<()> {
        let mut entry = self
            .state
            .ext
            .kt
            .iter()
            .find(|k| k.contact_id == contact_id)
            .cloned()
            .ok_or(CoreError::NotFound)?;
        // States of the first slice held one key per side.
        if entry.own_keys.is_empty() {
            entry.own_keys.push(self.own_key_for(contact_id)?);
            entry.peer_keys = vec![self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?.peer_ik];
            entry.logged = entry.logged.min(1);
            let (own, peer) = (entry.own_keys.clone(), entry.peer_keys.clone());
            self.kt_update(contact_id, |k| {
                k.own_keys = own;
                k.peer_keys = peer;
            });
        }
        let key = decode_key(&entry)?;
        let own_series = Series::ContactKeys(entry.role);
        let own = commitments(&key, own_series, &entry.own_keys)?;
        for n in entry.logged..u32::try_from(own.len()).map_err(|_| CoreError::Invalid)? {
            let label = own_series.label(&key, n)?;
            match Box::pin(self.kt_put(&label, &own[n as usize])).await {
                Ok(epoch) => {
                    self.kt.logged += 1;
                    self.kt_update(contact_id, |k| {
                        k.logged = n + 1;
                        k.put_epoch = Some(epoch);
                    });
                    entry.put_epoch = Some(epoch);
                }
                Err(CoreError::Remote(code)) if code == ErrorCode::Conflict as u16 => {
                    // Someone logged another key under our label first.
                    self.kt.conflicts += 1;
                    return self.kt_fail(contact_id, Alarm::ContactKeyConflict);
                }
                Err(e) => {
                    self.kt.log_failures += 1;
                    return Err(e);
                }
            }
        }
        if entry.state != KtState::Pending || entry.check_at > self.now() {
            return Ok(());
        }
        let (epoch, found) = Box::pin(self.kt_walk(&key, own_series, own.len())).await?;
        match kt_chain(&found, &own) {
            // On a device that joined from the household, a generation
            // beyond ours is the authority device's rotation whose commit
            // has not reached us yet; the walk stops at most 64 deep.
            // Nor can it prove the conversation while the authority device
            // has not logged our newest key yet.
            own @ (KtChain::Ahead | KtChain::Behind) if entry.joined => {
                if own == KtChain::Ahead {
                    self.kt.peer_ahead += 1;
                } else {
                    self.kt.peer_absent += 1;
                }
                let next = self.kt_delay(RETRY_MS)?;
                self.kt_update(contact_id, |k| k.check_at = next);
                return Ok(());
            }
            // Another key under one of our generations, or a generation we
            // never made: someone holds the invitation key.
            KtChain::Mismatch(_) | KtChain::Ahead => {
                self.kt.conflicts += 1;
                return self.kt_fail(contact_id, Alarm::ContactKeyConflict);
            }
            KtChain::Behind if entry.put_epoch.is_some_and(|p| epoch > p + WITHHELD_AFTER_EPOCHS) => {
                // The Poste took the entry and the map never got it.
                self.kt.withheld += 1;
                return self.kt_fail(contact_id, Alarm::ContactKeyWithheld);
            }
            KtChain::Behind | KtChain::Proven => {}
        }
        let peer_series = Series::ContactKeys(entry.role.peer());
        let expected = commitments(&key, peer_series, &entry.peer_keys)?;
        let (_, found) = Box::pin(self.kt_walk(&key, peer_series, expected.len())).await?;
        match kt_chain(&found, &expected) {
            KtChain::Proven => {
                self.kt.proven += 1;
                self.kt_update(contact_id, |k| k.state = KtState::Proven);
                Ok(())
            }
            KtChain::Mismatch(_) => {
                self.kt.mismatches += 1;
                self.kt_fail(contact_id, Alarm::ContactKeyMismatch)
            }
            // The peer's newest key is not logged yet, or the peer logged a
            // rotation whose commit has not reached this device yet.
            behind_or_ahead => {
                if behind_or_ahead == KtChain::Ahead {
                    self.kt.peer_ahead += 1;
                } else {
                    self.kt.peer_absent += 1;
                }
                let next = self.kt_delay(RETRY_MS)?;
                self.kt_update(contact_id, |k| k.check_at = next);
                Ok(())
            }
        }
    }

    /// Our rotation commit was merged: the new key is the next own
    /// generation, logged and checked like the first one.
    pub(super) fn rotation_merged(&mut self, group_id: &[u8]) -> Result<()> {
        let Some(contact_id) = self.state.groups.iter().find(|g| g.group_id == group_id).map(|g| g.contact_id.clone()) else {
            return Ok(());
        };
        let Some(key) = self.promote_next_persona(&contact_id)? else {
            return Ok(());
        };
        self.kt.rotations += 1;
        let check_at = self.kt_delay(FIRST_CHECK_MS)?;
        self.kt_update(&contact_id, |k| {
            k.own_keys.push(key);
            if k.state == KtState::Proven {
                k.state = KtState::Pending;
            }
            k.check_at = check_at;
        });
        // The safety number is computed over this key.
        self.set_verified(&contact_id, None)
    }

    /// Our rotation commit lost to the peer's: the drawn key is dropped.
    pub(super) fn rotation_lost(&mut self, group_id: &[u8]) {
        let Some(contact_id) = self.state.groups.iter().find(|g| g.group_id == group_id).map(|g| g.contact_id.clone()) else {
            return;
        };
        if self.drop_next_persona(&contact_id) {
            self.kt.rotations_lost += 1;
        }
    }

    /// The mark the user sees until this contact is verified again.
    pub(super) fn mark_key_changed(&mut self, contact_id: &str) {
        let at = self.now();
        let ext = &mut self.state.ext;
        ext.key_changed.retain(|c| c != contact_id);
        ext.key_changed.push(contact_id.to_owned());
        ext.key_changed_at.retain(|(c, _)| c != contact_id);
        ext.key_changed_at.push((contact_id.to_owned(), at));
        self.dirty = true;
    }

    /// The peer rotated its contact key in a commit MLS accepted (signed
    /// by its previous key): the conversation talks to the new key from
    /// now on, which must appear as the peer's next logged generation.
    pub(super) fn peer_rotated(&mut self, group_id: &[u8], contact_key: Option<[u8; 32]>) -> Result<()> {
        let Some(new_key) = contact_key else {
            return Ok(());
        };
        let Some(contact_id) = self.state.groups.iter().find(|g| g.group_id == group_id).map(|g| g.contact_id.clone()) else {
            return Ok(());
        };
        self.kt.peer_rotations += 1;
        // A block follows the peer to its new key.
        if self.is_blocked(&contact_id) {
            let since_ms = self.now();
            self.state.ext.blocked.push(super::state::BlockedPeer {
                peer_key: kdf::sha256(&[&new_key]),
                since_ms,
            });
        }
        // The key verified so far is recorded, then the new one is not it.
        self.set_verified(&contact_id, None)?;
        self.state.contact_mut(&contact_id).ok_or(CoreError::NotFound)?.peer_ik = new_key;
        self.mark_key_changed(&contact_id);
        self.alarm_about(Alarm::ContactKeyChanged, &contact_id);
        let check_at = self.kt_delay(FIRST_CHECK_MS)?;
        let mut too_many = false;
        self.kt_update(&contact_id, |k| {
            too_many = k.peer_keys.len() >= MAX_KT_GENERATIONS;
            if !too_many {
                k.peer_keys.push(new_key);
                if k.state == KtState::Proven {
                    k.state = KtState::Pending;
                }
                k.check_at = check_at;
            }
        });
        if too_many {
            // More keys than a check reads: none of them can be proven.
            self.kt.mismatches += 1;
            return self.kt_fail(&contact_id, Alarm::ContactKeyMismatch);
        }
        Ok(())
    }

    /// The contact restored from the words took `new_key`, in a commit of
    /// our side: every key it had before is of a lost device. The index is
    /// written before anything can fail; when the list is full and the key
    /// is not stored, it points beyond the list and no key counts.
    pub(super) fn peer_restored(&mut self, group_id: &[u8], new_key: [u8; 32]) -> Result<()> {
        if let Some(contact_id) = self.state.groups.iter().find(|g| g.group_id == group_id).map(|g| g.contact_id.clone()) {
            self.kt_update(&contact_id, |k| k.peer_since = u32::try_from(k.peer_keys.len()).ok());
        }
        self.peer_rotated(group_id, Some(new_key))
    }

    /// The device of our side holding our contact key rotated it (we hold
    /// a leaf certified by the previous key): the new key is the next own
    /// generation, which that device logs and our next check must find.
    /// The safety number changes; the contact sees the rotation.
    pub(super) fn own_rotated(&mut self, group_id: &[u8], own_key: Option<[u8; 32]>) -> Result<()> {
        let Some(new_key) = own_key else {
            return Ok(());
        };
        let Some(contact_id) = self.state.groups.iter().find(|g| g.group_id == group_id).map(|g| g.contact_id.clone()) else {
            return Ok(());
        };
        self.kt.sibling_rotations += 1;
        let check_at = self.kt_delay(FIRST_CHECK_MS)?;
        let mut too_many = false;
        self.kt_update(&contact_id, |k| {
            too_many = k.own_keys.len() >= MAX_KT_GENERATIONS;
            if !too_many {
                k.own_keys.push(new_key);
                k.logged = u32::try_from(k.own_keys.len()).unwrap_or(u32::MAX);
                if k.state == KtState::Proven {
                    k.state = KtState::Pending;
                }
                k.check_at = check_at;
            }
        });
        if too_many {
            self.kt.conflicts += 1;
            return self.kt_fail(&contact_id, Alarm::ContactKeyConflict);
        }
        self.set_verified(&contact_id, None)
    }

    /// Starts key transparency for a 1:1 this device joined from the
    /// household, with the state the authority device gave.
    pub(super) fn kt_track_joined(&mut self, contact_id: &str, key: &[u8; 32], role: KtRole, own: Vec<[u8; 32]>, peer: Vec<[u8; 32]>) -> Result<()> {
        let check_at = self.kt_delay(FIRST_CHECK_MS)?;
        self.state.ext.kt.retain(|k| k.contact_id != contact_id);
        self.state.ext.kt.push(KtContact {
            contact_id: contact_id.to_owned(),
            key: SecretText::new(B64URL.encode(key)),
            role,
            logged: u32::try_from(own.len()).map_err(|_| CoreError::Invalid)?,
            state: KtState::Pending,
            check_at,
            put_epoch: None,
            own_keys: own,
            peer_since: last_index(&peer),
            peer_keys: peer,
            device_certs: Vec::new(),
            devices_logged: 0,
            devices_check_at: 0,
            peer_devices: Vec::new(),
            peer_devices_check_at: 0,
            joined: true,
            revocation_checked: 0,
        });
        self.dirty = true;
        Ok(())
    }

    /// Logs `value` as generation `n` of side `role` (a restore from the
    /// words: the next generation after the backup's last). Someone else's
    /// value under that label is the contact-key-conflict alarm.
    pub(super) async fn kt_log_generation(&mut self, key: &[u8; 32], role: KtRole, n: u32, value: &[u8; 32]) -> Result<()> {
        let series = Series::ContactKeys(role);
        let label = series.label(key, n)?;
        match self.kt_put(&label, &kt_commitment(key, &label, value)?).await {
            Ok(_) => {
                self.kt.logged += 1;
                Ok(())
            }
            Err(CoreError::Remote(code)) if code == ErrorCode::Conflict as u16 => {
                self.kt.conflicts += 1;
                self.alarm(Alarm::ContactKeyConflict);
                Err(CoreError::Remote(code))
            }
            Err(e) => {
                self.kt.log_failures += 1;
                Err(e)
            }
        }
    }

    /// Whether the contact's series holds `new_key` as its next generation
    /// after the keys this device accepted, and nothing after it: the only
    /// way a restore from the words, which cannot sign with the old key,
    /// is accepted.
    pub(super) async fn kt_restore_logged(&mut self, contact_id: &str, new_key: &[u8; 32]) -> Result<KtChain> {
        let entry = self.state.ext.kt.iter().find(|k| k.contact_id == contact_id).cloned().ok_or(CoreError::NotFound)?;
        if entry.peer_keys.is_empty() || entry.peer_keys.len() >= MAX_KT_GENERATIONS || entry.peer_keys.contains(new_key) {
            return Err(CoreError::Invalid);
        }
        let key = decode_key(&entry)?;
        let series = Series::ContactKeys(entry.role.peer());
        let mut keys = entry.peer_keys.clone();
        keys.push(*new_key);
        let expected = commitments(&key, series, &keys)?;
        let (_, found) = self.kt_walk(&key, series, expected.len()).await?;
        Ok(kt_chain(&found, &expected))
    }

    /// Starts key transparency for a 1:1 a restore from the words brought
    /// back: the backup's generations plus the one this device logged.
    pub(super) fn kt_track_restored(&mut self, contact_id: &str, key: &[u8; 32], role: KtRole, own: Vec<[u8; 32]>, peer: Vec<[u8; 32]>) -> Result<()> {
        let check_at = self.kt_delay(FIRST_CHECK_MS)?;
        self.state.ext.kt.retain(|k| k.contact_id != contact_id);
        self.state.ext.kt.push(KtContact {
            contact_id: contact_id.to_owned(),
            key: SecretText::new(B64URL.encode(key)),
            role,
            logged: u32::try_from(own.len()).map_err(|_| CoreError::Invalid)?,
            state: KtState::Pending,
            check_at,
            put_epoch: None,
            own_keys: own,
            peer_since: last_index(&peer),
            peer_keys: peer,
            device_certs: Vec::new(),
            devices_logged: 0,
            devices_check_at: 0,
            peer_devices: Vec::new(),
            peer_devices_check_at: 0,
            joined: false,
            revocation_checked: 0,
        });
        self.dirty = true;
        Ok(())
    }

    /// Contact keys each side of a conversation had before the one in use:
    /// the peer's, then ours, and the index from which the peer's were
    /// rotated out ([`crate::mls::PairKeys::peer_since`]).
    pub(super) fn rotated_keys(&self, contact_id: &str) -> (Vec<[u8; 32]>, Vec<[u8; 32]>, usize) {
        let before = |keys: &[[u8; 32]]| keys.split_last().map_or_else(Vec::new, |(_, rest)| rest.to_vec());
        let Some(k) = self.state.ext.kt.iter().find(|k| k.contact_id == contact_id) else {
            return (Vec::new(), Vec::new(), usize::MAX);
        };
        let since = k.peer_since.and_then(|n| usize::try_from(n).ok()).unwrap_or(usize::MAX);
        (before(&k.peer_keys), before(&k.own_keys), since)
    }

    /// Logs a device certificate this household issued in a conversation
    /// (`credential`: the member credential of the leaf it certifies) as
    /// the next generation of the side's device series, then appends any
    /// earlier one still unlogged.
    pub async fn kt_log_device_cert(&mut self, contact_id: &str, credential: &[u8]) -> Result<()> {
        let hash = kdf::sha256(&[credential]);
        let first_check = self.now() + FIRST_CHECK_MS.0;
        let entry = self.state.ext.kt.iter_mut().find(|k| k.contact_id == contact_id).ok_or(CoreError::NotFound)?;
        if !entry.device_certs.contains(&hash) {
            if entry.device_certs.len() >= MAX_KT_DEVICE_CERTS {
                return Err(CoreError::State("too many device certificates"));
            }
            entry.device_certs.push(hash);
            if entry.devices_check_at == 0 {
                entry.devices_check_at = first_check;
            }
            self.dirty = true;
        }
        self.kt_append_device_certs(contact_id).await
    }

    /// Appends the device certificates of a conversation not logged yet.
    async fn kt_append_device_certs(&mut self, contact_id: &str) -> Result<()> {
        let entry = self.state.ext.kt.iter().find(|k| k.contact_id == contact_id).cloned().ok_or(CoreError::NotFound)?;
        let key = decode_key(&entry)?;
        let series = Series::DeviceCerts(entry.role);
        let expected = commitments(&key, series, &entry.device_certs)?;
        let total = u32::try_from(expected.len()).map_err(|_| CoreError::Invalid)?;
        for n in entry.devices_logged..total {
            match Box::pin(self.kt_put(&series.label(&key, n)?, &expected[n as usize])).await {
                Ok(_) => {
                    self.kt.devices_logged += 1;
                    self.kt_update(contact_id, |k| k.devices_logged = n + 1);
                }
                Err(CoreError::Remote(code)) if code == ErrorCode::Conflict as u16 => {
                    // A certificate this household did not issue holds the
                    // slot; the series cannot be completed, so maintenance
                    // does not try again.
                    self.kt.devices_unknown += 1;
                    self.kt_update(contact_id, |k| k.devices_logged = total);
                    self.alarm_about(Alarm::DeviceCertUnknown, contact_id);
                    return Err(CoreError::Remote(code));
                }
                Err(e) => {
                    self.kt.log_failures += 1;
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Reads this household's device certificates of a conversation under
    /// one map root: one it did not issue, or one beyond those it issued,
    /// means a device was certified behind its back.
    pub async fn kt_check_device_certs(&mut self, contact_id: &str) -> Result<KtChain> {
        let entry = self.state.ext.kt.iter().find(|k| k.contact_id == contact_id).cloned().ok_or(CoreError::NotFound)?;
        let key = decode_key(&entry)?;
        let series = Series::DeviceCerts(entry.role);
        let expected = commitments(&key, series, &entry.device_certs)?;
        let (_, found) = Box::pin(self.kt_walk(&key, series, expected.len())).await?;
        let verdict = kt_chain(&found, &expected);
        if matches!(verdict, KtChain::Mismatch(_) | KtChain::Ahead) {
            self.kt.devices_unknown += 1;
            self.alarm_about(Alarm::DeviceCertUnknown, contact_id);
        }
        Ok(verdict)
    }

    /// A commit changed the leaves of a 1:1: each device of the peer
    /// certified for this conversation alone must be logged by the peer's
    /// household, or someone holding the peer's contact key added it.
    pub(super) fn kt_note_peer_devices(&mut self, group_id: &[u8], group: &Group) -> Result<()> {
        let Some(contact_id) = self.state.groups.iter().find(|g| g.group_id == group_id).map(|g| g.contact_id.clone()) else {
            return Ok(());
        };
        let Some(entry) = self.state.ext.kt.iter().find(|k| k.contact_id == contact_id) else {
            return Ok(());
        };
        let peer = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?.peer_ik;
        let new: Vec<[u8; 32]> = group
            .paired_credentials(&peer)
            .into_iter()
            .filter(|h| !entry.peer_devices.iter().any(|d| d.hash == *h))
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        let was_open = entry.peer_devices.iter().any(|d| d.state.is_open());
        let added = !entry.peer_devices.is_empty();
        let room = MAX_KT_DEVICE_CERTS.saturating_sub(entry.peer_devices.len());
        let check_at = self.kt_delay(FIRST_CHECK_MS)?;
        self.kt_update(&contact_id, |k| {
            k.peer_devices.extend(new.iter().take(room).map(|&hash| PeerDevice { hash, state: PeerDeviceState::Unchecked }));
            if !was_open {
                k.peer_devices_check_at = check_at;
            }
        });
        // A device the contact added has none of our profile yet.
        if added {
            self.schedule_profile(&contact_id);
        }
        if new.len() > room {
            // More devices than a check reads: those left out cannot be
            // proven.
            self.kt.peer_devices_unlogged += 1;
            self.alarm_about(Alarm::PeerDeviceUnlogged, &contact_id);
            return self.set_verified(&contact_id, None);
        }
        Ok(())
    }

    /// Reads the peer's device certificates of a conversation under one
    /// map root and marks each per-conversation device of the peer seen
    /// in the group as logged, or as absent since this epoch. One absent
    /// for more than [`PEER_DEVICE_GRACE_EPOCHS`] raises the alarm and the
    /// contact is no longer verified.
    pub async fn kt_check_peer_devices(&mut self, contact_id: &str) -> Result<PeerDevices> {
        let entry = self.state.ext.kt.iter().find(|k| k.contact_id == contact_id).cloned().ok_or(CoreError::NotFound)?;
        let key = decode_key(&entry)?;
        let series = Series::DeviceCerts(entry.role.peer());
        let (epoch, found) = self.kt_walk(&key, series, MAX_KT_DEVICE_CERTS).await?;
        let mut logged = Vec::with_capacity(found.len());
        for (n, commitment) in (0u32..).zip(&found) {
            logged.push((series.label(&key, n)?, *commitment));
        }
        let mut devices = entry.peer_devices;
        let mut alarmed = false;
        for d in devices.iter_mut().filter(|d| d.state.is_open()) {
            let mut present = false;
            for (label, commitment) in &logged {
                present |= kdf::ct_eq(commitment, &kt_commitment(&key, label, &d.hash)?);
            }
            d.state = match d.state {
                _ if present => {
                    self.kt.peer_devices_logged += 1;
                    PeerDeviceState::Logged
                }
                PeerDeviceState::AbsentSince(since) if epoch > since.saturating_add(PEER_DEVICE_GRACE_EPOCHS) => {
                    self.kt.peer_devices_unlogged += 1;
                    alarmed = true;
                    PeerDeviceState::Unlogged
                }
                PeerDeviceState::Unchecked => PeerDeviceState::AbsentSince(epoch),
                open => open,
            };
        }
        let verdict = if devices.iter().any(|d| d.state == PeerDeviceState::Unlogged) {
            PeerDevices::Unlogged
        } else if devices.iter().any(|d| d.state.is_open()) {
            PeerDevices::Waiting
        } else {
            PeerDevices::Logged
        };
        self.kt_update(contact_id, |k| k.peer_devices = devices);
        if alarmed {
            self.alarm_about(Alarm::PeerDeviceUnlogged, contact_id);
            self.set_verified(contact_id, None)?;
        }
        Ok(verdict)
    }

    /// Commitments of generations `0, 1, …` of a series up to the first
    /// absent one, reading at most `expected + 1`, all under one map root.
    /// A root that changes between two lookups starts the walk again,
    /// once: lookups under different roots could hide a generation.
    async fn kt_walk(&mut self, key: &[u8; 32], series: Series, expected: usize) -> Result<(u64, Vec<[u8; 32]>)> {
        let last = u32::try_from(expected).map_err(|_| CoreError::Invalid)?;
        'walk: for _ in 0..2 {
            let mut epoch = None;
            let mut found = Vec::with_capacity(expected + 1);
            for n in 0..=last {
                let (at, commitment) = Box::pin(self.kt_lookup(&kt_put_label(&series.label(key, n)?))).await?;
                if epoch.is_some_and(|e| e != at) {
                    continue 'walk;
                }
                epoch = Some(at);
                match commitment {
                    Some(c) => found.push(c),
                    None => break,
                }
            }
            return Ok((epoch.unwrap_or(0), found));
        }
        self.kt.stale_epochs += 1;
        Err(CoreError::Network("kt map epoch changed during a walk"))
    }

    fn kt_update(&mut self, contact_id: &str, change: impl FnOnce(&mut KtContact)) {
        if let Some(k) = self.state.ext.kt.iter_mut().find(|k| k.contact_id == contact_id) {
            change(k);
            self.dirty = true;
        }
    }

    fn kt_fail(&mut self, contact_id: &str, alarm: Alarm) -> Result<()> {
        self.kt_update(contact_id, |k| {
            k.logged = u32::try_from(k.own_keys.len()).unwrap_or(u32::MAX);
            k.state = KtState::Mismatch;
        });
        self.alarm_about(alarm, contact_id);
        self.set_verified(contact_id, None)
    }

    /// Appends a contact-key entry on the anonymous Poste connection.
    /// Returns the map epoch when the entry was taken.
    /// A put lost with its connection is sent once more with a fresh token
    /// (the first may be spent): the Vitrine acknowledges the same
    /// commitment again under a label.
    async fn kt_put(&mut self, label: &[u8; 32], commitment: &[u8; 32]) -> Result<u64> {
        let mut retried = false;
        let response = loop {
            let token = self.take_token(Context::ObjectPut).await?;
            let mut body = [0u8; KT_PUT_LEN];
            KtPut {
                token: &token,
                label: *label,
                commitment: *commitment,
            }
            .encode(&mut body)?;
            let reused = self.poste.is_some() && self.poste_reusable();
            match self.poste_call_once(op::KT_PUT, &body).await {
                Err(e) if reused && !retried && is_transport(&e) => retried = true,
                other => break other?,
            }
        };
        if response.op != op::KT_PUT_ACK {
            return Err(CoreError::Invalid);
        }
        Ok(KtPutAck::decode(&response.body)?.epoch)
    }

    /// The commitment under `label` in the latest witnessed map, if any,
    /// with the map's epoch.
    async fn kt_lookup(&mut self, label: &StoredLabel) -> Result<(u64, Option<[u8; 32]>)> {
        let mut synced = false;
        loop {
            let (size, _) = Box::pin(self.witnessed_log_root()).await?;
            let response = Box::pin(self.poste_call(op::KT_LOOKUP, &KtLookup { label: **label }.encode())).await?;
            if response.op != op::KT_PROOF {
                return Err(CoreError::Invalid);
            }
            let answer = KtProof::decode(&response.body)?;
            let Some(root) = self.state.ext.log.kt_map_root(answer.epoch, size) else {
                // An epoch closed since the log was read: read it again,
                // once. An older epoch could hide a label logged since.
                if !synced {
                    synced = true;
                    continue;
                }
                self.kt.stale_epochs += 1;
                return Err(CoreError::Network("kt map epoch not witnessed"));
            };
            return match MapProof::decode(answer.proof).and_then(|p| p.verify(label, &root)) {
                Ok(found) => Ok((answer.epoch, found)),
                Err(e) => {
                    self.alarm(Alarm::TransparencyLogProofRefused);
                    Err(e)
                }
            };
        }
    }
}

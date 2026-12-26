//! The user's linked devices:
//! the device of the account keeps the household group, adds a
//! paired device to it and revokes one; both sides list the devices.
//!
//! Revocation is enforced by MLS: the Remove commit starts an epoch the
//! revoked device cannot read, and the group refuses what it writes in the
//! old one. The server knows nothing of devices, so it has nothing
//! to enforce.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;

use super::direct::OwnCommit;
use super::pairing::Pairing;
use super::state::HouseholdSeat;
use super::Client;
use crate::household::enrol::DeviceId;
use crate::household::group::{validate_key_package, DeviceGroup, DeviceLeaf, LeafKey, Removal, Roster};
use crate::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY};
use crate::{kdf, CoreError, Result};

impl Client {
    /// Device of the account, after [`Self::household_pair_choose`]: reads
    /// the new device's KeyPackage, adds it to the household group (made on
    /// the first pairing, with this device's leaf certified as authority),
    /// lists both devices and sends the Welcome. `Ok(false)` while the
    /// KeyPackage is not written yet; `Ok(true)` once the pairing ended.
    pub async fn household_link_finish(&mut self, own_name: &str) -> Result<bool> {
        let peer = match self.pairing.as_deref() {
            Some(Pairing::Granted(p)) => p.peer().name.clone(),
            _ => return Err(CoreError::State("no grant written")),
        };
        let Some(kp) = self.household_pair_key_package().await? else {
            return Ok(false);
        };
        let (mut group, leaf) = match self.load_household()? {
            Some(held) => held,
            None => self.create_household()?,
        };
        let roster = group.roster();
        let (kp, _) = validate_key_package(&self.provider, &kp, roster, &[], self.today()).map_err(|_| CoreError::UntrustedKey)?;
        let peer_key = kp.leaf_node().signature_key().as_slice().to_vec();
        let (commit, welcome) = group.add(&self.provider, &leaf, &[kp])?;
        // The devices already in the household take the commit from the
        // feed, in the epoch it was written in.
        if let Err(e) = self.household_post(&group, &commit).await {
            group.clear_pending(&self.provider)?;
            return Err(e);
        }
        group.merge_pending(&self.provider)?;
        self.save_household(&group);
        self.note_household_device(leaf.signature_public(), own_name, true)?;
        self.note_household_device(&peer_key, &peer, false)?;
        self.household_pair_welcome(&welcome).await?;
        self.plan_session(super::household_feed::SessionDue::Share);
        // Its history, named for it (the 1:1 adds come later, each with its
        // catch-up).
        self.plan_history_transfer(kdf::sha256(&[&peer_key]));
        self.household_announce(&mut group, &leaf, true).await?;
        Ok(true)
    }

    /// New device, after [`Self::household_pair_confirm`]: joins the
    /// household ([`Self::household_pair_join`]) and lists itself and the
    /// device of the account.
    pub async fn household_link_joined(&mut self, own_name: &str) -> Result<bool> {
        let peer = match self.pairing.as_deref() {
            Some(Pairing::Confirmed(p, _) | Pairing::Joining(p, ..)) => p.peer().name.clone(),
            _ => return Err(CoreError::State("no code confirmed")),
        };
        if !self.household_pair_join().await? {
            return Ok(false);
        }
        let (group, leaf) = self.load_household()?.ok_or(CoreError::StateCorrupted)?;
        self.note_household_device(leaf.signature_public(), own_name, true)?;
        // The device of the account sends the recent history next.
        self.state.ext.history_wanted = true;
        // The other devices are named by the device list the device of the
        // account sends next; with two, the other one is that device.
        if group.leaves().len() == 2 {
            for at in group.leaves() {
                if let Some(key) = group.signature_key_at(at).filter(|k| k.as_slice() != leaf.signature_public()) {
                    self.note_household_device(&key, &peer, false)?;
                }
            }
        }
        Ok(true)
    }

    /// Device of the account: removes device `id` (from
    /// [`Self::household_devices`]) from the household group.
    /// `ForeignIdentity` on a device that does not hold the account's
    /// identity key, `Invalid` for this device, `NotFound` for an unknown
    /// id.
    pub async fn household_revoke(&mut self, id: &str) -> Result<()> {
        let seat = self.state.ext.household_seat.as_ref().ok_or(CoreError::State("no household"))?;
        if !kdf::ct_eq(&self.identity_public()?, &seat.identity_key) {
            return Err(CoreError::ForeignIdentity);
        }
        let hash: [u8; 32] = B64URL.decode(id).ok().and_then(|h| h.try_into().ok()).ok_or(CoreError::NotFound)?;
        let (mut group, leaf) = self.load_household()?.ok_or(CoreError::StateCorrupted)?;
        if kdf::ct_eq(&hash, &kdf::sha256(&[leaf.signature_public()])) {
            return Err(CoreError::Invalid);
        }
        let at = group.leaf_with_key_hash(&hash).ok_or(CoreError::NotFound)?;
        let key = group.signature_key_at(at).ok_or(CoreError::NotFound)?;
        let commit = group.remove(&self.provider, &leaf, &[at])?;
        if let Err(e) = self.household_post(&group, &commit).await {
            group.clear_pending(&self.provider)?;
            return Err(e);
        }
        group.merge_pending(&self.provider)?;
        self.save_household(&group);
        self.forget_household_device(&key);
        // Out of every conversation it was added to, and never certified
        // again.
        let mut issuer = self.issuer()?;
        let revocation = issuer.revoke(DeviceId::of_key(&key), self.today());
        self.state.ext.issuer_records = Some(B64URL.encode(issuer.records()?));
        self.dirty = true;
        let mut result = Ok(());
        for (group_id, key_hash) in revocation.leaves {
            let Some(contact_id) = self.state.contacts.iter().find(|c| c.group_id == group_id.as_bytes()).map(|c| c.id.clone()) else {
                if self.is_group(super::groups::conversation_of_group(group_id.as_bytes())) {
                    result = result.and(self.remove_group_device(&group_id, &key_hash).await);
                }
                continue;
            };
            let removed = self.commit_own_leaf(&contact_id, OwnCommit::RemoveDevice(key_hash)).await;
            result = result.and(removed.map(drop));
        }
        self.plan_session(super::household_feed::SessionDue::Rotate);
        self.household_announce(&mut group, &leaf, false).await?;
        result
    }

    pub(super) fn load_household(&self) -> Result<Option<(DeviceGroup, DeviceLeaf)>> {
        let Some(seat) = &self.state.ext.household_seat else {
            return Ok(None);
        };
        let roster = Roster::Household { identity_key: seat.identity_key };
        let removals = seat.removals.iter().map(|&(epoch, leaf, seq)| Removal { epoch, leaf, seq }).collect();
        let group = DeviceGroup::load(&self.provider, &seat.group_id, roster, seat.removed.clone(), removals)?;
        let leaf = DeviceLeaf::restore(&self.provider, &seat.signature_public, seat.credential.clone())?;
        Ok(Some((group, leaf)))
    }

    fn create_household(&mut self) -> Result<(DeviceGroup, DeviceLeaf)> {
        let today = self.today();
        let key = LeafKey::generate()?;
        let (identity_key, cert) =
            self.with_identity_key(|ik| DeviceCertificate::issue(ik, kdf::random()?, key.public(), ROLE_AUTHORITY, today, 1).map(|c| (ik.public(), c)))??;
        let leaf = key.certify(credential_identity(&identity_key, &cert));
        leaf.store(&self.provider)?;
        let group = DeviceGroup::create(&self.provider, &leaf, Roster::Household { identity_key }, kdf::random()?)?;
        self.state.ext.household_seat = Some(HouseholdSeat {
            identity_key,
            group_id: group.id(),
            signature_public: leaf.signature_public().to_vec(),
            credential: leaf.identity().to_vec(),
            removed: Vec::new(),
            removals: Vec::new(),
        });
        self.dirty = true;
        Ok((group, leaf))
    }

    pub(super) fn save_household(&mut self, group: &DeviceGroup) {
        if let Some(seat) = &mut self.state.ext.household_seat {
            seat.removed = group.removed_keys().to_vec();
            seat.removals = group.removals().iter().map(|r| (r.epoch, r.leaf, r.seq)).collect();
            self.dirty = true;
        }
    }
}

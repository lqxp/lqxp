//! Pairing a new device with the household from the client
//! (`household::pairing`): the authority device shows a
//! short code, the new device types it, both exchange their statements
//! through single-read objects on the Poste, the user picks on the
//! authority device the code the new device shows, the authority device
//! certifies the new device's household key under `IK`, and the new
//! device joins the household group from the Welcome.
//!
//! Each call does one step and returns `None` while the other device has
//! not written its object yet. The state lives in memory: a pairing lasts
//! minutes (`household::pairing::PAIRING_TTL_MS`) and is started again after a restart.

use openmls::prelude::tls_codec::Serialize as _;

use super::Client;
use crate::bundle::{self, BundleKind, Carried};
use crate::envelope::{open_invite_object, seal_object_with, ObjectKeys};
use crate::household::group::{DeviceGroup, DeviceLeaf, LeafKey, Roster};
use crate::household::pairing::{
    Choosing, Confirming, Deadline, Displayer, DisplayerWaiting, Invitation, Paired, PairingRefusal, Scanner, Side, Step,
};
use crate::identity::{credential_identity, DeviceCertificate, ROLE_ORDINARY};
use crate::model::{ObjectId, ReadCap};
use crate::seams::Poste;
use crate::sig::IdentityKey;
use crate::{kdf, CoreError, Result};
use qxp_wire::body::ErrorCode;

/// Where a pairing stands on this device.
pub(crate) enum Pairing {
    Showing(Box<Displayer>, Deadline),
    Waiting(Box<DisplayerWaiting>, Deadline),
    Choosing(Choosing),
    /// Authority device: the grant is written, the KeyPackage awaited.
    Granted(Paired),
    /// Authority device: the KeyPackage was read, the Welcome awaited.
    Adding(Paired),
    Scanned(Scanner, ObjectKeys, LeafKey),
    Confirming(Confirming, LeafKey),
    /// New device: the code was confirmed, the grant awaited.
    Confirmed(Paired, LeafKey),
    /// New device: the KeyPackage is written, the Welcome awaited.
    Joining(Paired, DeviceLeaf, [u8; 32]),
}

impl Client {
    async fn pair_put(&mut self, keys: &ObjectKeys, payload: &[u8]) -> Result<()> {
        Poste::object_put(self, &seal_object_with(keys, payload)?, 0, 1).await
    }

    /// The object under `keys`, or `None` while it is not written.
    async fn pair_get(&mut self, keys: &ObjectKeys) -> Result<Option<Vec<u8>>> {
        match Poste::object_get(self, ObjectId::from_bytes(keys.id), ReadCap::from_bytes(keys.read_cap)).await {
            Ok((class, content)) => open_invite_object(keys, class, &content).map(Some),
            Err(CoreError::Remote(code)) if code == ErrorCode::NotFound as u16 => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn take_pairing(&mut self) -> Result<Pairing> {
        self.pairing.take().map(|p| *p).ok_or(CoreError::State("no pairing"))
    }

    fn set_pairing(&mut self, pairing: Pairing) {
        self.pairing = Some(Box::new(pairing));
    }

    /// Authority device: starts a pairing and returns the code to show.
    /// At most three in ten minutes.
    pub fn household_pair_start(&mut self, name: &str) -> Result<String> {
        self.device()?;
        let deadline = self.pair_attempts.start(self.now()).map_err(pairing_error)?;
        let (displayer, code) = Displayer::with_code(name, crate::invitecode::window(self.now()))?;
        self.set_pairing(Pairing::Showing(Box::new(displayer), deadline));
        Ok(code)
    }

    /// Authority device: reads the new device's commitment and reveal;
    /// returns the three codes to offer once both arrived.
    pub async fn household_pair_codes(&mut self) -> Result<Option<Vec<String>>> {
        match self.take_pairing()? {
            Pairing::Showing(displayer, deadline) => {
                let displayer = *displayer;
                let keys = displayer.object(Step::Commit)?;
                let Some(o1) = self.pair_get(&keys).await? else {
                    self.set_pairing(Pairing::Showing(Box::new(displayer), deadline));
                    return Ok(None);
                };
                let (waiting, o2) = displayer.receive_commit(&o1)?;
                self.pair_put(&waiting.object(Step::DisplayerReveal)?, &o2).await?;
                self.set_pairing(Pairing::Waiting(Box::new(waiting), deadline));
                Box::pin(self.household_pair_codes()).await
            }
            Pairing::Waiting(waiting, deadline) => {
                let waiting = *waiting;
                let keys = waiting.object(Step::ScannerReveal)?;
                let Some(o3) = self.pair_get(&keys).await? else {
                    self.set_pairing(Pairing::Waiting(Box::new(waiting), deadline));
                    return Ok(None);
                };
                let choosing = waiting.receive_reveal(&o3)?.offer_codes(deadline)?;
                let codes = choosing.codes().to_vec();
                self.set_pairing(Pairing::Choosing(choosing));
                Ok(Some(codes))
            }
            other => {
                self.set_pairing(other);
                Err(CoreError::State("not waiting for the new device"))
            }
        }
    }

    /// Authority device: the user picked the code the new device shows;
    /// certifies its household key under `IK` and writes the grant. A
    /// wrong pick ends the pairing.
    pub async fn household_pair_choose(&mut self, index: usize) -> Result<()> {
        let Pairing::Choosing(choosing) = self.take_pairing()? else {
            return Err(CoreError::State("no codes offered"));
        };
        let paired = choosing.choose(index, self.now()).map_err(pairing_error)?;
        let device_key = paired.peer().device_key.clone().ok_or(CoreError::Invalid)?;
        let ik = IdentityKey::from_bytes(&self.device()?.record.identity_secret)?;
        let cert = DeviceCertificate::issue(&ik, kdf::random()?, &device_key, ROLE_ORDINARY, self.today(), 1)?;
        let grant = paired.seal_grant(&ik.public(), &cert)?;
        let keys = paired.object(Step::Grant)?;
        self.pair_put(keys, &grant).await?;
        self.set_pairing(Pairing::Granted(paired));
        Ok(())
    }

    /// Authority device: the new device's household KeyPackage, checked
    /// against the key it stated, for the household group's Add.
    pub async fn household_pair_key_package(&mut self) -> Result<Option<Vec<u8>>> {
        let Pairing::Granted(paired) = self.take_pairing()? else {
            return Err(CoreError::State("no grant written"));
        };
        let keys = paired.object(Step::KeyPackage)?;
        let Some(o5) = self.pair_get(keys).await? else {
            self.set_pairing(Pairing::Granted(paired));
            return Ok(None);
        };
        let ik = self.device()?.identity_public();
        let kp = paired.open_key_package(&self.provider, &ik, &o5).map_err(|_| CoreError::UntrustedKey)?;
        let bytes = kp.tls_serialize_detached().map_err(|_| CoreError::Serialization)?;
        self.set_pairing(Pairing::Adding(paired));
        Ok(Some(bytes))
    }

    /// Authority device: sends the household group's Welcome for the new
    /// device; the pairing ends.
    pub async fn household_pair_welcome(&mut self, welcome: &[u8]) -> Result<()> {
        let Pairing::Adding(paired) = self.take_pairing()? else {
            return Err(CoreError::State("no KeyPackage read"));
        };
        let (o6, chunks) = paired.seal_welcome(welcome, self.now())?;
        if let Some(sealed) = chunks {
            bundle::upload(self, &sealed).await.map_err(|_| CoreError::Network("welcome chunks"))?;
        }
        let keys = paired.object(Step::Welcome)?;
        self.pair_put(keys, &o6).await
    }

    /// New device: uses the code the authority device shows and writes
    /// the commitment.
    pub async fn household_pair_scan(&mut self, code: &str, name: &str) -> Result<()> {
        let invitation = Invitation::from_code(code, crate::invitecode::window(self.now()))?;
        let key = LeafKey::generate()?;
        let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(key.public()), name)?;
        self.pair_put(&scanner.object(Step::Commit)?, &o1).await?;
        let reveal = scanner.object(Step::ScannerReveal)?;
        self.set_pairing(Pairing::Scanned(scanner, reveal, key));
        Ok(())
    }

    /// New device: reads the authority device's reveal, writes its own and
    /// returns the code to show.
    pub async fn household_pair_code(&mut self) -> Result<Option<String>> {
        let Pairing::Scanned(scanner, reveal, key) = self.take_pairing()? else {
            return Err(CoreError::State("no code typed"));
        };
        let Some(o2) = self.pair_get(&scanner.object(Step::DisplayerReveal)?).await? else {
            self.set_pairing(Pairing::Scanned(scanner, reveal, key));
            return Ok(None);
        };
        let (confirming, o3) = scanner.receive_reveal(&o2)?;
        self.pair_put(&reveal, &o3).await?;
        let sas = confirming.sas().to_owned();
        self.set_pairing(Pairing::Confirming(confirming, key));
        Ok(Some(sas))
    }

    /// New device: the user saw the same code on both screens.
    pub fn household_pair_confirm(&mut self) -> Result<()> {
        let Pairing::Confirming(confirming, key) = self.take_pairing()? else {
            return Err(CoreError::State("no code shown"));
        };
        self.set_pairing(Pairing::Confirmed(confirming.confirm(), key));
        Ok(())
    }

    /// New device: reads the grant, then the Welcome, and joins the
    /// household group. `Ok(true)` once joined.
    pub async fn household_pair_join(&mut self) -> Result<bool> {
        match self.take_pairing()? {
            Pairing::Confirmed(paired, key) => {
                let keys = paired.object(Step::Grant)?;
                let Some(o4) = self.pair_get(keys).await? else {
                    self.set_pairing(Pairing::Confirmed(paired, key));
                    return Ok(false);
                };
                let (ik, cert) = paired.open_grant(key.public(), &o4)?;
                let leaf = key.certify(credential_identity(&ik, &cert));
                let o5 = paired.seal(Step::KeyPackage, &leaf.key_package(&self.provider)?)?;
                let keys = paired.object(Step::KeyPackage)?;
                self.pair_put(keys, &o5).await?;
                self.set_pairing(Pairing::Joining(paired, leaf, ik));
                Box::pin(self.household_pair_join()).await
            }
            Pairing::Joining(paired, leaf, ik) => {
                let keys = paired.object(Step::Welcome)?;
                let Some(o6) = self.pair_get(keys).await? else {
                    self.set_pairing(Pairing::Joining(paired, leaf, ik));
                    return Ok(false);
                };
                let welcome = match paired.open_welcome(&o6)? {
                    Carried::Inline(w) => w,
                    chunked => bundle::receive(self, &chunked, BundleKind::Welcome, self.now())
                        .await
                        .map_err(|_| CoreError::Network("welcome chunks"))?
                        .to_vec(),
                };
                let group = DeviceGroup::join(&self.provider, &welcome, Roster::Household { identity_key: ik }, self.today())
                    .map_err(|_| CoreError::UntrustedKey)?;
                leaf.store(&self.provider)?;
                self.state.ext.household_seat = Some(super::state::HouseholdSeat {
                    identity_key: ik,
                    group_id: group.id(),
                    signature_public: leaf.signature_public().to_vec(),
                    credential: leaf.identity().to_vec(),
                    removed: Vec::new(),
                    removals: Vec::new(),
                });
                self.forget_account_state();
                self.dirty = true;
                Ok(true)
            }
            other => {
                self.set_pairing(other);
                Err(CoreError::State("no code confirmed"))
            }
        }
    }

    /// The household this device joined by pairing: its identity key.
    #[must_use]
    pub fn household_identity(&self) -> Option<[u8; 32]> {
        self.state.ext.household_seat.as_ref().map(|s| s.identity_key)
    }
}

fn pairing_error(r: PairingRefusal) -> CoreError {
    match r {
        PairingRefusal::TooManyAttempts => CoreError::Remote(ErrorCode::Quota as u16),
        PairingRefusal::Expired => CoreError::Timeout,
        PairingRefusal::WrongCode => CoreError::AuthFailed,
    }
}

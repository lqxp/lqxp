//! Signed configuration and release checks on the client:
//! the configuration is accepted only if it is
//! signed by the log key, not older than the one accepted before, not
//! expired, and (once the log view is synced) logged and not replaced; the
//! served web release is checked against the log and the minimum version
//! of the configuration.

use crate::model::Alarm;
use super::transport::{day_of, Platform};
use super::{Client, ClientConfig};
use crate::signedconfig::{self, ConfigFault};
use crate::translog::version_at_least;
use crate::{CoreError, Result};

/// Outcome of a release check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseStatus {
    /// The served manifest is the one logged for this version, at or above
    /// the minimum of the configuration.
    Logged,
    /// No such release in the transparency log (or another manifest).
    NotLogged,
    /// Logged, but below the minimum web version of the configuration.
    BelowMinimum,
}

impl Client {
    /// Creates a client from a signed configuration (`signedconfig.rs`)
    /// and its optional persisted state. Refused (`CoreError::Config`) when
    /// the signature is bad, the configuration is expired, older than or
    /// different from the one this state accepted, or signed by another
    /// log key.
    pub fn from_signed_config(signed: &[u8], platform: Box<dyn Platform>, persisted: Option<&[u8]>) -> Result<Self> {
        let checked = signedconfig::verify(signed).map_err(CoreError::Config)?;
        let config: ClientConfig = serde_json::from_slice(&checked.json).map_err(|_| CoreError::Config(ConfigFault::Invalid))?;
        let today = day_of(platform.now_ms());
        let mut client = Self::new(config, platform, persisted)?;
        let pin = checked.check(client.state.ext.config_pin.as_ref(), today).map_err(CoreError::Config)?;
        if client.state.ext.config_pin.as_ref() != Some(&pin) {
            client.state.ext.config_pin = Some(pin);
            client.dirty = true;
        }
        client.signed_config = true;
        Ok(client)
    }

    /// After a log sync: the configuration in use must be logged, and no
    /// newer one may be logged (a replayed configuration). Raises the alarm
    /// and refuses otherwise.
    pub(crate) fn check_config_logged(&mut self) -> Result<()> {
        match self.config_fault() {
            Some(f) => {
                self.alarm(Alarm::from(f));
                Err(CoreError::Config(f))
            }
            None => Ok(()),
        }
    }

    /// What is wrong with the configuration in use, given the log view.
    pub(crate) fn config_fault(&self) -> Option<ConfigFault> {
        if !self.signed_config {
            return None;
        }
        let pin = self.state.ext.config_pin.as_ref()?;
        let view = &self.state.ext.log;
        if view.configs.iter().any(|c| c.seq > pin.seq) {
            Some(ConfigFault::Rollback)
        } else if view.configs.iter().any(|c| c.seq == pin.seq && c.digest != pin.digest) {
            Some(ConfigFault::SplitView)
        } else if !view.configs.iter().any(|c| c.seq == pin.seq && c.digest == pin.digest) {
            Some(ConfigFault::NotLogged)
        } else {
            None
        }
    }

    /// Records the server clock and the configuration digest a plane
    /// announced (`WELCOME`): another digest than ours means a newer
    /// configuration exists (the platform refetches it; the new one must
    /// pass the checks).
    pub(crate) fn note_welcome(&self, welcome: &qxp_wire::body::Welcome) {
        let offset = i128::from(welcome.server_time_ms) - i128::from(self.platform.now_ms());
        self.clock_offset_ms.set(i64::try_from(offset).unwrap_or(if offset < 0 { i64::MIN } else { i64::MAX }));
        if welcome.checkpoint_interval_ms > 0 {
            self.checkpoint_interval_ms.set(u64::from(welcome.checkpoint_interval_ms));
        }
        if !self.signed_config || welcome.config_digest == [0; 32] {
            return;
        }
        if let Some(pin) = &self.state.ext.config_pin {
            if pin.digest != welcome.config_digest {
                self.config_outdated.set(true);
            }
        }
    }

    /// Server time: the local clock corrected by the offset of the last
    /// `WELCOME` (the local clock alone before any).
    #[must_use]
    pub fn server_now_ms(&self) -> u64 {
        self.platform.now_ms().saturating_add_signed(self.clock_offset_ms.get())
    }

    /// The time that dates the entries the account's devices keep alike and
    /// judges those of the others: the server's, but the device's own when
    /// they are more than a day apart. The server could otherwise date a
    /// block or "name only" years back, where any older choice wins.
    pub(super) fn entries_now_ms(&self) -> u64 {
        super::epochs::check_clock(Some(self.server_now_ms()), self.now(), 0).0
    }

    /// Index of the server's current slot.
    #[must_use]
    pub fn slot_now(&self) -> u64 {
        crate::label::slot_index(self.server_now_ms(), self.slots.slot_ms())
    }

    /// The checked slot and bucket parameters of the configuration.
    #[must_use]
    pub fn slot_params(&self) -> &crate::label::SlotParams {
        &self.slots
    }

    /// True once a plane announced another signed configuration than the
    /// one in use: fetch the configuration again.
    #[must_use]
    pub fn config_outdated(&self) -> bool {
        self.config_outdated.get()
    }

    /// Sequence number of the signed configuration in use, if any.
    #[must_use]
    pub fn config_seq(&self) -> Option<u64> {
        self.signed_config.then(|| self.state.ext.config_pin.as_ref().map(|p| p.seq)).flatten()
    }

    /// Checks the web release that serves this client (its version and the
    /// SHA-256 of its manifest, from `/.well-known/qxchat-web.json`)
    /// against the transparency log and the minimum version of the
    /// configuration. Raises `release-not-logged` (after waiting, bounded,
    /// for a head not yet cosigned) or `release-below-minimum`.
    pub async fn check_release(&mut self, version: &str, manifest_sha256: &[u8; 32]) -> Result<ReleaseStatus> {
        let logged = self
            .sync_log_until(|c| {
                c.state
                    .ext
                    .log
                    .releases
                    .iter()
                    .any(|r| r.version == version && crate::kdf::ct_eq(&r.manifest_sha256, manifest_sha256))
            })
            .await?;
        self.check_config_logged()?;
        let status = if !logged {
            ReleaseStatus::NotLogged
        } else if self.config.min_web_version.as_deref().is_some_and(|min| !version_at_least(version, min)) {
            ReleaseStatus::BelowMinimum
        } else {
            ReleaseStatus::Logged
        };
        match status {
            ReleaseStatus::NotLogged => self.alarm(Alarm::ReleaseNotLogged),
            ReleaseStatus::BelowMinimum => self.alarm(Alarm::ReleaseBelowMinimum),
            ReleaseStatus::Logged => {}
        }
        Ok(status)
    }
}

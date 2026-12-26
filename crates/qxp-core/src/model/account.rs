//! Account boundary types.

use serde::{Deserialize, Serialize};

use crate::client::recovery::RecoverySetup;

/// A new recovery phrase to write down, and the words to type back
/// before it is registered (`recoveryConfirm`). Never persisted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct RecoveryChallenge {
    /// 24 words of the English BIP-39 list, in order.
    pub words: Vec<String>,
    /// 0-based positions (ascending) of the 3 words to type back.
    pub confirm: Vec<u8>,
}

impl RecoveryChallenge {
    #[must_use]
    pub fn from_setup(setup: RecoverySetup) -> Self {
        Self {
            words: setup.words,
            confirm: setup.confirm.to_vec(),
        }
    }
}

/// What `recoveryConfirm` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum RecoveryConfirmed {
    /// These words open the account now; the former ones open nothing.
    Set,
    /// Accepted, and they take effect after 72 hours. Until then the
    /// former words are the valid ones, and the new ones must be kept.
    Waiting,
}

/// What became of recovery words, to tell the user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum RecoveryChange {
    /// Sent, and the answer was lost: not known yet. Keep both.
    #[default]
    Asked,
    /// The words last tried open nothing; what was there before is valid.
    NotApplied,
    /// The new words wait 72 hours; the former ones are valid.
    Waiting,
    /// The words last tried are the valid ones; the former open nothing.
    Applied,
    /// Words confirmed earlier are the valid ones, not those last shown;
    /// the former open nothing.
    AppliedEarlier,
    /// The words were set or replaced, not by this device, or by it just
    /// before the app was killed: those it was used with open nothing any
    /// more.
    Elsewhere,
}

/// A short invite code: eight characters to read aloud or
/// type, usable once, until `expiresAtMs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct InviteCode {
    /// `XXXX-XXXX`, Crockford base32 (case and the dash do not matter
    /// when typed back; `O`/`I`/`L` read as `0`/`1`/`1`).
    pub code: String,
    pub expires_at_ms: u64,
}

/// Whether a restored backup is known to be the newest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum BackupFreshness {
    /// This device had seen this version: not rolled back.
    Verified,
    /// The highest version in the transparency log, with the logged
    /// digest.
    Logged,
    /// First read of the backup on this device. Show it ("restored
    /// from the backup of <day>, check that your latest contacts are
    /// there").
    Unverifiable,
}

/// A contact of a restored address book (to reconnect).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct RestoredContact {
    pub display_name: String,
    pub verified: bool,
}

/// Outcome of `restoreBackup`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct RestoredBackupView {
    pub version: u64,
    /// Day number (days since 1970-01-01) the version was written.
    pub written_day: u32,
    pub display_name: String,
    pub contacts: Vec<RestoredContact>,
    /// Same identity key, hence the same safety numbers, as before.
    pub identity_restored: bool,
    /// False: words of a former sheet. They still opened a backup, but are
    /// not the account's: this device writes no backup under them.
    pub words_valid: bool,
    pub freshness: BackupFreshness,
}

impl RestoredBackupView {
    #[must_use]
    pub fn from_restored(r: &crate::client::backup::RestoredBackup) -> Self {
        Self {
            version: r.version,
            written_day: r.written_day,
            display_name: r.display_name.clone(),
            words_valid: r.words_valid,
            contacts: r
                .contacts
                .iter()
                .map(|c| RestoredContact {
                    display_name: c.display_name.clone(),
                    verified: c.verified,
                })
                .collect(),
            identity_restored: r.identity_restored,
            freshness: match r.freshness {
                crate::client::backup::Freshness::Verified => BackupFreshness::Verified,
                crate::client::backup::Freshness::Logged => BackupFreshness::Logged,
                crate::client::backup::Freshness::Unverifiable => BackupFreshness::Unverifiable,
            },
        }
    }
}

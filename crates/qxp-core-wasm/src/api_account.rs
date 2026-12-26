//! Account API: recovery words, password change, deletion.
//! Promises reject with a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::RecoveryChallenge;
use qxp_core::recovery::RecoveryPhrase;
use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};
use crate::QxpClient;

#[wasm_bindgen]
impl QxpClient {
    /// True while the account has no recovery words (after
    /// registration): show the mandatory recovery setup first.
    #[wasm_bindgen(js_name = recoveryRequired)]
    pub fn recovery_required(&self) -> bool {
        self.client.recovery_required()
    }

    /// True while the server has not said whether the account has recovery
    /// words: never show them as set. `maintenance` asks again.
    #[wasm_bindgen(js_name = recoveryUnknown)]
    pub fn recovery_unknown(&self) -> bool {
        self.client.recovery_unknown()
    }

    /// What became of recovery words (`RecoveryChange`), to show until
    /// `recoveryChangeSeen`; `undefined`: nothing.
    #[wasm_bindgen(js_name = recoveryChange, unchecked_return_type = "RecoveryChange | undefined")]
    pub fn recovery_change(&self) -> Result<JsValue, JsValue> {
        self.client.recovery_change().map_or(Ok(JsValue::UNDEFINED), |c| to_js(&c))
    }

    #[wasm_bindgen(js_name = recoveryChangeSeen)]
    pub fn recovery_change_seen(&mut self) {
        self.client.recovery_change_seen();
    }

    /// True when the words changed and the backup of this device waits for
    /// the present ones (`restoreBackup`).
    #[wasm_bindgen(js_name = backupNeedsWords)]
    pub fn backup_needs_words(&self) -> bool {
        self.client.backup_needs_words()
    }

    /// Draws 24 words that replace the present ones once confirmed: only
    /// when the user asked for it.
    #[wasm_bindgen(js_name = recoveryReplace, unchecked_return_type = "RecoveryChallenge")]
    pub fn recovery_replace(&mut self) -> Result<JsValue, JsValue> {
        let setup = self.client.recovery_replace().map_err(|e| error(&e))?;
        to_js(&RecoveryChallenge::from_setup(setup))
    }

    /// Draws the first 24 recovery words (kept in memory only until
    /// confirmed; a new call replaces them). Never replaces words the
    /// account has.
    #[wasm_bindgen(js_name = recoveryGenerate, unchecked_return_type = "RecoveryChallenge")]
    pub fn recovery_generate(&mut self) -> Result<JsValue, JsValue> {
        let setup = self.client.recovery_generate().map_err(|e| error(&e))?;
        to_js(&RecoveryChallenge::from_setup(setup))
    }

    /// Checks the typed-back words (`answers[i]` = word at
    /// `confirm[i]`), then registers the phrase after a fresh login with
    /// `password`. A wrong word rejects with `invalid`; `conflict`:
    /// nothing changed and these words open nothing. After a network error
    /// call it again with the same words. `"waiting"`: accepted, they take
    /// effect after 72 hours.
    #[wasm_bindgen(js_name = recoveryConfirm, unchecked_return_type = "RecoveryConfirmed")]
    pub async fn recovery_confirm(&mut self, password: String, answers: Vec<String>) -> Result<JsValue, JsValue> {
        to_js(&self.client.recovery_confirm(&password, &answers).await.map_err(|e| error(&e))?)
    }

    /// Logs in with the recovery words on any device (also a fresh one) and
    /// sets `newPassword`; every other session of the account is revoked.
    /// Wrong words or an unknown login reject with `unauthorized`.
    #[wasm_bindgen(js_name = recoveryLogin)]
    pub async fn recovery_login(&mut self, login: String, words: String, new_password: String) -> Result<(), JsValue> {
        self.client.recover(&login, &words, &new_password).await.map_err(|e| error(&e))
    }

    /// Changes the password (fresh login with `current` first). Other
    /// devices' sessions are revoked; this one gets a new session.
    #[wasm_bindgen(js_name = changePassword)]
    pub async fn change_password(&mut self, current: String, next: String) -> Result<(), JsValue> {
        self.client.change_password(&current, &next).await.map_err(|e| error(&e))
    }

    /// Deletes the account (fresh login with `password` first) and forgets
    /// it locally; the page then wipes its vault.
    #[wasm_bindgen(js_name = deleteAccount)]
    pub async fn delete_account(&mut self, password: String) -> Result<(), JsValue> {
        self.client.delete_account(&password).await.map_err(|e| error(&e))
    }
}

/// Whether typed words form a valid recovery phrase (24 words of the list,
/// checksum), checked locally before `recoveryLogin`.
#[wasm_bindgen(js_name = recoveryWordsValid)]
pub fn recovery_words_valid(words: &str) -> bool {
    RecoveryPhrase::parse(words).is_ok()
}

#[wasm_bindgen]
impl QxpClient {
    /// Whether account backups are on (the recovery words were confirmed
    /// or typed on this device). They are then written automatically
    /// (`maintenance`) after a change, within 6 hours, and monthly.
    #[wasm_bindgen(js_name = backupEnabled)]
    pub fn backup_enabled(&self) -> bool {
        self.client.backup_enabled()
    }

    /// Writes a backup version now; resolves with its number.
    #[wasm_bindgen(js_name = backupNow)]
    pub async fn backup_now(&mut self) -> Result<f64, JsValue> {
        let v = self.client.backup_now().await.map_err(|e| error(&e))?;
        // Versions stay far below 2^53.
        Ok(v as f64)
    }

    /// Restores the backup of `words` (after `recoveryLogin` on a new
    /// device): name, blocks, the address book to reconnect and, on a
    /// device with no conversation yet, the identity key. Rejects with
    /// `notFound` when there is no backup (backups then start), with
    /// `unauthorized` when the words are neither the account's nor open one, and with
    /// `rollback` when this device already saw a newer version.
    #[wasm_bindgen(js_name = restoreBackup, unchecked_return_type = "RestoredBackupView")]
    pub async fn restore_backup(&mut self, words: String) -> Result<JsValue, JsValue> {
        let restored = self.client.restore_backup(&words).await.map_err(|e| error(&e))?;
        to_js(&qxp_core::model::RestoredBackupView::from_restored(&restored))
    }

    /// Deletes the backup (also done by `deleteAccount`).
    #[wasm_bindgen(js_name = deleteBackup)]
    pub async fn delete_backup(&mut self) -> Result<(), JsValue> {
        self.client.delete_backup().await.map_err(|e| error(&e))
    }
}

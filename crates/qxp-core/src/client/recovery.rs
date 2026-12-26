//! Account maintenance flows: recovery words set up and used,
//! password change, account deletion. Every flow that changes the account
//! first runs a fresh OPAQUE login on its Guichet channel;
//! the recovery words never leave the device (only their OPAQUE input, an
//! HKDF output, enters OPAQUE, which never sends it either).

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use futures::FutureExt as _;
use qxp_wire::body::ErrorCode;
use zeroize::Zeroizing;

use super::account::Record;
use super::maintenance::backoff;
use super::personas::SecretText;
use super::rpc::Rpc;
use super::state::WordsBook;
use super::Client;
use crate::model::{RecoveryChange, RecoveryConfirmed};
use crate::proto::{self, account_reply, account_request};
use crate::recovery::{words_id, RecoveryPhrase, CONFIRM_WORDS};
use crate::{opaque, CoreError, Result};

/// Requests remembered while no answer came: far more than the retries of
/// one confirmation.
const MAX_SENT: usize = 32;

/// How long after the last request with words a server may still take it:
/// a status asked later is final. The Guichet waits 30 s for the request
/// once it answered `RecoverySetup` (its `LIMITS.idle_ms`, whatever the
/// network did), then 5 s for a database connection (`ACQUIRE_TIMEOUT`) and
/// 30 s for each of the two exchanges of one statement (prepare, execute;
/// `statement_timeout`): 95 s. Its configuration refuses values that go
/// over this.
pub const LATE_REQUEST_MS: u64 = 120_000;

/// A phrase shown to the user and not yet confirmed (memory only, never
/// persisted: a reload draws a new one).
pub(crate) struct PendingRecovery {
    phrase: RecoveryPhrase,
    positions: [u8; CONFIRM_WORDS],
    /// Version of the words the user replaces; 0: the first words.
    replaces: u32,
}

/// Confirmed words on their way to the Guichet.
struct NewWords {
    input: Zeroizing<[u8; 32]>,
    vault_key: SecretText,
    replaces: u32,
}

/// What the user must write down and which words to type back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverySetup {
    pub words: Vec<String>,
    /// 0-based positions, ascending.
    pub confirm: [u8; CONFIRM_WORDS],
}

impl Client {
    /// True while the account has no recovery record as far as this device
    /// knows (from registration until [`Self::recovery_confirm`] succeeds,
    /// or from the Guichet's status at login): the user
    /// interface must run the recovery setup before anything else.
    #[must_use]
    pub fn recovery_required(&self) -> bool {
        self.state.session.is_some() && self.state.ext.recovery_missing
    }

    /// True while the Guichet has not said whether the account has recovery
    /// words: not to be shown as "words set". The maintenance asks until it
    /// answers.
    #[must_use]
    pub fn recovery_unknown(&self) -> bool {
        let ext = &self.state.ext;
        // Without a version nobody told: a state saved before there was one.
        let never_told = !ext.recovery_missing && ext.words.version == 0 && !ext.session_not_mine;
        self.state.session.is_some() && (ext.recovery_unknown || never_told)
    }

    pub(super) fn set_recovery_status(&mut self, missing: bool, unknown: bool) {
        let ext = &mut self.state.ext;
        if (ext.recovery_missing, ext.recovery_unknown) != (missing, unknown) {
            (ext.recovery_missing, ext.recovery_unknown) = (missing, unknown);
            self.dirty = true;
        }
        self.recovery_retry = (0, 0);
    }

    /// Asks the Guichet on a new channel, with this device's session.
    pub(super) async fn refresh_recovery_status(&mut self) -> Result<()> {
        let mut rpc = self.guichet().await?;
        let result = async {
            self.session_on(&mut rpc).await?;
            self.fetch_status_on(&mut rpc).await
        }
        .await;
        rpc.close().await;
        result
    }

    /// Maintenance step: asks again while the status is not known.
    pub(super) async fn recovery_status_due(&mut self) -> Result<()> {
        if !self.recovery_unknown() || self.now() < self.recovery_retry.1 {
            return Ok(());
        }
        let result = self.refresh_recovery_status().await;
        if result.is_err() {
            let failures = self.recovery_retry.0.saturating_add(1);
            self.recovery_retry = (failures, self.now().saturating_add(backoff(failures)));
        } else if self.recovery_unknown() {
            // A request may still land: once more when none can. This time
            // only spares questions, `late_requests_over` decides.
            self.recovery_retry = (0, self.now().saturating_add(LATE_REQUEST_MS));
        }
        result
    }

    /// Whether every request with words has landed or never will. Measured
    /// by a timer, never by the clock: a restart or a sleeping device only
    /// makes it later.
    pub(super) fn late_requests_over(&mut self) -> bool {
        if self.state.ext.words.sent.is_empty() {
            return true;
        }
        let timer = self.words_late.get_or_insert_with(|| self.platform.sleep(LATE_REQUEST_MS));
        let over = timer.now_or_never().is_some();
        if over {
            self.words_late = Some(Box::pin(std::future::ready(())));
        }
        over
    }

    /// Forgets which words the account has. `other_backup`: the backup here
    /// is under words not known to be the account's; it waits for them.
    pub(super) fn forget_words(&mut self, other_backup: bool) {
        self.state.ext.words = WordsBook { backup_id: other_backup.then_some([0; 16]), ..WordsBook::default() };
        self.dirty = true;
    }

    /// Asks the Guichet whether `phrase` is the account's: it can only
    /// answer the OPAQUE login if it holds the record of these words. No
    /// session is opened or ended.
    pub(super) async fn words_proved(&mut self, phrase: &RecoveryPhrase) -> Result<bool> {
        let login = self.state.login.clone().ok_or(CoreError::NotLoggedIn)?;
        let input = phrase.opaque_input()?;
        let mut rpc = self.guichet().await?;
        let result = async {
            self.session_on(&mut rpc).await?;
            self.fetch_status_on(&mut rpc).await?;
            match self.opaque_start_on(&mut rpc, &login, &input[..], Record::Recovery).await {
                Ok(_) => Ok(true),
                Err(CoreError::AuthFailed) => Ok(false),
                Err(e) => Err(e),
            }
        }
        .await;
        rpc.close().await;
        result
    }

    /// Takes the words the Guichet names. Those we sent, once they are the
    /// account's, bring the backup under their key. `over`: when it was
    /// asked, no request of ours could land any more.
    pub(super) fn take_words_status(&mut self, status: &proto::AccountStatus, over: bool) -> Result<()> {
        if status.recovery != (status.words_version != 0) {
            return Err(CoreError::Invalid);
        }
        let id = if status.recovery {
            Some(<[u8; 16]>::try_from(status.words_id.as_slice()).map_err(|_| CoreError::Invalid)?)
        } else {
            None
        };
        let missing = self.state.ext.recovery_missing;
        let words = &mut self.state.ext.words;
        let changed = id.is_some() && id != words.id && id != words.backup_id && (words.id.is_some() || missing);
        let before = std::mem::replace(&mut words.id, id);
        words.version = status.words_version;
        if let Some(at) = words.sent.iter().position(|s| id.is_some_and(|id| s.ids.contains(&id))) {
            let sent = words.sent[at].clone();
            self.words_applied(sent.vault_key)?;
            self.state.ext.words.told = Some(if sent.older { RecoveryChange::AppliedEarlier } else { RecoveryChange::Applied });
        } else {
            if over {
                words.sent.iter_mut().filter(|s| s.state != RecoveryChange::Waiting).for_each(|s| s.state = RecoveryChange::NotApplied);
            }
            if changed {
                words.told = Some(RecoveryChange::Elsewhere);
                // Those cannot arrive any more: they name older words.
                words.sent.retain(|s| s.state == RecoveryChange::Waiting);
                words.backup_id.get_or_insert(before.unwrap_or_default());
            } else if words.backup_id.is_none() && self.state.ext.backup.is_some() {
                words.backup_id = id;
            }
        }
        self.set_recovery_status(!status.recovery, self.words_asked());
        self.dirty = true;
        Ok(())
    }

    fn words_asked(&self) -> bool {
        self.state.ext.words.sent.iter().any(|s| s.state == RecoveryChange::Asked)
    }

    /// The words of `vault_key` are those the book names: backups
    /// use them from now on.
    fn words_applied(&mut self, vault_key: SecretText) -> Result<()> {
        if !self.backup_uses(&vault_key) {
            self.backup_enable_key(vault_key)?;
        }
        let words = &mut self.state.ext.words;
        words.backup_id = words.id;
        words.sent.clear();
        words.told = None;
        self.set_recovery_status(false, false);
        self.dirty = true;
        Ok(())
    }

    /// What became of the recovery words, to show until
    /// [`Self::recovery_change_seen`].
    #[must_use]
    pub fn recovery_change(&self) -> Option<RecoveryChange> {
        let words = &self.state.ext.words;
        words.told.or(words.sent.last().map(|s| s.state))
    }

    /// The user read it. What is not decided yet stays.
    pub fn recovery_change_seen(&mut self) {
        let words = &mut self.state.ext.words;
        if words.told.take().is_none() {
            words.sent.retain(|s| s.state != RecoveryChange::NotApplied);
        }
        self.dirty = true;
    }

    /// Draws the first recovery phrase of the account, kept in memory until
    /// confirmed. Calling it again replaces the pending phrase. It never
    /// replaces words the account has: [`Self::recovery_replace`].
    pub fn recovery_generate(&mut self) -> Result<RecoverySetup> {
        self.draw_phrase(0)
    }

    /// Draws a phrase that replaces the present words once confirmed. Only
    /// when the user asked for that.
    pub fn recovery_replace(&mut self) -> Result<RecoverySetup> {
        match self.state.ext.words.version {
            0 => Err(CoreError::State("no recovery words known to replace")),
            version => self.draw_phrase(version),
        }
    }

    fn draw_phrase(&mut self, replaces: u32) -> Result<RecoverySetup> {
        let phrase = RecoveryPhrase::generate()?;
        let positions = RecoveryPhrase::confirmation_positions()?;
        let setup = RecoverySetup {
            words: phrase.words()?,
            confirm: positions,
        };
        for sent in &mut self.state.ext.words.sent {
            sent.older = true;
            self.dirty = true;
        }
        self.pending_recovery = Some(PendingRecovery { phrase, positions, replaces });
        Ok(setup)
    }

    /// Checks the typed-back words of the pending phrase, then registers
    /// it with the Guichet (after a fresh login with `password`). A wrong
    /// word fails with `Invalid` and keeps the pending phrase, and so does
    /// a network error: the same call again finishes, whether or not the
    /// Guichet had taken the words. After a restart
    /// [`Self::recovery_change`] tells which words are valid.
    ///
    /// `Conflict`: nothing was changed and the pending phrase is dropped,
    /// it opens nothing. The account has other words than those the phrase
    /// was to replace (or has words already), or another change waits.
    pub async fn recovery_confirm(&mut self, password: &str, answers: &[String]) -> Result<RecoveryConfirmed> {
        let pending = self.pending_recovery.as_ref().ok_or(CoreError::State("no recovery phrase pending"))?;
        if !pending.phrase.check(&pending.positions, answers)? {
            return Err(CoreError::Invalid);
        }
        let words = NewWords {
            input: pending.phrase.opaque_input()?,
            vault_key: SecretText::new(B64URL.encode(&pending.phrase.vault_key()?[..])),
            replaces: pending.replaces,
        };
        let login = self.state.login.clone().ok_or(CoreError::NotLoggedIn)?;
        let mut rpc = self.guichet().await?;
        let result = Box::pin(self.confirm_on(&mut rpc, &login, password, &words)).await;
        rpc.close().await;
        if matches!(result, Ok(_) | Err(CoreError::Conflict(_))) {
            self.pending_recovery = None;
        }
        if matches!(result, Err(CoreError::Conflict(_))) {
            self.state.ext.words.sent.retain(|s| s.vault_key.expose() != words.vault_key.expose());
            self.set_recovery_status(self.state.ext.recovery_missing, self.words_asked());
        }
        result
    }

    async fn confirm_on(&mut self, rpc: &mut Rpc, login: &str, password: &str, words: &NewWords) -> Result<RecoveryConfirmed> {
        self.reauth_on(rpc, login, password.as_bytes()).await?;
        if self.words_there_on(rpc, login, words).await? {
            return Ok(RecoveryConfirmed::Set);
        }
        match self.send_words_on(rpc, login, words).await {
            // An earlier request of ours may have arrived meanwhile.
            Err(CoreError::Remote(code)) if code == ErrorCode::Conflict as u16 => {
                if self.words_there_on(rpc, login, words).await? {
                    Ok(RecoveryConfirmed::Set)
                } else {
                    Err(CoreError::Conflict("another change of the recovery words waits"))
                }
            }
            result => result,
        }
    }

    /// Whether the account has `words` already. False: it still has those
    /// they replace. `Conflict`: it has others.
    async fn words_there_on(&mut self, rpc: &mut Rpc, login: &str, words: &NewWords) -> Result<bool> {
        let missing = self.state.ext.recovery_missing;
        self.fetch_status_on(rpc).await?;
        let book = &self.state.ext.words;
        if book.id.is_some() && book.backup_id == book.id && self.backup_uses(&words.vault_key) {
            return Ok(true);
        }
        if book.version == words.replaces {
            return Ok(false);
        }
        match self.opaque_start_on(rpc, login, &words.input[..], Record::Recovery).await {
            Ok(_) => self.words_applied(words.vault_key.clone()).map(|()| true),
            Err(CoreError::AuthFailed) => Err(CoreError::Conflict("the account has other recovery words")),
            Err(e) => {
                // Not known whose words those are.
                self.set_recovery_status(missing, true);
                Err(e)
            }
        }
    }

    async fn send_words_on(&mut self, rpc: &mut Rpc, login: &str, words: &NewWords) -> Result<RecoveryConfirmed> {
        let (request, state) = opaque::client_register_start(&words.input[..])?;
        let setup = proto::RecoverySetup { registration_request: request, replaces: words.replaces };
        let account_reply::Rep::RegistrationResponse(response) = Self::account_call(rpc, account_request::Req::RecoverySetup(setup)).await? else {
            return Err(CoreError::Invalid);
        };
        let (upload, _export) = opaque::client_register_finish(state, &words.input[..], login, &response)?;
        let id = words_id(&upload);
        self.words_sent(&words.vault_key, id);
        let reply = Self::account_call(rpc, account_request::Req::RegisterFinish(proto::RegisterFinish { upload })).await?;
        self.words_answered(words, id, &reply)
    }

    /// Kept before the request leaves: whatever happens to the answer, the
    /// next status says which words are valid, also after a restart.
    fn words_sent(&mut self, vault_key: &SecretText, id: [u8; 16]) {
        let words = &mut self.state.ext.words;
        let at = words.sent.iter().position(|s| s.vault_key.expose() == vault_key.expose());
        let mut sent = at.map(|at| words.sent.remove(at)).unwrap_or_default();
        sent.vault_key = vault_key.clone();
        sent.ids.push(id);
        if sent.ids.len() > MAX_SENT {
            sent.ids.remove(0);
        }
        sent.state = RecoveryChange::Asked;
        words.sent.push(sent);
        if words.sent.len() > MAX_SENT {
            words.sent.remove(0);
        }
        words.told = None;
        self.words_late = Some(self.platform.sleep(LATE_REQUEST_MS));
        self.set_recovery_status(self.state.ext.recovery_missing, true);
        self.dirty = true;
    }

    fn words_answered(&mut self, words: &NewWords, id: [u8; 16], reply: &account_reply::Rep) -> Result<RecoveryConfirmed> {
        match reply {
            account_reply::Rep::Done(proto::Done { ok: true }) => {
                let book = &mut self.state.ext.words;
                (book.version, book.id) = (words.replaces.saturating_add(1), Some(id));
                self.words_applied(words.vault_key.clone())?;
                Ok(RecoveryConfirmed::Set)
            }
            // Accepted, not in force: the former words and their backup go
            // on until a status names the new ones.
            account_reply::Rep::Status(status) => {
                self.take_words_status(status, false)?;
                if let Some(sent) = self.state.ext.words.sent.last_mut() {
                    sent.state = RecoveryChange::Waiting;
                }
                self.set_recovery_status(self.state.ext.recovery_missing, self.words_asked());
                Ok(RecoveryConfirmed::Waiting)
            }
            _ => Err(CoreError::Invalid),
        }
    }

    /// Logs in with the recovery words (a fresh device works: nothing local
    /// is needed) and sets a new password. The Guichet revokes every other
    /// session of the account.
    pub async fn recover(&mut self, login: &str, words: &str, new_password: &str) -> Result<()> {
        if new_password.is_empty() {
            return Err(CoreError::Invalid);
        }
        let phrase = RecoveryPhrase::parse(words)?;
        let input = phrase.opaque_input()?;
        self.ensure_device()?;
        // This device's own settings, or the question still open, stay.
        let same_login = self.state.login.as_deref() == Some(opaque::canonical_login(login).as_str());
        let mut rpc = self.guichet().await?;
        let result = async {
            self.opaque_login_on(&mut rpc, login, &input[..], Record::Recovery, true).await?;
            // The login is saved: also when a step below fails.
            if !same_login {
                self.strict_until_asked();
            }
            // The words just opened the account: the next status names them.
            // A backup under others waits for the user to type these there.
            let same = self.backup_uses(&SecretText::new(B64URL.encode(&phrase.vault_key()?[..])));
            self.forget_words(!same && self.backup_enabled());
            self.set_recovery_status(false, true);
            Self::reregister_on(&mut rpc, login, new_password.as_bytes()).await?;
            self.initial_refill_on(&mut rpc).await;
            Box::pin(self.fetch_badges_on(&mut rpc)).await;
            let _ = self.fetch_status_on(&mut rpc).await;
            Ok::<(), CoreError>(())
        }
        .await;
        rpc.close().await;
        result
    }

    /// Replaces the password (new OPAQUE record). The old password stops
    /// working at once and the sessions of other devices are revoked; this
    /// device gets a new session.
    pub async fn change_password(&mut self, current: &str, next: &str) -> Result<()> {
        if next.is_empty() {
            return Err(CoreError::Invalid);
        }
        let login = self.state.login.clone().ok_or(CoreError::NotLoggedIn)?;
        let next = Zeroizing::new(next.as_bytes().to_vec());
        let mut rpc = self.guichet().await?;
        let result = async {
            self.opaque_login_on(&mut rpc, &login, current.as_bytes(), Record::Password, true).await?;
            Self::reregister_on(&mut rpc, &login, &next).await
        }
        .await;
        rpc.close().await;
        result
    }

    /// Deletes the account on the Guichet (after a fresh login with
    /// `password`), then forgets the account locally: session, login,
    /// tokens, badges and the media cache (its key, so blobs the platform
    /// leaves behind stay unreadable). Conversations stay in the local state until the
    /// platform wipes it (the web client deletes its vault).
    pub async fn delete_account(&mut self, password: &str) -> Result<()> {
        let login = self.state.login.clone().ok_or(CoreError::NotLoggedIn)?;
        let mut rpc = self.guichet().await?;
        let result = async {
            self.reauth_on(&mut rpc, &login, password.as_bytes()).await?;
            // The backup slot goes first: once the account is gone
            // this device has no token left to delete it.
            self.delete_backup().await?;
            match Self::account_call(&mut rpc, account_request::Req::Delete(proto::DeleteAccount {})).await? {
                account_reply::Rep::Done(proto::Done { ok: true }) => Ok(()),
                _ => Err(CoreError::Invalid),
            }
        }
        .await;
        rpc.close().await;
        result?;
        self.state.session = None;
        self.state.login = None;
        self.state.tokens.clear();
        self.state.ext.badges.clear();
        self.state.ext.words = WordsBook::default();
        self.set_recovery_status(false, false);
        self.state.ext.refill_at.clear();
        self.state.ext.fixed_asked.clear();
        self.state.ext.reports_out.clear();
        self.wipe_media_cache();
        self.pending_recovery = None;
        self.dirty = true;
        Ok(())
    }

    /// Canonical form of a login as the Guichet keys it.
    #[must_use]
    pub fn canonical_login(login: &str) -> String {
        opaque::canonical_login(login)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn status(version: u32, id: [u8; 16]) -> proto::AccountStatus {
        proto::AccountStatus { recovery: true, words_version: version, words_id: id.to_vec() }
    }

    /// An account with words 1 and its backup under them, that sent words 2
    /// and was told they wait.
    fn waiting() -> (Client, NewWords) {
        let mut c = crate::client::bench::client().unwrap();
        c.take_words_status(&status(1, [1; 16]), true).unwrap();
        c.words_applied(SecretText::new("one".into())).unwrap();
        let words = NewWords { input: Zeroizing::new([2; 32]), vault_key: SecretText::new("two".into()), replaces: 1 };
        c.words_sent(&words.vault_key, [2; 16]);
        let reply = account_reply::Rep::Status(status(1, [1; 16]));
        assert_eq!(c.words_answered(&words, [2; 16], &reply).unwrap(), RecoveryConfirmed::Waiting);
        (c, words)
    }

    /// Accepted is not refused: the new words are kept until the status
    /// names them, and the backup stays under the valid ones until then.
    #[test]
    fn words_that_wait_are_neither_valid_nor_refused() {
        let (mut c, words) = waiting();
        for _ in 0..2 {
            assert_eq!(c.recovery_change(), Some(RecoveryChange::Waiting));
            assert!(c.backup_uses(&SecretText::new("one".into())) && !c.backup_needs_words());
            c.recovery_change_seen();
            c.take_words_status(&status(1, [1; 16]), true).unwrap();
        }
        c.take_words_status(&status(2, [2; 16]), true).unwrap();
        assert_eq!(c.recovery_change(), Some(RecoveryChange::Applied));
        assert!(c.backup_uses(&words.vault_key) && !c.backup_needs_words());
    }

    /// Others came first: nobody writes the backup under dead words.
    #[test]
    fn words_changed_elsewhere_stop_the_backup() {
        let (mut c, words) = waiting();
        c.take_words_status(&status(2, [3; 16]), true).unwrap();
        assert_eq!(c.recovery_change(), Some(RecoveryChange::Elsewhere));
        assert!(c.backup_needs_words() && !c.backup_uses(&words.vault_key));
    }

    #[test]
    fn a_malformed_status_changes_nothing() {
        let (mut c, _) = waiting();
        let short = proto::AccountStatus { words_id: vec![1; 15], ..status(2, [0; 16]) };
        let none = proto::AccountStatus { words_version: 0, ..status(1, [1; 16]) };
        for bad in [short, none] {
            assert_eq!(c.take_words_status(&bad, true).unwrap_err(), CoreError::Invalid);
            assert_eq!(c.recovery_change(), Some(RecoveryChange::Waiting));
        }
    }

    const WORDS_JSON: &str = r#"{"version":1,"id":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"backup_id":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"sent":[{"vault_key":"two","ids":[[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2]],"state":"waiting"}],"told":"elsewhere"}"#;

    /// The stored form is fixed, and a value of a newer version reads as
    /// "not known yet": the state opens and keeps the ids.
    #[test]
    fn stored_words_are_pinned_and_open_with_unknown_values() {
        let read = |json: &str| serde_json::from_str::<crate::client::state::StateExt>(&format!(r#"{{"words":{json}}}"#)).map(|e| e.words);
        assert_eq!(serde_json::to_string(&read(WORDS_JSON).unwrap()).unwrap(), WORDS_JSON);
        for unknown in [r#""future""#, r#"{"future":1}"#, "7"] {
            let json = WORDS_JSON.replace(r#""waiting""#, unknown).replace(r#""elsewhere""#, unknown);
            let words = read(&json).unwrap();
            assert_eq!((words.told, words.sent[0].state), (Some(RecoveryChange::Asked), RecoveryChange::Asked));
            let written = serde_json::to_string(&words).unwrap();
            assert_eq!(written, WORDS_JSON.replace("waiting", "asked").replace("elsewhere", "asked"));
        }
        assert!(read(r#"{"told":null}"#).unwrap().told.is_none());
    }
}

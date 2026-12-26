//! Account backups: written to an anonymous Poste slot of
//! the recovery words, read back on a new device.
//!
//! * Written after a change of the address book, blocks or name, at a
//!   random time within 6 hours, and at least monthly so
//!   the slot is not deleted as inactive.
//! * Every version is above the highest one this device saw; a Poste that
//!   serves an older one is caught (`Rollback`).
//! * Every version written is then appended to the Vitrine transparency
//!   log, signed by a key of the recovery words. A device that never saw
//!   the slot refuses a version below the highest logged one, or one that
//!   is not the logged blob of its version. The log proves that what it
//!   shows is in the witnessed tree, not that it showed everything: a
//!   lookup that hides the latest entries still lets an older version
//!   through.

use crate::household::sync::latest::{Extent, LatestList};
use crate::model::Alarm;
use crate::translog::{verify_backup_versions, BackupVersions, BackupVersionsJson, HeadJson, LogFault};
use qxp_wire::body::{
    BackupGet, BackupLog, BackupLogAck, BackupPart, BackupPut, BackupPutAck, ErrorCode, BACKUP_CHUNK_LEN,
    BACKUP_DELETE_INDEX, BACKUP_GET_LEN, BACKUP_LOG_LEN, BACKUP_PUT_LEN,
};
use qxp_wire::op;
use zeroize::Zeroizing;

use super::messaging::{is_transient, is_transport};
use super::personas::SecretText;
use super::state::BackupState;
use super::Client;
use crate::backup::{blob_digest, BackupContact, BackupContent, BackupKeys, BackupKt, BackupLogKey, BackupProfile, BackupStatus, CONTENT_FORMAT};
use crate::household::enrol::GroupId;
use crate::household::group::DeviceLeaf;
use crate::household::restore::restored_leaf;
use crate::recovery::RecoveryPhrase;
use crate::sig::{IdentityKey, SLHDSA_PK_LEN};
use crate::tokens::Context;
use crate::{kdf, CoreError, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;

/// Longest delay of a write after a change.
pub const WRITE_DELAY_MAX_MS: u64 = 6 * 3_600_000;
/// Household conversations kept for the backup.
pub const MAX_HOUSEHOLD_CONVERSATIONS: usize = 4_096;
/// Rewrite at least this often (the Poste deletes slots unchanged for the
/// inactivity period).
pub const REWRITE_EVERY_MS: u64 = 30 * 86_400_000;

/// Whether the restored version is known to be the newest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    /// This device had seen this version (or none newer): not rolled back.
    Verified,
    /// First contact with the slot, and the version is the highest one the
    /// transparency log showed, with the logged digest.
    Logged,
    /// First contact with the slot and nothing logged for this version: an
    /// older version cannot be told apart from the newest (shown to the
    /// user).
    Unverifiable,
}

/// A backup read back.
#[derive(Clone, Debug)]
pub struct RestoredBackup {
    pub version: u64,
    pub written_day: u32,
    pub display_name: String,
    pub contacts: Vec<BackupContact>,
    /// The identity key was adopted (same safety number as before).
    pub identity_restored: bool,
    /// The words are the account's: backups are on under them.
    pub words_valid: bool,
    pub freshness: Freshness,
}

/// One committed version as fetched.
struct Fetched {
    version: u64,
    parts: u8,
    chunks: Vec<Vec<u8>>,
}

fn vault_key_of(state: &BackupState) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(B64URL.decode(state.vault_key.expose()).map_err(|_| CoreError::Serialization)?);
    Ok(Zeroizing::new(bytes.as_slice().try_into().map_err(|_| CoreError::Serialization)?))
}

impl Client {
    /// Turns backups on with the vault key of recovery words known to be
    /// the account's; the first version is written soon.
    pub(super) fn backup_enable_key(&mut self, vault_key: SecretText) -> Result<()> {
        let version = self.state.ext.backup.as_ref().map_or(0, |b| b.version);
        let now = self.now();
        self.state.ext.backup = Some(BackupState {
            vault_key,
            version,
            written: [0; 32],
            written_ms: 0,
            due_at: now + self.backup_jitter()?,
        });
        self.dirty = true;
        Ok(())
    }

    /// The status read just before the proof names these words, or older
    /// ones if they changed in between: then the next one stops the backup.
    fn backup_enable_proved(&mut self, vault_key: SecretText) -> Result<()> {
        self.backup_enable_key(vault_key)?;
        self.state.ext.words.backup_id = self.state.ext.words.id;
        Ok(())
    }

    /// Whether the backup uses the vault key `key` (base64url).
    pub(super) fn backup_uses(&self, key: &SecretText) -> bool {
        self.state.ext.backup.as_ref().is_some_and(|b| kdf::ct_eq(b.vault_key.expose().as_bytes(), key.expose().as_bytes()))
    }

    /// The backup is under words that are not the account's any more:
    /// nothing is written until the present ones are typed here, or it
    /// would only serve who holds the old ones.
    #[must_use]
    pub fn backup_needs_words(&self) -> bool {
        let words = &self.state.ext.words;
        self.state.ext.backup.is_some() && words.backup_id.is_some() && words.id.is_some() && words.backup_id != words.id
    }

    /// Whether backups are on (the recovery words were set or typed here).
    #[must_use]
    pub fn backup_enabled(&self) -> bool {
        self.state.ext.backup.is_some()
    }

    fn backup_jitter(&self) -> Result<u64> {
        // A minute at least, so a burst of changes makes one write.
        Ok(60_000 + kdf::random_below(WRITE_DELAY_MAX_MS - 60_000)?)
    }

    pub(super) fn backup_content(&self) -> Result<BackupContent> {
        let device = self.device()?;
        Ok(BackupContent {
            format: CONTENT_FORMAT,
            written_day: self.today(),
            display_name: self.state.display_name.clone(),
            identity_secret: device.record.identity_secret.clone(),
            identity_public: device.record.identity_public,
            contacts: self.address_book()?,
            blocked: self.state.ext.blocked.iter().map(|b| b.peer_key).collect(),
            profile: self.backup_profile(),
            latest: LatestList::new(&self.latest_entries(false)?)?,
            files: self.backup_files(),
        })
    }

    /// The key-transparency state a restore of this 1:1 needs; none for a
    /// conversation this device joined from the household (the authority
    /// device's backup holds it) or one without key transparency.
    fn backup_kt(&self, contact: &super::state::Contact) -> Result<Option<BackupKt>> {
        let Some(kt) = self.state.ext.kt.iter().find(|k| k.contact_id == contact.id && !k.joined) else {
            return Ok(None);
        };
        let Ok(group_id) = <[u8; 32]>::try_from(contact.group_id.as_slice()) else {
            return Ok(None);
        };
        Ok(Some(BackupKt {
            group_id,
            key: *super::kt::decode_key(kt)?,
            role: kt.role.code(),
            own: kt.own_keys.clone(),
            peer: kt.peer_keys.clone(),
        }))
    }

    /// Every contact this device knows: its conversations, the contacts
    /// restored or imported and not yet back in a conversation, and the
    /// household conversations.
    pub(super) fn address_book(&self) -> Result<Vec<BackupContact>> {
        let mut book = self
            .state
            .contacts
            .iter()
            .map(|c| {
                Ok(BackupContact {
                    display_name: c.display_name.clone(),
                    peer_key: c.peer_ik,
                    verified: c.verified,
                    conversation: None,
                    delegated: None,
                    kt: self.backup_kt(c)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        book.extend(self.state.ext.restored_contacts.iter().cloned());
        book.extend(self.state.ext.household_conversations.iter().cloned());
        Ok(book)
    }

    /// Adds the contacts and blocked keys of a backup or of another
    /// household device that this device does not have yet.
    pub(super) fn take_address_book(&mut self, contacts: &[BackupContact], blocked: &[[u8; 32]]) {
        let now = self.now();
        for key in blocked {
            if !self.state.ext.blocked.iter().any(|b| b.peer_key == *key) {
                self.state.ext.blocked.push(super::state::BlockedPeer { peer_key: *key, since_ms: now });
            }
        }
        for contact in contacts {
            if let Some(id) = contact.conversation {
                if !self.state.ext.household_conversations.iter().any(|c| c.conversation == Some(id)) {
                    self.state.ext.household_conversations.push(contact.clone());
                }
                continue;
            }
            // A conversation joined as a household device has no name yet.
            if let Some(c) = self.state.contacts.iter_mut().find(|c| c.peer_ik == contact.peer_key && c.display_name.is_empty()) {
                c.display_name = super::messaging::sanitize_display_name(&contact.display_name);
                let contact_id = c.id.clone();
                self.push_event(super::ClientEvent::ProfileChanged { contact_id });
            }
            let present = self.state.contacts.iter().any(|c| c.peer_ik == contact.peer_key)
                || self.state.ext.restored_contacts.iter().any(|c| c.peer_key == contact.peer_key);
            if !present {
                self.state.ext.restored_contacts.push(contact.clone());
            }
        }
        self.dirty = true;
    }

    pub(super) fn backup_profile(&self) -> BackupProfile {
        let p = &self.state.ext.profile;
        BackupProfile {
            bio: p.bio.clone(),
            pronouns: p.pronouns.clone(),
            accent: p.accent,
            status: p.status.as_ref().map(BackupStatus::from),
            links: Vec::new(),
        }
    }

    // hashes the pictures too, 119 KB at most, at every look for
    // work; hash their manifests instead if it ever shows in a profile.
    fn content_digest(content: &BackupContent) -> Result<[u8; 32]> {
        let mut c = content.clone();
        c.written_day = 0;
        let bytes = Zeroizing::new(postcard::to_allocvec(&c).map_err(|_| CoreError::Serialization)?);
        Ok(kdf::sha256(&[b"qxp/backup/digest/v1", &bytes]))
    }

    /// When [`Self::backup_due`] has work: a write to schedule (content
    /// changed, or the last one too old) or one scheduled.
    pub(crate) fn backup_due_at(&self) -> Option<u64> {
        let state = self.state.ext.backup.as_ref().filter(|_| !self.backup_needs_words())?;
        self.device.as_ref()?;
        if state.due_at != 0 {
            return Some(state.due_at);
        }
        let changed = match self.backup_content().and_then(|c| Self::content_digest(&c)) {
            Ok(digest) => digest != state.written,
            // The maintenance fails on it at every call.
            Err(_) => true,
        };
        Some(if changed { 0 } else { state.written_ms.saturating_add(REWRITE_EVERY_MS) })
    }

    /// Maintenance step: schedules a write after a change, writes when due.
    pub(crate) async fn backup_due(&mut self) -> Result<()> {
        let Some(state) = self.state.ext.backup.clone() else {
            return Ok(());
        };
        if self.device.is_none() || self.backup_needs_words() {
            return Ok(());
        }
        let now = self.now();
        let changed = Self::content_digest(&self.backup_content()?)? != state.written;
        let stale = now.saturating_sub(state.written_ms) >= REWRITE_EVERY_MS;
        if state.due_at == 0 {
            if changed || stale {
                let due = now + self.backup_jitter()?;
                if let Some(b) = self.state.ext.backup.as_mut() {
                    b.due_at = due;
                }
                self.dirty = true;
            }
            return Ok(());
        }
        if now < state.due_at {
            return Ok(());
        }
        match self.backup_now().await {
            Ok(_) => Ok(()),
            Err(e) if is_transport(&e) || is_transient(&e) => {
                // Retried in an hour.
                if let Some(b) = self.state.ext.backup.as_mut() {
                    b.due_at = now + 3_600_000;
                }
                self.dirty = true;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Writes a new version now, then logs it; returns it. When the log
    /// append fails the version stays written but unlogged, and the error
    /// is returned so that the caller writes (and logs) again later.
    pub async fn backup_now(&mut self) -> Result<u64> {
        if self.backup_needs_words() {
            return Err(CoreError::State("backups need the present recovery words"));
        }
        let state = self.state.ext.backup.clone().ok_or(CoreError::State("backups need the recovery words"))?;
        let vault_key = vault_key_of(&state)?;
        let keys = BackupKeys::derive(&vault_key)?;
        let log_key = BackupLogKey::derive(&vault_key)?;
        let content = self.backup_content()?;
        let digest = Self::content_digest(&content)?;
        let mut version = state.version + 1;
        let mut log_conflicts = 0;
        loop {
            let chunks = Box::pin(self.backup_write(&keys, &mut version, &content)).await?;
            match Box::pin(self.backup_log_version(&log_key, version, &blob_digest(&chunks))).await {
                Ok(()) => break,
                // The log already holds this version or a higher one (a slot
                // deleted, then written again from version 1): above it.
                Err(CoreError::Remote(code)) if code == ErrorCode::Conflict as u16 && log_conflicts == 0 => {
                    log_conflicts += 1;
                    self.backup_log.log_failures += 1;
                    let logged = Box::pin(self.backup_logged_versions(&log_key)).await?;
                    version = logged.latest().map_or(version, |(v, _)| v.max(version)) + 1;
                }
                Err(e) => {
                    self.backup_log.log_failures += 1;
                    return Err(e);
                }
            }
        }
        self.backup_log.logged += 1;
        let now = self.now();
        if let Some(b) = self.state.ext.backup.as_mut() {
            b.version = version;
            b.written = digest;
            b.written_ms = now;
            b.due_at = 0;
        }
        self.dirty = true;
        Ok(version)
    }

    /// Writes `content` as `version`, or above the committed version when
    /// another device wrote meanwhile; returns the sealed chunks.
    async fn backup_write(&mut self, keys: &BackupKeys, version: &mut u64, content: &BackupContent) -> Result<Vec<Vec<u8>>> {
        let mut conflicts = 0;
        let mut content = content.clone();
        loop {
            let (parts, chunks) = match keys.seal(*version, &content) {
                // The address book comes before the pictures.
                Err(CoreError::TooLarge) if !content.files.is_empty() => {
                    content.files.clear();
                    self.last_error = Some("no room for the pictures in the backup".into());
                    keys.seal(*version, &content)?
                }
                sealed => sealed?,
            };
            match Box::pin(self.backup_put_chunks(keys, *version, parts, &chunks)).await {
                Ok(()) => return Ok(chunks),
                Err(CoreError::Remote(code)) if code == ErrorCode::Conflict as u16 && conflicts < 2 => {
                    conflicts += 1;
                    let head = Box::pin(self.backup_fetch(keys, true)).await?;
                    *version = head.map_or(*version, |h| h.version) + 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Appends `version` to the transparency log, on the anonymous Poste
    /// connection.
    async fn backup_log_version(&mut self, log_key: &BackupLogKey, version: u64, blob_sha256: &[u8; 32]) -> Result<()> {
        let signature = log_key.sign(version, blob_sha256)?;
        let public = log_key.public();
        let mut retried = false;
        loop {
            let token = self.take_token(Context::ObjectPut).await?;
            let mut body = Box::new([0u8; BACKUP_LOG_LEN]);
            BackupLog {
                token: &token,
                public_key: &public,
                version,
                blob_sha256: *blob_sha256,
                signature: &signature,
            }
            .encode(&mut body)?;
            let reused = self.poste.is_some() && self.poste_reusable();
            let response = match self.poste_call_once(op::BACKUP_LOG, &body[..]).await {
                Ok(r) => r,
                // The same entry again is answered with its index.
                Err(e) if reused && !retried && is_transport(&e) => {
                    retried = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if response.op != op::BACKUP_LOG_ACK {
                return Err(CoreError::Invalid);
            }
            BackupLogAck::decode(&response.body)?;
            return Ok(());
        }
    }

    /// Size and root of the log as witnessed: the verified view when its
    /// size is the cosigned one, else the cosigned head, checked to be a
    /// prefix of the view.
    pub(super) async fn witnessed_log_root(&mut self) -> Result<(u64, [u8; 32])> {
        Box::pin(self.sync_log()).await?;
        let size = self.state.ext.log.size();
        let threshold = self.keys.witnesses.threshold();
        if threshold == 0 || self.state.ext.witnessed_size == size {
            return Ok((size, self.state.ext.log.range.root()));
        }
        let url = format!("{}/head?cosigned={threshold}", self.config.vitrine_url.trim_end_matches('/'));
        let answer: HeadJson =
            serde_json::from_slice(&self.platform.http_get(&url).await?).map_err(|_| CoreError::Invalid)?;
        let head = answer.to_head()?;
        head.verify(&self.keys.log)?;
        self.keys.witnesses.check(&self.keys.log, &head, &answer.cosignatures)?;
        if head.tree_size > size {
            return Err(CoreError::Network("log head moved while read"));
        }
        let proof = Box::pin(self.log_consistency(head.tree_size, size)).await?;
        if self.state.ext.log.check_prefix(head.tree_size, &head.root, &proof).is_err() {
            self.alarm(Alarm::from(LogFault::Fork));
            return Err(CoreError::UntrustedKey);
        }
        Ok((head.tree_size, head.root))
    }

    /// The logged versions of the backup of `log_key`, each proven in the
    /// witnessed log. Entries under its id whose signature does not verify
    /// are left out, counted and raise an alarm.
    async fn backup_logged_versions(&mut self, log_key: &BackupLogKey) -> Result<BackupVersions> {
        let (size, root) = Box::pin(self.witnessed_log_root()).await?;
        if size == 0 {
            return Ok(BackupVersions::default());
        }
        let url = format!(
            "{}/backup-versions?log={}&size={size}",
            self.config.vitrine_url.trim_end_matches('/'),
            B64URL.encode(log_key.log_id())
        );
        let answer: BackupVersionsJson =
            serde_json::from_slice(&self.platform.http_get(&url).await?).map_err(|_| CoreError::Invalid)?;
        let found = match verify_backup_versions(&answer, &log_key.public(), size, &root) {
            Ok(found) => found,
            Err(e) => {
                self.alarm(Alarm::TransparencyLogProofRefused);
                return Err(e);
            }
        };
        if found.forged > 0 {
            self.backup_log.forged_entries += found.forged as u64;
            self.alarm(Alarm::BackupLogMismatch);
        }
        Ok(found)
    }

    async fn backup_put_chunks(&mut self, keys: &BackupKeys, version: u64, parts: u8, chunks: &[Vec<u8>]) -> Result<()> {
        for (index, chunk) in chunks.iter().enumerate() {
            let index = u8::try_from(index).map_err(|_| CoreError::TooLarge)?;
            let ack = self.backup_call_put(keys, version, parts, index, chunk).await?;
            let last = usize::from(index) + 1 == chunks.len();
            if ack.done != last || (last && ack.committed != version) || ack.slot != keys.slot {
                return Err(CoreError::Invalid);
            }
        }
        Ok(())
    }

    async fn backup_call_put(&mut self, keys: &BackupKeys, version: u64, parts: u8, index: u8, chunk: &[u8]) -> Result<BackupPutAck> {
        let mut retried = false;
        loop {
            let token = self.take_token(Context::ObjectPut).await?;
            let mut body = Box::new([0u8; BACKUP_PUT_LEN]);
            BackupPut {
                slot: &keys.slot,
                write_cap: &keys.write_cap,
                version,
                parts,
                index,
                token: &token,
                chunk,
            }
            .encode(&mut body)?;
            let reused = self.poste.is_some() && self.poste_reusable();
            let response = match self.poste_call_once(op::BACKUP_SLOT_PUT, &body[..]).await {
                Ok(r) => r,
                // A chunk is idempotent: resent with a fresh token.
                Err(e) if reused && !retried && is_transport(&e) => {
                    retried = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if response.op != op::BACKUP_SLOT_ACK {
                return Err(CoreError::Invalid);
            }
            return Ok(BackupPutAck::decode(&response.body)?);
        }
    }

    async fn backup_get_part(&mut self, slot: &[u8; 32], index: u8) -> Result<Option<(u64, u8, u32, Vec<u8>)>> {
        let mut retried = false;
        loop {
            let token = self.take_token(Context::ObjectGet).await?;
            let mut body = [0u8; BACKUP_GET_LEN];
            BackupGet { slot, index, token: &token }.encode(&mut body)?;
            let reused = self.poste.is_some() && self.poste_reusable();
            let response = match self.poste_call_once(op::BACKUP_SLOT_GET, &body).await {
                Ok(r) => r,
                Err(CoreError::Remote(code)) if code == ErrorCode::NotFound as u16 => return Ok(None),
                Err(e) if reused && !retried && is_transport(&e) => {
                    retried = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if response.op != op::BACKUP_SLOT_PART {
                return Err(CoreError::Invalid);
            }
            let part = BackupPart::decode(&response.body)?;
            if part.slot != slot || part.index != index || part.chunk.len() != BACKUP_CHUNK_LEN {
                return Err(CoreError::Invalid);
            }
            return Ok(Some((part.version, part.parts, part.day, part.chunk.to_vec())));
        }
    }

    /// The committed version of the slot (only its first chunk with
    /// `head_only`); `None` when the slot is empty.
    async fn backup_fetch(&mut self, keys: &BackupKeys, head_only: bool) -> Result<Option<Fetched>> {
        // A write may commit between two reads: start over (twice at most).
        for _ in 0..3 {
            let Some((version, parts, _day, first)) = self.backup_get_part(&keys.slot, 0).await? else {
                return Ok(None);
            };
            let mut chunks = vec![first];
            if head_only {
                return Ok(Some(Fetched { version, parts, chunks }));
            }
            let mut consistent = true;
            for index in 1..parts {
                match self.backup_get_part(&keys.slot, index).await? {
                    Some((v, p, _, chunk)) if v == version && p == parts => chunks.push(chunk),
                    _ => {
                        consistent = false;
                        break;
                    }
                }
            }
            if consistent {
                return Ok(Some(Fetched { version, parts, chunks }));
            }
        }
        Err(CoreError::Network("backup changed while read"))
    }

    /// Reads the backup of `words` and applies it: name, blocks, address
    /// book (to reconnect) and, on a device with no conversation yet, the
    /// identity key. `NotFound` without a backup; `Rollback` when this
    /// device already saw a newer version, when the transparency log holds
    /// a newer one, or when the blob is not the one logged for its version.
    ///
    /// Before anything is applied the Guichet proves that the words are the
    /// account's: only then are backups turned on under them. Without its answer nothing changes
    /// (its error). Words of a former sheet still restore what they open
    /// (`words_valid` is false); with nothing to open, `AuthFailed`.
    pub async fn restore_backup(&mut self, words: &str) -> Result<RestoredBackup> {
        let phrase = RecoveryPhrase::parse(words)?;
        let key = phrase.vault_key()?;
        let keys = BackupKeys::derive(&key)?;
        let log_key = BackupLogKey::derive(&key)?;
        let vault_key = SecretText::new(B64URL.encode(&key[..]));
        let known = self.state.ext.backup.as_ref().filter(|b| vault_key_of(b).is_ok_and(|k| *k == *key)).map(|b| b.version);
        let Some(fetched) = Box::pin(self.backup_fetch(&keys, false)).await? else {
            if !Box::pin(self.words_proved(&phrase)).await? {
                return Err(CoreError::AuthFailed);
            }
            // Nothing to restore and nothing to overwrite: backups start.
            self.backup_enable_proved(vault_key)?;
            return Err(CoreError::NotFound);
        };
        if known.is_some_and(|k| fetched.version < k) {
            self.alarm(Alarm::BackupRollback);
            return Err(CoreError::Rollback);
        }
        let logged = Box::pin(self.backup_logged_versions(&log_key)).await?;
        let freshness = match logged.latest() {
            Some((latest, _)) if fetched.version < latest => {
                self.backup_log.rollbacks_refused += 1;
                self.alarm(Alarm::BackupRollback);
                return Err(CoreError::Rollback);
            }
            Some((latest, digest)) if fetched.version == latest => {
                if !kdf::ct_eq(&digest, &blob_digest(&fetched.chunks)) {
                    self.backup_log.digest_mismatches += 1;
                    self.alarm(Alarm::BackupLogMismatch);
                    return Err(CoreError::Rollback);
                }
                if known.is_some() { Freshness::Verified } else { Freshness::Logged }
            }
            _ => {
                self.backup_log.unlogged += 1;
                if known.is_some() { Freshness::Verified } else { Freshness::Unverifiable }
            }
        };
        let content = keys.open(fetched.version, fetched.parts, &fetched.chunks)?;
        let words_valid = Box::pin(self.words_proved(&phrase)).await?;
        // The identity key only replaces a device that has nothing yet.
        let fresh = self.state.contacts.is_empty() && self.state.groups.is_empty() && self.state.ext.personas.is_empty();
        let identity_restored = fresh && !content.identity_secret.is_empty();
        if identity_restored {
            let ik = IdentityKey::from_bytes(&content.identity_secret)?;
            if ik.public() != content.identity_public {
                return Err(CoreError::Invalid);
            }
            let device = crate::mls::Device::create_with_identity(&self.provider, self.today(), &ik)?;
            self.state.device = Some(device.record.clone());
            self.device = Some(device);
        }
        if self.state.display_name.is_empty() || identity_restored {
            self.take_own_profile(&content.display_name, &content.profile);
            self.take_backup_files(&content.files);
            self.schedule_profiles();
        }
        if content.contacts.iter().any(|c| c.conversation.is_some()) {
            self.state.ext.household_identity = Some(content.identity_public);
        }
        self.take_address_book(&content.contacts, &content.blocked);
        self.take_latest_list(Extent::Changes, &content.latest);
        if words_valid {
            self.backup_enable_proved(vault_key)?;
            if let Some(b) = self.state.ext.backup.as_mut() {
                b.version = b.version.max(fetched.version);
            }
        }
        self.dirty = true;
        Ok(RestoredBackup {
            version: fetched.version,
            written_day: content.written_day,
            display_name: content.display_name.clone(),
            contacts: content.contacts.clone(),
            identity_restored,
            words_valid,
            freshness,
        })
    }

    /// Keeps a household conversation in the backup, replacing the entry
    /// of the same conversation.
    pub fn keep_household_conversation(&mut self, contact: BackupContact) -> Result<()> {
        let id = contact.conversation.ok_or(CoreError::Invalid)?;
        let list = &mut self.state.ext.household_conversations;
        match list.iter().position(|c| c.conversation == Some(id)) {
            Some(at) => list[at] = contact,
            None if list.len() >= MAX_HOUSEHOLD_CONVERSATIONS => return Err(CoreError::TooLarge),
            None => list.push(contact),
        }
        self.dirty = true;
        Ok(())
    }

    #[must_use]
    pub fn household_conversations(&self) -> &[BackupContact] {
        &self.state.ext.household_conversations
    }

    /// A new leaf in household conversation `id` after a restore from the
    /// words, under the contact key the conversation already knows.
    pub fn restored_household_leaf(&self, id: &GroupId, today: u32) -> Result<(DeviceLeaf, [u8; SLHDSA_PK_LEN])> {
        let kept = self
            .state
            .ext
            .household_conversations
            .iter()
            .find(|c| c.conversation.as_ref() == Some(id))
            .ok_or(CoreError::NotFound)?;
        let own = self.identity_public()?;
        if self.state.ext.household_identity.is_some_and(|pk| pk != own) {
            return Err(CoreError::ForeignIdentity);
        }
        self.with_identity_key(|ik| restored_leaf(ik, id, kept.delegated, today))?
    }

    /// Deletes the backup slot (with the account, or on request).
    pub async fn delete_backup(&mut self) -> Result<()> {
        let Some(state) = self.state.ext.backup.clone() else {
            return Ok(());
        };
        let keys = BackupKeys::derive(&*vault_key_of(&state)?)?;
        let token = self.take_token(Context::ObjectPut).await?;
        let mut body = Box::new([0u8; BACKUP_PUT_LEN]);
        BackupPut {
            slot: &keys.slot,
            write_cap: &keys.write_cap,
            version: 0,
            parts: 0,
            index: BACKUP_DELETE_INDEX,
            token: &token,
            chunk: &[0u8; BACKUP_CHUNK_LEN],
        }
        .encode(&mut body)?;
        match self.poste_call_once(op::BACKUP_SLOT_PUT, &body[..]).await {
            Ok(r) if r.op == op::BACKUP_SLOT_ACK => {}
            Err(CoreError::Remote(code)) if code == ErrorCode::NotFound as u16 => {}
            Ok(_) => return Err(CoreError::Invalid),
            Err(e) => return Err(e),
        }
        self.state.ext.backup = None;
        self.dirty = true;
        Ok(())
    }
}

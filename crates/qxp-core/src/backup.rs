//! Account backup format: the address book,
//! settings and identity key, sealed under the vault key of the recovery
//! words and cut into fixed-size chunks for an anonymous Poste slot.
//!
//! * Slot id, write capability and encryption key: three HKDF branches of
//!   the vault key (`recovery::RecoveryPhrase::vault_key`), so only the
//!   holder of the 24 words can find, read or overwrite the slot.
//! * XChaCha20-Poly1305 with a random nonce; the slot id, the version and
//!   the size class are authenticated (AAD): the Poste cannot relabel an
//!   old version as new, only serve an old one as it was (rollback,
//!   detected when the client knows a newer version).
//! * Padded to 1, 2, 4, 8 or 16 chunks of 58 KiB (the size class is
//!   visible, the real size is not); no device key, MLS state or message.
//! * Every version is also logged in the Vitrine ([`BackupLogKey`]): a
//!   device that only has the words refuses a version below the highest
//!   one logged.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use qxp_wire::body::{BACKUP_CHUNK_LEN, BACKUP_PART_COUNTS};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::household::delegate::CapabilityId;
use crate::household::enrol::GroupId;
use crate::household::sync::latest::LatestList;
use crate::model::{Status, StatusKind};
use crate::sig::{MlDsa44Key, MLDSA44_PK_LEN, MLDSA44_SIG_LEN};
use crate::translog::{backup_log_id, backup_version_message, BACKUP_VERSION_SIG_CONTEXT};
use crate::{kdf, CoreError, Result};

const _: () = assert!(qxp_wire::body::MLDSA44_PK_LEN == MLDSA44_PK_LEN && qxp_wire::body::MLDSA44_SIG_LEN == MLDSA44_SIG_LEN);

/// Format of [`BackupContent`].
pub const CONTENT_FORMAT: u8 = 1;
/// Fields added at the end of [`BackupContent`] since its first form.
const ADDED_FIELDS: usize = 2;
// Whatever a device put in its list, the backup keeps room for the rest, two
// pictures of one object each included.
const _: () = assert!(crate::household::sync::latest::MAX_LIST_LEN * 3 + 2 * BACKUP_CHUNK_LEN < 16 * BACKUP_CHUNK_LEN);
const DOMAIN: &[u8] = b"qxp/backup/v1";
const LOG_DOMAIN: &[u8] = b"qxp/backup-log/v1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Keys of the backup slot of a recovery phrase.
pub struct BackupKeys {
    pub slot: [u8; 32],
    pub write_cap: [u8; 32],
    key: Zeroizing<[u8; 32]>,
}

impl BackupKeys {
    /// Derives the keys from the vault key of the recovery words.
    pub fn derive(vault_key: &[u8; 32]) -> Result<Self> {
        let derive = |purpose: &[u8]| kdf::hkdf::<32>(vault_key, DOMAIN, purpose);
        Ok(Self {
            slot: derive(b"slot-id")?,
            write_cap: derive(b"write-cap")?,
            key: Zeroizing::new(derive(b"key")?),
        })
    }

    fn aad(&self, version: u64, parts: u8) -> Vec<u8> {
        let mut aad = DOMAIN.to_vec();
        aad.extend_from_slice(&self.slot);
        aad.extend_from_slice(&version.to_be_bytes());
        aad.push(parts);
        aad
    }

    /// Seals `content` as `version`: the size class and its chunks.
    pub fn seal(&self, version: u64, content: &BackupContent) -> Result<(u8, Vec<Vec<u8>>)> {
        let plain = Zeroizing::new(postcard::to_allocvec(content).map_err(|_| CoreError::Serialization)?);
        let needed = NONCE_LEN + 4 + plain.len() + TAG_LEN;
        let parts = *BACKUP_PART_COUNTS
            .iter()
            .find(|p| usize::from(**p) * BACKUP_CHUNK_LEN >= needed)
            .ok_or(CoreError::TooLarge)?;
        let total = usize::from(parts) * BACKUP_CHUNK_LEN;
        let mut padded = Zeroizing::new(vec![0u8; total - NONCE_LEN - TAG_LEN]);
        let len = u32::try_from(plain.len()).map_err(|_| CoreError::TooLarge)?;
        padded[..4].copy_from_slice(&len.to_be_bytes());
        padded[4..4 + plain.len()].copy_from_slice(&plain);
        let nonce: [u8; NONCE_LEN] = kdf::random()?;
        let sealed = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &padded, aad: &self.aad(version, parts) })
            .map_err(|_| CoreError::Invalid)?;
        let mut all = nonce.to_vec();
        all.extend_from_slice(&sealed);
        debug_assert_eq!(all.len(), total);
        Ok((parts, all.chunks(BACKUP_CHUNK_LEN).map(<[u8]>::to_vec).collect()))
    }

    /// Opens the chunks of `version` (in order). Fails on any change.
    pub fn open(&self, version: u64, parts: u8, chunks: &[Vec<u8>]) -> Result<BackupContent> {
        if !BACKUP_PART_COUNTS.contains(&parts)
            || chunks.len() != usize::from(parts)
            || chunks.iter().any(|c| c.len() != BACKUP_CHUNK_LEN)
        {
            return Err(CoreError::Invalid);
        }
        let all: Vec<u8> = chunks.concat();
        let (nonce, sealed) = all.split_at(NONCE_LEN);
        let padded = Zeroizing::new(
            XChaCha20Poly1305::new((&*self.key).into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: &self.aad(version, parts) })
                .map_err(|_| CoreError::AuthFailed)?,
        );
        let len = usize::try_from(u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]))
            .map_err(|_| CoreError::Invalid)?;
        if len > padded.len() - 4 || padded[4 + len..].iter().any(|b| *b != 0) {
            return Err(CoreError::Invalid);
        }
        // The format is the first field; postcard writes a u8 as one byte.
        let plain = &padded[4..4 + len];
        match plain.first().copied() {
            // The zeros past the end, ignored after a complete content, are
            // the empty fields of one written before they existed.
            Some(CONTENT_FORMAT) => {
                postcard::from_bytes(&Zeroizing::new([plain, &[0; ADDED_FIELDS]].concat())).map_err(|_| CoreError::Serialization)
            }
            Some(_) => Err(CoreError::Invalid),
            None => Err(CoreError::Serialization),
        }
    }
}

/// ML-DSA-44 key of the recovery words that signs the backup versions
/// logged in the Vitrine. Its own HKDF branch of the vault key: its log id
/// cannot be linked to the slot id.
pub struct BackupLogKey {
    key: MlDsa44Key,
}

impl BackupLogKey {
    pub fn derive(vault_key: &[u8; 32]) -> Result<Self> {
        let seed = Zeroizing::new(kdf::hkdf::<32>(vault_key, LOG_DOMAIN, b"signing-key")?);
        Ok(Self { key: MlDsa44Key::from_seed(&seed) })
    }

    #[must_use]
    pub fn public(&self) -> [u8; MLDSA44_PK_LEN] {
        self.key.public()
    }

    #[must_use]
    pub fn log_id(&self) -> [u8; 32] {
        backup_log_id(&self.key.public())
    }

    /// Signs `version` whose sealed chunks hash to `blob_sha256`.
    pub fn sign(&self, version: u64, blob_sha256: &[u8; 32]) -> Result<[u8; MLDSA44_SIG_LEN]> {
        self.key.sign(&backup_version_message(&self.log_id(), version, blob_sha256), BACKUP_VERSION_SIG_CONTEXT)
    }
}

/// SHA-256 of a sealed version (its chunks in order), as logged.
#[must_use]
pub fn blob_digest(chunks: &[Vec<u8>]) -> [u8; 32] {
    let parts: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
    kdf::sha256(&parts)
}

/// What a backup holds (the address book, the settings and
/// the identity key; no device key, MLS state or message).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupContent {
    pub format: u8,
    /// Day the version was written.
    pub written_day: u32,
    pub display_name: String,
    /// The SLH-DSA identity key `IK` (same safety number after a restore).
    pub identity_secret: Vec<u8>,
    pub identity_public: [u8; 32],
    pub contacts: Vec<BackupContact>,
    /// Blocked contact keys.
    pub blocked: Vec<[u8; 32]>,
    pub profile: BackupProfile,
    /// The entries the devices keep alike (`household::sync::latest`).
    /// No address of a picture: its object lives a week.
    pub latest: LatestList,
    /// Our picture and banner as sent (WebP, one object each), each after
    /// its key among those entries: 6 and 7. Another key is not read. Empty
    /// when there is none, or no room for them.
    pub files: Vec<(u8, Vec<u8>)>,
}

/// Our profile beyond the display name.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupProfile {
    pub bio: Option<String>,
    pub pronouns: Option<String>,
    pub accent: Option<crate::model::SeedColor>,
    pub status: Option<BackupStatus>,
    /// Before the page had blocks; empty now, still read.
    pub links: Vec<String>,
}

/// A manual status. Its kind is a number, so that one of a later version
/// never costs a whole backup: 0 online, 1 idle, 2 do not disturb, 3
/// invisible, 4 busy, 5 away.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupStatus {
    pub kind: u8,
    pub text: Option<String>,
    pub expires_at_ms: Option<u64>,
}

impl From<&Status> for BackupStatus {
    fn from(s: &Status) -> Self {
        let kind = match s.kind {
            StatusKind::Online => 0,
            StatusKind::Idle => 1,
            StatusKind::DoNotDisturb => 2,
            StatusKind::Invisible => 3,
            StatusKind::Busy => 4,
            StatusKind::Away => 5,
        };
        Self { kind, text: s.text.clone(), expires_at_ms: s.expires_at_ms }
    }
}

impl BackupStatus {
    /// `None` for a kind this version does not know.
    #[must_use]
    pub fn status(&self) -> Option<Status> {
        let kind = match self.kind {
            0 => StatusKind::Online,
            1 => StatusKind::Idle,
            2 => StatusKind::DoNotDisturb,
            3 => StatusKind::Invisible,
            4 => StatusKind::Busy,
            5 => StatusKind::Away,
            _ => return None,
        };
        Some(Status { kind, text: self.text.clone(), expires_at_ms: self.expires_at_ms })
    }
}

impl std::fmt::Debug for BackupContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupContent")
            .field("written_day", &self.written_day)
            .field("contacts", &self.contacts.len())
            .finish_non_exhaustive()
    }
}

impl Drop for BackupContent {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.identity_secret.zeroize();
    }
}

/// A contact of the address book.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupContact {
    pub display_name: String,
    /// The contact's key in that conversation.
    pub peer_key: [u8; 32],
    pub verified: bool,
    /// The conversation id, for a household conversation: a restore from
    /// the words derives our contact key there from it, or from
    /// `delegated`.
    #[serde(default)]
    pub conversation: Option<GroupId>,
    /// Capability and index our contact key was delegated under, for a
    /// conversation an ordinary device accepted.
    #[serde(default)]
    pub delegated: Option<(CapabilityId, u8)>,
    /// Key transparency of a 1:1 whose contact key was drawn at random:
    /// without it a restore cannot sign with the old key, and the contact
    /// takes the new one only as our next logged generation.
    #[serde(default)]
    pub kt: Option<BackupKt>,
}

/// What a restore needs of a 1:1's key transparency.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupKt {
    pub group_id: [u8; 32],
    /// Key of the labels and commitments (from the invitation secret).
    pub key: [u8; 32],
    /// Our side (`KtRole::code`).
    pub role: u8,
    /// Our contact keys, one per generation, and the contact's, oldest
    /// first: the restored key is logged after the last of ours.
    pub own: Vec<[u8; 32]>,
    pub peer: Vec<[u8; 32]>,
}

impl Drop for BackupKt {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::household::sync::latest::Entry;

    fn content(contacts: usize) -> BackupContent {
        BackupContent {
            format: CONTENT_FORMAT,
            written_day: 20_000,
            display_name: "Inès".into(),
            identity_secret: vec![7; 64],
            identity_public: [8; 32],
            contacts: (0..contacts)
                .map(|i| BackupContact {
                    display_name: format!("contact {i}"),
                    peer_key: [u8::try_from(i % 251).unwrap(); 32],
                    verified: i % 2 == 0,
                    conversation: (i < 4).then(|| GroupId::from_bytes([u8::try_from(i).unwrap(); 32])),
                    delegated: (i % 2 == 1 && i < 4).then(|| (CapabilityId::from_bytes([5; 16]), u8::try_from(i).unwrap())),
                    kt: (i < 4 && i % 2 == 0).then(|| BackupKt { group_id: [1; 32], key: [2; 32], role: 1, own: vec![[3; 32]], peer: vec![[4; 32], [5; 32]] }),
                })
                .collect(),
            blocked: vec![[9; 32]],
            profile: BackupProfile {
                bio: Some("Photographe à Lyon.".into()),
                pronouns: Some("elle".into()),
                accent: crate::model::SeedColor::new(0x6750a4),
                status: Some(BackupStatus { kind: 1, text: None, expires_at_ms: Some(1) }),
                links: vec!["https://example.org/ines".into()],
            },
            latest: LatestList::new(&[Entry { kind: 4, key: vec![1], changed_ms: 5, value: b"Ines".to_vec(), unsent: false }]).unwrap(),
            files: vec![(6, vec![7; 40])],
        }
    }

    #[test]
    fn a_content_written_before_the_last_field_still_opens() {
        let keys = BackupKeys::derive(&[1; 32]).unwrap();
        let mut none = content(3);
        none.latest = LatestList::default();
        none.files = Vec::new();
        let whole = postcard::to_allocvec(&none).unwrap();
        assert!(whole.ends_with(&[0; ADDED_FIELDS]), "the empty fields are the last bytes");
        let seal = |plain: &[u8]| {
            let mut padded = vec![0u8; BACKUP_CHUNK_LEN - NONCE_LEN - TAG_LEN];
            padded[..4].copy_from_slice(&u32::try_from(plain.len()).unwrap().to_be_bytes());
            padded[4..4 + plain.len()].copy_from_slice(plain);
            let sealed = XChaCha20Poly1305::new((&*keys.key).into())
                .encrypt(XNonce::from_slice(&[0; NONCE_LEN]), Payload { msg: &padded, aad: &keys.aad(3, 1) })
                .unwrap();
            vec![[vec![0; NONCE_LEN], sealed].concat()]
        };
        for missing in 0..=ADDED_FIELDS {
            assert!(keys.open(3, 1, &seal(&whole[..whole.len() - missing])).unwrap() == none, "{missing} fields missing");
        }
        assert!(keys.open(3, 1, &seal(&whole[..whole.len() / 2])).is_err());
    }

    #[test]
    fn sealed_backups_round_trip_in_fixed_size_classes() {
        let keys = BackupKeys::derive(&[1; 32]).unwrap();
        for (contacts, want) in [(0usize, 1u8), (100, 1), (2_000, 2), (4_800, 4), (16_000, 16)] {
            let c = content(contacts);
            let (parts, chunks) = keys.seal(3, &c).unwrap();
            assert_eq!(parts, want, "{contacts} contacts");
            assert!(chunks.iter().all(|c| c.len() == BACKUP_CHUNK_LEN));
            assert!(keys.open(3, parts, &chunks).unwrap() == c);
        }
        assert_eq!(keys.seal(1, &content(40_000)).unwrap_err(), CoreError::TooLarge);
        // Two pictures at their largest: four parts for a usual account.
        for (contacts, want) in [(100, 4u8), (2_000, 4), (4_800, 8)] {
            let mut c = content(contacts);
            c.files = vec![(6, vec![200; 59_376]), (7, vec![200; 59_376])];
            let (parts, chunks) = keys.seal(3, &c).unwrap();
            assert_eq!(parts, want, "{contacts} contacts and pictures");
            assert!(keys.open(3, parts, &chunks).unwrap() == c);
        }
    }

    #[test]
    fn a_status_of_a_later_version_does_not_cost_the_backup() {
        let keys = BackupKeys::derive(&[1; 32]).unwrap();
        let mut c = content(1);
        c.profile.status.as_mut().unwrap().kind = 9;
        let (parts, chunks) = keys.seal(1, &c).unwrap();
        let read = keys.open(1, parts, &chunks).unwrap();
        assert_eq!((read.display_name.clone(), read.profile.status.as_ref().unwrap().status()), (c.display_name.clone(), None));
        // The numbers are the bytes the kinds had as an enumeration.
        for kind in [StatusKind::Online, StatusKind::Idle, StatusKind::DoNotDisturb, StatusKind::Invisible, StatusKind::Busy, StatusKind::Away] {
            let status = Status { kind, text: None, expires_at_ms: None };
            let kept = BackupStatus::from(&status);
            assert_eq!(postcard::to_allocvec(&kept).unwrap()[0], postcard::to_allocvec(&kind).unwrap()[0]);
            assert_eq!(kept.status(), Some(status));
        }
    }

    #[test]
    fn version_class_slot_and_bytes_are_authenticated() {
        let keys = BackupKeys::derive(&[1; 32]).unwrap();
        let (parts, chunks) = keys.seal(5, &content(3)).unwrap();
        // An old version served as a newer one, another class or slot.
        assert_eq!(keys.open(6, parts, &chunks).unwrap_err(), CoreError::AuthFailed);
        let other = BackupKeys::derive(&[2; 32]).unwrap();
        assert_ne!(other.slot, keys.slot);
        assert_ne!(other.write_cap, keys.write_cap);
        assert_eq!(other.open(5, parts, &chunks).unwrap_err(), CoreError::AuthFailed);
        let mut flipped = chunks.clone();
        flipped[0][100] ^= 1;
        assert_eq!(keys.open(5, parts, &flipped).unwrap_err(), CoreError::AuthFailed);
        assert_eq!(keys.open(5, 2, &chunks).unwrap_err(), CoreError::Invalid);
        assert_ne!(keys.slot, keys.write_cap);
    }

    #[test]
    fn log_key_is_its_own_branch_and_signs_logged_versions() {
        let keys = BackupKeys::derive(&[1; 32]).unwrap();
        let log = BackupLogKey::derive(&[1; 32]).unwrap();
        assert_eq!(log.public(), BackupLogKey::derive(&[1; 32]).unwrap().public());
        assert_ne!(log.log_id(), BackupLogKey::derive(&[2; 32]).unwrap().log_id());
        for other in [keys.slot, keys.write_cap, *keys.key] {
            assert_ne!(log.log_id(), other);
        }
        let (_, chunks) = keys.seal(4, &content(2)).unwrap();
        let digest = blob_digest(&chunks);
        assert_eq!(digest, kdf::sha256(&[&chunks.concat()]));
        let sig = log.sign(4, &digest).unwrap();
        let entry = crate::translog::backup_version_entry(&log.public(), 4, &digest, &sig).unwrap();
        assert!(matches!(entry, crate::translog::LogEntry::BackupVersion { log_id, version: 4, .. } if log_id == log.log_id()));
    }

    #[test]
    fn unknown_content_formats_are_refused() {
        let keys = BackupKeys::derive(&[1; 32]).unwrap();
        for format in [0, 8, u8::MAX] {
            let mut c = content(1);
            c.format = format;
            let (parts, chunks) = keys.seal(1, &c).unwrap();
            assert_eq!(keys.open(1, parts, &chunks).unwrap_err(), CoreError::Invalid, "format {format}");
        }
    }
}

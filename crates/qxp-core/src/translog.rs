//! Transparency log of the Vitrine: an RFC 9162 tree
//! whose heads are signed SLH-DSA-SHA2-128s.
//!
//! Every Privacy Pass issuer
//! key — exactly one per `(context, day)` — is published here in advance.
//! Clients refuse to request tokens under a key that is not in the log, and
//! the Poste only loads keys from the log. A per-account key would have to
//! be published for everyone to see.
//!
//! Clients and the Poste do not trust a lookup of
//! "the key of `(context, day)`". They keep a [`LogView`]: every entry of
//! the log, fetched from their last verified size and recomputed against
//! the signed root, so they see every `TokenKey` entry. Two entries for the
//! same `(context, day, generation)` (a per-account key) are refused and
//! raise an alarm; the key in use is the latest generation
//! (emergency rotation logs a new generation for everyone to see, at most
//! [`MAX_GENERATIONS`] per `(context, day)`).
//!
//! The log, its key and the heads come from the
//! same operator. Clients gossip the log head inside their MLS messages and
//! check consistency with the heads of their contacts; independent
//! witnesses ([`cosigned_message`], `qxp witness`) verify that each
//! head extends the previous one and cosign it with their own ML-DSA-65
//! key. A client configured with witnesses and a threshold only accepts
//! heads carrying enough valid cosignatures.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::checkpoint::{feed_cosignature, feed_cosigned_message, SignedCheckpoint, FEED_COSIGNATURE_SIG_CONTEXT};
use qxp_wire::body::FeedCosignature;
use crate::merkle::{leaf_hash, CompactRange};
use crate::release::{AppPlatform, ArtifactDigest, Delegation, MAX_ARTIFACT_SIZE};
use crate::sig::{verify_identity, IdentityKey, MlDsa44Public, MlDsa65Public, MLDSA44_PK_LEN, SLHDSA_PK_LEN, SLHDSA_SIG_LEN};
use crate::{kdf, merkle, CoreError, Result};

/// Domain separation of signed heads.
pub const HEAD_CONTEXT: &[u8] = b"qxp/vitrine/head/v1";
/// FIPS 205 context string.
pub const HEAD_SIG_CONTEXT: &[u8] = b"qxp.2 vitrine head";

/// Entry kinds.
pub const KIND_TOKEN_KEY: u8 = 1;
pub const KIND_PLANE_KEY: u8 = 2;
/// Token key of a generation after an emergency rotation.
pub const KIND_TOKEN_KEY_ROTATED: u8 = 3;
/// A signed client configuration: its sequence
/// number and the SHA-256 of its encoding (`signedconfig.rs`).
pub const KIND_SIGNED_CONFIG: u8 = 4;
/// A web client release: version, SHA-256 of its
/// manifest, SHA-256 of the SLH-DSA release key that signed it.
pub const KIND_WEB_RELEASE: u8 = 5;
/// An app artifact: platform, version, size, SHA-512, SHA-256
/// of the online release key that signed its index.
pub const KIND_APP_RELEASE: u8 = 6;
/// A version of an account backup: id of its log, version, SHA-256 of the
/// sealed version and of its signature by the key of the recovery words.
pub const KIND_BACKUP_VERSION: u8 = 10;
const BACKUP_VERSION_LEN: usize = 1 + 32 + 8 + 32 + 32;
/// Domain separation of backup log ids and signed backup versions.
pub const BACKUP_LOG_ID_CONTEXT: &[u8] = b"qxp/backup-log/id/v1";
pub const BACKUP_VERSION_CONTEXT: &[u8] = b"qxp/backup-log/version/v1";
/// FIPS 204 context string of backup version signatures.
pub const BACKUP_VERSION_SIG_CONTEXT: &[u8] = b"qxp.2 backup version";
/// Root of the key-transparency map after an epoch (`ktmap.rs`): the
/// epoch, how many labels the map holds, its root.
pub const KIND_KT_MAP: u8 = 7;
const KT_MAP_LEN: usize = 1 + 8 + 8 + 32;
/// Domain separation of key-transparency labels and commitments.
pub const KT_LABEL_CONTEXT: &[u8] = b"qxp/kt/label/v1";
pub const KT_COMMITMENT_CONTEXT: &[u8] = b"qxp/kt/commitment/v1";
pub const KT_DEVICE_LABEL_CONTEXT: &[u8] = b"qxp/kt/device/v1";
pub const KT_MEMBER_LABEL_CONTEXT: &[u8] = b"qxp/kt/member/v1";
/// Domain separation of the entries clients write (see [`kt_put_label`]).
pub const KT_PUT_LABEL_CONTEXT: &[u8] = b"qxp/kt/put/v1";
/// Issuer key of an anonymous badge for one calendar month:
/// exactly one per `(badge, month)`, like token keys.
pub const KIND_BADGE_KEY: u8 = 8;
/// A contact key its holder revoked (a household that lost the device
/// holding its delegated keys) is a label of the key-transparency map,
/// `SHA-256(context ‖ key)`, so that only the contacts who know that
/// per-conversation key can look it up. The Vitrine sets it, to
/// [`KT_REVOKED`], only with a signature by the key itself, which it does
/// not keep.
pub const CONTACT_KEY_REVOKED_CONTEXT: &[u8] = b"qxp/ck-revoked/v1";
/// FIPS 205 context string of contact-key revocations.
pub const CONTACT_KEY_REVOCATION_SIG_CONTEXT: &[u8] = b"qxp.2 contact key revocation";
/// Map value of a revocation label. Any value under that label revokes the
/// key: setting it takes the key, and whoever holds the key may revoke it.
pub const KT_REVOKED: [u8; 32] = [0xff; 32];
/// Most versions of one backup log a lookup returns (the highest ones).
pub const MAX_BACKUP_VERSIONS: usize = 16;
/// Head of the server's admin audit log:
/// its size and the hash of its last entry. Clients ignore it.
pub const KIND_ADMIN_AUDIT: u8 = 9;
/// A release delegation the root signed (`crate::release::Delegation`),
/// published for the key-transparency map: kind ‖ the delegation bytes.
pub const KIND_RELEASE_DELEGATION: u8 = 11;
const RELEASE_DELEGATION_LEN: usize = 1 + SLHDSA_PK_LEN + 8 + SLHDSA_SIG_LEN;
/// The root revokes the delegation of `id` (see [`release_delegation_id`]):
/// kind ‖ id ‖ u64 not_before_ms ‖ root signature. Both events are logged
/// with their signature, so anyone can replay them.
pub const KIND_RELEASE_REVOCATION: u8 = 12;
const RELEASE_REVOCATION_LEN: usize = 1 + 32 + 8 + SLHDSA_SIG_LEN;
/// Domain separation of delegation ids, of the two map labels, and of the
/// signed revocation.
pub const RELEASE_DELEGATION_ID_CONTEXT: &[u8] = b"qxp/release-delegation-id/v1";
pub const RELEASE_DELEGATION_LABEL_CONTEXT: &[u8] = b"qxp/release-delegation/v1";
pub const RELEASE_REVOKED_LABEL_CONTEXT: &[u8] = b"qxp/release-revoked/v1";
pub const RELEASE_REVOCATION_CONTEXT: &[u8] = b"qxp/app-release-revocation/v1";
/// FIPS 205 context string of release revocations.
pub const RELEASE_REVOCATION_SIG_CONTEXT: &[u8] = b"qxp.2 app release revocation";
/// Longest release version string.
pub const MAX_VERSION_LEN: usize = 64;
/// Most key generations of one `(context, day)` (the first key and seven
/// emergency rotations).
pub const MAX_GENERATIONS: u8 = 8;

/// A log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEntry {
    /// Issuer public key (SPKI) of one `(context, day)`; `generation` 0 is
    /// the key published in advance, each emergency rotation adds one.
    TokenKey { context: u8, day: u32, generation: u8, spki: Vec<u8> },
    /// A plane public key (`plane`: 1 Poste, 2 Guichet; `kind`: 1 Noise
    /// static, 2 checkpoint key).
    PlaneKey { plane: u8, kind: u8, key: Vec<u8> },
    /// A signed client configuration: `seq` and the digest of its bytes.
    SignedConfig { seq: u64, digest: [u8; 32] },
    /// A web release: `version` (semver text), SHA-256 of its manifest and
    /// of the SLH-DSA public key of its detached signature.
    WebRelease { version: String, manifest_sha256: [u8; 32], slh_key_id: [u8; 32] },
    /// An app artifact the signed release index offers (`crate::release`).
    AppRelease { platform: AppPlatform, version: String, size: u64, sha512: ArtifactDigest, key_id: [u8; 32] },
    /// A backup version (see [`backup_version_entry`]). The signature
    /// itself is served next to the entry; only its digest is logged so
    /// that every client syncing the log downloads 105 bytes per version.
    BackupVersion { log_id: [u8; 32], version: u64, blob_sha256: [u8; 32], signature_sha256: [u8; 32] },
    /// The key-transparency map after `epoch` (epochs count from 1): it
    /// holds `count` labels, each set once (see [`crate::ktmap`]).
    KtMap { epoch: u64, count: u64, root: [u8; 32] },
    /// Issuer public key (SPKI) of `badge` for `month` (months since
    /// January 1970, [`crate::badge::month_of_day`]).
    BadgeKey { badge: String, month: u32, spki: Vec<u8> },
    /// The admin audit log had `size` entries, the last one hashing to
    /// `head` (zero for an empty log).
    AdminAuditHead { size: u64, head: [u8; 32] },
    /// A release delegation the root signed, published so that the
    /// key-transparency map holds its digest.
    /// Only the Vitrine logs it, once the root signature verifies.
    ReleaseDelegation { delegation: Delegation },
    /// The root revokes the delegation of `id` as of `not_before_ms`: the
    /// map takes the revocation label, and clients refuse indexes under
    /// that delegation from then on, whatever their clock says.
    ReleaseRevocation { id: [u8; 32], not_before_ms: u64, root_signature: Vec<u8> },
}

impl LogEntry {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::TokenKey {
                context,
                day,
                generation: 0,
                spki,
            } => {
                let mut out = vec![KIND_TOKEN_KEY, *context];
                out.extend_from_slice(&day.to_be_bytes());
                out.extend_from_slice(spki);
                out
            }
            Self::TokenKey {
                context,
                day,
                generation,
                spki,
            } => {
                let mut out = vec![KIND_TOKEN_KEY_ROTATED, *context];
                out.extend_from_slice(&day.to_be_bytes());
                out.push(*generation);
                out.extend_from_slice(spki);
                out
            }
            Self::PlaneKey { plane, kind, key } => {
                let mut out = vec![KIND_PLANE_KEY, *plane, *kind];
                out.extend_from_slice(key);
                out
            }
            Self::SignedConfig { seq, digest } => {
                let mut out = vec![KIND_SIGNED_CONFIG];
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(digest);
                out
            }
            Self::WebRelease {
                version,
                manifest_sha256,
                slh_key_id,
            } => {
                // The version length is checked by `decode` and by the
                // writers (at most MAX_VERSION_LEN bytes).
                let len = u8::try_from(version.len().min(MAX_VERSION_LEN)).unwrap_or(0);
                let mut out = vec![KIND_WEB_RELEASE, len];
                out.extend_from_slice(&version.as_bytes()[..usize::from(len)]);
                out.extend_from_slice(manifest_sha256);
                out.extend_from_slice(slh_key_id);
                out
            }
            Self::AppRelease {
                platform,
                version,
                size,
                sha512,
                key_id,
            } => {
                let len = u8::try_from(version.len().min(MAX_VERSION_LEN)).unwrap_or(0);
                let mut out = vec![KIND_APP_RELEASE, platform.code(), len];
                out.extend_from_slice(&version.as_bytes()[..usize::from(len)]);
                out.extend_from_slice(&size.to_be_bytes());
                out.extend_from_slice(&sha512.0);
                out.extend_from_slice(key_id);
                out
            }
            Self::BackupVersion {
                log_id,
                version,
                blob_sha256,
                signature_sha256,
            } => {
                let mut out = Vec::with_capacity(BACKUP_VERSION_LEN);
                out.push(KIND_BACKUP_VERSION);
                out.extend_from_slice(log_id);
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(blob_sha256);
                out.extend_from_slice(signature_sha256);
                out
            }
            Self::KtMap { epoch, count, root } => {
                let mut out = Vec::with_capacity(KT_MAP_LEN);
                out.push(KIND_KT_MAP);
                out.extend_from_slice(&epoch.to_be_bytes());
                out.extend_from_slice(&count.to_be_bytes());
                out.extend_from_slice(root);
                out
            }
            Self::BadgeKey { badge, month, spki } => {
                // Badge names are checked by `decode` and by the writers.
                let len = u8::try_from(badge.len().min(crate::badge::MAX_BADGE_LEN)).unwrap_or(0);
                let mut out = vec![KIND_BADGE_KEY, len];
                out.extend_from_slice(&badge.as_bytes()[..usize::from(len)]);
                out.extend_from_slice(&month.to_be_bytes());
                out.extend_from_slice(spki);
                out
            }
            Self::AdminAuditHead { size, head } => {
                let mut out = vec![KIND_ADMIN_AUDIT];
                out.extend_from_slice(&size.to_be_bytes());
                out.extend_from_slice(head);
                out
            }
            Self::ReleaseDelegation { delegation } => {
                let mut out = Vec::with_capacity(RELEASE_DELEGATION_LEN);
                out.push(KIND_RELEASE_DELEGATION);
                out.extend_from_slice(&delegation.encode());
                out
            }
            Self::ReleaseRevocation { id, not_before_ms, root_signature } => {
                let mut out = Vec::with_capacity(RELEASE_REVOCATION_LEN);
                out.push(KIND_RELEASE_REVOCATION);
                out.extend_from_slice(id);
                out.extend_from_slice(&not_before_ms.to_be_bytes());
                out.extend_from_slice(root_signature);
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        match bytes.first() {
            Some(&KIND_TOKEN_KEY) if bytes.len() > 6 => Ok(Self::TokenKey {
                context: bytes[1],
                day: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
                generation: 0,
                spki: bytes[6..].to_vec(),
            }),
            // Generation 0 has a single encoding (kind 1).
            Some(&KIND_TOKEN_KEY_ROTATED) if bytes.len() > 7 && bytes[6] != 0 => Ok(Self::TokenKey {
                context: bytes[1],
                day: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
                generation: bytes[6],
                spki: bytes[7..].to_vec(),
            }),
            Some(&KIND_PLANE_KEY) if bytes.len() > 3 => Ok(Self::PlaneKey {
                plane: bytes[1],
                kind: bytes[2],
                key: bytes[3..].to_vec(),
            }),
            Some(&KIND_SIGNED_CONFIG) if bytes.len() == 1 + 8 + 32 => Ok(Self::SignedConfig {
                seq: u64::from_be_bytes(bytes[1..9].try_into().map_err(|_| CoreError::Invalid)?),
                digest: bytes[9..].try_into().map_err(|_| CoreError::Invalid)?,
            }),
            Some(&KIND_WEB_RELEASE) if bytes.len() >= 2 => {
                let len = usize::from(bytes[1]);
                if len == 0 || len > MAX_VERSION_LEN || bytes.len() != 2 + len + 64 {
                    return Err(CoreError::Invalid);
                }
                let version = std::str::from_utf8(&bytes[2..2 + len]).map_err(|_| CoreError::Invalid)?;
                if !valid_version(version) {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::WebRelease {
                    version: version.to_owned(),
                    manifest_sha256: bytes[2 + len..2 + len + 32].try_into().map_err(|_| CoreError::Invalid)?,
                    slh_key_id: bytes[2 + len + 32..].try_into().map_err(|_| CoreError::Invalid)?,
                })
            }
            Some(&KIND_APP_RELEASE) if bytes.len() >= 3 => {
                let platform = AppPlatform::from_code(bytes[1]).ok_or(CoreError::Invalid)?;
                let len = usize::from(bytes[2]);
                if len == 0 || len > MAX_VERSION_LEN || bytes.len() != 3 + len + 8 + 64 + 32 {
                    return Err(CoreError::Invalid);
                }
                let version = std::str::from_utf8(&bytes[3..3 + len]).map_err(|_| CoreError::Invalid)?;
                if !valid_version(version) {
                    return Err(CoreError::Invalid);
                }
                let rest = &bytes[3 + len..];
                let size = u64::from_be_bytes(rest[..8].try_into().map_err(|_| CoreError::Invalid)?);
                if size == 0 || size > MAX_ARTIFACT_SIZE {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::AppRelease {
                    platform,
                    version: version.to_owned(),
                    size,
                    sha512: ArtifactDigest(rest[8..72].try_into().map_err(|_| CoreError::Invalid)?),
                    key_id: rest[72..].try_into().map_err(|_| CoreError::Invalid)?,
                })
            }
            Some(&KIND_BACKUP_VERSION) if bytes.len() == BACKUP_VERSION_LEN => {
                let version = u64::from_be_bytes(bytes[33..41].try_into().map_err(|_| CoreError::Invalid)?);
                if version == 0 {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::BackupVersion {
                    log_id: bytes[1..33].try_into().map_err(|_| CoreError::Invalid)?,
                    version,
                    blob_sha256: bytes[41..73].try_into().map_err(|_| CoreError::Invalid)?,
                    signature_sha256: bytes[73..].try_into().map_err(|_| CoreError::Invalid)?,
                })
            }
            Some(&KIND_KT_MAP) if bytes.len() == KT_MAP_LEN => {
                let epoch = u64::from_be_bytes(bytes[1..9].try_into().map_err(|_| CoreError::Invalid)?);
                if epoch == 0 {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::KtMap {
                    epoch,
                    count: u64::from_be_bytes(bytes[9..17].try_into().map_err(|_| CoreError::Invalid)?),
                    root: bytes[17..].try_into().map_err(|_| CoreError::Invalid)?,
                })
            }
            Some(&KIND_BADGE_KEY) if bytes.len() >= 2 => {
                let len = usize::from(bytes[1]);
                if bytes.len() <= 2 + len + 4 {
                    return Err(CoreError::Invalid);
                }
                let badge = std::str::from_utf8(&bytes[2..2 + len]).map_err(|_| CoreError::Invalid)?;
                if !crate::badge::valid_badge(badge) {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::BadgeKey {
                    badge: badge.to_owned(),
                    month: u32::from_be_bytes(bytes[2 + len..6 + len].try_into().map_err(|_| CoreError::Invalid)?),
                    spki: bytes[6 + len..].to_vec(),
                })
            }
            Some(&KIND_ADMIN_AUDIT) if bytes.len() == 1 + 8 + 32 => Ok(Self::AdminAuditHead {
                size: u64::from_be_bytes(bytes[1..9].try_into().map_err(|_| CoreError::Invalid)?),
                head: bytes[9..].try_into().map_err(|_| CoreError::Invalid)?,
            }),
            Some(&KIND_RELEASE_DELEGATION) if bytes.len() == RELEASE_DELEGATION_LEN => Ok(Self::ReleaseDelegation {
                delegation: Delegation::decode(&bytes[1..])?,
            }),
            Some(&KIND_RELEASE_REVOCATION) if bytes.len() == RELEASE_REVOCATION_LEN => Ok(Self::ReleaseRevocation {
                id: bytes[1..33].try_into().map_err(|_| CoreError::Invalid)?,
                not_before_ms: u64::from_be_bytes(bytes[33..41].try_into().map_err(|_| CoreError::Invalid)?),
                root_signature: bytes[41..].to_vec(),
            }),
            _ => Err(CoreError::Invalid),
        }
    }
}

/// Who may write a label of the key-transparency map, told by its first
/// bits: `0` clients with `KT_PUT`, `10` the revocation of a contact key,
/// signed by that key, `11` whatever needs another signature (releases).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelKind {
    Client,
    Revocation,
    Signed,
}

impl LabelKind {
    #[must_use]
    pub fn of(label: &[u8; 32]) -> Self {
        match label[0] >> 6 {
            0 | 1 => Self::Client,
            2 => Self::Revocation,
            _ => Self::Signed,
        }
    }
}

/// A label as the map stores it. Only [`kt_stored_label`] makes one, so
/// that the bare label of a client entry is never looked up by mistake: it
/// would always prove "absent".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoredLabel([u8; 32]);

impl core::ops::Deref for StoredLabel {
    type Target = [u8; 32];

    fn deref(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The label the map stores: SHA-256 of `parts` with the first bits of
/// `kind` forced. Every label of the map is made here.
#[must_use]
pub fn kt_stored_label(kind: LabelKind, parts: &[&[u8]]) -> StoredLabel {
    let mut label = kdf::sha256(parts);
    label[0] = match kind {
        LabelKind::Client => label[0] & 0x7f,
        LabelKind::Revocation => (label[0] & 0x3f) | 0x80,
        LabelKind::Signed => label[0] | 0xc0,
    };
    StoredLabel(label)
}

/// The revocations among the labels one epoch added, sorted. A witness
/// that replays the map compares them with the published list of the
/// epoch: one missing or one too many shows, whatever its value. It cannot
/// see a revocation the server never put in the map, or put under another
/// kind: only the device that sent it notices, when it looks it up.
#[must_use]
pub fn kt_revocations(added: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut out: Vec<_> = added.iter().copied().filter(|l| LabelKind::of(l) == LabelKind::Revocation).collect();
    out.sort_unstable();
    out
}

/// Id of a release delegation in the log and the map: the hash of its
/// encoding, so that the root can name the delegation it revokes without
/// holding the online key.
#[must_use]
pub fn release_delegation_id(delegation: &Delegation) -> [u8; 32] {
    kdf::sha256(&[RELEASE_DELEGATION_ID_CONTEXT, &delegation.encode()])
}

/// Map label that holds the digest of a published delegation.
#[must_use]
pub fn release_delegation_label(id: &[u8; 32]) -> StoredLabel {
    kt_stored_label(LabelKind::Signed, &[RELEASE_DELEGATION_LABEL_CONTEXT, id])
}

/// Map label set when the root revokes the delegation `id`. Any value
/// under it counts, as for contact keys.
#[must_use]
pub fn release_revoked_label(id: &[u8; 32]) -> StoredLabel {
    kt_stored_label(LabelKind::Signed, &[RELEASE_REVOKED_LABEL_CONTEXT, id])
}

/// What the map holds under the delegation label: the digest of the
/// delegation as encoded.
#[must_use]
pub fn release_delegation_digest(delegation: &Delegation) -> [u8; 32] {
    kdf::sha256(&[&delegation.encode()])
}

/// What the map holds under the revocation label: the digest of the
/// revocation entry as logged.
#[must_use]
pub fn release_revocation_digest(revocation: &LogEntry) -> [u8; 32] {
    kdf::sha256(&[&revocation.encode()])
}

/// Message the root signs to revoke the delegation `id`.
#[must_use]
pub fn release_revocation_message(root_key: &[u8; SLHDSA_PK_LEN], id: &[u8; 32], not_before_ms: u64) -> Vec<u8> {
    let mut out = RELEASE_REVOCATION_CONTEXT.to_vec();
    out.extend_from_slice(root_key);
    out.extend_from_slice(id);
    out.extend_from_slice(&not_before_ms.to_be_bytes());
    out
}

/// Offline ceremony: the root revokes the delegation `id` as of
/// `not_before_ms`.
pub fn sign_release_revocation(root: &IdentityKey, id: &[u8; 32], not_before_ms: u64) -> Result<LogEntry> {
    Ok(LogEntry::ReleaseRevocation {
        id: *id,
        not_before_ms,
        root_signature: root.sign(&release_revocation_message(&root.public(), id, not_before_ms), RELEASE_REVOCATION_SIG_CONTEXT)?,
    })
}

/// The log entry of a delegation, once it verifies from `root_key`: the
/// Vitrine logs nothing the root did not sign.
pub fn release_delegation_entry(root_key: &[u8; SLHDSA_PK_LEN], delegation: &Delegation) -> Result<LogEntry> {
    delegation.verify(root_key)?;
    Ok(LogEntry::ReleaseDelegation { delegation: delegation.clone() })
}

/// The revocation entry in `bytes` (as logged), once its signature
/// verifies from `root_key` over its own id and date.
pub fn verify_release_revocation(bytes: &[u8], root_key: &[u8; SLHDSA_PK_LEN]) -> Result<LogEntry> {
    let entry = LogEntry::decode(bytes)?;
    let LogEntry::ReleaseRevocation { id, not_before_ms, root_signature } = &entry else {
        return Err(CoreError::Invalid);
    };
    verify_identity(root_key, &release_revocation_message(root_key, id, *not_before_ms), RELEASE_REVOCATION_SIG_CONTEXT, root_signature)?;
    Ok(entry)
}

/// Map label of the revocation of a contact key; also what the key signs
/// to revoke itself.
#[must_use]
pub fn contact_key_revocation(contact_key: &[u8; SLHDSA_PK_LEN]) -> StoredLabel {
    kt_stored_label(LabelKind::Revocation, &[CONTACT_KEY_REVOKED_CONTEXT, contact_key])
}

/// A contact key with its signature over its own revocation: what the
/// Vitrine needs to set the revocation label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRevocation {
    pub contact_key: [u8; SLHDSA_PK_LEN],
    pub signature: Vec<u8>,
}

pub fn sign_contact_key_revocation(key: &IdentityKey) -> Result<KeyRevocation> {
    let contact_key = key.public();
    let signature = key.sign(&contact_key_revocation(&contact_key)[..], CONTACT_KEY_REVOCATION_SIG_CONTEXT)?;
    Ok(KeyRevocation { contact_key, signature })
}

/// The map label revoking `contact_key`, once `signature` verifies under
/// that key: only a holder of the key can revoke it.
pub fn verify_contact_key_revocation(contact_key: &[u8], signature: &[u8]) -> Result<StoredLabel> {
    let key: &[u8; SLHDSA_PK_LEN] = contact_key.try_into().map_err(|_| CoreError::Invalid)?;
    let label = contact_key_revocation(key);
    verify_identity(key, &label[..], CONTACT_KEY_REVOCATION_SIG_CONTEXT, signature)?;
    Ok(label)
}

/// Log id of a backup: the hash of the ML-DSA-44 key derived from the
/// recovery words. It binds the key, so nobody else can log a version
/// under it, and says nothing about the slot id (another branch of the
/// same words).
#[must_use]
pub fn backup_log_id(public: &[u8; MLDSA44_PK_LEN]) -> [u8; 32] {
    kdf::sha256(&[BACKUP_LOG_ID_CONTEXT, public])
}

/// Message signed for a backup version.
#[must_use]
pub fn backup_version_message(log_id: &[u8; 32], version: u64, blob_sha256: &[u8; 32]) -> Vec<u8> {
    let mut out = BACKUP_VERSION_CONTEXT.to_vec();
    out.extend_from_slice(log_id);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(blob_sha256);
    out
}

/// The log entry of a signed backup version, once the signature verifies
/// under `public`; the entry's id is the id of `public`.
pub fn backup_version_entry(public: &[u8], version: u64, blob_sha256: &[u8; 32], signature: &[u8]) -> Result<LogEntry> {
    if version == 0 {
        return Err(CoreError::Invalid);
    }
    let key = MlDsa44Public::from_bytes(public)?;
    let log_id = backup_log_id(key.bytes());
    key.verify(&backup_version_message(&log_id, version, blob_sha256), BACKUP_VERSION_SIG_CONTEXT, signature)?;
    Ok(LogEntry::BackupVersion {
        log_id,
        version,
        blob_sha256: *blob_sha256,
        signature_sha256: kdf::sha256(&[signature]),
    })
}

/// One logged backup version with its signature and its inclusion proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupVersionJson {
    pub index: u64,
    pub entry: String,
    pub signature: String,
    pub proof: Vec<String>,
}

/// JSON answer of `GET /v2/vitrine/backup-versions`: the highest versions
/// of one log id below `tree_size`, proven against the tree of that size.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupVersionsJson {
    pub tree_size: u64,
    pub versions: Vec<BackupVersionJson>,
}

/// Versions of a backup log that verified: `(version, blob_sha256)`, and
/// how many entries under that id are in the log with a signature that
/// does not verify (the operator appended what it had to refuse).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupVersions {
    pub versions: Vec<(u64, [u8; 32])>,
    pub forged: usize,
}

impl BackupVersions {
    /// The highest verified version and its blob digest.
    #[must_use]
    pub fn latest(&self) -> Option<(u64, [u8; 32])> {
        self.versions.iter().copied().max_by_key(|(v, _)| *v)
    }
}

/// Checks a lookup of the backup log of `public` against a verified tree
/// `(tree_size, root)`. Fails when an entry is not included in that tree,
/// belongs to another id or appears twice; entries whose signature does
/// not verify are counted in `forged` and left out.
pub fn verify_backup_versions(answer: &BackupVersionsJson, public: &[u8], tree_size: u64, root: &[u8; 32]) -> Result<BackupVersions> {
    let key = MlDsa44Public::from_bytes(public)?;
    let log_id = backup_log_id(key.bytes());
    if answer.tree_size != tree_size || answer.versions.len() > MAX_BACKUP_VERSIONS {
        return Err(CoreError::Invalid);
    }
    let mut out = BackupVersions::default();
    let mut seen = Vec::with_capacity(answer.versions.len());
    for item in &answer.versions {
        if seen.contains(&item.index) {
            return Err(CoreError::Invalid);
        }
        seen.push(item.index);
        let bytes = B64.decode(&item.entry).map_err(|_| CoreError::Invalid)?;
        merkle::verify_inclusion(&bytes, item.index, tree_size, root, &decode_hashes(&item.proof)?)?;
        let LogEntry::BackupVersion { log_id: id, version, blob_sha256, .. } = LogEntry::decode(&bytes)? else {
            return Err(CoreError::Invalid);
        };
        if !kdf::ct_eq(&id, &log_id) {
            return Err(CoreError::Invalid);
        }
        let signature = B64.decode(&item.signature).map_err(|_| CoreError::Invalid)?;
        match backup_version_entry(public, version, &blob_sha256, &signature) {
            Ok(expected) if expected.encode() == bytes => out.versions.push((version, blob_sha256)),
            _ => out.forged += 1,
        }
    }
    Ok(out)
}

/// Side of a 1:1 in key transparency: each side logs its own contact key
/// under its own labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KtRole {
    Inviter,
    Accepter,
}

impl KtRole {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Inviter => 1,
            Self::Accepter => 2,
        }
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Inviter),
            2 => Some(Self::Accepter),
            _ => None,
        }
    }

    #[must_use]
    pub const fn peer(self) -> Self {
        match self {
            Self::Inviter => Self::Accepter,
            Self::Accepter => Self::Inviter,
        }
    }
}

fn kt_mac(key: &[u8; 32], parts: &[&[u8]]) -> Result<[u8; 32]> {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).map_err(|_| CoreError::Invalid)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

/// Label of the `seq`-th contact key of `role` in a 1:1. `key` comes from
/// the invitation secret, which no server sees, so the operator can
/// neither compute a label nor tell which conversation one belongs to.
pub fn kt_label(key: &[u8; 32], role: KtRole, seq: u32) -> Result<[u8; 32]> {
    kt_mac(key, &[KT_LABEL_CONTEXT, &[role.code()], &seq.to_be_bytes()])
}

/// Commitment to a contact key under `label`. Keyed, so the log holds no
/// hash of a key anyone else could test.
pub fn kt_commitment(key: &[u8; 32], label: &[u8; 32], contact_key: &[u8; 32]) -> Result<[u8; 32]> {
    kt_mac(key, &[KT_COMMITMENT_CONTEXT, label, contact_key])
}

/// Label of the `n`-th device certificate the `role` side of a 1:1 issued
/// (its household's devices in that conversation). The commitment under it
/// is [`kt_commitment`] over the SHA-256 of the member credential.
pub fn kt_device_label(key: &[u8; 32], role: KtRole, n: u32) -> Result<[u8; 32]> {
    kt_mac(key, &[KT_DEVICE_LABEL_CONTEXT, &[role.code()], &n.to_be_bytes()])
}

/// Label of the `seq`-th contact key of a group member. `key` is a group
/// secret no server sees; `member` names the member for the group's
/// lifetime (the hash of its first contact key in the roster).
pub fn kt_member_label(key: &[u8; 32], member: &[u8; 32], seq: u32) -> Result<[u8; 32]> {
    kt_mac(key, &[KT_MEMBER_LABEL_CONTEXT, member, &seq.to_be_bytes()])
}

/// Where the map holds an entry a client wrote under `label` with
/// `KT_PUT`. The Vitrine stores every such entry here, whatever `label`
/// is, and readers of these entries look here: no client can write under
/// a label that needs a signature.
#[must_use]
pub fn kt_put_label(label: &[u8; 32]) -> StoredLabel {
    kt_stored_label(LabelKind::Client, &[KT_PUT_LABEL_CONTEXT, label])
}

/// What the map holds under generations `0, 1, …` of one label series,
/// read under one map root, against the commitments a client expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtChain {
    /// Every generation expected is logged as expected and the next one
    /// is absent: no other key follows the last one.
    Proven,
    /// The last generations expected are not in the map yet.
    Behind,
    /// The map holds a generation beyond the expected ones.
    Ahead,
    /// The generation is logged with another commitment.
    Mismatch(u32),
}

/// Compares `found` (the commitments of generations `0, 1, …` up to the
/// first absent one, all under one map root) with `expected`. A series
/// stops at its first gap: an entry logged after a gap is never read, so
/// it cannot name a key either side uses.
#[must_use]
pub fn kt_chain(found: &[[u8; 32]], expected: &[[u8; 32]]) -> KtChain {
    for (n, (f, e)) in found.iter().zip(expected).enumerate() {
        if !kdf::ct_eq(f, e) {
            return KtChain::Mismatch(u32::try_from(n).unwrap_or(u32::MAX));
        }
    }
    match found.len().cmp(&expected.len()) {
        std::cmp::Ordering::Less => KtChain::Behind,
        std::cmp::Ordering::Equal => KtChain::Proven,
        std::cmp::Ordering::Greater => KtChain::Ahead,
    }
}

/// A release version: `MAJOR.MINOR.PATCH` with an optional `-suffix` of
/// `[0-9A-Za-z.-]`, at most [`MAX_VERSION_LEN`] bytes.
#[must_use]
pub fn valid_version(version: &str) -> bool {
    parse_version(version).is_some()
}

/// `(major, minor, patch)` of a release version (the suffix is ignored for
/// ordering: a pre-release never passes a minimum of the same numbers).
#[must_use]
pub fn parse_version(version: &str) -> Option<(u64, u64, u64, bool)> {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        return None;
    }
    let (core, suffix) = match version.split_once('-') {
        Some((c, s)) => (c, Some(s)),
        None => (version, None),
    };
    if suffix.is_some_and(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')) {
        return None;
    }
    let mut parts = core.split('.');
    let mut next = || -> Option<u64> {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let (a, b, c) = (next()?, next()?, next()?);
    if parts.next().is_some() {
        return None;
    }
    Some((a, b, c, suffix.is_some()))
}

/// A signed tree head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogHead {
    pub tree_size: u64,
    pub root: [u8; 32],
    pub time_ms: u64,
    pub signature: Vec<u8>,
}

impl LogHead {
    #[must_use]
    pub fn signed_message(tree_size: u64, root: &[u8; 32], time_ms: u64) -> Vec<u8> {
        let mut out = HEAD_CONTEXT.to_vec();
        out.extend_from_slice(&tree_size.to_be_bytes());
        out.extend_from_slice(root);
        out.extend_from_slice(&time_ms.to_be_bytes());
        out
    }

    /// Verifies the head signature against the pinned log key.
    pub fn verify(&self, log_key: &[u8]) -> Result<()> {
        verify_identity(
            log_key,
            &Self::signed_message(self.tree_size, &self.root, self.time_ms),
            HEAD_SIG_CONTEXT,
            &self.signature,
        )
    }
}

/// JSON form of a head (HTTP API of the Vitrine), with the witness
/// cosignatures the Vitrine holds for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadJson {
    pub tree_size: u64,
    pub root: String,
    pub time_ms: u64,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cosignatures: Vec<CosignatureJson>,
}

impl HeadJson {
    #[must_use]
    pub fn from_head(head: &LogHead) -> Self {
        Self {
            tree_size: head.tree_size,
            root: B64.encode(head.root),
            time_ms: head.time_ms,
            signature: B64.encode(&head.signature),
            cosignatures: Vec::new(),
        }
    }

    pub fn to_head(&self) -> Result<LogHead> {
        let root: [u8; 32] = B64
            .decode(&self.root)
            .map_err(|_| CoreError::Invalid)?
            .try_into()
            .map_err(|_| CoreError::Invalid)?;
        Ok(LogHead {
            tree_size: self.tree_size,
            root,
            time_ms: self.time_ms,
            signature: B64.decode(&self.signature).map_err(|_| CoreError::Invalid)?,
        })
    }
}

/// JSON answer to an entry lookup: the entry, its index and its inclusion
/// proof in the given signed head.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryProofJson {
    pub index: u64,
    pub entry: String,
    pub proof: Vec<String>,
    pub head: HeadJson,
}

/// JSON consistency proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsistencyJson {
    pub proof: Vec<String>,
}

pub fn decode_hashes(list: &[String]) -> Result<Vec<[u8; 32]>> {
    list.iter()
        .map(|h| {
            B64.decode(h)
                .map_err(|_| CoreError::Invalid)?
                .try_into()
                .map_err(|_| CoreError::Invalid)
        })
        .collect()
}

/// Hashes of a JSON consistency proof.
pub fn decode_proof(proof: &ConsistencyJson) -> Result<Vec<[u8; 32]>> {
    decode_hashes(&proof.proof)
}

#[must_use]
pub fn encode_hashes(list: &[[u8; 32]]) -> Vec<String> {
    list.iter().map(|h| B64.encode(h)).collect()
}

/// Verifies an entry lookup: head signature, then inclusion. Returns the
/// verified head and entry.
pub fn verify_entry(answer: &EntryProofJson, log_key: &[u8]) -> Result<(LogHead, LogEntry)> {
    let head = answer.head.to_head()?;
    head.verify(log_key)?;
    let entry_bytes = B64.decode(&answer.entry).map_err(|_| CoreError::Invalid)?;
    let proof = decode_hashes(&answer.proof)?;
    merkle::verify_inclusion(&entry_bytes, answer.index, head.tree_size, &head.root, &proof)?;
    Ok((head, LogEntry::decode(&entry_bytes)?))
}

/// Verifies that `newer` extends `older` (both already signature-checked).
pub fn verify_extends(older: &LogHead, newer: &LogHead, proof: &ConsistencyJson) -> Result<()> {
    if newer.tree_size < older.tree_size {
        return Err(CoreError::State("log head went backwards"));
    }
    if older.tree_size == 0 {
        return Ok(());
    }
    let proof = decode_hashes(&proof.proof)?;
    merkle::verify_consistency(older.tree_size, &older.root, newer.tree_size, &newer.root, &proof)
}

/// Entries returned by one listing of the Vitrine.
pub const MAX_LIST: u64 = 1_024;

/// JSON answer of `GET /v2/vitrine/entries`: base64 entries in log order.
pub type EntriesJson = Vec<String>;

/// Decodes a page of entries.
pub fn decode_entries(page: &[String]) -> Result<Vec<Vec<u8>>> {
    page.iter()
        .map(|e| B64.decode(e).map_err(|_| CoreError::Invalid))
        .collect()
}

// ---- witnesses ---------------------------------------------------

/// Domain separation of witness cosignatures.
pub const COSIGNATURE_CONTEXT: &[u8] = b"qxp/witness-cosignature/v1";
/// FIPS 204 context string of cosignatures.
pub const COSIGNATURE_SIG_CONTEXT: &[u8] = b"qxp.2 witness";
/// Most witnesses a client or the Vitrine considers.
pub const MAX_WITNESSES: usize = 16;

/// Message a witness signs: the log (hash of its key), the head it
/// verified, and the witness's own clock.
#[must_use]
pub fn cosigned_message(log_key: &[u8], tree_size: u64, root: &[u8; 32], time_ms: u64) -> Vec<u8> {
    let mut out = COSIGNATURE_CONTEXT.to_vec();
    out.extend_from_slice(&kdf::sha256(&[log_key]));
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.extend_from_slice(root);
    out.extend_from_slice(&time_ms.to_be_bytes());
    out
}

/// A witness cosignature of a head (JSON, base64 fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignatureJson {
    /// ML-DSA-65 public key of the witness.
    pub witness: String,
    pub time_ms: u64,
    pub signature: String,
}

impl CosignatureJson {
    /// Verifies this cosignature of `(tree_size, root)` of the log `log_key`
    /// by `witness`.
    pub fn verify(&self, witness: &MlDsa65Public, log_key: &[u8], tree_size: u64, root: &[u8; 32]) -> Result<()> {
        let signature = B64.decode(&self.signature).map_err(|_| CoreError::Invalid)?;
        witness.verify(
            &cosigned_message(log_key, tree_size, root, self.time_ms),
            COSIGNATURE_SIG_CONTEXT,
            &signature,
        )
    }
}

/// Whether any two sets of `threshold` witnesses among `witnesses` share
/// at least two, so an honest one even when one witness lies with the
/// operator: `2t - N >= 2`. For example 3 of 4, not 2 of 3.
#[must_use]
pub fn quorums_survive_one_liar(witnesses: usize, threshold: usize) -> bool {
    threshold <= witnesses && 2 * threshold >= witnesses + 2
}

/// Witnesses a client requires (`threshold` valid cosignatures by distinct
/// witnesses among `keys`). A threshold of 0 disables the check.
#[derive(Clone, Default)]
pub struct WitnessPolicy {
    keys: Vec<MlDsa65Public>,
    threshold: usize,
}

impl WitnessPolicy {
    /// `keys`: base64 ML-DSA-65 public keys.
    pub fn new(keys: &[String], threshold: u32) -> Result<Self> {
        if keys.len() > MAX_WITNESSES {
            return Err(CoreError::Invalid);
        }
        let keys = keys
            .iter()
            .map(|k| {
                let bytes = B64.decode(k.trim()).map_err(|_| CoreError::Invalid)?;
                MlDsa65Public::from_bytes(&bytes)
            })
            .collect::<Result<Vec<_>>>()?;
        let threshold = usize::try_from(threshold).map_err(|_| CoreError::Invalid)?;
        if threshold > keys.len() {
            return Err(CoreError::Invalid);
        }
        Ok(Self { keys, threshold })
    }

    /// A policy over already decoded keys (`threshold` at most their
    /// number).
    #[must_use]
    pub fn from_keys(keys: Vec<MlDsa65Public>, threshold: usize) -> Self {
        let threshold = threshold.min(keys.len());
        Self { keys, threshold }
    }

    #[must_use]
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Checks that `head` (signature already verified) carries enough
    /// valid cosignatures by distinct configured witnesses.
    pub fn check(&self, log_key: &[u8], head: &LogHead, cosignatures: &[CosignatureJson]) -> Result<()> {
        self.witness_time(log_key, head, cosignatures).map(|_| ())
    }

    /// Same as [`Self::check`], returning the witness time of `head`: the
    /// `threshold`-th most recent time among the valid cosignatures, so
    /// the time at which `threshold` witnesses had all seen it as the
    /// current head (`u64::MAX` with a threshold of 0).
    pub fn witness_time(&self, log_key: &[u8], head: &LogHead, cosignatures: &[CosignatureJson]) -> Result<u64> {
        self.count(
            cosignatures,
            |c| Some((self.key_of(&c.witness)?, c.time_ms)),
            |key, c| c.verify(key, log_key, head.tree_size, &head.root),
        )
    }

    /// Same for a feed checkpoint (signature already verified), with its
    /// cosignatures as the witnesses answer them (JSON).
    pub fn check_checkpoint(&self, cp: &SignedCheckpoint, cosignatures: &[CosignatureJson]) -> Result<()> {
        let bodies: Vec<_> = cosignatures.iter().take(MAX_WITNESSES * 2).filter_map(|c| feed_cosignature(cp, c).ok()).collect();
        self.check_feed_cosignatures(cp, &bodies)
    }

    /// Same for a feed checkpoint, with `FEED_COSIGNATURE` bodies: a
    /// witness cosigns a checkpoint only after checking that it extends
    /// the last one it cosigned, so a fork shown to some clients needs the
    /// witnesses' collusion. A body of another tree head is skipped.
    pub fn check_feed_cosignatures<B: AsRef<[u8]>>(&self, cp: &SignedCheckpoint, cosignatures: &[B]) -> Result<()> {
        let decoded: Vec<FeedCosignature<'_>> = cosignatures
            .iter()
            .filter_map(|b| FeedCosignature::decode(b.as_ref()).ok())
            .filter(|c| (c.feed_id, c.epoch, c.tree_size) == (cp.feed_id, cp.epoch, cp.tree_size))
            .collect();
        self.count(
            &decoded,
            |c| Some((self.keys.iter().find(|k| kdf::ct_eq(&k.key_id(), &c.witness))?, c.time_ms)),
            |key, c| key.verify(&feed_cosigned_message(cp, c.time_ms), FEED_COSIGNATURE_SIG_CONTEXT, c.signature),
        )
        .map(|_| ())
    }

    /// The `threshold`-th most recent time among the cosignatures that
    /// `verify` accepts, each from a distinct configured witness (`signer`
    /// names it and gives the time it signed).
    fn count<'s, T>(
        &'s self,
        cosignatures: &[T],
        signer: impl Fn(&T) -> Option<(&'s MlDsa65Public, u64)>,
        verify: impl Fn(&MlDsa65Public, &T) -> Result<()>,
    ) -> Result<u64> {
        if self.threshold == 0 {
            return Ok(u64::MAX);
        }
        let mut seen = Vec::new();
        let mut times = Vec::new();
        for cosig in cosignatures.iter().take(MAX_WITNESSES * 2) {
            let Some((key, time)) = signer(cosig) else {
                continue;
            };
            let id = key.key_id();
            if seen.contains(&id) {
                continue;
            }
            if verify(key, cosig).is_ok() {
                seen.push(id);
                times.push(time);
            }
        }
        times.sort_unstable_by(|a, b| b.cmp(a));
        times.get(self.threshold - 1).copied().ok_or(CoreError::UntrustedKey)
    }

    /// The configured witness of a base64 key.
    fn key_of(&self, witness: &str) -> Option<&MlDsa65Public> {
        let bytes = B64.decode(witness.trim()).ok()?;
        self.keys.iter().find(|k| kdf::ct_eq(k.bytes(), &bytes))
    }
}

// ---- log view ------------------------------------------------------

/// A token key entry kept by a [`LogView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownTokenKey {
    pub context: u8,
    pub day: u32,
    pub generation: u8,
    /// Index of the entry in the log.
    pub index: u64,
    pub key_id: [u8; 32],
    pub spki: Vec<u8>,
}

/// A badge key entry kept by a [`LogView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownBadgeKey {
    pub badge: String,
    pub month: u32,
    pub index: u64,
    pub key_id: [u8; 32],
    pub spki: Vec<u8>,
}

/// Why a log update was refused. Each one is an alarm: the operator showed
/// something that a single, append-only log cannot contain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFault {
    /// The head is smaller than one already verified.
    Rollback,
    /// The entries or the head do not extend the verified log.
    Fork,
    /// A second key for an existing `(context, day, generation)`.
    DuplicateKey,
    /// A generation out of sequence or beyond [`MAX_GENERATIONS`].
    BadGeneration,
    /// Two signed configurations under one sequence number.
    ConfigSplit,
    /// Two manifests logged for one web release version.
    ReleaseSplit,
    /// Two artifacts logged for one app platform and version.
    AppReleaseSplit,
    /// A key-transparency map root that does not follow the previous one.
    KtMapSplit,
    /// A second key for an existing `(badge, month)`.
    DuplicateBadgeKey,
}

impl LogFault {
    /// Alarm name shown to the user.
    #[must_use]
    pub const fn alarm(self) -> &'static str {
        match self {
            Self::Rollback => "transparency-log-rollback",
            Self::Fork => "transparency-log-fork",
            Self::DuplicateKey => "token-key-duplicate",
            Self::BadGeneration => "token-key-generation",
            Self::ConfigSplit => "config-split-view",
            Self::ReleaseSplit => "release-split-view",
            Self::AppReleaseSplit => "app-release-split-view",
            Self::KtMapSplit => "kt-map-split-view",
            Self::DuplicateBadgeKey => "badge-key-duplicate",
        }
    }
}

/// Everything a client (or the Poste) verified of the transparency log:
/// the compact range of all entries, the last signed head, and the token
/// keys of the days still in use. Updated by [`LogView::apply`] with the
/// entries between its size and a newer signed head.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogView {
    pub range: CompactRange,
    pub head: Option<LogHead>,
    /// Token keys of days `>= today - 2` (older ones can no longer be
    /// redeemed and are forgotten).
    pub keys: Vec<KnownTokenKey>,
    /// Signed client configurations seen in the log, all of them.
    #[serde(default)]
    pub configs: Vec<KnownConfig>,
    /// Web releases seen in the log, all of them.
    #[serde(default)]
    pub releases: Vec<KnownRelease>,
    /// App artifacts seen in the log: platform code, version and the
    /// SHA-256 of the entry, enough to see a second one for the same pair.
    #[serde(default)]
    pub app_releases: Vec<KnownAppRelease>,
    /// The latest key-transparency map roots, oldest first.
    #[serde(default)]
    pub kt_maps: Vec<KnownKtMap>,
    /// Badge keys of this month and the previous one (proofs under older
    /// keys have expired).
    #[serde(default)]
    pub badge_keys: Vec<KnownBadgeKey>,
}

/// An app release entry kept by a [`LogView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownAppRelease {
    pub platform: u8,
    pub version: String,
    pub entry_sha256: [u8; 32],
    pub index: u64,
}

/// A key-transparency map root kept by a [`LogView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownKtMap {
    pub epoch: u64,
    pub count: u64,
    pub root: [u8; 32],
    pub index: u64,
}

/// Map roots a [`LogView`] keeps: the latest witnessed one may be a few
/// epochs behind the latest logged.
pub const KEPT_KT_MAPS: usize = 8;

/// A signed configuration entry kept by a [`LogView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownConfig {
    pub seq: u64,
    pub digest: [u8; 32],
    pub index: u64,
}

/// A web release entry kept by a [`LogView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownRelease {
    pub version: String,
    pub manifest_sha256: [u8; 32],
    pub slh_key_id: [u8; 32],
    pub index: u64,
}

/// Whether `version` is at least `minimum` (`MAJOR.MINOR.PATCH`; a
/// pre-release is below the release of the same numbers). Unparsable
/// versions are never at least anything.
#[must_use]
pub fn version_at_least(version: &str, minimum: &str) -> bool {
    match (parse_version(version), parse_version(minimum)) {
        (Some((a, b, c, pre)), Some((x, y, z, min_pre))) => {
            (a, b, c) > (x, y, z) || ((a, b, c) == (x, y, z) && (!pre || min_pre))
        }
        _ => false,
    }
}

impl LogView {
    #[must_use]
    pub fn size(&self) -> u64 {
        self.range.size()
    }

    /// Appends `entries` (the entries `[self.size(), head.tree_size)`) and
    /// checks that they produce the signed `head` (signature already
    /// verified), then records their token keys. `expect` is an older head
    /// the result must also contain (a head verified before this view
    /// existed). Nothing is changed on error.
    pub fn apply(&mut self, head: &LogHead, entries: &[Vec<u8>], today: u32, expect: Option<&LogHead>) -> core::result::Result<(), LogFault> {
        let size = self.size();
        if head.tree_size < size {
            return Err(LogFault::Rollback);
        }
        if head.tree_size - size != entries.len() as u64 {
            return Err(LogFault::Fork);
        }
        let mut range = self.range.clone();
        let mut keys = self.keys.clone();
        let mut configs = self.configs.clone();
        let mut releases = self.releases.clone();
        let mut app_releases = self.app_releases.clone();
        let mut kt_maps = self.kt_maps.clone();
        let mut badge_keys = self.badge_keys.clone();
        let month = crate::badge::month_of_day(today);
        let check_expect = |range: &CompactRange| match expect {
            Some(e) if e.tree_size == range.size() && !kdf::ct_eq(&e.root, &range.root()) => Err(LogFault::Fork),
            _ => Ok(()),
        };
        check_expect(&range)?;
        for entry in entries {
            let index = range.size();
            range.append(leaf_hash(entry)).map_err(|_| LogFault::Fork)?;
            check_expect(&range)?;
            match LogEntry::decode(entry) {
                Ok(LogEntry::SignedConfig { seq, digest }) => {
                    if configs.iter().any(|c| c.seq == seq && c.digest != digest) {
                        return Err(LogFault::ConfigSplit);
                    }
                    if !configs.iter().any(|c| c.seq == seq) {
                        configs.push(KnownConfig { seq, digest, index });
                    }
                    continue;
                }
                Ok(LogEntry::WebRelease {
                    version,
                    manifest_sha256,
                    slh_key_id,
                }) => {
                    if releases.iter().any(|r| r.version == version && r.manifest_sha256 != manifest_sha256) {
                        return Err(LogFault::ReleaseSplit);
                    }
                    if !releases.iter().any(|r| r.version == version) {
                        releases.push(KnownRelease {
                            version,
                            manifest_sha256,
                            slh_key_id,
                            index,
                        });
                    }
                    continue;
                }
                Ok(LogEntry::AppRelease { platform, version, .. }) => {
                    let entry_sha256 = kdf::sha256(&[entry]);
                    let platform = platform.code();
                    match app_releases.iter().find(|r| r.platform == platform && r.version == version) {
                        Some(known) if known.entry_sha256 != entry_sha256 => return Err(LogFault::AppReleaseSplit),
                        Some(_) => {}
                        None => app_releases.push(KnownAppRelease {
                            platform,
                            version,
                            entry_sha256,
                            index,
                        }),
                    }
                    continue;
                }
                Ok(LogEntry::KtMap { epoch, count, root }) => {
                    // Epochs follow each other and the map only grows; the
                    // witnesses check what each epoch added.
                    let (last_epoch, last_count) = kt_maps.last().map_or((0, 0), |m| (m.epoch, m.count));
                    if epoch != last_epoch + 1 || count < last_count {
                        return Err(LogFault::KtMapSplit);
                    }
                    kt_maps.push(KnownKtMap { epoch, count, root, index });
                    if kt_maps.len() > KEPT_KT_MAPS {
                        kt_maps.remove(0);
                    }
                    continue;
                }
                Ok(LogEntry::BadgeKey { badge, month: key_month, spki }) => {
                    if key_month.saturating_add(1) < month {
                        continue;
                    }
                    if badge_keys.iter().any(|k| k.badge == badge && k.month == key_month) {
                        return Err(LogFault::DuplicateBadgeKey);
                    }
                    badge_keys.push(KnownBadgeKey { badge, month: key_month, index, key_id: spki_key_id(&spki), spki });
                    continue;
                }
                _ => {}
            }
            if let Ok(LogEntry::TokenKey {
                context,
                day,
                generation,
                spki,
            }) = LogEntry::decode(entry)
            {
                if day.saturating_add(2) < today {
                    continue;
                }
                let same: Vec<&KnownTokenKey> =
                    keys.iter().filter(|k| k.context == context && k.day == day).collect();
                if same.iter().any(|k| k.generation == generation) {
                    return Err(LogFault::DuplicateKey);
                }
                let next = same.iter().map(|k| k.generation + 1).max().unwrap_or(0);
                if generation != next || generation >= MAX_GENERATIONS {
                    return Err(LogFault::BadGeneration);
                }
                keys.push(KnownTokenKey {
                    context,
                    day,
                    generation,
                    index,
                    key_id: spki_key_id(&spki),
                    spki,
                });
            }
        }
        if !kdf::ct_eq(&range.root(), &head.root) {
            return Err(LogFault::Fork);
        }
        if let Some(e) = expect {
            if e.tree_size > head.tree_size {
                return Err(LogFault::Rollback);
            }
        }
        keys.retain(|k| k.day.saturating_add(2) >= today);
        badge_keys.retain(|k| k.month.saturating_add(1) >= month);
        self.range = range;
        self.keys = keys;
        self.badge_keys = badge_keys;
        self.configs = configs;
        self.releases = releases;
        self.app_releases = app_releases;
        self.kt_maps = kt_maps;
        if self.head.as_ref().is_none_or(|h| h.tree_size < head.tree_size || h.time_ms <= head.time_ms) {
            self.head = Some(head.clone());
        }
        Ok(())
    }

    /// Checks that `older` (a signed head, e.g. the latest cosigned one, or
    /// one gossiped by a contact) is a prefix of this view, with a
    /// consistency proof from `older.tree_size` to `self.size()`.
    pub fn check_prefix(&self, older_size: u64, older_root: &[u8; 32], proof: &ConsistencyJson) -> Result<()> {
        if older_size > self.size() {
            return Err(CoreError::Invalid);
        }
        if older_size == 0 {
            return Ok(());
        }
        let proof = decode_hashes(&proof.proof)?;
        merkle::verify_consistency(older_size, older_root, self.size(), &self.range.root(), &proof)
    }

    /// Rotated generations (above 0) of the keys still in use on `today`
    /// (yesterday's tokens are still spent) and later.
    #[must_use]
    pub fn rotated_keys(&self, today: u32) -> usize {
        self.keys.iter().filter(|k| k.generation > 0 && k.day.saturating_add(1) >= today).count()
    }

    /// The root of map `epoch` if it is the latest one below `max_index`
    /// (the size covered by enough witnesses); epoch 0 is the empty map,
    /// before the first epoch. A lookup answered under an older epoch
    /// could hide a label logged since, so it gets `None`.
    #[must_use]
    pub fn kt_map_root(&self, epoch: u64, max_index: u64) -> Option<[u8; 32]> {
        match self.kt_maps.iter().rfind(|m| m.index < max_index) {
            None if self.kt_maps.first().is_none_or(|m| m.epoch == 1) => (epoch == 0).then_some(crate::ktmap::EMPTY),
            None => None,
            Some(m) => (m.epoch == epoch).then_some(m.root),
        }
    }

    /// The key in use for `(context, day)`: its latest generation among the
    /// entries below `max_index` (the size covered by enough witnesses).
    #[must_use]
    pub fn token_key(&self, context: u8, day: u32, max_index: u64) -> Option<&KnownTokenKey> {
        self.keys
            .iter()
            .filter(|k| k.context == context && k.day == day && k.index < max_index)
            .max_by_key(|k| k.generation)
    }

    /// The badge key whose id is `key_id`, among the entries below
    /// `max_index`.
    #[must_use]
    pub fn badge_key_by_id(&self, key_id: &[u8; 32], max_index: u64) -> Option<&KnownBadgeKey> {
        self.badge_keys.iter().find(|k| k.index < max_index && kdf::ct_eq(&k.key_id, key_id))
    }

    /// The key of `(badge, month)`, among the entries below `max_index`.
    #[must_use]
    pub fn badge_key(&self, badge: &str, month: u32, max_index: u64) -> Option<&KnownBadgeKey> {
        self.badge_keys.iter().find(|k| k.index < max_index && k.badge == badge && k.month == month)
    }
}

/// Key id of a token key entry, for comparison with a token.
#[must_use]
pub fn spki_key_id(spki: &[u8]) -> [u8; 32] {
    kdf::sha256(&[spki])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::ProofTree;
    use crate::sig::IdentityKey;

    #[test]
    fn entry_lookup_verifies_and_rejects_forgeries() {
        let key = IdentityKey::generate().unwrap();
        let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
        let entries: Vec<LogEntry> = (0..5u32)
            .map(|d| LogEntry::TokenKey { context: 1, day: 20_000 + d, generation: 0, spki: vec![d as u8; 10] })
            .collect();
        for e in &entries {
            tree.push(e.encode()).unwrap();
        }
        let root = tree.root();
        let sig = key.sign(&LogHead::signed_message(5, &root, 9), HEAD_SIG_CONTEXT).unwrap();
        let head = LogHead { tree_size: 5, root, time_ms: 9, signature: sig };
        let answer = EntryProofJson {
            index: 3,
            entry: B64.encode(entries[3].encode()),
            proof: encode_hashes(&tree.inclusion(3).unwrap()),
            head: HeadJson::from_head(&head),
        };
        let (_, entry) = verify_entry(&answer, &key.public()).unwrap();
        assert_eq!(entry, entries[3]);

        // An entry absent from the log (e.g. a per-account key) is refused.
        let mut forged = answer.clone();
        forged.entry = B64.encode(LogEntry::TokenKey { context: 1, day: 20_003, generation: 0, spki: vec![99; 10] }.encode());
        assert!(verify_entry(&forged, &key.public()).is_err());
        // A head signed by another key is refused.
        let other = IdentityKey::generate().unwrap();
        assert!(verify_entry(&answer, &other.public()).is_err());
    }

    struct Log {
        key: IdentityKey,
        tree: ProofTree<Vec<u8>>,
        time: u64,
    }

    impl Log {
        fn new() -> Self {
            Self { key: IdentityKey::generate().unwrap(), tree: ProofTree::new(), time: 0 }
        }

        fn push(&mut self, entry: &LogEntry) -> Vec<u8> {
            let bytes = entry.encode();
            self.tree.push(bytes.clone()).unwrap();
            bytes
        }

        fn head(&mut self) -> LogHead {
            self.time += 1;
            let root = self.tree.root();
            let size = self.tree.len();
            let signature = self.key.sign(&LogHead::signed_message(size, &root, self.time), HEAD_SIG_CONTEXT).unwrap();
            LogHead { tree_size: size, root, time_ms: self.time, signature }
        }

        fn entries(&self, from: u64) -> Vec<Vec<u8>> {
            (from..self.tree.len()).map(|i| self.tree.get(i).unwrap().clone()).collect()
        }
    }

    fn key(context: u8, day: u32, generation: u8, fill: u8) -> LogEntry {
        LogEntry::TokenKey { context, day, generation, spki: vec![fill; 40] }
    }

    #[test]
    fn entries_round_trip_and_generation_zero_is_canonical() {
        for e in [key(1, 7, 0, 1), key(4, 8, 3, 2), LogEntry::PlaneKey { plane: 1, kind: 2, key: vec![5; 9] }] {
            assert_eq!(LogEntry::decode(&e.encode()).unwrap(), e);
        }
        assert_eq!(key(1, 7, 0, 1).encode()[0], KIND_TOKEN_KEY);
        assert_eq!(key(1, 7, 2, 1).encode()[0], KIND_TOKEN_KEY_ROTATED);
        // Kind 3 with generation 0 would be a second encoding of a key.
        let mut bad = key(1, 7, 1, 1).encode();
        bad[6] = 0;
        assert!(LogEntry::decode(&bad).is_err());
    }

    fn app_release(version: &str, fill: u8) -> LogEntry {
        LogEntry::AppRelease {
            platform: AppPlatform::AndroidArm64,
            version: version.into(),
            size: 1_000,
            sha512: ArtifactDigest([fill; 64]),
            key_id: [9; 32],
        }
    }

    #[test]
    fn app_release_entries_are_canonical_and_bounded() {
        let entry = app_release("2.0.1", 1);
        let bytes = entry.encode();
        assert_eq!(LogEntry::decode(&bytes).unwrap(), entry);
        assert_eq!(&bytes[..3], &[KIND_APP_RELEASE, AppPlatform::AndroidArm64.code(), 5]);
        assert_eq!(bytes.len(), 3 + 5 + 8 + 64 + 32);
        let mut unknown_platform = bytes.clone();
        unknown_platform[1] = 0;
        assert!(LogEntry::decode(&unknown_platform).is_err());
        let mut zero = bytes.clone();
        zero[8..16].copy_from_slice(&0u64.to_be_bytes());
        assert!(LogEntry::decode(&zero).is_err());
        let mut huge = bytes.clone();
        huge[8..16].copy_from_slice(&(MAX_ARTIFACT_SIZE + 1).to_be_bytes());
        assert!(LogEntry::decode(&huge).is_err());
        assert!(LogEntry::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes;
        long.push(0);
        assert!(LogEntry::decode(&long).is_err());
    }

    #[test]
    fn log_view_refuses_two_artifacts_for_one_release() {
        let mut log = Log::new();
        log.push(&app_release("2.0.1", 1));
        log.push(&app_release("2.0.2", 2));
        // The same entry again is harmless.
        log.push(&app_release("2.0.1", 1));
        let h1 = log.head();
        let mut view = LogView::default();
        view.apply(&h1, &log.entries(0), 20_000, None).unwrap();
        assert_eq!(view.app_releases.len(), 2);
        log.push(&app_release("2.0.1", 3));
        let h2 = log.head();
        assert_eq!(view.clone().apply(&h2, &log.entries(3), 20_000, None), Err(LogFault::AppReleaseSplit));
    }

    fn badge(name: &str, month: u32, fill: u8) -> LogEntry {
        LogEntry::BadgeKey { badge: name.into(), month, spki: vec![fill; 40] }
    }

    #[test]
    fn badge_keys_round_trip_and_names_are_checked() {
        let e = badge("early", 682, 3);
        let bytes = e.encode();
        assert_eq!(&bytes[..7], &[KIND_BADGE_KEY, 5, b'e', b'a', b'r', b'l', b'y']);
        assert_eq!(LogEntry::decode(&bytes).unwrap(), e);
        let mut upper = bytes.clone();
        upper[2] = b'E';
        assert!(LogEntry::decode(&upper).is_err());
        // No key, an empty name, a name running past the entry.
        assert!(LogEntry::decode(&bytes[..2 + 5 + 4]).is_err());
        assert!(LogEntry::decode(&[KIND_BADGE_KEY, 0, 0, 0, 2, 170, 1]).is_err());
        assert!(LogEntry::decode(&[KIND_BADGE_KEY, 40, b'a', 0, 0, 0, 1]).is_err());
    }

    /// One key per badge and month for everyone: a second key
    /// would mark whoever it is issued to. Keys of months whose proofs
    /// have expired are forgotten.
    #[test]
    fn log_view_keeps_one_badge_key_per_month() {
        let today = 20_764; // 2026-11-07, month 682
        let mut log = Log::new();
        log.push(&badge("early", 680, 1));
        log.push(&badge("early", 681, 2));
        log.push(&badge("early", 682, 3));
        log.push(&badge("seniority", 682, 4));
        log.push(&key(1, today, 0, 5));
        let h1 = log.head();
        let mut view = LogView::default();
        view.apply(&h1, &log.entries(0), today, None).unwrap();
        let months: Vec<(&str, u32, u64)> = view.badge_keys.iter().map(|k| (k.badge.as_str(), k.month, k.index)).collect();
        assert_eq!(months, [("early", 681, 1), ("early", 682, 2), ("seniority", 682, 3)]);
        let k = view.badge_key("early", 682, u64::MAX).unwrap();
        assert_eq!(k.key_id, spki_key_id(&[3; 40]));
        assert_eq!(view.badge_key_by_id(&k.key_id, 3).map(|k| k.index), Some(2));
        assert!(view.badge_key_by_id(&k.key_id, 2).is_none());
        assert!(view.token_key(1, today, u64::MAX).is_some());

        log.push(&badge("early", 682, 9));
        let h2 = log.head();
        let mut forked = view.clone();
        assert_eq!(forked.apply(&h2, &log.entries(5), today, None), Err(LogFault::DuplicateBadgeKey));
        assert_eq!(forked, view);
        assert_eq!(LogFault::DuplicateBadgeKey.alarm(), "badge-key-duplicate");

        // A month later, the October key is gone.
        let mut log = Log::new();
        for e in [badge("early", 681, 2), badge("early", 682, 3)] {
            log.push(&e);
        }
        let h = log.head();
        let mut view = LogView::default();
        view.apply(&h, &log.entries(0), 20_788, None).unwrap();
        assert_eq!(view.badge_keys.iter().map(|k| k.month).collect::<Vec<_>>(), [682]);
    }

    /// Kind 9 belongs to the admin audit head, which clients do not read:
    /// such an entry only grows the tree, and nothing takes it for a
    /// revocation or any other entry.
    #[test]
    fn log_view_ignores_admin_audit_entries() {
        let today = 20_000;
        let mut log = Log::new();
        log.push(&key(1, today, 0, 1));
        let head = LogEntry::AdminAuditHead { size: 7, head: [0xaa; 32] };
        let audit = head.encode();
        assert_eq!((audit[0], LogEntry::decode(&audit)), (KIND_ADMIN_AUDIT, Ok(head)), "the admin audit head and nothing else");
        log.tree.push(audit).unwrap();
        log.push(&key(2, today, 0, 2));
        let h = log.head();
        let mut view = LogView::default();
        view.apply(&h, &log.entries(0), today, None).unwrap();
        assert_eq!(view.size(), 3);
        assert_eq!(view.keys.iter().map(|k| k.context).collect::<Vec<_>>(), [1, 2]);
        assert!(view.kt_maps.is_empty() && view.badge_keys.is_empty() && view.configs.is_empty());
    }

    #[test]
    fn contact_key_revocations_need_the_key_and_are_map_labels() {
        let ck = IdentityKey::generate().unwrap();
        let other = IdentityKey::generate().unwrap();
        let signature = sign_contact_key_revocation(&ck).unwrap().signature;
        let label = verify_contact_key_revocation(&ck.public(), &signature).unwrap();
        assert_eq!(label, contact_key_revocation(&ck.public()));
        // Signed by another key, over another key, or not a key at all.
        let forged = sign_contact_key_revocation(&other).unwrap().signature;
        assert!(verify_contact_key_revocation(&ck.public(), &forged).is_err());
        let wrong_context = ck.sign(&label[..], CONTACT_KEY_REVOKED_CONTEXT).unwrap();
        assert!(verify_contact_key_revocation(&ck.public(), &wrong_context).is_err());
        assert!(verify_contact_key_revocation(&ck.public()[..31], &signature).is_err());
        // A bare label under the release delegation kind is no delegation.
        assert!(LogEntry::decode(&[&[KIND_RELEASE_DELEGATION][..], &label[..]].concat()).is_err());

        // In a map among other labels: present for the revoked key, absent
        // for another, with no cap on how many the map holds.
        let mut map = crate::ktmap::KtMap::default();
        for i in 0..64u8 {
            map.insert(&kdf::sha256(&[&[i]]), &[i; 32]).unwrap();
        }
        map.insert(&label, &KT_REVOKED).unwrap();
        let root = map.root();
        assert_eq!(map.prove(&label).verify(&label, &root).unwrap(), Some(KT_REVOKED));
        let absent = contact_key_revocation(&other.public());
        assert_eq!(map.prove(&absent).verify(&absent, &root).unwrap(), None);
    }

    /// Whatever a client puts, it is stored under a client label; the
    /// labels that need a signature keep their own first bits.
    #[test]
    fn a_client_entry_is_never_a_label_that_needs_a_signature() {
        for i in 0..1_000u32 {
            let seed = kdf::sha256(&[&i.to_be_bytes()]);
            let signed = [release_delegation_label(&seed), release_revoked_label(&seed)];
            let revoked = contact_key_revocation(&seed);
            assert!(signed.iter().all(|l| LabelKind::of(l) == LabelKind::Signed));
            assert_eq!(LabelKind::of(&revoked), LabelKind::Revocation);
            for label in [seed, *signed[0], *signed[1], *revoked, *kt_put_label(&seed)] {
                assert_eq!(LabelKind::of(&kt_put_label(&label)), LabelKind::Client);
            }
        }
        let kinds = [0x00u8, 0x7f, 0x80, 0xbf, 0xc0, 0xff].map(|byte| {
            let mut label = [0xff; 32];
            label[0] = byte;
            LabelKind::of(&label)
        });
        let (client, revocation, signed) = (LabelKind::Client, LabelKind::Revocation, LabelKind::Signed);
        assert_eq!(kinds, [client, client, revocation, revocation, signed, signed]);
    }

    /// A delegation is logged only when it verifies from the root, a
    /// revocation only with the root's signature over its key, the id and
    /// the date; the map labels and values derive from the logged bytes.
    #[test]
    fn release_entries_need_the_root_signature() {
        let root = IdentityKey::generate().unwrap();
        let other = IdentityKey::generate().unwrap();
        let delegation = Delegation::sign(&root, IdentityKey::generate().unwrap().public(), 5_000).unwrap();
        let entry = release_delegation_entry(&root.public(), &delegation).unwrap();
        let bytes = entry.encode();
        assert_eq!((bytes.len(), bytes[0]), (RELEASE_DELEGATION_LEN, KIND_RELEASE_DELEGATION));
        assert_eq!(LogEntry::decode(&bytes).unwrap(), entry);
        assert!(release_delegation_entry(&other.public(), &delegation).is_err());
        assert!(LogEntry::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(LogEntry::decode(&long).is_err());
        let mut other_kind = bytes.clone();
        other_kind[0] = KIND_RELEASE_REVOCATION;
        assert!(matches!(LogEntry::decode(&other_kind), Ok(LogEntry::ReleaseRevocation { .. })));
        assert!(verify_release_revocation(&other_kind, &root.public()).is_err());

        let id = release_delegation_id(&delegation);
        let (logged, revoked) = (release_delegation_label(&id), release_revoked_label(&id));
        assert_ne!(logged, revoked);
        assert_ne!(logged, contact_key_revocation(&id));
        assert_ne!(release_delegation_label(&[0; 32]), logged);
        assert_ne!(release_delegation_id(&Delegation::sign(&root, delegation.online_key, 5_001).unwrap()), id);
        assert_eq!(release_delegation_digest(&delegation), kdf::sha256(&[&delegation.encode()]));

        let revocation = sign_release_revocation(&root, &id, 7_000).unwrap();
        let bytes = revocation.encode();
        assert_eq!((bytes.len(), bytes[0]), (RELEASE_REVOCATION_LEN, KIND_RELEASE_REVOCATION));
        assert_eq!(LogEntry::decode(&bytes).unwrap(), revocation);
        assert_eq!(verify_release_revocation(&bytes, &root.public()).unwrap(), revocation);
        assert_eq!(release_revocation_digest(&revocation), kdf::sha256(&[&bytes]));
        // Another root, another id, another date, another context.
        assert!(verify_release_revocation(&bytes, &other.public()).is_err());
        let stranger = sign_release_revocation(&other, &id, 7_000).unwrap();
        assert!(verify_release_revocation(&stranger.encode(), &root.public()).is_err());
        let elsewhere = sign_release_revocation(&root, &[9; 32], 7_000).unwrap();
        assert_eq!(verify_release_revocation(&elsewhere.encode(), &root.public()).unwrap(), elsewhere);
        let mut dated = bytes.clone();
        dated[33..41].copy_from_slice(&8_000u64.to_be_bytes());
        assert!(verify_release_revocation(&dated, &root.public()).is_err());
        let miscontext = root
            .sign(&release_revocation_message(&root.public(), &id, 7_000), crate::release::DELEGATION_SIG_CONTEXT)
            .unwrap();
        let miscontext = LogEntry::ReleaseRevocation { id, not_before_ms: 7_000, root_signature: miscontext }.encode();
        assert!(verify_release_revocation(&miscontext, &root.public()).is_err());
        assert!(verify_release_revocation(&entry.encode(), &root.public()).is_err());
        assert!(LogEntry::decode(&[&[KIND_RELEASE_REVOCATION][..], &[1; 64]].concat()).is_err());

        // A client syncing the log records nothing of either, as of any
        // entry it does not read.
        let mut log = Log::new();
        log.push(&entry);
        log.push(&revocation);
        let head = log.head();
        let mut view = LogView::default();
        view.apply(&head, &log.entries(0), 20_000, None).unwrap();
        assert_eq!(view.size(), 2);
        assert!(view.keys.is_empty() && view.configs.is_empty() && view.releases.is_empty() && view.app_releases.is_empty() && view.kt_maps.is_empty() && view.badge_keys.is_empty());
    }

    #[test]
    fn log_view_sees_every_key_and_refuses_a_second_one() {
        let today = 20_000;
        let mut log = Log::new();
        log.push(&LogEntry::PlaneKey { plane: 2, kind: 1, key: vec![1; 8] });
        for d in 0..3 {
            for c in 1..=4 {
                log.push(&key(c, today + d, 0, c));
            }
        }
        let h1 = log.head();
        let mut view = LogView::default();
        view.apply(&h1, &log.entries(0), today, None).unwrap();
        assert_eq!(view.size(), 13);
        let k = view.token_key(2, today + 1, u64::MAX).unwrap();
        assert_eq!((k.generation, k.index), (0, 6));
        assert_eq!(k.key_id, spki_key_id(&[2; 40]));

        // Rotation: generation 1 becomes the key in use, and it counts as
        // a rotation of a key in use today and tomorrow, not after.
        assert_eq!(view.rotated_keys(today), 0);
        log.push(&key(2, today, 1, 99));
        let h2 = log.head();
        view.apply(&h2, &log.entries(13), today, None).unwrap();
        assert_eq!(view.token_key(2, today, u64::MAX).unwrap().generation, 1);
        assert_eq!((view.rotated_keys(today), view.rotated_keys(today + 1), view.rotated_keys(today + 2)), (1, 1, 0));
        // Below the witnessed size, generation 0 is still the one.
        assert_eq!(view.token_key(2, today, 13).unwrap().generation, 0);

        // A per-account key: a second entry for (context, day, generation).
        let mut evil = view.clone();
        log.push(&key(3, today + 2, 0, 66));
        let h3 = log.head();
        assert_eq!(evil.apply(&h3, &log.entries(14), today, None), Err(LogFault::DuplicateKey));
        assert_eq!(evil, view, "nothing changed");
        // ... also when it hides behind a generation gap or a flood of
        // rotations.
        let mut gap = Log::new();
        gap.push(&key(1, today, 0, 1));
        gap.push(&key(1, today, 2, 2));
        let h = gap.head();
        assert_eq!(LogView::default().apply(&h, &gap.entries(0), today, None), Err(LogFault::BadGeneration));
        let mut flood = Log::new();
        for g in 0..=MAX_GENERATIONS {
            flood.push(&key(1, today, g, g));
        }
        let h = flood.head();
        assert_eq!(LogView::default().apply(&h, &flood.entries(0), today, None), Err(LogFault::BadGeneration));
        // Keys of days that can no longer be redeemed are ignored.
        let mut old = Log::new();
        old.push(&key(1, today - 5, 0, 1));
        old.push(&key(1, today - 5, 0, 2));
        let h = old.head();
        let mut v = LogView::default();
        v.apply(&h, &old.entries(0), today, None).unwrap();
        assert!(v.keys.is_empty());
    }

    #[test]
    fn log_view_detects_forks_and_rollbacks() {
        let today = 20_000;
        let mut log = Log::new();
        for c in 1..=4 {
            log.push(&key(c, today, 0, c));
        }
        let h1 = log.head();
        let mut view = LogView::default();
        view.apply(&h1, &log.entries(0), today, None).unwrap();

        // Entries that do not produce the signed root (a different history).
        let mut other = Log::new();
        other.key = IdentityKey::from_bytes(&log.key.to_bytes()).unwrap();
        for c in 1..=4 {
            other.push(&key(c, today, 0, c + 10));
        }
        other.push(&key(1, today + 1, 0, 1));
        let forged = other.head();
        assert_eq!(view.clone().apply(&forged, &other.entries(4), today, None), Err(LogFault::Fork));
        // Same size, another root.
        let mut same = view.clone();
        let mut alt = other.head();
        alt.tree_size = 4;
        alt.root = other.tree.root_at(4).unwrap();
        assert_eq!(same.apply(&alt, &[], today, None), Err(LogFault::Fork));
        // Smaller head: rollback.
        log.push(&key(1, today + 1, 0, 1));
        let h2 = log.head();
        view.apply(&h2, &log.entries(4), today, None).unwrap();
        assert_eq!(view.clone().apply(&h1, &[], today, None), Err(LogFault::Rollback));
        // Missing entries.
        log.push(&key(2, today + 1, 0, 2));
        log.push(&key(3, today + 1, 0, 3));
        let h3 = log.head();
        assert_eq!(view.clone().apply(&h3, &log.entries(6), today, None), Err(LogFault::Fork));

        // A head verified before the view existed must be contained.
        let mut fresh = LogView::default();
        fresh.apply(&h3, &log.entries(0), today, Some(&h1)).unwrap();
        let mut fresh = LogView::default();
        assert_eq!(fresh.apply(&h3, &log.entries(0), today, Some(&alt)), Err(LogFault::Fork));

        // Prefix check of an older (e.g. cosigned or gossiped) head.
        let proof = ConsistencyJson { proof: encode_hashes(&log.tree.consistency_between(4, 7).unwrap()) };
        let mut v = LogView::default();
        v.apply(&h3, &log.entries(0), today, None).unwrap();
        v.check_prefix(4, &h1.root, &proof).unwrap();
        assert!(v.check_prefix(4, &alt.root, &proof).is_err());
    }

    #[test]
    fn backup_versions_bind_the_key_and_prove_inclusion() {
        use crate::sig::MlDsa44Key;
        let words_key = MlDsa44Key::from_seed(&[7; 32]);
        let public = words_key.public();
        let id = backup_log_id(&public);
        let signed = |version: u64, blob: [u8; 32]| {
            let sig = words_key.sign(&backup_version_message(&id, version, &blob), BACKUP_VERSION_SIG_CONTEXT).unwrap();
            (backup_version_entry(&public, version, &blob, &sig).unwrap(), sig)
        };
        let (entry, sig) = signed(3, [1; 32]);
        let bytes = entry.encode();
        assert_eq!(bytes.len(), BACKUP_VERSION_LEN);
        assert_eq!(LogEntry::decode(&bytes).unwrap(), entry);
        let mut zero = bytes.clone();
        zero[33..41].fill(0);
        assert!(LogEntry::decode(&zero).is_err(), "version 0");
        assert!(LogEntry::decode(&bytes[..bytes.len() - 1]).is_err());
        // Another blob, version, key or context: refused.
        assert!(backup_version_entry(&public, 3, &[2; 32], &sig).is_err());
        assert!(backup_version_entry(&public, 4, &[1; 32], &sig).is_err());
        assert!(backup_version_entry(&MlDsa44Key::from_seed(&[8; 32]).public(), 3, &[1; 32], &sig).is_err());
        let other_ctx = words_key.sign(&backup_version_message(&id, 3, &[1; 32]), b"qxp.2 other").unwrap();
        assert!(backup_version_entry(&public, 3, &[1; 32], &other_ctx).is_err());

        // A log with versions 1..=3 among other entries.
        let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
        tree.push(key(1, 7, 0, 1).encode()).unwrap();
        let mut items = Vec::new();
        for v in 1..=3u64 {
            let (e, sig) = signed(v, [v as u8; 32]);
            items.push((tree.len(), e.encode(), sig));
            tree.push(e.encode()).unwrap();
        }
        let size = tree.len();
        let root = tree.root();
        let json = |list: &[(u64, Vec<u8>, [u8; crate::sig::MLDSA44_SIG_LEN])]| BackupVersionsJson {
            tree_size: size,
            versions: list
                .iter()
                .map(|(i, e, s)| BackupVersionJson {
                    index: *i,
                    entry: B64.encode(e),
                    signature: B64.encode(s),
                    proof: encode_hashes(&tree.inclusion_at(*i, size).unwrap()),
                })
                .collect(),
        };
        let found = verify_backup_versions(&json(&items), &public, size, &root).unwrap();
        assert_eq!(found.latest(), Some((3, [3; 32])));
        assert_eq!(found.forged, 0);
        // A signature that does not match the logged digest: counted, left out.
        let mut forged = items.clone();
        forged[2].2[0] ^= 1;
        let found = verify_backup_versions(&json(&forged), &public, size, &root).unwrap();
        assert_eq!((found.latest(), found.forged), (Some((2, [2; 32])), 1));
        // Not in the tree, against another root, twice, too many, another id.
        let mut moved = json(&items);
        moved.versions[0].index = 2;
        assert!(verify_backup_versions(&moved, &public, size, &root).is_err());
        assert!(verify_backup_versions(&json(&items), &public, size, &[0; 32]).is_err());
        let twice = json(&[items[0].clone(), items[0].clone()]);
        assert!(verify_backup_versions(&twice, &public, size, &root).is_err());
        let mut many = json(&items);
        many.versions = vec![many.versions[0].clone(); MAX_BACKUP_VERSIONS + 1];
        assert!(verify_backup_versions(&many, &public, size, &root).is_err());
        let stranger = MlDsa44Key::from_seed(&[9; 32]).public();
        assert!(verify_backup_versions(&json(&items), &stranger, size, &root).is_err());
        let mut stale = json(&items);
        stale.tree_size = size - 1;
        assert!(verify_backup_versions(&stale, &public, size, &root).is_err());
        // Other clients' log views ignore the entries.
        let mut log = Log::new();
        log.push(&entry);
        let head = log.head();
        let mut view = LogView::default();
        view.apply(&head, &log.entries(0), 20_000, None).unwrap();
        assert!(view.keys.is_empty() && view.configs.is_empty());
    }

    #[test]
    fn contact_key_labels_and_commitments_are_keyed() {
        let k = [5u8; 32];
        let other = [6u8; 32];
        let ck = [9u8; 32];
        let inviter = kt_label(&k, KtRole::Inviter, 0).unwrap();
        // Labels differ by role, sequence and key; commitments by label,
        // key and contact key.
        assert_ne!(inviter, kt_label(&k, KtRole::Accepter, 0).unwrap());
        assert_ne!(inviter, kt_label(&k, KtRole::Inviter, 1).unwrap());
        assert_ne!(inviter, kt_label(&other, KtRole::Inviter, 0).unwrap());
        assert_eq!(KtRole::Inviter.peer(), KtRole::Accepter);
        let c = kt_commitment(&k, &inviter, &ck).unwrap();
        assert_ne!(c, kt_commitment(&other, &inviter, &ck).unwrap());
        assert_ne!(c, kt_commitment(&k, &kt_label(&k, KtRole::Accepter, 0).unwrap(), &ck).unwrap());
        assert_ne!(c, kt_commitment(&k, &inviter, &[8; 32]).unwrap());
        assert_ne!(c, kdf::sha256(&[&ck]));
    }

    #[test]
    fn device_and_member_labels_are_separate_series() {
        let k = [5u8; 32];
        let contact = kt_label(&k, KtRole::Inviter, 0).unwrap();
        let device = kt_device_label(&k, KtRole::Inviter, 0).unwrap();
        assert_ne!(contact, device);
        assert_ne!(device, kt_device_label(&k, KtRole::Accepter, 0).unwrap());
        assert_ne!(device, kt_device_label(&k, KtRole::Inviter, 1).unwrap());
        assert_ne!(device, kt_device_label(&[6; 32], KtRole::Inviter, 0).unwrap());
        let member = kt_member_label(&k, &[1; 32], 0).unwrap();
        assert!(![contact, device].contains(&member));
        assert_ne!(member, kt_member_label(&k, &[2; 32], 0).unwrap());
        assert_ne!(member, kt_member_label(&k, &[1; 32], 1).unwrap());
    }

    #[test]
    fn a_chain_is_proven_only_when_it_ends_where_expected() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert_eq!(kt_chain(&[a, b], &[a, b]), KtChain::Proven);
        assert_eq!(kt_chain(&[], &[]), KtChain::Proven);
        assert_eq!(kt_chain(&[a], &[a, b]), KtChain::Behind);
        assert_eq!(kt_chain(&[], &[a]), KtChain::Behind);
        // Someone logged a key after the last one seen.
        assert_eq!(kt_chain(&[a, b, c], &[a, b]), KtChain::Ahead);
        assert_eq!(kt_chain(&[a], &[]), KtChain::Ahead);
        // A substituted generation is named, even when more follow.
        assert_eq!(kt_chain(&[a, c], &[a, b]), KtChain::Mismatch(1));
        assert_eq!(kt_chain(&[c, b, a], &[a, b]), KtChain::Mismatch(0));
        assert_eq!(kt_chain(&[a, c], &[a, b, c]), KtChain::Mismatch(1));
    }

    #[test]
    fn map_roots_follow_each_other_in_the_view() {
        let map = |epoch, count, root| LogEntry::KtMap { epoch, count, root: [root; 32] };
        let bytes = map(1, 2, 7).encode();
        assert_eq!(bytes.len(), KT_MAP_LEN);
        assert_eq!(LogEntry::decode(&bytes).unwrap(), map(1, 2, 7));
        assert!(LogEntry::decode(&bytes[..KT_MAP_LEN - 1]).is_err());
        assert!(LogEntry::decode(&map(0, 2, 7).encode()).is_err());
        // The first kind after the last one is no entry.
        let mut unknown = vec![KIND_RELEASE_REVOCATION + 1];
        unknown.extend_from_slice(&[1; 64]);
        assert!(LogEntry::decode(&unknown).is_err());

        let mut log = Log::new();
        let mut view = LogView::default();
        assert_eq!(view.kt_map_root(0, 0), Some(crate::ktmap::EMPTY));
        log.push(&map(1, 2, 1));
        log.push(&map(2, 5, 2));
        let head = log.head();
        view.apply(&head, &log.entries(0), 20_000, None).unwrap();
        assert_eq!(view.kt_maps.len(), 2);
        // Only the latest witnessed epoch answers.
        assert_eq!(view.kt_map_root(2, 2), Some([2; 32]));
        assert_eq!(view.kt_map_root(1, 2), None);
        assert_eq!(view.kt_map_root(1, 1), Some([1; 32]));
        assert_eq!(view.kt_map_root(0, 0), Some(crate::ktmap::EMPTY));
        assert_eq!(view.kt_map_root(0, 1), None);
        for (bad, why) in [(map(4, 9, 3), "skipped"), (map(2, 9, 3), "repeated"), (map(3, 4, 3), "shrank")] {
            let mut forked = Log::new();
            forked.push(&map(1, 2, 1));
            forked.push(&map(2, 5, 2));
            forked.push(&bad);
            let mut v = view.clone();
            assert_eq!(v.apply(&forked.head(), &forked.entries(2), 20_000, None), Err(LogFault::KtMapSplit), "{why}");
            assert_eq!(v, view);
        }
        for epoch in 3..20 {
            log.push(&map(epoch, epoch * 3, 4));
        }
        view.apply(&log.head(), &log.entries(2), 20_000, None).unwrap();
        assert_eq!(view.kt_maps.len(), KEPT_KT_MAPS);
        assert_eq!(view.kt_maps.last().map(|m| m.epoch), Some(19));
        // The first epochs are forgotten: the empty map is no answer.
        assert_eq!(view.kt_map_root(0, 0), None);
    }

    #[test]
    fn witness_policy_counts_distinct_valid_cosignatures() {
        use crate::sig::MlDsa65Key;
        let log_key = IdentityKey::generate().unwrap();
        let witnesses: Vec<MlDsa65Key> = (0..3).map(|_| MlDsa65Key::generate().unwrap()).collect();
        let keys: Vec<String> = witnesses.iter().map(|w| B64.encode(w.public())).collect();
        let head = LogHead { tree_size: 9, root: [3; 32], time_ms: 1, signature: vec![] };
        let cosign = |w: &MlDsa65Key, size: u64| CosignatureJson {
            witness: B64.encode(w.public()),
            time_ms: 77,
            signature: B64.encode(
                w.sign(&cosigned_message(&log_key.public(), size, &[3; 32], 77), COSIGNATURE_SIG_CONTEXT).unwrap(),
            ),
        };
        let policy = WitnessPolicy::new(&keys, 2).unwrap();
        let lk = log_key.public();
        assert!(policy.check(&lk, &head, &[cosign(&witnesses[0], 9)]).is_err());
        // The same witness twice counts once.
        assert!(policy.check(&lk, &head, &[cosign(&witnesses[0], 9), cosign(&witnesses[0], 9)]).is_err());
        // A cosignature of another size or by an unknown witness: ignored.
        let stranger = MlDsa65Key::generate().unwrap();
        assert!(policy.check(&lk, &head, &[cosign(&witnesses[0], 9), cosign(&witnesses[1], 8)]).is_err());
        assert!(policy.check(&lk, &head, &[cosign(&witnesses[0], 9), cosign(&stranger, 9)]).is_err());
        // Another log's head.
        let other_log = IdentityKey::generate().unwrap().public();
        assert!(policy.check(&other_log, &head, &[cosign(&witnesses[0], 9), cosign(&witnesses[1], 9)]).is_err());
        policy.check(&lk, &head, &[cosign(&witnesses[2], 9), cosign(&witnesses[0], 9)]).unwrap();
        assert!(WitnessPolicy::new(&keys, 4).is_err());
        WitnessPolicy::new(&[], 0).unwrap().check(&lk, &head, &[]).unwrap();
    }

    /// A feed checkpoint is trusted only with enough cosignatures; a fork
    /// signed with the feed key but refused by an honest witness has none,
    /// and against the cosigned head the verifier sees two roots for one
    /// size.
    #[test]
    fn feed_checkpoints_need_cosignatures_and_a_fork_is_detected() {
        use crate::checkpoint::CheckpointSigner;
        use crate::feed::{FeedProgress, FeedState, FeedVerifier};
        use crate::sig::MlDsa65Key;
        let signer = CheckpointSigner::new(MlDsa65Key::generate().unwrap());
        let feed_key = MlDsa65Public::from_bytes(&signer.public()).unwrap();
        let honest = MlDsa65Key::generate().unwrap();
        let cosign = |w: &MlDsa65Key, cp: &SignedCheckpoint| CosignatureJson {
            witness: B64.encode(w.public()),
            time_ms: 5,
            signature: B64.encode(w.sign(&feed_cosigned_message(cp, 5), FEED_COSIGNATURE_SIG_CONTEXT).unwrap()),
        };
        let policy = WitnessPolicy::new(&[B64.encode(honest.public())], 1).unwrap();
        let mut tree = ProofTree::new();
        for i in 0..4u64 {
            tree.push(crate::merkle::leaf_data_from_digest(i, &[1; 32], &[2; 32])).unwrap();
        }
        let cp = signer.sign(1, 0, 0, 4, tree.root(), 10).unwrap();
        let forked = signer.sign(1, 0, 0, 4, [7; 32], 11).unwrap();
        // None, a witness's cosignature of another checkpoint, a log head
        // cosignature by the same key, a stranger: not trusted.
        assert_eq!(policy.check_checkpoint(&cp, &[]), Err(CoreError::UntrustedKey));
        assert!(policy.check_checkpoint(&forked, &[cosign(&honest, &cp)]).is_err());
        let log_style = CosignatureJson {
            signature: B64.encode(honest.sign(&cosigned_message(&[0; 32], 4, &cp.root, 5), COSIGNATURE_SIG_CONTEXT).unwrap()),
            ..cosign(&honest, &cp)
        };
        assert!(policy.check_checkpoint(&cp, &[log_style]).is_err());
        let stranger = MlDsa65Key::generate().unwrap();
        assert!(policy.check_checkpoint(&cp, &[cosign(&stranger, &cp)]).is_err());
        let mut tampered = cosign(&honest, &cp);
        tampered.time_ms += 1;
        assert!(policy.check_checkpoint(&cp, &[tampered]).is_err());
        policy.check_checkpoint(&cp, &[cosign(&honest, &cp)]).unwrap();
        WitnessPolicy::default().check_checkpoint(&forked, &[]).unwrap();
        // Fewer than the threshold: one witness colluding on the fork, or
        // the same witness twice, is not two.
        let colluding = MlDsa65Key::generate().unwrap();
        let two = WitnessPolicy::new(&[B64.encode(honest.public()), B64.encode(colluding.public())], 2).unwrap();
        assert!(two.check_checkpoint(&forked, &[cosign(&colluding, &forked), cosign(&honest, &cp)]).is_err());
        assert!(two.check_checkpoint(&forked, &[cosign(&colluding, &forked), cosign(&colluding, &forked)]).is_err());
        two.check_checkpoint(&cp, &[cosign(&colluding, &cp), cosign(&honest, &cp)]).unwrap();

        // The cosigned head is trusted; the fork of the same size is then
        // an equivocation.
        let mut verifier = FeedVerifier::new(feed_key, FeedState::new(1), FeedProgress::default());
        assert_eq!(verifier.on_checkpoint(&cp.encode().unwrap(), 1), Ok(None));
        assert_eq!(verifier.on_checkpoint(&forked.encode().unwrap(), 1), Err(CoreError::MerkleMismatch));
    }
}

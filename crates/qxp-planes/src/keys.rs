//! Key files of the planes. One file per key, created with mode 0600 and
//! refused when readable by group or others. In production each plane
//! process only has access to its own files.
//!
//! | file              | plane   | content                                   |
//! |-------------------|---------|-------------------------------------------|
//! | `guichet.noise`   | Guichet | X25519 + ML-KEM-768 static key (Noise)    |
//! | `guichet.opaque`  | Guichet | OPAQUE server setup                       |
//! | `guichet.storage` | Guichet | key encrypting issuer keys at rest        |
//! | `guichet.failures`| Guichet | key of the login failure counter          |
//! | `guichet.pepper`  | Guichet | key of the hashed logins (never in the DB)|
//! | `poste.noise`     | Poste   | static key of the request plane           |
//! | `poste.checkpoint`| Poste   | ML-DSA-65 seed of the feed checkpoints    |
//! | `vitrine.log`     | Vitrine | SLH-DSA-SHA2-128s key of the log heads    |
//! | `vitrine.publish` | all     | bearer secret of every publication endpoint |
//! | `vitrine.release` | release | bearer secret limited to app releases and their delegation |

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::checkpoint::CheckpointSigner;
use qxp_core::noise::StaticKeys;
use qxp_core::opaque::ServerKeys;
use qxp_core::sig::{IdentityKey, MlDsa65Key};
use zeroize::Zeroizing;

use crate::{PlaneError, PlaneResult};

/// Largest key file accepted.
const MAX_KEY_FILE: u64 = 1 << 16;

fn read_or_create(
    dir: &Path,
    name: &str,
    create: bool,
    generate: impl FnOnce() -> PlaneResult<Zeroizing<Vec<u8>>>,
) -> PlaneResult<Zeroizing<Vec<u8>>> {
    let path = dir.join(name);
    match std::fs::metadata(&path) {
        Ok(meta) => {
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(PlaneError::KeyFile(name.to_owned(), "readable by group or others"));
            }
            if meta.len() > MAX_KEY_FILE {
                return Err(PlaneError::KeyFile(name.to_owned(), "too large"));
            }
            let mut file = std::fs::File::open(&path)?;
            let mut out = Zeroizing::new(Vec::new());
            file.read_to_end(&mut out)?;
            Ok(out)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            let bytes = generate()?;
            std::fs::create_dir_all(dir)?;
            // create_new: never overwrite a key created concurrently.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(bytes)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(PlaneError::KeyFile(name.to_owned(), "missing"))
        }
        Err(e) => Err(e.into()),
    }
}

pub fn secret32(dir: &Path, name: &str, create: bool) -> PlaneResult<Zeroizing<[u8; 32]>> {
    let bytes = read_or_create(dir, name, create, || {
        Ok(Zeroizing::new(qxp_core::kdf::random::<32>()?.to_vec()))
    })?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| PlaneError::KeyFile(name.to_owned(), "wrong length"))?;
    Ok(Zeroizing::new(arr))
}

fn noise(dir: &Path, name: &str, create: bool) -> PlaneResult<StaticKeys> {
    let bytes = read_or_create(dir, name, create, || Ok(StaticKeys::generate()?.secret_bytes()))?;
    StaticKeys::from_secret_bytes(&bytes).map_err(|_| PlaneError::KeyFile(name.to_owned(), "invalid"))
}

/// An SLH-DSA app release key (root or online) at `path`, drawn
/// when `create` and absent.
pub fn release_key(path: &Path, create: bool) -> PlaneResult<IdentityKey> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(PlaneError::State("release key file name"))?;
    let bytes = read_or_create(dir, name, create, || Ok(IdentityKey::generate()?.to_bytes()))?;
    IdentityKey::from_bytes(&bytes).map_err(|_| PlaneError::KeyFile(name.to_owned(), "invalid"))
}

/// Bearer secret of the Vitrine publication endpoint.
pub fn publish_secret(dir: &Path, create: bool) -> PlaneResult<Zeroizing<[u8; 32]>> {
    secret32(dir, "vitrine.publish", create)
}

/// Bearer secret accepted only for app artifacts and their release delegation.
pub fn release_publish_secret(dir: &Path, create: bool) -> PlaneResult<Zeroizing<[u8; 32]>> {
    secret32(dir, RELEASE_PUBLISH_FILE, create)
}

pub const RELEASE_PUBLISH_FILE: &str = "vitrine.release";

/// The release secret when its file exists. A key directory made before the
/// scoped credential has none: the Vitrine then accepts no release-scoped
/// request, and nothing is written into a directory that may be read-only.
pub fn release_publish_secret_if_present(dir: &Path) -> PlaneResult<Option<Zeroizing<[u8; 32]>>> {
    match std::fs::symlink_metadata(dir.join(RELEASE_PUBLISH_FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => release_publish_secret(dir, false).map(Some),
    }
}

/// Keys of the Guichet.
pub struct GuichetKeys {
    pub noise: StaticKeys,
    pub opaque: ServerKeys,
    pub storage: Zeroizing<[u8; 32]>,
    /// Key of the login failure counter (no clear login in that table).
    pub failures: Zeroizing<[u8; 32]>,
    /// Key of the hashed logins.
    pub pepper: Zeroizing<[u8; 32]>,
    pub publish: Zeroizing<[u8; 32]>,
}

impl GuichetKeys {
    pub fn load(dir: &Path, create: bool) -> PlaneResult<Self> {
        let opaque = read_or_create(dir, "guichet.opaque", create, || Ok(ServerKeys::generate().to_bytes()))?;
        Ok(Self {
            noise: noise(dir, "guichet.noise", create)?,
            opaque: ServerKeys::from_bytes(&opaque)
                .map_err(|_| PlaneError::KeyFile("guichet.opaque".into(), "invalid"))?,
            storage: secret32(dir, "guichet.storage", create)?,
            failures: secret32(dir, "guichet.failures", create)?,
            // Created by the first version that hashes logins, also when the
            // other keys exist already; the Guichet refuses to start when it
            // does not match the check value stored with the accounts.
            pepper: secret32(dir, "guichet.pepper", true)?,
            publish: publish_secret(dir, create)?,
        })
    }
}

/// Keys of the Poste.
pub struct PosteKeys {
    pub noise: StaticKeys,
    pub checkpoint: CheckpointSigner,
    /// The same checkpoint key, for channel heads (their own signature
    /// context and domain prefix).
    pub channel: qxp_core::channel::ChannelCheckpointSigner,
    pub publish: Zeroizing<[u8; 32]>,
}

impl PosteKeys {
    pub fn load(dir: &Path, create: bool) -> PlaneResult<Self> {
        let seed = secret32(dir, "poste.checkpoint", create)?;
        Ok(Self {
            noise: noise(dir, "poste.noise", create)?,
            checkpoint: CheckpointSigner::new(MlDsa65Key::from_seed(&seed)),
            channel: qxp_core::channel::ChannelCheckpointSigner::new(MlDsa65Key::from_seed(&seed)),
            publish: publish_secret(dir, create)?,
        })
    }
}

/// Keys of the Vitrine.
pub struct VitrineKeys {
    pub log: IdentityKey,
    pub publish: Zeroizing<[u8; 32]>,
    /// `None` in a key directory made before the scoped credential, until
    /// `qxp keygen` adds it.
    pub release_publish: Option<Zeroizing<[u8; 32]>>,
}

impl VitrineKeys {
    pub fn load(dir: &Path, create: bool) -> PlaneResult<Self> {
        let bytes = read_or_create(dir, "vitrine.log", create, || Ok(IdentityKey::generate()?.to_bytes()))?;
        Ok(Self {
            log: IdentityKey::from_bytes(&bytes).map_err(|_| PlaneError::KeyFile("vitrine.log".into(), "invalid"))?,
            publish: publish_secret(dir, create)?,
            release_publish: if create {
                Some(release_publish_secret(dir, true)?)
            } else {
                release_publish_secret_if_present(dir)?
            },
        })
    }
}

/// Public keys pinned by clients (runtime configuration;
/// delivered as validated JSON, never as script).
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PinnedKeys {
    pub guichet_static: String,
    pub poste_static: String,
    pub checkpoint_key: String,
    pub log_key: String,
}

impl PinnedKeys {
    #[must_use]
    pub fn new(guichet: &GuichetKeys, poste: &PosteKeys, vitrine: &VitrineKeys) -> Self {
        Self {
            guichet_static: B64.encode(guichet.noise.public().to_bytes()),
            poste_static: B64.encode(poste.noise.public().to_bytes()),
            checkpoint_key: B64.encode(poste.checkpoint.public()),
            log_key: B64.encode(vitrine.log.public()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `vitrine.release` comes from key creation only (`qxp keygen`). A
    /// deployment made before it, with its keys mounted read-only, still
    /// loads them, and reading never writes a secret into the directory.
    #[test]
    fn release_credential_is_created_only_when_keys_are_created() {
        let dir = std::env::temp_dir().join(format!("qxp-release-key-{}", hex(&qxp_core::kdf::random::<8>().unwrap())));
        let release = dir.join("vitrine.release");
        let first = VitrineKeys::load(&dir, true).unwrap();
        let general = std::fs::read(dir.join("vitrine.publish")).unwrap();
        assert_ne!(general, std::fs::read(&release).unwrap());
        assert_eq!(std::fs::metadata(&release).unwrap().permissions().mode() & 0o777, 0o600);

        std::fs::remove_file(&release).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let read_only = VitrineKeys::load(&dir, false);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let read_only = read_only.expect("a read-only key directory without vitrine.release loads");
        assert_eq!(first.log.public(), read_only.log.public());
        assert!(!release.exists());
        // Writable, reading still creates nothing.
        VitrineKeys::load(&dir, false).unwrap();
        assert!(!release.exists());

        // Key creation adds it and leaves the other keys alone.
        let created = VitrineKeys::load(&dir, true).unwrap();
        assert_eq!(first.log.public(), created.log.public());
        assert_eq!(std::fs::read(dir.join("vitrine.publish")).unwrap(), general);
        assert_eq!(std::fs::metadata(&release).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keys_are_created_once_private_and_reloaded() {
        let dir = std::env::temp_dir().join(format!("qxp-keys-{}", hex(&qxp_core::kdf::random::<8>().unwrap())));
        let a = PosteKeys::load(&dir, true).unwrap();
        let mode = std::fs::metadata(dir.join("poste.noise")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let b = PosteKeys::load(&dir, false).unwrap();
        assert_eq!(a.checkpoint.public(), b.checkpoint.public());
        assert_eq!(a.noise.public().to_bytes(), b.noise.public().to_bytes());

        // A key readable by others is refused.
        std::fs::set_permissions(dir.join("poste.noise"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(PosteKeys::load(&dir, false).is_err());
        // Missing keys are not created unless asked.
        assert!(VitrineKeys::load(&dir, false).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

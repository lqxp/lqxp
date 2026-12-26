//! Channel signing keys sealed to a passphrase: the offline root
//! (SLH-DSA-SHA2-128s) and the moderators (ML-DSA-44).
//!
//! ```text
//! "QXCK" ‖ version ‖ kind ‖ m_kib:u32 ‖ t:u32 ‖ p:u8 ‖ salt[16] ‖ nonce[24] ‖ public key ‖ sealed secret
//! ```
//!
//! The key-encryption key is Argon2id(passphrase, salt) with the costs in
//! the header; the secret (the root's encoded SLH-DSA key, a moderator's
//! 32-byte ML-DSA seed) is sealed with XChaCha20-Poly1305 under the whole
//! header as associated data, so the public key read without the
//! passphrase is the one the secret belongs to.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::sig::{IdentityKey, MlDsa44Key, MLDSA44_PK_LEN, SLHDSA_PK_LEN};
use crate::{kdf, CoreError, Result};

pub const KEY_FILE_MAGIC: &[u8; 4] = b"QXCK";
pub const KEY_FILE_VERSION: u8 = 1;
/// Fewer characters than this are refused when sealing.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// RFC 9106 §4, second recommended option (64 MiB, 3 passes, 4 lanes): it
/// also runs in a browser, where a moderator opens its key.
pub const DEFAULT_COSTS: KeyFileCosts = KeyFileCosts { m_kib: 65_536, t: 3, p: 4 };
/// Costs a file may ask for at most: opening never allocates more.
const MAX_M_KIB: u32 = 1 << 21;
const MAX_T: u32 = 16;
const MAX_P: u8 = 16;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 4 + 1 + 1 + 4 + 4 + 1 + SALT_LEN + NONCE_LEN;
const ROOT_SECRET_LEN: usize = 64;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFileCosts {
    pub m_kib: u32,
    pub t: u32,
    pub p: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyFileKind {
    Root = 1,
    Moderator = 2,
}

impl KeyFileKind {
    const fn public_len(self) -> usize {
        match self {
            Self::Root => SLHDSA_PK_LEN,
            Self::Moderator => MLDSA44_PK_LEN,
        }
    }

    const fn secret_len(self) -> usize {
        match self {
            Self::Root => ROOT_SECRET_LEN,
            Self::Moderator => 32,
        }
    }
}

/// A sealed key file, read without the passphrase.
pub struct KeyFile<'a> {
    pub kind: KeyFileKind,
    pub public: &'a [u8],
    costs: KeyFileCosts,
    header: &'a [u8],
    salt: &'a [u8],
    nonce: &'a [u8],
    sealed: &'a [u8],
}

fn kek(passphrase: &str, salt: &[u8], costs: KeyFileCosts) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(costs.m_kib, costs.t, u32::from(costs.p), Some(32)).map_err(|_| CoreError::Invalid)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .map_err(|_| CoreError::Invalid)?;
    Ok(key)
}

fn seal(kind: KeyFileKind, public: &[u8], secret: &[u8], passphrase: &str, costs: KeyFileCosts) -> Result<Vec<u8>> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(CoreError::Invalid);
    }
    let salt = kdf::random::<SALT_LEN>()?;
    let nonce = kdf::random::<NONCE_LEN>()?;
    let mut out = Vec::with_capacity(HEADER_LEN + public.len() + secret.len() + TAG_LEN);
    out.extend_from_slice(KEY_FILE_MAGIC);
    out.push(KEY_FILE_VERSION);
    out.push(kind as u8);
    out.extend_from_slice(&costs.m_kib.to_be_bytes());
    out.extend_from_slice(&costs.t.to_be_bytes());
    out.push(costs.p);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(public);
    let key = kek(passphrase, &salt, costs)?;
    let sealed = XChaCha20Poly1305::new((&*key).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: secret, aad: &out })
        .map_err(|_| CoreError::Invalid)?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Seals the channel root.
///
/// # Errors
/// A passphrase shorter than [`MIN_PASSPHRASE_CHARS`], invalid costs, or
/// the random generator.
pub fn seal_root(key: &IdentityKey, passphrase: &str, costs: KeyFileCosts) -> Result<Vec<u8>> {
    seal(KeyFileKind::Root, &key.public(), &key.to_bytes(), passphrase, costs)
}

/// Seals a moderator key.
///
/// # Errors
/// As [`seal_root`].
pub fn seal_moderator(key: &MlDsa44Key, passphrase: &str, costs: KeyFileCosts) -> Result<Vec<u8>> {
    seal(KeyFileKind::Moderator, &key.public(), key.seed(), passphrase, costs)
}

impl<'a> KeyFile<'a> {
    /// Reads the header.
    ///
    /// # Errors
    /// `Invalid` for anything but a whole version-1 file with costs within
    /// bounds.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let header = bytes.get(..HEADER_LEN).ok_or(CoreError::Invalid)?;
        if &header[..4] != KEY_FILE_MAGIC || header[4] != KEY_FILE_VERSION {
            return Err(CoreError::Invalid);
        }
        let kind = match header[5] {
            1 => KeyFileKind::Root,
            2 => KeyFileKind::Moderator,
            _ => return Err(CoreError::Invalid),
        };
        let costs = KeyFileCosts {
            m_kib: u32::from_be_bytes([header[6], header[7], header[8], header[9]]),
            t: u32::from_be_bytes([header[10], header[11], header[12], header[13]]),
            p: header[14],
        };
        if costs.m_kib > MAX_M_KIB || costs.t == 0 || costs.t > MAX_T || costs.p == 0 || costs.p > MAX_P {
            return Err(CoreError::Invalid);
        }
        let header_end = HEADER_LEN + kind.public_len();
        if bytes.len() != header_end + kind.secret_len() + TAG_LEN {
            return Err(CoreError::Invalid);
        }
        Ok(Self {
            kind,
            public: &bytes[HEADER_LEN..header_end],
            costs,
            header: &bytes[..header_end],
            salt: &header[15..15 + SALT_LEN],
            nonce: &header[15 + SALT_LEN..],
            sealed: &bytes[header_end..],
        })
    }

    fn open(&self, kind: KeyFileKind, passphrase: &str) -> Result<Zeroizing<Vec<u8>>> {
        if self.kind != kind {
            return Err(CoreError::Invalid);
        }
        let key = kek(passphrase, self.salt, self.costs)?;
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(XNonce::from_slice(self.nonce), Payload { msg: self.sealed, aad: self.header })
            .map(Zeroizing::new)
            .map_err(|_| CoreError::AuthFailed)
    }

    /// The root key.
    ///
    /// # Errors
    /// `AuthFailed` for a wrong passphrase or a changed file, `Invalid` for
    /// a moderator file.
    pub fn open_root(&self, passphrase: &str) -> Result<IdentityKey> {
        let key = IdentityKey::from_bytes(&self.open(KeyFileKind::Root, passphrase)?)?;
        if key.public()[..] != *self.public {
            return Err(CoreError::AuthFailed);
        }
        Ok(key)
    }

    /// A moderator key.
    ///
    /// # Errors
    /// As [`KeyFile::open_root`], `Invalid` for a root file.
    pub fn open_moderator(&self, passphrase: &str) -> Result<MlDsa44Key> {
        let secret = self.open(KeyFileKind::Moderator, passphrase)?;
        let seed: &[u8; 32] = secret.as_slice().try_into().map_err(|_| CoreError::Invalid)?;
        let key = MlDsa44Key::from_seed(seed);
        if key.public()[..] != *self.public {
            return Err(CoreError::AuthFailed);
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: KeyFileCosts = KeyFileCosts { m_kib: 64, t: 1, p: 1 };
    const PASS: &str = "correct horse battery staple";

    #[test]
    fn sealed_keys_open_only_with_their_passphrase_and_kind() {
        let root = IdentityKey::generate().unwrap();
        let file = seal_root(&root, PASS, CHEAP).unwrap();
        let read = KeyFile::decode(&file).unwrap();
        assert_eq!((read.kind, read.public), (KeyFileKind::Root, &root.public()[..]));
        assert_eq!(read.open_root(PASS).unwrap().public(), root.public());
        assert_eq!(read.open_root("correct horse battery stapler").err(), Some(CoreError::AuthFailed));
        assert_eq!(read.open_moderator(PASS).err(), Some(CoreError::Invalid));

        let moderator = MlDsa44Key::generate().unwrap();
        let file = seal_moderator(&moderator, PASS, CHEAP).unwrap();
        let read = KeyFile::decode(&file).unwrap();
        assert_eq!(read.open_moderator(PASS).unwrap().public(), moderator.public());
        assert_eq!(read.open_root(PASS).err(), Some(CoreError::Invalid));
    }

    #[test]
    fn changed_or_hostile_files_are_refused() {
        let file = seal_root(&IdentityKey::generate().unwrap(), PASS, CHEAP).unwrap();
        // Every byte is covered: header and public key as associated data.
        for i in [0, 4, 5, 15, 30, HEADER_LEN, HEADER_LEN + 31, file.len() - 1] {
            let mut changed = file.clone();
            changed[i] ^= 1;
            let opened = KeyFile::decode(&changed).and_then(|f| f.open_root(PASS));
            assert!(opened.is_err(), "byte {i}");
        }
        // Costs past the bounds are refused before any allocation.
        let mut greedy = file.clone();
        greedy[6..10].copy_from_slice(&(MAX_M_KIB + 1).to_be_bytes());
        assert_eq!(KeyFile::decode(&greedy).err(), Some(CoreError::Invalid));
        for bad in [&file[..file.len() - 1], &[file.as_slice(), &[0]].concat()[..], &[][..]] {
            assert_eq!(KeyFile::decode(bad).err(), Some(CoreError::Invalid));
        }
        assert!(seal_root(&IdentityKey::generate().unwrap(), "short", CHEAP).is_err());
    }
}

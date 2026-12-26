//! Signed index of the app releases: what the apps may
//! install, served by our server only.
//!
//! Two SLH-DSA-SHA2-128s keys, as in TUF's root and timestamp roles: an
//! offline root key, pinned in the apps, certifies an online key until a
//! date; the online key signs each index. A stolen build machine can sign
//! indexes until its delegation expires, never a new delegation.
//!
//! Format version 1, every integer big-endian:
//!
//! ```text
//! "QXRI" ‖ u8 1
//! delegation: online_key[32] ‖ u64 not_after_ms ‖ root signature[7 856]
//! body:       u64 seq ‖ u64 expires_ms ‖ u8 n ‖ min_version[n] ‖ u8 count ‖ count × artifact
//! artifact:   u8 platform ‖ u8 n ‖ version[n] ‖ u64 size ‖ sha512[64]
//! fields:     (u8 type ‖ u16 len ‖ value[len])*   none defined yet
//! online signature[7 856]
//! ```
//!
//! The root signs `"qxp/app-release-delegation/v1" ‖ root_key ‖ online_key
//! ‖ not_after_ms` (FIPS 205 context `"qxp.2 app release delegation"`); the
//! online key signs `"qxp/app-release/v1" ‖ everything before its
//! signature` (context `"qxp.2 app release"`). The encoding is canonical:
//! one index has one byte string, and decoding consumes it exactly.
//!
//! Installed apps must be able to read every later index, or they could
//! never update again. An artifact of a platform they do not know and a
//! field they do not know are skipped, still under the signature; both come
//! in increasing order of platform and type. What an old app must not
//! ignore needs a new format version instead. A format version 2 is served
//! at another address; `/app/index` serves version 1 for as long as version
//! 1 apps exist.
//!
//! Platform codes 9, 10 and 11 are reserved for the desktop installers
//! (Linux x86-64, Windows x86-64, macOS arm64), so that the installer an app
//! keeps can update itself later. Another processor gets a code of its own.
//! Nothing uses them yet.
//!
//! Each artifact is also logged as `LogEntry::AppRelease`; a client
//! installs only an artifact found in a witness-cosigned head
//! (`crate::update`).

use sha2::{Digest, Sha512};

use crate::sig::{verify_identity, IdentityKey, SLHDSA_PK_LEN, SLHDSA_SIG_LEN};
use crate::translog::{valid_version, version_at_least, MAX_VERSION_LEN};
use crate::{kdf, CoreError, Result};

pub const MAGIC: &[u8; 4] = b"QXRI";
pub const VERSION: u8 = 1;
pub const DELEGATION_CONTEXT: &[u8] = b"qxp/app-release-delegation/v1";
pub const DELEGATION_SIG_CONTEXT: &[u8] = b"qxp.2 app release delegation";
pub const INDEX_CONTEXT: &[u8] = b"qxp/app-release/v1";
pub const INDEX_SIG_CONTEXT: &[u8] = b"qxp.2 app release";
/// Most artifacts we put in one index (one per platform). Not a limit on
/// reading: a later index may hold more platforms.
pub const MAX_ARTIFACTS: usize = 16;
/// Largest artifact accepted: a desktop bundle is about 50 MB.
pub const MAX_ARTIFACT_SIZE: u64 = 512 * 1024 * 1024;
/// Largest index accepted.
pub const MAX_INDEX_LEN: usize = 64 * 1024;
pub const SHA512_LEN: usize = 64;

/// Where an artifact runs. The code is part of the signed index and of
/// the log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AppPlatform {
    LinuxX86_64,
    LinuxAarch64,
    WindowsX86_64,
    WindowsAarch64,
    MacosAarch64,
    MacosX86_64,
    AndroidArm64,
    AndroidX86_64,
}

impl AppPlatform {
    pub const ALL: [Self; 8] = [
        Self::LinuxX86_64,
        Self::LinuxAarch64,
        Self::WindowsX86_64,
        Self::WindowsAarch64,
        Self::MacosAarch64,
        Self::MacosX86_64,
        Self::AndroidArm64,
        Self::AndroidX86_64,
    ];

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::LinuxX86_64 => 1,
            Self::LinuxAarch64 => 2,
            Self::WindowsX86_64 => 3,
            Self::WindowsAarch64 => 4,
            Self::MacosAarch64 => 5,
            Self::MacosX86_64 => 6,
            Self::AndroidArm64 => 7,
            Self::AndroidX86_64 => 8,
        }
    }

    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.code() == code)
    }

    /// Name used on the command line and in artifact file names.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
            Self::WindowsX86_64 => "windows-x86_64",
            Self::WindowsAarch64 => "windows-aarch64",
            Self::MacosAarch64 => "macos-aarch64",
            Self::MacosX86_64 => "macos-x86_64",
            Self::AndroidArm64 => "android-arm64",
            Self::AndroidX86_64 => "android-x86_64",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }
}

/// SHA-512 of an artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactDigest(pub [u8; SHA512_LEN]);

impl ArtifactDigest {
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha512::digest(bytes).into())
    }

    /// Constant-time comparison: the expected digest is public, but the
    /// habit costs nothing.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        kdf::ct_eq(&self.0, &other.0)
    }
}

/// One installable file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub platform: AppPlatform,
    pub version: String,
    pub size: u64,
    pub sha512: ArtifactDigest,
}

/// The online key and how long the root vouches for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub online_key: [u8; SLHDSA_PK_LEN],
    pub not_after_ms: u64,
    pub root_signature: Vec<u8>,
}

impl Delegation {
    #[must_use]
    pub fn signed_message(root_key: &[u8; SLHDSA_PK_LEN], online_key: &[u8; SLHDSA_PK_LEN], not_after_ms: u64) -> Vec<u8> {
        let mut out = DELEGATION_CONTEXT.to_vec();
        out.extend_from_slice(root_key);
        out.extend_from_slice(online_key);
        out.extend_from_slice(&not_after_ms.to_be_bytes());
        out
    }

    /// Offline ceremony: the root certifies `online_key` until
    /// `not_after_ms`.
    pub fn sign(root: &IdentityKey, online_key: [u8; SLHDSA_PK_LEN], not_after_ms: u64) -> Result<Self> {
        let message = Self::signed_message(&root.public(), &online_key, not_after_ms);
        Ok(Self {
            online_key,
            not_after_ms,
            root_signature: root.sign(&message, DELEGATION_SIG_CONTEXT)?,
        })
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.online_key.to_vec();
        out.extend_from_slice(&self.not_after_ms.to_be_bytes());
        out.extend_from_slice(&self.root_signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { bytes, pos: 0 };
        let delegation = Self::read(&mut r)?;
        r.finish()?;
        Ok(delegation)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            online_key: r.array()?,
            not_after_ms: r.u64()?,
            root_signature: r.take(SLHDSA_SIG_LEN)?.to_vec(),
        })
    }

    pub(crate) fn verify(&self, root_key: &[u8; SLHDSA_PK_LEN]) -> Result<()> {
        verify_identity(
            root_key,
            &Self::signed_message(root_key, &self.online_key, self.not_after_ms),
            DELEGATION_SIG_CONTEXT,
            &self.root_signature,
        )
    }
}

/// What the online key signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexBody {
    /// Grows with every index; a client refuses a lower one (rollback).
    pub seq: u64,
    /// A client refuses the index after this (freeze).
    pub expires_ms: u64,
    /// Older installs must update before anything else.
    pub min_version: String,
    pub artifacts: Vec<Artifact>,
}

impl IndexBody {
    /// What a signer checks; [`Self::read`] holds the platforms it knows to
    /// the same rules.
    fn check(&self) -> Result<()> {
        if !valid_version(&self.min_version) || self.artifacts.is_empty() || self.artifacts.len() > MAX_ARTIFACTS {
            return Err(CoreError::Invalid);
        }
        for (i, a) in self.artifacts.iter().enumerate() {
            if !valid_version(&a.version) || !valid_size(a.size) {
                return Err(CoreError::Invalid);
            }
            // One artifact per platform, in code order: one encoding.
            if i > 0 && self.artifacts[i - 1].platform >= a.platform {
                return Err(CoreError::Invalid);
            }
        }
        Ok(())
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<()> {
        self.check()?;
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.expires_ms.to_be_bytes());
        write_version(out, &self.min_version)?;
        out.push(u8::try_from(self.artifacts.len()).map_err(|_| CoreError::Invalid)?);
        for a in &self.artifacts {
            out.push(a.platform.code());
            write_version(out, &a.version)?;
            out.extend_from_slice(&a.size.to_be_bytes());
            out.extend_from_slice(&a.sha512.0);
        }
        Ok(())
    }

    /// The body, and whether it holds a platform unknown here.
    fn read(r: &mut Reader<'_>) -> Result<(Self, bool)> {
        let seq = r.u64()?;
        let expires_ms = r.u64()?;
        let min_version = r.version()?;
        let count = usize::from(r.u8()?);
        if count == 0 {
            return Err(CoreError::Invalid);
        }
        let mut artifacts = Vec::with_capacity(count.min(MAX_ARTIFACTS));
        let (mut last, mut unknown) = (None, false);
        for _ in 0..count {
            // One artifact per platform, in code order: one encoding.
            let code = r.u8()?;
            if last.is_some_and(|last| last >= code) {
                return Err(CoreError::Invalid);
            }
            last = Some(code);
            let Some(platform) = AppPlatform::from_code(code) else {
                let version_len = usize::from(r.u8()?);
                r.take(version_len + 8 + SHA512_LEN)?;
                unknown = true;
                continue;
            };
            let artifact = Artifact {
                platform,
                version: r.version()?,
                size: r.u64()?,
                sha512: ArtifactDigest(r.array()?),
            };
            if !valid_size(artifact.size) {
                return Err(CoreError::Invalid);
            }
            artifacts.push(artifact);
        }
        let body = Self {
            seq,
            expires_ms,
            min_version,
            artifacts,
        };
        Ok((body, unknown))
    }

    /// The artifact of `platform`, if any.
    #[must_use]
    pub fn artifact(&self, platform: AppPlatform) -> Option<&Artifact> {
        self.artifacts.iter().find(|a| a.platform == platform)
    }
}

/// A decoded index, signatures not yet checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIndex {
    pub delegation: Delegation,
    pub body: IndexBody,
    pub signature: Vec<u8>,
    /// Bytes the online key signed (without the context prefix).
    signed: Vec<u8>,
    skipped: bool,
}

/// Why an index was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IndexFault {
    /// Malformed or unknown format version.
    Invalid,
    /// The root did not sign the delegation, or the online key did not
    /// sign the index.
    BadSignature,
    /// The delegation of the online key has expired.
    DelegationExpired,
    /// The index has expired (a server freezing the client on old data).
    Expired,
    /// An artifact below the index's own minimum version.
    BelowMinimum,
}

impl SignedIndex {
    /// Signs `body` with the online key under `delegation`.
    pub fn sign(online: &IdentityKey, delegation: Delegation, body: IndexBody) -> Result<Vec<u8>> {
        if online.public() != delegation.online_key {
            return Err(CoreError::UntrustedKey);
        }
        let mut out = MAGIC.to_vec();
        out.push(VERSION);
        out.extend_from_slice(&delegation.encode());
        body.write(&mut out)?;
        let mut message = INDEX_CONTEXT.to_vec();
        message.extend_from_slice(&out);
        out.extend_from_slice(&online.sign(&message, INDEX_SIG_CONTEXT)?);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_INDEX_LEN || bytes.len() < 5 || &bytes[..4] != MAGIC {
            return Err(CoreError::Invalid);
        }
        if bytes[4] != VERSION {
            return Err(CoreError::Unsupported);
        }
        let mut r = Reader { bytes, pos: 5 };
        let delegation = Delegation::read(&mut r)?;
        let (body, mut skipped) = IndexBody::read(&mut r)?;
        let signed_len = bytes.len().checked_sub(SLHDSA_SIG_LEN).ok_or(CoreError::Invalid)?;
        let mut last = None;
        while r.pos < signed_len {
            let kind = r.u8()?;
            if last.is_some_and(|last| last >= kind) {
                return Err(CoreError::Invalid);
            }
            last = Some(kind);
            let len = u16::from_be_bytes(r.array()?);
            r.take(usize::from(len))?;
            skipped = true;
        }
        // Past `signed_len`, there is no whole signature left.
        let signature = r.take(SLHDSA_SIG_LEN)?.to_vec();
        r.finish()?;
        Ok(Self {
            delegation,
            body,
            signature,
            signed: bytes[..signed_len].to_vec(),
            skipped,
        })
    }

    /// Checks the signature chain from the pinned root key and both
    /// expiries at `now_ms`.
    pub fn verify(&self, root_key: &[u8; SLHDSA_PK_LEN], now_ms: u64) -> core::result::Result<(), IndexFault> {
        self.delegation.verify(root_key).map_err(|_| IndexFault::BadSignature)?;
        let mut message = INDEX_CONTEXT.to_vec();
        message.extend_from_slice(&self.signed);
        verify_identity(&self.delegation.online_key, &message, INDEX_SIG_CONTEXT, &self.signature)
            .map_err(|_| IndexFault::BadSignature)?;
        if now_ms > self.delegation.not_after_ms {
            return Err(IndexFault::DelegationExpired);
        }
        if now_ms > self.body.expires_ms {
            return Err(IndexFault::Expired);
        }
        if self.body.artifacts.iter().any(|a| !version_at_least(&a.version, &self.body.min_version)) {
            return Err(IndexFault::BelowMinimum);
        }
        Ok(())
    }

    /// Whether the index holds a platform or a field unknown here. An app
    /// does not mind; whoever publishes the index must know all of it.
    #[must_use]
    pub fn has_unknown(&self) -> bool {
        self.skipped
    }

    /// SHA-256 of the signed bytes: two indexes with one `seq` and another
    /// digest are a split view.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        kdf::sha256(&[INDEX_CONTEXT, &self.signed])
    }

    /// Key id logged with each artifact: SHA-256 of the online key.
    #[must_use]
    pub fn online_key_id(&self) -> [u8; 32] {
        kdf::sha256(&[&self.delegation.online_key])
    }
}

/// Whether `a` is a strictly newer release than `b`.
#[must_use]
pub fn version_newer(a: &str, b: &str) -> bool {
    version_at_least(a, b) && !version_at_least(b, a)
}

fn valid_size(size: u64) -> bool {
    size != 0 && size <= MAX_ARTIFACT_SIZE
}

fn write_version(out: &mut Vec<u8>, version: &str) -> Result<()> {
    if !valid_version(version) {
        return Err(CoreError::Invalid);
    }
    out.push(u8::try_from(version.len()).map_err(|_| CoreError::Invalid)?);
    out.extend_from_slice(version.as_bytes());
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(CoreError::Invalid)?;
        let slice = self.bytes.get(self.pos..end).ok_or(CoreError::Invalid)?;
        self.pos = end;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| CoreError::Invalid)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn version(&mut self) -> Result<String> {
        let len = usize::from(self.u8()?);
        if len > MAX_VERSION_LEN {
            return Err(CoreError::Invalid);
        }
        let text = std::str::from_utf8(self.take(len)?).map_err(|_| CoreError::Invalid)?;
        if !valid_version(text) {
            return Err(CoreError::Invalid);
        }
        Ok(text.to_owned())
    }

    fn finish(&self) -> Result<()> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(CoreError::Invalid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(seq: u64) -> IndexBody {
        IndexBody {
            seq,
            expires_ms: 2_000,
            min_version: "1.0.0".into(),
            artifacts: vec![
                Artifact {
                    platform: AppPlatform::LinuxX86_64,
                    version: "1.2.0".into(),
                    size: 10,
                    sha512: ArtifactDigest::of(b"linux"),
                },
                Artifact {
                    platform: AppPlatform::AndroidArm64,
                    version: "1.2.0".into(),
                    size: 11,
                    sha512: ArtifactDigest::of(b"android"),
                },
            ],
        }
    }

    #[test]
    fn index_round_trips_and_verifies_from_the_root() {
        let root = IdentityKey::generate().unwrap();
        let online = IdentityKey::generate().unwrap();
        let delegation = Delegation::sign(&root, online.public(), 5_000).unwrap();
        let bytes = SignedIndex::sign(&online, delegation.clone(), body(3)).unwrap();
        let index = SignedIndex::decode(&bytes).unwrap();
        assert_eq!(index.body, body(3));
        index.verify(&root.public(), 1_000).unwrap();
        assert_eq!(Delegation::decode(&delegation.encode()).unwrap(), delegation);

        assert_eq!(index.verify(&online.public(), 1_000), Err(IndexFault::BadSignature));
        assert_eq!(index.verify(&root.public(), 2_001), Err(IndexFault::Expired));
        assert_eq!(index.verify(&root.public(), 5_001), Err(IndexFault::DelegationExpired));
        // Any flipped byte is refused, by the decoder or a signature.
        for pos in [4, 6, 40, 7_900, 7_905, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[pos] ^= 1;
            assert!(SignedIndex::decode(&bad).map_or(true, |i| i.verify(&root.public(), 1_000).is_err()), "byte {pos}");
        }
        // Trailing or missing bytes.
        let mut long = bytes.clone();
        long.push(0);
        assert!(SignedIndex::decode(&long).is_err());
        assert!(SignedIndex::decode(&bytes[..bytes.len() - 1]).is_err());

        // A key the root never certified cannot sign under the delegation.
        let thief = IdentityKey::generate().unwrap();
        assert!(SignedIndex::sign(&thief, delegation.clone(), body(3)).is_err());
        let forged = Delegation { online_key: thief.public(), ..delegation };
        let bytes = SignedIndex::sign(&thief, forged, body(4)).unwrap();
        assert_eq!(SignedIndex::decode(&bytes).unwrap().verify(&root.public(), 1_000), Err(IndexFault::BadSignature));
    }

    #[test]
    fn index_rules_are_enforced_on_both_sides() {
        let root = IdentityKey::generate().unwrap();
        let online = IdentityKey::generate().unwrap();
        let delegation = Delegation::sign(&root, online.public(), 5_000).unwrap();
        let mut dup = body(1);
        dup.artifacts[1].platform = AppPlatform::LinuxX86_64;
        assert!(SignedIndex::sign(&online, delegation.clone(), dup).is_err());
        let mut unordered = body(1);
        unordered.artifacts.reverse();
        assert!(SignedIndex::sign(&online, delegation.clone(), unordered).is_err());
        let mut huge = body(1);
        huge.artifacts[0].size = MAX_ARTIFACT_SIZE + 1;
        assert!(SignedIndex::sign(&online, delegation.clone(), huge).is_err());
        let mut empty = body(1);
        empty.artifacts.clear();
        assert!(SignedIndex::sign(&online, delegation.clone(), empty).is_err());

        let mut low = body(1);
        low.min_version = "1.3.0".into();
        let bytes = SignedIndex::sign(&online, delegation, low).unwrap();
        assert_eq!(SignedIndex::decode(&bytes).unwrap().verify(&root.public(), 1_000), Err(IndexFault::BelowMinimum));

        let mut v2 = bytes.clone();
        v2[4] = 2;
        assert_eq!(SignedIndex::decode(&v2), Err(CoreError::Unsupported));
    }

    /// An index as a later release tool may sign it: `body`, then the
    /// artifacts of `later` (platforms unknown here), then `fields`.
    fn later_index(online: &IdentityKey, delegation: &Delegation, body: &IndexBody, later: &[(u8, &str, u64)], fields: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        body.write(&mut raw).unwrap();
        raw[16 + 1 + body.min_version.len()] += u8::try_from(later.len()).unwrap();
        for (platform, version, size) in later {
            raw.extend_from_slice(&[*platform, u8::try_from(version.len()).unwrap()]);
            raw.extend_from_slice(version.as_bytes());
            raw.extend_from_slice(&size.to_be_bytes());
            raw.extend_from_slice(&[7; SHA512_LEN]);
        }
        let mut out = [&MAGIC[..], &[VERSION], &delegation.encode(), &raw, fields].concat();
        let signature = online.sign(&[INDEX_CONTEXT, &out].concat(), INDEX_SIG_CONTEXT).unwrap();
        out.extend_from_slice(&signature);
        out
    }

    #[test]
    fn what_a_later_release_adds_is_skipped_under_the_same_signature() {
        let root = IdentityKey::generate().unwrap();
        let online = IdentityKey::generate().unwrap();
        let delegation = Delegation::sign(&root, online.public(), 5_000).unwrap();
        let index = |body: &IndexBody, later: &[(u8, &str, u64)], fields: &[u8]| later_index(&online, &delegation, body, later, fields);
        let field = [1, 0, 3, b'n', b'e', b'w'];

        // Nothing new: the bytes are those of version 1 as it was.
        assert_eq!(SignedIndex::decode(&index(&body(3), &[], &[])).unwrap().body, body(3));
        // A new platform with its own rules on versions and sizes, more of
        // them than we know, a new field: ours reads as before.
        let many: Vec<(u8, &str, u64)> = (9..=60).map(|p| (p, "0.1", MAX_ARTIFACT_SIZE + 1)).collect();
        for (later, fields) in [(&many[..1], &[][..]), (&many[..], &[]), (&[], &field), (&many[..1], &field)] {
            let bytes = index(&body(3), later, fields);
            let read = SignedIndex::decode(&bytes).unwrap();
            assert_eq!(read.body, body(3));
            read.verify(&root.public(), 1_000).unwrap();
            assert_eq!(read.verify(&root.public(), 2_001), Err(IndexFault::Expired));
            // The signature covers what was skipped, and so does the digest.
            for back in [1, 4, 40] {
                let mut bad = bytes.clone();
                let at = bytes.len() - SLHDSA_SIG_LEN - back;
                bad[at] ^= 1;
                if let Ok(bad) = SignedIndex::decode(&bad) {
                    assert_eq!(bad.verify(&root.public(), 1_000), Err(IndexFault::BadSignature), "{back} bytes before the signature");
                    assert_ne!(bad.digest(), read.digest());
                }
            }
        }

        // One encoding still: platforms and fields in order, once, whole.
        for (later, fields) in [
            (&[(9, "1.2.0", 1), (9, "1.2.0", 1)][..], &[][..]),
            (&[(10, "1.2.0", 1), (9, "1.2.0", 1)], &[]),
            (&[(1, "1.2.0", 1)], &[]),
            (&[], &[1, 0, 0, 1, 0, 0]),
            (&[], &[2, 0, 0, 1, 0, 0]),
            (&[], &[1, 0, 4, b'n', b'e', b'w']),
            (&[], &[1]),
        ] {
            assert_eq!(SignedIndex::decode(&index(&body(3), later, fields)), Err(CoreError::Invalid), "{later:?} {fields:?}");
        }
        // Beside new things, a known platform is held to the same rules.
        let mut low = body(3);
        low.min_version = "1.3.0".into();
        assert_eq!(SignedIndex::decode(&index(&low, &many, &field)).unwrap().verify(&root.public(), 1_000), Err(IndexFault::BelowMinimum));
        let known = index(&body(3), &many[..1], &field);
        let size_at = 5 + 32 + 8 + SLHDSA_SIG_LEN + 16 + 6 + 1 + 1 + 6;
        let mut empty = known.clone();
        empty[size_at..size_at + 8].fill(0);
        assert_eq!(SignedIndex::decode(&empty), Err(CoreError::Invalid), "a size of 0 for a platform we know");
        let mut huge = known;
        huge[size_at] = 1;
        assert_eq!(SignedIndex::decode(&huge), Err(CoreError::Invalid));
    }

    #[test]
    fn newer_versions() {
        assert!(version_newer("1.2.4", "1.2.3"));
        assert!(version_newer("1.2.3", "1.2.3-rc.1"));
        assert!(!version_newer("1.2.3", "1.2.3"));
        assert!(!version_newer("1.2.3-rc.2", "1.2.3-rc.1"));
        assert!(!version_newer("1.2.2", "1.2.3"));
        assert!(!version_newer("junk", "1.0.0"));
    }

    #[test]
    fn platform_codes_are_stable() {
        for p in AppPlatform::ALL {
            assert_eq!(AppPlatform::from_code(p.code()), Some(p));
            assert_eq!(AppPlatform::from_name(p.name()), Some(p));
        }
        assert_eq!(AppPlatform::from_code(0), None);
        assert_eq!(AppPlatform::from_code(9), None);
    }
}

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::BundleError;
use crate::kdf;

/// One chunk is one large Poste object.
pub const CHUNK_CLASS: u8 = qxp_wire::body::OBJECT_CLASS_LARGE;
pub const CHUNK_LEN: usize = qxp_wire::body::OBJECT_LARGE_LEN;
pub const TAG_LEN: usize = 16;
/// Plaintext bytes per chunk (one STREAM segment).
pub const SEGMENT_LEN: usize = CHUNK_LEN - TAG_LEN;
/// Objects of one bundle over all replicas, as for attachments: a 14 MB
/// ratchet tree is 241 chunks, so a single replica holds a tree of about
/// 120 MB.
pub const MAX_CHUNKS: u32 = 2_048;
pub const MAX_BUNDLE_LEN: usize = MAX_CHUNKS as usize * SEGMENT_LEN;
/// Reads of one chunk.
pub const MAX_CHUNK_READS: u16 = 64;
/// Longest object lifetime the Poste accepts.
pub const MAX_TTL_HOURS: u16 = 168;

/// What the bundle carries. A receiver that expects a Welcome refuses a
/// commit even under a valid key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BundleKind {
    Commit,
    Welcome,
    RatchetTree,
    /// A message among the user's own devices (device enrolment payloads).
    Household,
    /// Add proposals a commit references.
    Proposals,
    /// The ban list and mutes a joiner needs ([`crate::group::snapshot`]).
    GroupSnapshot,
    /// A KeyPackage offered from outside the group (a device restored from
    /// the recovery words asking to be added back).
    KeyPackage,
    /// Address book, settings and recent history for a new device of the
    /// household.
    History,
}

impl BundleKind {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Commit => 1,
            Self::Welcome => 2,
            Self::RatchetTree => 3,
            Self::Household => 4,
            Self::Proposals => 5,
            Self::GroupSnapshot => 6,
            Self::KeyPackage => 7,
            Self::History => 8,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, BundleError> {
        match v {
            1 => Ok(Self::Commit),
            2 => Ok(Self::Welcome),
            3 => Ok(Self::RatchetTree),
            4 => Ok(Self::Household),
            5 => Ok(Self::Proposals),
            6 => Ok(Self::GroupSnapshot),
            7 => Ok(Self::KeyPackage),
            8 => Ok(Self::History),
            _ => Err(BundleError::UnknownKind),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManifestVersion {
    V1,
}

impl ManifestVersion {
    pub const CURRENT: Self = Self::V1;

    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, BundleError> {
        match v {
            1 => Ok(Self::V1),
            _ => Err(BundleError::UnsupportedVersion),
        }
    }
}

/// Number of independently keyed copies (1..=16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplicaCount(u8);

impl ReplicaCount {
    pub const ONE: Self = Self(1);
    pub const STANDARD_MAX: Self = Self(4);
    pub const MAXIMAL_MAX: Self = Self(16);

    pub fn new(n: u8) -> Result<Self, BundleError> {
        if (1..=Self::MAXIMAL_MAX.0).contains(&n) {
            Ok(Self(n))
        } else {
            Err(BundleError::BadReplica)
        }
    }

    /// `max(1, min(recipients, max, ⌊MAX_CHUNKS / chunks⌋))`.
    #[must_use]
    pub fn for_recipients(recipients: u32, chunks: ChunkCount, max: Self) -> Self {
        let by_chunks = MAX_CHUNKS / u32::from(chunks.get());
        let r = recipients.min(u32::from(max.0)).min(by_chunks).max(1);
        // r <= max.0 <= 16
        Self(r as u8)
    }

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    pub fn indices(self) -> impl Iterator<Item = ReplicaIndex> {
        (0..self.0).map(ReplicaIndex)
    }

    /// Recipients on `replica` when position `p` reads replica `p mod R`.
    #[must_use]
    pub fn members(self, recipients: u32, replica: ReplicaIndex) -> u32 {
        let r = u32::from(self.0);
        recipients / r + u32::from(u32::from(replica.0) < recipients % r)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReplicaIndex(u8);

impl ReplicaIndex {
    #[must_use]
    pub const fn new(i: u8) -> Self {
        Self(i)
    }

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Chunks of one replica: Padmé-rounded, so the Poste learns the length to
/// within about 12 %.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkCount(u16);

impl ChunkCount {
    pub fn for_len(len: usize) -> Result<Self, BundleError> {
        if len == 0 {
            return Err(BundleError::Malformed);
        }
        if len > MAX_BUNDLE_LEN {
            return Err(BundleError::TooLarge);
        }
        let n = u32::try_from(len.div_ceil(SEGMENT_LEN)).map_err(|_| BundleError::TooLarge)?;
        // padme(n) <= MAX_CHUNKS for n <= MAX_CHUNKS
        Ok(Self(padme(n) as u16))
    }

    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    #[must_use]
    pub const fn last(self) -> u16 {
        self.0 - 1
    }
}

/// Padmé rounding (Nikitin et al., "Reducing Metadata Leakage from
/// Encrypted Files and Communication with PURBs", PETS 2019):
/// at most `O(log log n)` bits of `n` survive.
#[must_use]
pub fn padme(n: u32) -> u32 {
    if n < 2 {
        return n;
    }
    let e = n.ilog2();
    let s = e.ilog2() + 1;
    let mask = (1u32 << (e - s)) - 1;
    (n + mask) & !mask
}

/// Reads allowed per chunk for `members` recipients of one replica: twice
/// the count for one retry each, rounded up to a power of two so that it
/// gives the count only to within a factor of two.
#[must_use]
pub fn reads_per_chunk(members: u32) -> u32 {
    (2 * members.max(1)).next_power_of_two()
}

/// Hour after which no chunk is served and the manifest is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExpiryHour(u32);

impl ExpiryHour {
    /// The hour the Poste rounds an object of `ttl_hours` up to.
    pub fn after(now_ms: u64, ttl_hours: u16) -> Result<Self, BundleError> {
        if ttl_hours == 0 || ttl_hours > MAX_TTL_HOURS {
            return Err(BundleError::BadExpiry);
        }
        let ms = now_ms.saturating_add(u64::from(ttl_hours) * 3_600_000);
        u32::try_from(ms.div_ceil(3_600_000)).map(Self).map_err(|_| BundleError::BadExpiry)
    }

    #[must_use]
    pub const fn from_hours(h: u32) -> Self {
        Self(h)
    }

    #[must_use]
    pub const fn hours(self) -> u32 {
        self.0
    }

    #[must_use]
    pub fn passed(self, now_ms: u64) -> bool {
        now_ms > u64::from(self.0) * 3_600_000
    }
}

/// Fresh per bundle; every key, id and capability derives from it.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BundleKey([u8; 32]);

impl BundleKey {
    pub fn generate() -> Result<Self, BundleError> {
        kdf::random().map(Self).map_err(|_| BundleError::Random)
    }

    #[must_use]
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BundleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BundleKey(..)")
    }
}

/// Sender-only seed of the delete capabilities: recipients hold the bundle
/// key, so they must not be able to delete a replica another one reads.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DeleteSeed([u8; 32]);

impl DeleteSeed {
    pub fn generate() -> Result<Self, BundleError> {
        kdf::random().map(Self).map_err(|_| BundleError::Random)
    }

    #[must_use]
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for DeleteSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeleteSeed(..)")
    }
}

/// SHA-256 of the whole content. It sits in the manifest, which travels
/// in a signed MLS message or a sealed pairing object, so a sender cannot
/// give different replicas different content (a fork of the group).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    #[must_use]
    pub fn of(content: &[u8]) -> Self {
        Self(kdf::sha256(&[b"qxp/bundle/v1/hash", content]))
    }

    #[must_use]
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        kdf::ct_eq(&self.0, &other.0)
    }
}

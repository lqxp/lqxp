//! Values of the attachment format. They stay inside the core: the file key
//! is a secret that never crosses the WebAssembly boundary, so none of this
//! belongs in `model`, whose types generate the TypeScript.

use qxp_wire::body::{OBJECT_CLASS_LARGE, OBJECT_CLASS_SMALL, OBJECT_LARGE_LEN, OBJECT_SMALL_LEN};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::AttachmentError;
use crate::kdf;
pub use crate::model::FileKind;

/// ChaCha20-Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Hash of the next segment, at the end of every segment.
pub const LINK_LEN: usize = 32;
/// Largest plaintext of one file, 100 MB.
pub const MAX_FILE_LEN: u64 = 100_000_000;
/// Bound on the chunk count of a manifest: 100 MB is 1 685 large segments,
/// 1 728 once padded.
pub const MAX_CHUNKS: u32 = 2_048;
/// Attachments are erased from the server after 7 days, like messages.
pub const MAX_TTL_HOURS: u8 = 168;
/// Lifetime of an avatar object (one object read by every contact, kept
/// a week and put again before it expires; the Poste allows 168 hours for
/// objects of at most 64 reads).
pub const AVATAR_TTL_HOURS: u32 = 168;
const HOUR_MS: u64 = 3_600_000;

/// Root secret of one file, fresh from the OS CSPRNG for every file and
/// never reused. The STREAM key, object ids and read capabilities all
/// derive from it under distinct HKDF labels.
pub struct FileKey(Zeroizing<[u8; 32]>);

impl FileKey {
    pub fn generate() -> Result<Self, AttachmentError> {
        Ok(Self(Zeroizing::new(kdf::random().map_err(|_| AttachmentError::Random)?)))
    }

    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FileKey(..)")
    }
}

/// Sender-only secret behind the delete capabilities of a file's chunks.
/// It is not in the manifest, so recipients can read chunks but never
/// delete them.
pub struct DeleteSeed(Zeroizing<[u8; 32]>);

impl DeleteSeed {
    pub fn generate() -> Result<Self, AttachmentError> {
        Ok(Self(Zeroizing::new(kdf::random().map_err(|_| AttachmentError::Random)?)))
    }

    /// Restores a seed from the sender's transfer record.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for DeleteSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeleteSeed(..)")
    }
}

/// Position of a chunk in its file; it is the STREAM counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkIndex(u32);

impl ChunkIndex {
    #[must_use]
    pub const fn new(index: u32) -> Self {
        Self(index)
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Number of chunks of a file, `1..=MAX_CHUNKS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkCount(u32);

impl ChunkCount {
    pub fn new(count: u32) -> Result<Self, AttachmentError> {
        if (1..=MAX_CHUNKS).contains(&count) {
            Ok(Self(count))
        } else {
            Err(AttachmentError::TooLarge)
        }
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    #[must_use]
    pub fn last(self) -> ChunkIndex {
        ChunkIndex(self.0 - 1)
    }

    pub fn indices(self) -> impl DoubleEndedIterator<Item = ChunkIndex> {
        (0..self.0).map(ChunkIndex)
    }
}

/// Padmé (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files
/// and Communication with PURBs", PoPETs 2019): rounds `n` up so that
/// only O(log log n) bits of it remain, at most 12 % more.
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

/// Each segment ends with the hash of the next one and the manifest holds
/// the first, so every chunk is checked against what the sender committed
/// to before it is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManifestVersion {
    V1,
}

impl ManifestVersion {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, AttachmentError> {
        match v {
            1 => Ok(Self::V1),
            _ => Err(AttachmentError::UnsupportedVersion),
        }
    }
}

/// Longest video or audio duration a manifest may announce, one day.
pub const MAX_MEDIA_DURATION_MS: u32 = 86_400_000;

/// What the sender says about a video, an audio file or a voice memo, so
/// the conversation can show it before the file is fetched. Untrusted:
/// a voice memo's duration is checked against its frames once fetched.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MediaInfo {
    duration_ms: u32,
    waveform: Vec<u8>,
}

impl MediaInfo {
    /// # Errors
    /// `BadMedia` for a zero duration, one past a day (15 minutes for a
    /// voice memo), a waveform on another kind than `Voice`, or a voice
    /// memo whose duration is not whole frames or whose waveform is empty
    /// or longer than 64 samples or than its frames; `BadMedia` too for a
    /// kind that has no duration.
    pub fn new(kind: FileKind, duration_ms: u32, waveform: Vec<u8>) -> Result<Self, AttachmentError> {
        let info = Self { duration_ms, waveform };
        info.check(kind)?;
        Ok(info)
    }

    pub(crate) fn check(&self, kind: FileKind) -> Result<(), AttachmentError> {
        let (d, w) = (self.duration_ms, self.waveform.len());
        let ok = match kind {
            FileKind::Voice => {
                // Its samples summarise frames: never more than there are.
                let frame_ms = super::voice::VOICE_FRAME_US / 1_000;
                let frames = usize::try_from(d / frame_ms).unwrap_or(usize::MAX);
                (1..=super::voice::VOICE_MAX_DURATION_MS).contains(&d)
                    && d % frame_ms == 0
                    && (1..=super::voice::WAVEFORM_MAX_LEN.min(frames)).contains(&w)
            }
            FileKind::Video | FileKind::Audio => (1..=MAX_MEDIA_DURATION_MS).contains(&d) && w == 0,
            FileKind::File | FileKind::Image | FileKind::Avatar => false,
        };
        if ok {
            Ok(())
        } else {
            Err(AttachmentError::BadMedia)
        }
    }

    #[must_use]
    pub const fn duration_ms(&self) -> u32 {
        self.duration_ms
    }

    #[must_use]
    pub fn waveform(&self) -> &[u8] {
        &self.waveform
    }
}

/// Object class of every chunk of a file. A file that fits one small object
/// is one small chunk; anything bigger is large chunks only. The class
/// follows from the length, so a manifest cannot choose another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SizeClass {
    /// 15 360-byte object, sent in the 16 384-byte message tier.
    Small,
    /// 59 392-byte object, sent in the 61 440-byte message tier.
    Large,
}

impl SizeClass {
    /// Class of a file of `len` bytes in a manifest of `version`.
    #[must_use]
    pub const fn for_len(len: u64, version: ManifestVersion) -> Self {
        if len <= Self::Small.payload_len(version) as u64 {
            Self::Small
        } else {
            Self::Large
        }
    }

    /// Class byte of `OBJECT_PUT`.
    #[must_use]
    pub const fn object_class(self) -> u8 {
        match self {
            Self::Small => OBJECT_CLASS_SMALL,
            Self::Large => OBJECT_CLASS_LARGE,
        }
    }

    pub fn from_object_class(class: u8) -> Result<Self, AttachmentError> {
        match class {
            OBJECT_CLASS_SMALL => Ok(Self::Small),
            OBJECT_CLASS_LARGE => Ok(Self::Large),
            _ => Err(AttachmentError::Malformed),
        }
    }

    /// Length of a sealed chunk, which is the object content.
    #[must_use]
    pub const fn chunk_len(self) -> usize {
        match self {
            Self::Small => OBJECT_SMALL_LEN,
            Self::Large => OBJECT_LARGE_LEN,
        }
    }

    /// Plaintext carried by one chunk.
    #[must_use]
    pub const fn segment_len(self) -> usize {
        self.chunk_len() - TAG_LEN
    }

    /// File bytes in one segment: it ends with the link to the next one.
    #[must_use]
    pub const fn payload_len(self, version: ManifestVersion) -> usize {
        match version {
            ManifestVersion::V1 => self.segment_len() - LINK_LEN,
        }
    }

    /// Chunks for `len` bytes: the segments needed, padded with Padmé.
    /// An empty file still has one chunk.
    pub fn chunk_count(self, len: u64, version: ManifestVersion) -> Result<ChunkCount, AttachmentError> {
        if len > MAX_FILE_LEN {
            return Err(AttachmentError::TooLarge);
        }
        let segments = u32::try_from(len.div_ceil(self.payload_len(version) as u64).max(1))
            .map_err(|_| AttachmentError::TooLarge)?;
        ChunkCount::new(padme(segments))
    }
}

/// A SHA-256 value of the format (the plaintext's, or a segment's link);
/// compared in constant time.
#[derive(Clone, Copy)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        Self(kdf::sha256(&[data]))
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for ContentHash {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for ContentHash {}

impl core::fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ContentHash(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// MIME type claimed by the sender. A hint only: a sender can claim
/// `image/png` for an SVG with scripts, so the recipient detects the type
/// from the bytes. Lowercase RFC 6838 §4.2 `type/subtype`, ≤ 127 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClaimedMime(String);

impl ClaimedMime {
    pub const MIN_LEN: usize = 3;
    pub const MAX_LEN: usize = 127;

    pub fn parse(text: &str) -> Result<Self, AttachmentError> {
        Self::from_bytes(text.as_bytes())
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, AttachmentError> {
        if bytes.len() > Self::MAX_LEN {
            return Err(AttachmentError::BadMime);
        }
        let mut parts = bytes.splitn(2, |&b| b == b'/');
        let (Some(kind), Some(sub)) = (parts.next(), parts.next()) else {
            return Err(AttachmentError::BadMime);
        };
        if !restricted_name(kind) || !restricted_name(sub) {
            return Err(AttachmentError::BadMime);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| AttachmentError::BadMime)?;
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// RFC 6838 §4.2 `restricted-name`, lowercase only so that one type has one
/// encoding.
fn restricted_name(name: &[u8]) -> bool {
    let Some((&first, rest)) = name.split_first() else {
        return false;
    };
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= 63
        && alnum(first)
        && rest
            .iter()
            .all(|&b| alnum(b) || matches!(b, b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'))
}

/// Display name of a `FileKind::File`, without directories. The recipient
/// still treats it as untrusted text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileName(String);

impl FileName {
    pub const MAX_LEN: usize = 128;

    pub fn parse(text: &str) -> Result<Self, AttachmentError> {
        let bad = text.is_empty()
            || text.len() > Self::MAX_LEN
            || text == "."
            || text == ".."
            || text.chars().any(|c| c.is_control() || c == '/' || c == '\\');
        if bad {
            return Err(AttachmentError::BadName);
        }
        Ok(Self(text.to_owned()))
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, AttachmentError> {
        Self::parse(core::str::from_utf8(bytes).map_err(|_| AttachmentError::BadName)?)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name to show, save under or send on: without the marks that
    /// turn the reading direction ("invoice\u{202e}fdp.exe" reads as a PDF).
    /// `None` when nothing else is left.
    #[must_use]
    pub fn shown(&self) -> Option<String> {
        let shown = without_direction_marks(&self.0);
        (!shown.trim().is_empty()).then_some(shown)
    }
}

/// Bidirectional overrides, isolates and marks: they can make a name read
/// as something else.
pub(crate) fn is_direction_mark(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{61c}')
}

pub(crate) fn without_direction_marks(text: &str) -> String {
    text.chars().filter(|c| !is_direction_mark(*c)).collect()
}

/// How long the Poste keeps the chunks, 1 to 168 hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentTtl(u8);

impl AttachmentTtl {
    pub const DEFAULT: Self = Self(MAX_TTL_HOURS);

    pub fn new(hours: u8) -> Result<Self, AttachmentError> {
        if (1..=MAX_TTL_HOURS).contains(&hours) {
            Ok(Self(hours))
        } else {
            Err(AttachmentError::BadExpiry)
        }
    }

    #[must_use]
    pub const fn hours(self) -> u8 {
        self.0
    }
}

/// Expiry of the chunks in hours since 1970-01-01 UTC, rounded up the way
/// the Poste rounds object expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExpiryHour(u32);

impl ExpiryHour {
    #[must_use]
    pub const fn from_hours(hours: u32) -> Self {
        Self(hours)
    }

    #[must_use]
    pub const fn hours(self) -> u32 {
        self.0
    }

    pub fn after(now_ms: u64, ttl: AttachmentTtl) -> Result<Self, AttachmentError> {
        let end = now_ms
            .checked_add(u64::from(ttl.hours()) * HOUR_MS)
            .ok_or(AttachmentError::BadExpiry)?;
        Ok(Self(u32::try_from(end.div_ceil(HOUR_MS)).map_err(|_| AttachmentError::BadExpiry)?))
    }

    /// Refuses an expired manifest, and one that claims more than 7 days
    /// plus the hour lost to rounding.
    pub fn check(self, now_ms: u64) -> Result<(), AttachmentError> {
        self.check_within(now_ms, u32::from(MAX_TTL_HOURS))
    }

    /// [`Self::check`] with a bound of `max_hours` instead of 168.
    pub fn check_within(self, now_ms: u64, max_hours: u32) -> Result<(), AttachmentError> {
        let expires_ms = u64::from(self.0) * HOUR_MS;
        if expires_ms <= now_ms {
            return Err(AttachmentError::Expired);
        }
        if expires_ms - now_ms > (u64::from(max_hours) + 1) * HOUR_MS {
            return Err(AttachmentError::BadExpiry);
        }
        Ok(())
    }
}

/// Number of independently encrypted copies of a file, `1..=MAX`. The
/// Poste cannot link two recipients who read different replicas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReplicaCount(u8);

impl ReplicaCount {
    pub const ONE: Self = Self(1);
    /// Cap of the Maximal profile; Standard uses 4.
    pub const MAX: u8 = 16;

    pub fn new(count: u8) -> Result<Self, AttachmentError> {
        if (1..=Self::MAX).contains(&count) {
            Ok(Self(count))
        } else {
            Err(AttachmentError::BadReplica)
        }
    }

    /// `max(1, min(recipients, cap, MAX_CHUNKS / chunks))`: one replica per
    /// recipient device up to the profile cap, and never more than
    /// `MAX_CHUNKS` objects (put tokens) for one send.
    pub fn choose(recipients: u32, cap: Self, chunks: ChunkCount) -> Self {
        let by_budget = MAX_CHUNKS / chunks.get();
        let r = recipients.min(u32::from(cap.0)).min(by_budget).max(1);
        // r <= cap.0, so it fits.
        Self(r as u8)
    }

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    pub fn indices(self) -> impl Iterator<Item = ReplicaIndex> {
        (0..self.0).map(ReplicaIndex)
    }
}

/// Which replica a chunk or a recipient belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReplicaIndex(u8);

impl ReplicaIndex {
    #[must_use]
    pub const fn new(index: u8) -> Self {
        Self(index)
    }

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Read limit of each chunk of a replica read by `members` devices: the
/// next power of two of twice the count, so the limit shows the group size
/// only to a power of two and a failed download can be retried.
#[must_use]
pub fn reads_per_chunk(members: u16) -> u32 {
    (2 * u32::from(members.max(1))).next_power_of_two()
}

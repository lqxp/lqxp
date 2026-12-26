//! Profiles and the manual status (PRE). Our profile goes to each
//! contact inside its conversation, each at its own random time within
//! [`super::ClientConfig::profile_delay_ms`]: one change does not show up
//! as a burst of deposits that links the conversations. A contact gets
//! what [`ProfileSharing`] allows it. Nothing reaches the server but
//! ordinary deposits; a status is only what the user set, and clears on
//! both sides at its expiry without any message.

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use unicode_security::skeleton;
use zeroize::Zeroizing;

use super::maintenance::random_in;
use super::messaging::{is_transient, sanitize_display_name};
use super::{Client, ClientEvent};
use crate::badge_look::MAX_BADGE_LOOK_BYTES;
use crate::attachment::{
    classify, detect, parse_voice, strip_metadata, webp_size, ClaimedMime, Download, ExpiryHour, Manifest, ReplicaCount,
    ManifestVersion, ReplicaIndex, SizeClass, Upload, AVATAR_TTL_HOURS,
};
use crate::backup::{BackupProfile, BackupStatus};
use crate::content;
use crate::household::sync::latest::KIND_PROFILE;
use crate::model::{
    ContactProfile, ContentType, ConversationId, DetectedType, FileKind, MediaPart, MessageId, NamedLink, Profile, ProfileBlock,
    ProfileContent, ProfileExtraContent, ProfileLink, ProfileSharing, RenderPolicy, SeedColor, SharedVoice, Status, StatusContent,
    StatusKind, VoiceHello, MAX_BIO_BYTES, MAX_DISPLAY_NAME_CHARS, MAX_LINK_NAME_BYTES, MAX_PROFILE_BLOCKS, MAX_PROFILE_LINKS,
    MAX_PRONOUNS_BYTES, MAX_STATUS_MS, MAX_STATUS_TEXT_BYTES, PICTURE_SHAPES, PROFILE_LAYOUTS, VOICE_HELLO_MAX_MS, VOICE_HELLO_WAVES,
};
use crate::{kdf, CoreError, Result};

/// Longest side of an avatar, in pixels (the app crops and encodes).
pub const AVATAR_MAX_PX: u32 = 512;
/// Largest banner, in pixels: the avatar's object and height, twice as
/// wide.
pub const BANNER_MAX_WIDTH_PX: u32 = 1_024;
pub const BANNER_MAX_HEIGHT_PX: u32 = 512;
/// Contacts given the same copy of a profile file. Its object may be read
/// 2 × 32 = 64 times, the most the Poste allows an object kept 168 hours:
/// two reads each, for a second device or a fetch cut short. Nothing holds
/// a contact to its two: a hostile one can use up the reads of the 31 who
/// share its copy, who then keep the old picture until the next renewal.
const COPY_READERS: u32 = 32;
/// Most copies of one file. With more contacts than they serve, the last
/// to ask keep the picture they had.
const MAX_COPIES: usize = 16;
/// Our file is put again within this time once we have more contacts than
/// its copies are for.
const MORE_COPIES_MS: u64 = 24 * HOUR_MS;
/// Largest profile image: what one chunk of the largest class carries
/// (the segment less the link to the next one), so the image stays one
/// object, the only shape a contact accepts.
const MAX_IMAGE_BYTES: usize = SizeClass::Large.payload_len(ManifestVersion::V1);
const HOUR_MS: u64 = 3_600_000;
/// A contact's profile image that could not be fetched is tried again
/// this much later.
const AVATAR_RETRY_MS: u64 = HOUR_MS;
/// Our files due within this time of the first one are renewed with it.
const RENEW_TOGETHER_MS: u64 = 72 * HOUR_MS;
/// Longest manifest of a profile file: one object, a type of 10 bytes.
const FILE_MANIFEST_LEN: usize = crate::attachment::MANIFEST_FIXED_LEN + content::AVATAR_MIME.len();
const _: () = assert!(content::AVATAR_MIME.len() == content::VOICE_HELLO_MIME.len() && FILE_MANIFEST_LEN <= 255);

/// The files of a profile. All go the same way: one object of the avatar
/// file kind, renewed every week. The pictures are WebP without metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FileSlot {
    Avatar,
    Banner,
    Voice,
}

impl FileSlot {
    pub(super) const ALL: [Self; 3] = [Self::Avatar, Self::Banner, Self::Voice];
    /// The slots fetched as soon as they are known, with the largest size
    /// of each; a voice hello waits until the user plays it.
    const PICTURES: [(Self, (u32, u32)); 2] =
        [(Self::Avatar, (AVATAR_MAX_PX, AVATAR_MAX_PX)), (Self::Banner, (BANNER_MAX_WIDTH_PX, BANNER_MAX_HEIGHT_PX))];

    /// The key of its entry among what the account's devices keep alike.
    pub(super) const fn entry_key(self) -> u8 {
        match self {
            Self::Avatar => 6,
            Self::Banner => 7,
            Self::Voice => 8,
        }
    }

    pub(super) fn own(self, ext: &super::state::StateExt) -> Option<&OwnFile> {
        match self {
            Self::Avatar => ext.avatar.as_ref(),
            Self::Banner => ext.banner.as_ref(),
            Self::Voice => ext.voice_hello.as_ref(),
        }
    }

    fn own_mut(self, ext: &mut super::state::StateExt) -> &mut Option<OwnFile> {
        match self {
            Self::Avatar => &mut ext.avatar,
            Self::Banner => &mut ext.banner,
            Self::Voice => &mut ext.voice_hello,
        }
    }

    fn peer(self, p: &PeerProfile) -> Option<&Vec<u8>> {
        match self {
            Self::Avatar => p.avatar.as_ref(),
            Self::Banner => p.banner.as_ref(),
            Self::Voice => p.voice.as_ref().map(|v| &v.manifest),
        }
    }

    /// The cache key of a contact's file: one entry per content, so the
    /// weekly renewal of its object is not fetched again.
    fn cache_id(self, contact_id: &str, manifest: &[u8]) -> MessageId {
        let label: &[u8] = match self {
            Self::Avatar => b"qxp avatar v1",
            Self::Banner => b"qxp banner v1",
            Self::Voice => b"qxp voice hello v1",
        };
        let hash = match Manifest::decode(manifest) {
            Ok(m) => kdf::sha256(&[label, m.content_hash().as_bytes(), &m.len().to_be_bytes(), contact_id.as_bytes()]),
            Err(_) => kdf::sha256(&[label, manifest]),
        };
        let mut id = [0u8; 16];
        id.copy_from_slice(&hash[..16]);
        MessageId::from_bytes(id)
    }
}

/// Our avatar, banner or voice hello: the file as sent and the upload of
/// its current object.
#[derive(Clone, Serialize, Deserialize)]
pub struct OwnFile {
    /// A WebP without metadata within its slot's size, or a `QXVM` memo;
    /// it fits one object. Empty until fetched when another device of the
    /// account set it.
    pub image: Vec<u8>,
    /// Heights drawn before a voice hello is played.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waveform: Vec<u8>,
    /// Length of a voice hello, 0 for a picture.
    #[serde(default)]
    pub duration_ms: u32,
    /// The copies contacts are given when they are not those of `upload`:
    /// another device of the account put them last, or this one has not
    /// finished putting new ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub given: Vec<Vec<u8>>,
    /// When a failed fetch of `image` is tried again.
    #[serde(default)]
    pub fetch_at_ms: u64,
    /// `Upload::encode` of the first copy, empty when this device never put
    /// one.
    pub upload: Vec<u8>,
    /// The same of the other copies. Each has a key of its own: a contact
    /// can neither read nor exhaust a copy it was not given, nor learn how
    /// many there are. It can exhaust its own ([`COPY_READERS`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_uploads: Vec<Vec<u8>>,
    /// The copies a renewal replaced, until they expire: contacts can still
    /// read them, so they are deleted with the file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaced: Vec<Vec<u8>>,
    /// Came back from a backup and not put yet: no choice of the user, so
    /// any dated one wins over it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restored: bool,
    /// When the object is put again under a new key, 24 to 48 hours
    /// before it expires; 0 while it is being uploaded.
    pub renew_at_ms: u64,
}

impl core::fmt::Debug for OwnFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnFile").field("renew_at_ms", &self.renew_at_ms).finish_non_exhaustive()
    }
}

impl OwnFile {
    fn uploads(&self) -> impl Iterator<Item = &Vec<u8>> {
        Some(&self.upload).filter(|u| !u.is_empty()).into_iter().chain(&self.more_uploads)
    }

    fn copies(&self) -> usize {
        if self.given.is_empty() { self.uploads().count() } else { self.given.len() }
    }

    /// The manifests contacts are given, one per copy; none before all are
    /// put.
    fn addresses(&self) -> Vec<Vec<u8>> {
        if self.renew_at_ms == 0 {
            return Vec::new();
        }
        if !self.given.is_empty() {
            return self.given.clone();
        }
        self.uploads().map(|u| Some(Upload::decode(u).ok()?.manifest().encode().to_vec())).collect::<Option<_>>().unwrap_or_default()
    }
}

/// The addresses of our file as the account's devices pass them on: the
/// hour they expire, so that renewed ones are the larger, the number of
/// copies, the manifest of each after its length, then the length and the
/// heights of a voice hello. `None` before the objects are put.
pub(super) fn address_entry(own: &OwnFile) -> Option<Vec<u8>> {
    let copies = own.addresses();
    let hours = Manifest::decode(copies.first()?).ok()?.expiry().hours();
    let mut out = hours.to_be_bytes().to_vec();
    out.push(u8::try_from(copies.len()).ok()?);
    for manifest in &copies {
        out.push(u8::try_from(manifest.len()).ok()?);
        out.extend_from_slice(manifest);
    }
    if own.duration_ms > 0 {
        out.extend_from_slice(&own.duration_ms.to_be_bytes());
        out.extend_from_slice(&own.waveform);
    }
    Some(out)
}

/// Reads [`address_entry`]: 1 to 16 copies of one file under different
/// keys, all expiring at the hour said.
fn read_addresses(slot: FileSlot, value: &[u8]) -> Option<OwnFile> {
    let (hours, rest) = value.split_first_chunk::<4>()?;
    let hours = u32::from_be_bytes(*hours);
    let (&count, mut rest) = rest.split_first()?;
    if !(1..=MAX_COPIES).contains(&usize::from(count)) {
        return None;
    }
    let mut given = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (&len, after) = rest.split_first()?;
        let (manifest, after) = after.split_at_checked(usize::from(len))?;
        given.push(manifest.to_vec());
        rest = after;
    }
    let (duration_ms, waveform) = match rest.split_first_chunk::<4>() {
        Some((ms, waves)) if slot == FileSlot::Voice => (u32::from_be_bytes(*ms), waves.to_vec()),
        None if slot != FileSlot::Voice && rest.is_empty() => (0, Vec::new()),
        _ => return None,
    };
    let mut files = Vec::with_capacity(given.len());
    let mut objects = std::collections::HashSet::new();
    for manifest in &given {
        if slot == FileSlot::Voice {
            content::decode_voice(&content::voice_body(&SharedVoice { manifest: manifest.clone(), duration_ms, waveform: waveform.clone() })).ok()?;
        } else {
            content::profile_image(manifest.clone()).ok()??;
        }
        let m = Manifest::decode(manifest).ok()?;
        let object = m.locators(ReplicaIndex::new(0)).ok()?.first()?.object_id;
        if m.expiry().hours() != hours || !objects.insert(*object.as_bytes()) {
            return None;
        }
        files.push((*m.content_hash().as_bytes(), m.len()));
    }
    if files.iter().any(|f| *f != files[0]) {
        return None;
    }
    Some(OwnFile { image: Vec::new(), waveform, duration_ms, given, fetch_at_ms: 0, upload: Vec::new(), more_uploads: Vec::new(), replaced: Vec::new(), restored: false, renew_at_ms: 0 })
}

/// How many copies the value of entry `key` (6, 7 or 8) names, `None` for
/// one refused. For the vectors of the format; not part of the API.
#[doc(hidden)]
#[must_use]
pub fn file_copies(key: u8, value: &[u8]) -> Option<usize> {
    let slot = FileSlot::ALL.into_iter().find(|s| s.entry_key() == key)?;
    Some(read_addresses(slot, value)?.given.len())
}

/// Copies of a profile file for this many contacts, rounded up to 1, 2, 4,
/// 8 or 16: how many arrive together says less of the number of contacts.
fn copies_for(contacts: usize) -> usize {
    contacts.div_ceil(COPY_READERS as usize).clamp(1, MAX_COPIES).next_power_of_two()
}

/// When an object that expires at `hours` is put again: 24 to 48 hours
/// before.
fn renewal_ms(hours: u32, now_ms: u64) -> u64 {
    (u64::from(hours) * HOUR_MS).saturating_sub(random_in((24 * HOUR_MS, 48 * HOUR_MS))).max(now_ms + 1)
}

/// A profile-kind image as sent: a WebP within `max_px` that fits one
/// object, its metadata removed.
///
/// # Errors
/// `Unsupported` for an image whose metadata cannot be removed, `Invalid`
/// for anything but a well-formed WebP, `TooLarge` past `max_px` or one
/// object.
pub(super) fn checked_image(bytes: &[u8], (max_width, max_height): (u32, u32)) -> Result<Vec<u8>> {
    let image = strip_metadata(bytes)?;
    if detect(&image) != DetectedType::Webp || classify(FileKind::Avatar, &image).policy != RenderPolicy::InlineImage {
        return Err(CoreError::Invalid);
    }
    let (width, height) = webp_size(&image).ok_or(CoreError::Invalid)?;
    if width > max_width || height > max_height || image.len() > MAX_IMAGE_BYTES {
        return Err(CoreError::TooLarge);
    }
    Ok(image)
}

/// Every copy of a profile's file, in new objects of a week.
fn prepare_copies(slot: FileSlot, file: &[u8], copies: usize, now_ms: u64) -> Result<Vec<Upload>> {
    (0..copies).map(|_| prepare_file(slot, file, now_ms)).collect()
}

/// A new object of a week for a profile's file, read up to 64 times.
fn prepare_file(slot: FileSlot, file: &[u8], now_ms: u64) -> Result<Upload> {
    let end = now_ms.saturating_add(u64::from(AVATAR_TTL_HOURS) * HOUR_MS).div_ceil(HOUR_MS);
    let expiry = ExpiryHour::from_hours(u32::try_from(end).map_err(|_| CoreError::Invalid)?);
    let readers: Vec<u32> = (0..COPY_READERS).collect();
    let mime = ClaimedMime::parse(if slot == FileSlot::Voice { content::VOICE_HELLO_MIME } else { content::AVATAR_MIME })?;
    Ok(Upload::prepare(file, FileKind::Avatar, mime, None, &readers, ReplicaCount::ONE, expiry)?)
}

/// The fields of a profile beyond the display name, ours or a contact's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileFields {
    pub bio: Option<String>,
    pub pronouns: Option<String>,
    pub accent: Option<SeedColor>,
    /// Expiry on this device's clock.
    pub status: Option<Status>,
    /// A voice block says only where the recording stands.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<ProfileBlock>,
    /// Never `Some(0)`; a number of a later version is kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<u32>,
    /// Like `layout`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture_shape: Option<u32>,
}

/// What a contact shared, and the feed position of the profile message
/// it came in: an older one arriving later changes nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerProfile {
    pub contact_id: String,
    pub seq: u64,
    pub fields: ProfileFields,
    /// Manifest of the avatar the contact shared.
    #[serde(default)]
    pub avatar: Option<Vec<u8>>,
    /// When a failed avatar fetch is tried again.
    #[serde(default)]
    pub avatar_retry_at: u64,
    /// Manifest of the banner the contact shared.
    #[serde(default)]
    pub banner: Option<Vec<u8>>,
    #[serde(default)]
    pub banner_retry_at: u64,
    /// The voice hello the contact shared.
    #[serde(default)]
    pub voice: Option<SharedVoice>,
    /// Places and colours of the contact's badges, as sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub badge_look: Vec<u8>,
    /// The pictures still on the screen while the ones that replace them
    /// are not here, by entry key of their slot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shown: Vec<(u8, MessageId)>,
    /// Feed position of the contact's last second profile message (banner,
    /// blocks and voice), ordered on its own.
    #[serde(default)]
    pub extra_seq: u64,
}

/// A failed profile send is tried again 1 to 2 minutes later.
const PROFILE_RETRY_MIN_MS: u64 = 60_000;

/// The one filter of every name and short text shown: without control
/// characters (a bio keeps its line breaks, U+2028 and U+2029 included) or
/// bidirectional overrides and isolates, which could make a name or a
/// status read as something else. `None` when nothing of it shows.
pub(super) fn clean(text: &str, keep_newlines: bool) -> Option<String> {
    let cleaned: String = text
        .chars()
        .map(|c| if matches!(c, '\u{2028}' | '\u{2029}') { '\n' } else { c })
        .filter(|c| (keep_newlines && *c == '\n') || !c.is_control())
        .filter(|c| !crate::attachment::is_direction_mark(*c))
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.chars().all(|c| c.is_whitespace() || invisible(c))).then(|| trimmed.to_owned())
}

/// Bounds of a field the user sets: empty is absent, over `max` bytes is
/// refused.
pub(super) fn bounded(field: Option<String>, max: usize, keep_newlines: bool) -> Result<Option<String>> {
    match field.as_deref().and_then(|t| clean(t, keep_newlines)) {
        Some(t) if t.len() > max => Err(CoreError::TooLarge),
        other => Ok(other),
    }
}

/// The end of a pause that has none: 2^53 - 1, the largest number a page holds.
const NO_END_MS: u64 = (1 << 53) - 1;

/// Until when `status` asks for silence.
pub(super) fn quiet_until(status: Option<&Status>) -> Option<u64> {
    status.filter(|s| s.kind == StatusKind::DoNotDisturb).map(|s| s.expires_at_ms.unwrap_or(NO_END_MS))
}

/// Whether `name` reads like the address of another site than `url`:
/// one of its words is a host name, look-alike dots and invisible
/// characters included, and not this link's.
fn reads_as_another_address(name: &str, url: &ProfileLink) -> bool {
    let bare = |host: &str| host.strip_prefix("www.").unwrap_or(host).to_owned();
    let dot = |c: char| c == '\u{3002}' || skeleton(c.encode_utf8(&mut [0; 4])).eq(['.']);
    let text: String = name.nfkc().filter(|c| !invisible(*c)).map(|c| if dot(c) { '.' } else { c }).collect::<String>().to_lowercase();
    let host = bare(&url.host().to_ascii_lowercase());
    let mut words = text.split(|c: char| !c.is_alphanumeric() && c != '.' && c != '-').map(|w| w.trim_matches('.'));
    if text.contains("://") && !words.clone().any(|w| bare(w) == host) {
        return true;
    }
    words.any(|word| {
        let labels: Vec<&str> = word.split('.').collect();
        let last = labels.last().copied().unwrap_or_default();
        labels.len() > 1
            && labels.iter().all(|l| !l.is_empty())
            && last.chars().count() > 1
            && !last.chars().all(char::is_numeric)
            && bare(word) != host
    })
}

/// Characters that take no place on the screen and could cut a word for
/// the check above, or make a name look empty.
fn invisible(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}')
}

/// The blocks the user sets, each known kind once and within what one
/// message holds beside a banner, a recording and any arrangement.
pub(super) fn own_blocks(blocks: Vec<ProfileBlock>) -> Result<Vec<ProfileBlock>> {
    if blocks.len() > MAX_PROFILE_BLOCKS {
        return Err(CoreError::TooLarge);
    }
    let mut kept: Vec<ProfileBlock> = Vec::with_capacity(blocks.len());
    for block in blocks {
        let block = match block {
            ProfileBlock::Links { links } if links.len() > MAX_PROFILE_LINKS => return Err(CoreError::TooLarge),
            ProfileBlock::Links { links } if links.is_empty() => return Err(CoreError::Invalid),
            ProfileBlock::Links { links } => {
                let links = links.into_iter().map(|NamedLink { url, name }| {
                    let name = name.and_then(|n| clean(&n, false));
                    match &name {
                        Some(n) if n.len() > MAX_LINK_NAME_BYTES => Err(CoreError::TooLarge),
                        Some(n) if reads_as_another_address(n, &url) => Err(CoreError::Invalid),
                        _ => Ok(NamedLink { url, name }),
                    }
                });
                ProfileBlock::Links { links: links.collect::<Result<_>>()? }
            }
            ProfileBlock::Voice { .. } => ProfileBlock::Voice { hello: None },
            ProfileBlock::Unknown { code, .. } if !content::unknown_block_kind(code) => return Err(CoreError::Invalid),
            other => other,
        };
        let same = |b: &ProfileBlock| core::mem::discriminant(b) == core::mem::discriminant(&block);
        if !matches!(block, ProfileBlock::Unknown { .. }) && kept.iter().any(same) {
            return Err(CoreError::Invalid);
        }
        kept.push(block);
    }
    let manifest = vec![0; FILE_MANIFEST_LEN];
    let fullest = ProfileExtraContent {
        banner: Some(manifest.clone()),
        voice: Some(SharedVoice { manifest, duration_ms: VOICE_HELLO_MAX_MS, waveform: vec![0; VOICE_HELLO_WAVES] }),
        blocks: kept,
        layout: u32::MAX,
        badge_look: vec![0; MAX_BADGE_LOOK_BYTES],
        picture_shape: u32::MAX,
    };
    if content::profile_extra_body(&fullest).len() > content::MAX_PROFILE_EXTRA_BODY_BYTES {
        return Err(CoreError::TooLarge);
    }
    Ok(fullest.blocks)
}

fn has_voice(blocks: &[ProfileBlock]) -> bool {
    blocks.iter().any(|b| matches!(b, ProfileBlock::Voice { .. }))
}

/// `blocks` with what is known of the recording in the voice block.
fn with_hello(blocks: &[ProfileBlock], hello: Option<VoiceHello>) -> Vec<ProfileBlock> {
    let fill = |b: &ProfileBlock| match b {
        ProfileBlock::Voice { .. } => ProfileBlock::Voice { hello: hello.clone() },
        other => other.clone(),
    };
    blocks.iter().map(fill).collect()
}

impl Client {
    /// Our profile; an expired status is absent.
    #[must_use]
    pub fn profile(&self) -> Profile {
        let fields = &self.state.ext.profile;
        let now = self.now();
        Profile {
            display_name: self.state.display_name.clone(),
            bio: fields.bio.clone(),
            pronouns: fields.pronouns.clone(),
            accent: fields.accent,
            status: fields.status.clone().filter(|s| s.active_at(now)),
            blocks: with_hello(&fields.blocks, self.own_hello()),
            layout: fields.layout,
            picture_shape: fields.picture_shape,
        }
    }

    fn own_hello(&self) -> Option<VoiceHello> {
        let own = self.state.ext.voice_hello.as_ref()?;
        Some(VoiceHello { duration_ms: own.duration_ms, waveform: own.waveform.clone(), media: None })
    }

    /// Stores our profile and sends it to every contact, each at its own
    /// random time. `TooLarge` for a field over its bound (64 characters
    /// of name, 190 bytes of bio, 32 of pronouns, 64 of status text, 32
    /// blocks, 4 links, 80 bytes of link name), `Invalid` for an empty
    /// name, a status expiry that is not within the next 30 days, a kind
    /// of block listed twice, a links block without a link, a link name
    /// that reads like another address or an arrangement neither known nor
    /// the one already set. Text is stored without control characters and
    /// bidirectional overrides. Without its block, the voice hello is
    /// erased here and on the Poste. The profile as [`Self::profile`] gave
    /// it clears a status of a later version, which it does not show.
    pub fn set_profile(&mut self, profile: Profile) -> Result<()> {
        let name = clean(&profile.display_name, false).ok_or(CoreError::Invalid)?;
        if name.chars().count() > MAX_DISPLAY_NAME_CHARS {
            return Err(CoreError::TooLarge);
        }
        let now = self.now();
        let status = match profile.status {
            None => None,
            Some(s) => {
                if s.expires_at_ms.is_some_and(|t| t <= now || t - now > MAX_STATUS_MS) {
                    return Err(CoreError::Invalid);
                }
                Some(Status { text: bounded(s.text, MAX_STATUS_TEXT_BYTES, false)?, ..s })
            }
        };
        // A number of a later version stays, but nobody picks one here.
        let number = |chosen: Option<u32>, current: Option<u32>, known: u32| match chosen {
            None => Ok(current),
            Some(0) => Ok(None),
            Some(n) if n < known || current == Some(n) => Ok(Some(n)),
            Some(_) => Err(CoreError::Invalid),
        };
        let current = &self.state.ext.profile;
        let layout = number(profile.layout, current.layout, PROFILE_LAYOUTS)?;
        let picture_shape = number(profile.picture_shape, current.picture_shape, PICTURE_SHAPES)?;
        let fields = ProfileFields {
            bio: bounded(profile.bio, MAX_BIO_BYTES, true)?,
            pronouns: bounded(profile.pronouns, MAX_PRONOUNS_BYTES, false)?,
            accent: profile.accent,
            status,
            blocks: own_blocks(profile.blocks)?,
            layout,
            picture_shape,
        };
        if name == self.state.display_name && fields == self.state.ext.profile {
            if self.clear_later_status()? {
                self.schedule_profiles();
            }
            return Ok(());
        }
        let before = quiet_until(self.state.ext.profile.status.as_ref());
        self.dating_profile(|c| {
            c.state.display_name = name;
            c.state.ext.profile = fields;
        })?;
        self.follow_status(before);
        if self.state.ext.voice_hello.is_some() && !has_voice(&self.state.ext.profile.blocks) {
            self.replace_file(FileSlot::Voice, None);
            self.date_change(&[FileSlot::Voice.entry_key()], Vec::new())?;
        }
        self.schedule_profiles();
        self.dirty = true;
        Ok(())
    }

    /// "Do not disturb" pauses this device's notifications for as long as it
    /// stands. A pause the user set to another end stays, and one they lift
    /// stays lifted until the status changes.
    // a pause set by hand to the status's own end goes with it; keep where a pause came from if that matters.
    pub(super) fn follow_status(&mut self, before: Option<u64>) {
        let after = quiet_until(self.state.ext.profile.status.as_ref());
        if before == after {
            return;
        }
        let pause = &mut self.state.ext.device_settings.do_not_disturb_until_ms;
        if *pause == before {
            *pause = None;
        }
        if after.is_some() {
            *pause = (*pause).max(after);
        }
        self.dirty = true;
    }

    /// Plans a profile message to `contact_id` at a random time; an
    /// earlier plan stands (it will carry the profile of its time).
    pub(super) fn schedule_profile(&mut self, contact_id: &str) {
        if self.state.ext.profile_due.iter().any(|(c, _)| c == contact_id) {
            return;
        }
        let at = self.now().saturating_add(random_in(self.config.profile_delay_ms));
        self.state.ext.profile_due.push((contact_id.to_owned(), at));
        self.dirty = true;
    }

    /// The profile one contact receives now: its two messages.
    pub(super) fn shared_profile(&self, contact_id: &str) -> (ProfileContent, ProfileExtraContent) {
        // Badges are chosen conversation by conversation, whatever else is shared.
        let name = ProfileContent {
            display_name: self.state.display_name.clone(),
            badges: self.shown_badge_proofs(contact_id),
            ..ProfileContent::default()
        };
        let sharing =
            Self::conversation_of(contact_id).and_then(|c| self.conversation_settings(c)).map_or(ProfileSharing::Full, |s| s.profile);
        if sharing == ProfileSharing::NameOnly {
            return (name, ProfileExtraContent::default());
        }
        let fields = &self.state.ext.profile;
        let now = self.now();
        let manifest = |slot: FileSlot| slot.own(&self.state.ext).and_then(|own| self.copy_for(own, contact_id));
        let status = fields.status.as_ref().filter(|s| s.active_at(now) && s.kind != StatusKind::Invisible).map(|s| {
            StatusContent { kind: s.kind, text: s.text.clone(), lifetime_ms: s.expires_at_ms.map(|t| t - now) }
        });
        let profile = ProfileContent {
            bio: fields.bio.clone(),
            pronouns: fields.pronouns.clone(),
            accent: fields.accent,
            status,
            avatar: manifest(FileSlot::Avatar),
            ..name
        };
        let extra = ProfileExtraContent {
            banner: manifest(FileSlot::Banner),
            blocks: fields.blocks.clone(),
            voice: self.state.ext.voice_hello.as_ref().and_then(|own| {
                Some(SharedVoice { manifest: self.copy_for(own, contact_id)?, duration_ms: own.duration_ms, waveform: own.waveform.clone() })
            }),
            layout: fields.layout.unwrap_or_default(),
            badge_look: self.sent_badge_look(),
            picture_shape: fields.picture_shape.unwrap_or_default(),
        };
        (profile, extra)
    }

    /// Takes our name and profile from a backup or another household
    /// device, the fields only when this device has none yet. What
    /// the devices keep alike (`super::latest`) comes after it.
    pub(super) fn take_own_profile(&mut self, name: &str, p: &BackupProfile) {
        let now = self.now();
        self.state.display_name = name.to_owned();
        if self.state.ext.profile == ProfileFields::default() {
            let before = quiet_until(self.state.ext.profile.status.as_ref());
            // A status that ran out while no device held it stays out.
            let status = p.status.as_ref().and_then(BackupStatus::status).filter(|s| s.expires_at_ms.is_none_or(|t| t > now));
            let links: Vec<NamedLink> =
                p.links.iter().filter_map(|l| Some(NamedLink { url: ProfileLink::parse(l)?, name: None })).take(MAX_PROFILE_LINKS).collect();
            self.state.ext.profile = ProfileFields {
                bio: p.bio.clone(),
                pronouns: p.pronouns.clone(),
                accent: p.accent,
                status,
                blocks: if links.is_empty() { Vec::new() } else { vec![ProfileBlock::Links { links }] },
                layout: None,
                picture_shape: None,
            };
            self.follow_status(before);
        }
        self.dirty = true;
    }

    /// Sends both profile messages to a contact, the second one even when
    /// empty: every profile is two envelopes of the same tier, whatever it
    /// holds and whatever this contact may see. Nothing without a name:
    /// contacts refuse a profile without one, and a device that logged in
    /// has none until a backup, another household device or the user
    /// gives it one, which plans the profile again. Nothing either
    /// while [`Self::holds_profile`]: the plan stands.
    pub(super) async fn send_profile(&mut self, contact_id: &str) -> Result<()> {
        if self.holds_profile() {
            self.schedule_profile(contact_id);
            return Ok(());
        }
        if self.state.display_name.is_empty() {
            return Ok(());
        }
        let (profile, extra) = self.shared_profile(contact_id);
        self.state.ext.profile_sent_ms = self.entries_now_ms();
        self.dirty = true;
        self.send_app(contact_id, ContentType::Profile, content::profile_body(&profile), None).await?;
        self.send_app(contact_id, ContentType::ProfileExtra, content::profile_extra_body(&extra), None).await.map(drop)
    }

    /// Sends the profile messages that are due. A failed send is planned
    /// again after a backoff; a contact removed meanwhile is dropped.
    pub(super) async fn profile_due(&mut self) -> Result<()> {
        if self.holds_profile() {
            return Ok(());
        }
        let now = self.now();
        let due: Vec<String> =
            self.state.ext.profile_due.iter().filter(|(c, at)| *at <= now && self.may_write_to(c).is_ok()).map(|(c, _)| c.clone()).collect();
        let mut outcome = Ok(());
        for contact_id in due {
            self.state.ext.profile_due.retain(|(c, _)| *c != contact_id);
            self.dirty = true;
            if !self.state.contacts.iter().any(|c| c.id == contact_id) || self.is_blocked(&contact_id) {
                continue;
            }
            if let Err(e) = self.send_profile(&contact_id).await {
                let at = now.saturating_add(random_in((PROFILE_RETRY_MIN_MS, 2 * PROFILE_RETRY_MIN_MS)));
                self.state.ext.profile_due.push((contact_id, at));
                outcome = Err(e);
            }
        }
        outcome
    }

    /// Applies a contact's profile message, ordered by the feed at `seq`
    /// under a checkpoint of time `checkpoint_ms`.
    pub(super) fn apply_peer_profile(&mut self, contact_id: &str, seq: u64, checkpoint_ms: u64, profile: ProfileContent) {
        let entries = &mut self.state.ext.peer_profiles;
        let pos = entries.iter().position(|p| p.contact_id == contact_id);
        if pos.is_some_and(|i| entries[i].seq >= seq) {
            return;
        }
        let status = profile.status.map(|s| Status {
            kind: s.kind,
            text: s.text.as_deref().and_then(|t| clean(t, false)),
            expires_at_ms: s.lifetime_ms.map(|l| checkpoint_ms.saturating_add(l)),
        });
        let fields = ProfileFields {
            bio: profile.bio.as_deref().and_then(|t| clean(t, true)),
            pronouns: profile.pronouns.as_deref().and_then(|t| clean(t, false)),
            accent: profile.accent,
            status,
            blocks: pos.map(|i| entries[i].fields.blocks.clone()).unwrap_or_default(),
            layout: pos.and_then(|i| entries[i].fields.layout),
            picture_shape: pos.and_then(|i| entries[i].fields.picture_shape),
        };
        let kept = pos.map(|i| (entries[i].banner.clone(), entries[i].banner_retry_at, entries[i].voice.clone(), entries[i].badge_look.clone(), entries[i].shown.clone(), entries[i].extra_seq));
        let (banner, banner_retry_at, voice, badge_look, shown, extra_seq) = kept.unwrap_or_default();
        let entry = PeerProfile {
            contact_id: contact_id.to_owned(),
            seq,
            fields,
            avatar: profile.avatar,
            avatar_retry_at: 0,
            banner,
            banner_retry_at,
            voice,
            badge_look,
            shown,
            extra_seq,
        };
        let old = match pos {
            Some(i) => Some(core::mem::replace(&mut entries[i], entry)),
            None => {
                entries.push(entry);
                None
            }
        };
        self.file_replaced(old.as_ref(), contact_id, FileSlot::Avatar);
        let name = sanitize_display_name(&profile.display_name);
        if let Some(contact) = self.state.contact_mut(contact_id).filter(|_| !name.is_empty()) {
            contact.display_name = name;
        }
        self.dirty = true;
        self.push_event(ClientEvent::ProfileChanged { contact_id: contact_id.to_owned() });
    }

    /// Applies a contact's second profile message (banner, blocks and
    /// voice), ordered by the feed at `seq` on its own: an empty one clears
    /// them. A link name that reads like another address is dropped, so the
    /// screen shows the host alone.
    pub(super) fn apply_peer_profile_extra(&mut self, contact_id: &str, seq: u64, extra: ProfileExtraContent) {
        let entries = &mut self.state.ext.peer_profiles;
        let Some(i) = entries.iter().position(|p| p.contact_id == contact_id) else {
            // Sent right after the first message: without it there is
            // nothing to attach the banner and blocks to.
            self.drops.profile_extras_orphaned += 1;
            return;
        };
        if entries[i].extra_seq >= seq {
            return;
        }
        let old = entries[i].clone();
        let entry = &mut entries[i];
        entry.extra_seq = seq;
        entry.fields.blocks = extra.blocks;
        entry.fields.layout = Some(extra.layout).filter(|l| *l > 0);
        entry.fields.picture_shape = Some(extra.picture_shape).filter(|s| *s > 0);
        for block in &mut entry.fields.blocks {
            if let ProfileBlock::Links { links } = block {
                for link in links {
                    link.name = link.name.as_deref().and_then(|n| clean(n, false)).filter(|n| !reads_as_another_address(n, &link.url));
                }
            }
        }
        entry.voice = extra.voice;
        entry.badge_look = extra.badge_look;
        if entry.banner != extra.banner {
            entry.banner = extra.banner;
            entry.banner_retry_at = 0;
        }
        self.file_replaced(Some(&old), contact_id, FileSlot::Banner);
        self.file_replaced(Some(&old), contact_id, FileSlot::Voice);
        self.dirty = true;
        self.push_event(ClientEvent::ProfileChanged { contact_id: contact_id.to_owned() });
    }

    /// The contact's file is not the one of `old` any more. The picture on
    /// the screen stays until the new one is fetched, which may never be
    /// when all its reads are used; a file removed goes at once.
    fn file_replaced(&mut self, old: Option<&PeerProfile>, contact_id: &str, slot: FileSlot) {
        let id = |p: &PeerProfile| slot.peer(p).map(|m| slot.cache_id(&p.contact_id, m));
        let Some(i) = self.state.ext.peer_profiles.iter().position(|p| p.contact_id == contact_id) else {
            return;
        };
        let peer = &self.state.ext.peer_profiles[i];
        let (before, new) = (old.and_then(id), id(peer));
        if before == new {
            return;
        }
        let shown = peer.shown.iter().find(|(k, _)| *k == slot.entry_key()).map(|(_, id)| *id);
        let here = |id: &MessageId| self.media().cache.find(id, MediaPart::Full).is_some();
        let kept = before.filter(here).or(shown).filter(|_| new.is_some() && slot != FileSlot::Voice);
        let shown_now = &mut self.state.ext.peer_profiles[i].shown;
        shown_now.retain(|(k, _)| *k != slot.entry_key());
        shown_now.extend(kept.filter(|k| Some(*k) != new).map(|k| (slot.entry_key(), k)));
        for gone in [before, shown].into_iter().flatten().filter(|g| Some(*g) != kept && Some(*g) != new) {
            self.drop_cached(&gone);
        }
    }

    /// Removes a picture of ours or of a contact from the media cache, by
    /// the id it is cached under.
    fn drop_cached(&mut self, id: &MessageId) {
        let media = self.media().cache.find(id, MediaPart::Full).map(|e| e.media);
        self.drop_stream(media);
    }

    /// The new picture is here: the one it replaces goes.
    fn picture_arrived(&mut self, contact_id: &str, slot: FileSlot) {
        let Some(peer) = self.state.ext.peer_profiles.iter_mut().find(|p| p.contact_id == contact_id) else {
            return;
        };
        if let Some(i) = peer.shown.iter().position(|(k, _)| *k == slot.entry_key()) {
            let (_, previous) = peer.shown.remove(i);
            self.drop_cached(&previous);
        }
        self.dirty = true;
    }

    /// What a contact shared with us; an expired status is absent.
    /// `NotFound` for an unknown conversation.
    pub fn contact_profile(&self, conversation: ConversationId) -> Result<ContactProfile> {
        let contact = self
            .state
            .contacts
            .iter()
            .find(|c| Self::conversation_of(&c.id).ok() == Some(conversation))
            .ok_or(CoreError::NotFound)?;
        let now = self.now();
        let peer = self.state.ext.peer_profiles.iter().find(|p| p.contact_id == contact.id);
        let fields = peer.map(|p| p.fields.clone()).unwrap_or_default();
        let hello = peer.and_then(|p| p.voice.as_ref()).map(|v| VoiceHello {
            duration_ms: v.duration_ms,
            waveform: v.waveform.clone(),
            media: self.peer_file(&contact.id, FileSlot::Voice),
        });
        let mut blocks = with_hello(&fields.blocks, hello);
        blocks.retain(|b| !matches!(b, ProfileBlock::Unknown { .. }));
        Ok(ContactProfile {
            display_name: contact.display_name.clone(),
            bio: fields.bio,
            pronouns: fields.pronouns,
            accent: fields.accent,
            status: fields.status.filter(|s| s.active_at(now)),
            avatar: self.peer_picture(&contact.id, FileSlot::Avatar),
            banner: self.peer_picture(&contact.id, FileSlot::Banner),
            blocks,
            layout: fields.layout.filter(|l| *l < PROFILE_LAYOUTS),
            picture_shape: fields.picture_shape.filter(|s| *s < PICTURE_SHAPES),
        })
    }

    /// The media cache entry of a contact's file, once fetched.
    fn peer_file(&self, contact_id: &str, slot: FileSlot) -> Option<crate::model::MediaId> {
        let peer = self.state.ext.peer_profiles.iter().find(|p| p.contact_id == contact_id)?;
        let manifest = slot.peer(peer)?;
        self.media().cache.find(&slot.cache_id(contact_id, manifest), MediaPart::Full).map(|e| e.media)
    }

    /// The picture of a contact to show: the last one, else the one it
    /// replaces.
    fn peer_picture(&self, contact_id: &str, slot: FileSlot) -> Option<crate::model::MediaId> {
        self.peer_file(contact_id, slot).or_else(|| {
            let peer = self.state.ext.peer_profiles.iter().find(|p| p.contact_id == contact_id)?;
            let (_, shown) = peer.shown.iter().find(|(k, _)| *k == slot.entry_key())?;
            self.media().cache.find(shown, MediaPart::Full).map(|e| e.media)
        })
    }

    /// The contacts our files go to.
    fn file_readers(&self) -> impl Iterator<Item = &str> {
        let ext = &self.state.ext;
        let name_only: std::collections::HashSet<String> =
            ext.conversation_settings.iter().filter(|(_, s)| s.profile == ProfileSharing::NameOnly).map(|(c, _)| c.to_text()).collect();
        // A choice made on any device comes before the one kept here.
        let full = move |c: &&super::state::Contact| self.chosen_for(&c.peer_ik).map_or_else(|| !name_only.contains(&c.id), |s| s == ProfileSharing::Full);
        self.state.contacts.iter().filter(full).map(|c| c.id.as_str())
    }

    /// The copy of our file `contact_id` is given. The contacts are put in
    /// an order that changes with every new object and take the copies in
    /// turn: as many each, and the Poste does not see the same ones read the
    /// same object from one week to the next.
    fn copy_for(&self, own: &OwnFile, contact_id: &str) -> Option<Vec<u8>> {
        let mut copies = own.addresses();
        let first = copies.first()?.clone();
        let rank = |id: &str| kdf::sha256(&[b"qxp profile copy v1", &first, id.as_bytes()]);
        let ours = rank(contact_id);
        let before = if copies.len() > 1 { self.file_readers().filter(|id| rank(id) < ours).count() } else { 0 };
        Some(copies.swap_remove(before % copies.len()))
    }

    /// Sets our avatar, or removes it with `None`: a WebP image of at most
    /// 512 × 512 pixels that fits one object (59 376 bytes), its metadata
    /// removed here. It is uploaded in the background, then sent to every
    /// contact the profile goes to (not to those that get the name only);
    /// the object is put again under a new key every week. The previous
    /// object is deleted from the Poste.
    ///
    /// # Errors
    /// `Unsupported` for an image whose metadata cannot be removed,
    /// `Invalid` for anything but a well-formed WebP, `TooLarge` past
    /// 512 pixels or one object.
    pub fn set_avatar(&mut self, image: Option<Vec<u8>>) -> Result<()> {
        self.set_image(FileSlot::Avatar, (AVATAR_MAX_PX, AVATAR_MAX_PX), image)
    }

    /// Sets our banner, or removes it with `None`, as [`Self::set_avatar`]
    /// does: a WebP of at most 1 024 × 512 pixels in one object.
    ///
    /// # Errors
    /// As [`Self::set_avatar`], `TooLarge` past 1 024 × 512 pixels.
    pub fn set_banner(&mut self, image: Option<Vec<u8>>) -> Result<()> {
        self.set_image(FileSlot::Banner, (BANNER_MAX_WIDTH_PX, BANNER_MAX_HEIGHT_PX), image)
    }

    fn set_image(&mut self, slot: FileSlot, max_px: (u32, u32), image: Option<Vec<u8>>) -> Result<()> {
        let new = match image {
            None => None,
            Some(bytes) => Some(self.new_file(slot, checked_image(&bytes, max_px)?, Vec::new(), 0)?),
        };
        self.set_file(slot, new)
    }

    fn new_file(&self, slot: FileSlot, image: Vec<u8>, waveform: Vec<u8>, duration_ms: u32) -> Result<OwnFile> {
        let mut uploads = prepare_copies(slot, &image, copies_for(self.file_readers().count()), self.now())?.into_iter().map(|u| u.encode().to_vec());
        let upload = uploads.next().ok_or(CoreError::Invalid)?;
        Ok(OwnFile { image, waveform, duration_ms, given: Vec::new(), fetch_at_ms: 0, upload, more_uploads: uploads.collect(), replaced: Vec::new(), restored: false, renew_at_ms: 0 })
    }

    /// The user's change of a file. A new one goes to the contacts and the
    /// other devices once its object is put.
    fn set_file(&mut self, slot: FileSlot, new: Option<OwnFile>) -> Result<()> {
        let removed = new.is_none();
        self.replace_file(slot, new);
        if removed {
            self.date_change(&[slot.entry_key()], Vec::new())?;
            self.schedule_profiles();
        }
        Ok(())
    }

    /// Takes the address of a file another device of the account set,
    /// renewed or removed. A file set here and not put yet stays: it is the
    /// later change, unless a backup brought it.
    pub(super) fn take_own_file(&mut self, slot: FileSlot, value: &[u8]) -> Result<()> {
        let own = slot.own(&self.state.ext);
        if own.is_some_and(|o| o.renew_at_ms == 0 && !o.restored) {
            return Ok(());
        }
        if value.is_empty() {
            self.replace_file(slot, None);
            return Ok(());
        }
        let mut file = read_addresses(slot, value).ok_or(CoreError::Invalid)?;
        let manifest = Manifest::decode(&file.given[0])?;
        file.renew_at_ms = renewal_ms(manifest.expiry().hours(), self.now());
        let same = |a: &Vec<u8>| Manifest::decode(a).is_ok_and(|m| (m.content_hash(), m.len()) == (manifest.content_hash(), manifest.len()));
        if own.is_some_and(|o| o.addresses().first().is_some_and(same)) {
            if let Some(own) = slot.own_mut(&mut self.state.ext) {
                (own.given, own.renew_at_ms, own.fetch_at_ms) = (file.given, file.renew_at_ms, 0);
            }
            return Ok(());
        }
        self.replace_file(slot, Some(file));
        Ok(())
    }

    /// Fetches a file another device of the account set, to show it here
    /// and to renew its object.
    async fn fetch_own_file(&mut self, slot: FileSlot, manifest: &[u8]) -> Result<()> {
        let fetched = match FileSlot::PICTURES.iter().find(|(s, _)| *s == slot) {
            Some((_, max_px)) => self.fetch_image_object(manifest, *max_px).await,
            None => self.fetch_profile_object(manifest).await.and_then(|d| parse_voice(&d).map(|_| ()).map_err(|_| CoreError::Invalid).map(|()| d)),
        };
        let now = self.now();
        let expired = Manifest::decode(manifest).is_ok_and(|m| u64::from(m.expiry().hours()) * HOUR_MS <= now);
        let Some(own) = slot.own_mut(&mut self.state.ext) else {
            return Ok(());
        };
        match fetched {
            Ok(data) => {
                own.image = data.to_vec();
                self.push_event(ClientEvent::OwnProfileChanged);
            }
            Err(e) if is_transient(&e) => return Ok(()),
            // Contacts keep what they fetched; only a new object helps.
            Err(_) if expired => own.fetch_at_ms = u64::MAX,
            Err(_) => own.fetch_at_ms = now.saturating_add(AVATAR_RETRY_MS),
        }
        self.dirty = true;
        Ok(())
    }

    /// Our pictures for a backup, by entry key, as long as they are here. A
    /// voice hello is not kept there.
    pub(super) fn backup_files(&self) -> Vec<(u8, Vec<u8>)> {
        let image = |slot: FileSlot| slot.own(&self.state.ext).map(|o| o.image.clone()).filter(|i| !i.is_empty());
        FileSlot::PICTURES.iter().filter_map(|(slot, _)| Some((slot.entry_key(), image(*slot)?))).collect()
    }

    /// Takes the pictures of a backup where this device has none. They are
    /// put again before any contact is told of our profile.
    pub(super) fn take_backup_files(&mut self, files: &[(u8, Vec<u8>)]) {
        for (slot, max_px) in FileSlot::PICTURES {
            let Some((_, bytes)) = files.iter().find(|(key, _)| *key == slot.entry_key()).filter(|_| slot.own(&self.state.ext).is_none()) else {
                continue;
            };
            match checked_image(bytes, max_px).and_then(|image| self.new_file(slot, image, Vec::new(), 0)) {
                Ok(file) => *slot.own_mut(&mut self.state.ext) = Some(OwnFile { restored: true, ..file }),
                Err(e) => self.last_error = Some(format!("picture of the backup not read: {e}")),
            }
        }
        self.dirty = true;
    }

    pub(super) fn restores_pictures(&self) -> bool {
        FileSlot::PICTURES.iter().any(|(slot, _)| slot.own(&self.state.ext).is_some_and(|o| o.restored))
    }

    /// Puts `new` in place of our file; the old objects are deleted from the
    /// Poste, those a renewal replaced too.
    fn replace_file(&mut self, slot: FileSlot, new: Option<OwnFile>) {
        if let Some(old) = slot.own_mut(&mut self.state.ext).take() {
            for upload in old.replaced.iter().chain(old.uploads()) {
                self.media_mut().delete_objects(upload.clone());
            }
        }
        *slot.own_mut(&mut self.state.ext) = new;
        self.dirty = true;
    }

    /// Sets our voice hello, a [`crate::attachment::pack_voice`] memo and
    /// its 48 wave heights, or removes it and its block with `None`. A page
    /// without a voice block gets one, last. Sent and renewed like a
    /// picture, never to a contact that gets the name only.
    ///
    /// # Errors
    /// `Invalid` for anything but a memo or for another number of heights,
    /// `TooLarge` past 15 seconds or on a page that is full.
    pub fn set_voice_hello(&mut self, hello: Option<(Vec<u8>, Vec<u8>)>) -> Result<()> {
        let mut blocks = self.state.ext.profile.blocks.clone();
        let new = match hello {
            None => {
                blocks.retain(|b| !matches!(b, ProfileBlock::Voice { .. }));
                None
            }
            Some((memo, waveform)) => {
                let duration_ms = parse_voice(&memo).map_err(|_| CoreError::Invalid)?.duration_ms();
                if duration_ms > VOICE_HELLO_MAX_MS {
                    return Err(CoreError::TooLarge);
                }
                if waveform.len() != VOICE_HELLO_WAVES {
                    return Err(CoreError::Invalid);
                }
                if !has_voice(&blocks) {
                    blocks.push(ProfileBlock::Voice { hello: None });
                    blocks = own_blocks(blocks)?;
                }
                Some(self.new_file(FileSlot::Voice, memo, waveform, duration_ms)?)
            }
        };
        self.dating_profile(|c| c.state.ext.profile.blocks = blocks)?;
        self.set_file(FileSlot::Voice, new)
    }

    /// Our voice hello as recorded, if any.
    #[must_use]
    pub fn voice_hello(&self) -> Option<Vec<u8>> {
        self.state.ext.voice_hello.as_ref().map(|v| v.image.clone()).filter(|i| !i.is_empty())
    }

    /// Fetches the voice hello of a contact when the user plays it, unless
    /// it is in the media cache; returns its entry.
    ///
    /// # Errors
    /// `NotFound` for an unknown conversation or a contact without one,
    /// `Invalid` for an object that is not the recording announced, and
    /// the Poste's errors.
    pub async fn fetch_voice_hello(&mut self, conversation: ConversationId) -> Result<crate::model::MediaId> {
        let of = |p: &&PeerProfile| Self::conversation_of(&p.contact_id).ok() == Some(conversation);
        let peer = self.state.ext.peer_profiles.iter().find(of).ok_or(CoreError::NotFound)?;
        let contact_id = peer.contact_id.clone();
        let SharedVoice { manifest, duration_ms, .. } = peer.voice.clone().ok_or(CoreError::NotFound)?;
        if let Some(media) = self.peer_file(&contact_id, FileSlot::Voice) {
            return Ok(media);
        }
        let data = self.fetch_profile_object(&manifest).await?;
        if parse_voice(&data).ok().map(|m| m.duration_ms()) != Some(duration_ms) {
            return Err(CoreError::Invalid);
        }
        self.cache_part(conversation, FileSlot::Voice.cache_id(&contact_id, &manifest), MediaPart::Full, FileKind::Voice, &data)?;
        self.push_event(ClientEvent::ProfileChanged { contact_id: contact_id.clone() });
        self.peer_file(&contact_id, FileSlot::Voice).ok_or(CoreError::NotFound)
    }

    /// Our avatar as sent, if any.
    #[must_use]
    pub fn avatar(&self) -> Option<Vec<u8>> {
        self.state.ext.avatar.as_ref().map(|a| a.image.clone()).filter(|i| !i.is_empty())
    }

    /// Our banner as sent, if any.
    #[must_use]
    pub fn banner(&self) -> Option<Vec<u8>> {
        self.state.ext.banner.as_ref().map(|a| a.image.clone()).filter(|i| !i.is_empty())
    }

    pub(super) fn schedule_profiles(&mut self) {
        let contacts: Vec<String> = self.state.contacts.iter().map(|c| c.id.clone()).collect();
        for contact in contacts {
            self.schedule_profile(&contact);
        }
    }

    /// When [`Self::avatar_due`] and [`Self::avatars_due`] have work.
    pub(super) fn avatars_due_at(&self, due: &mut impl FnMut(u64)) {
        for slot in FileSlot::ALL {
            if let Some(own) = slot.own(&self.state.ext) {
                // A new upload (0) or a renewal under way (past) is due now.
                due(if own.image.is_empty() { own.fetch_at_ms } else { own.renew_at_ms });
            }
        }
        for p in &self.state.ext.peer_profiles {
            for (slot, retry_at) in [(FileSlot::Avatar, p.avatar_retry_at), (FileSlot::Banner, p.banner_retry_at)] {
                if slot.peer(p).is_some() && self.peer_file(&p.contact_id, slot).is_none() {
                    due(retry_at);
                }
            }
        }
    }

    /// With more contacts than the copies of our files are for, plans new
    /// ones: the spare reads last until then. The time is random so that
    /// one device of the account puts them.
    fn more_copies(&mut self) {
        let now = self.now();
        let wanted = copies_for(self.file_readers().count());
        let latest = now.saturating_add(MORE_COPIES_MS);
        let at = now.saturating_add(random_in((HOUR_MS, MORE_COPIES_MS)));
        for slot in FileSlot::ALL {
            if let Some(own) = slot.own_mut(&mut self.state.ext).as_mut().filter(|o| o.renew_at_ms > latest && !o.image.is_empty() && o.copies() < wanted) {
                own.renew_at_ms = at;
                self.dirty = true;
            }
        }
    }

    /// Puts our profile files' objects (one chunk each) when new or due
    /// again. The first one due takes with it those due soon: a contact
    /// then gets one profile a week, not one per file. A file just renewed
    /// is not due again for five days, so none goes round twice.
    pub(super) async fn avatar_due(&mut self) -> Result<()> {
        self.more_copies();
        let now = self.now();
        let ext = &mut self.state.ext;
        let mut put: Vec<&mut OwnFile> =
            [&mut ext.avatar, &mut ext.banner, &mut ext.voice_hello].into_iter().flatten().filter(|f| f.renew_at_ms > 0 && !f.image.is_empty()).collect();
        if put.iter().any(|f| f.renew_at_ms <= now) {
            let soon = now.saturating_add(RENEW_TOGETHER_MS);
            put.iter_mut().filter(|f| f.renew_at_ms <= soon).for_each(|f| f.renew_at_ms = f.renew_at_ms.min(now));
        }
        let mut outcome = Ok(());
        for slot in FileSlot::ALL {
            outcome = outcome.and(self.file_due(slot).await);
        }
        outcome
    }

    /// Puts one file's copies when it is new or due again; once the Poste
    /// has them all, the profile goes to every contact.
    async fn file_due(&mut self, slot: FileSlot) -> Result<()> {
        let now = self.now();
        let Some(own) = slot.own(&self.state.ext).cloned() else {
            return Ok(());
        };
        if own.image.is_empty() && !own.given.is_empty() {
            let any = kdf::random_below(own.given.len() as u64)? as usize;
            return if now < own.fetch_at_ms { Ok(()) } else { self.fetch_own_file(slot, &own.given[any]).await };
        }
        // Also an unfinished renewal deferred after a reconnect.
        if now < own.renew_at_ms {
            return Ok(());
        }
        let mut uploads: Vec<Upload> =
            own.uploads().map(|u| Upload::decode(u)).collect::<core::result::Result<_, _>>().map_err(|_| CoreError::StateCorrupted)?;
        // Old objects, ours or put by another device, expire on their own:
        // contacts are given them until every new copy is put.
        let given = own.addresses();
        let mut replaced = own.replaced.clone();
        if uploads.iter().all(Upload::is_complete) || uploads.iter().any(|u| u.ttl_hours(now).is_err()) {
            uploads = prepare_copies(slot, &own.image, copies_for(self.file_readers().count()), now)?;
            replaced.extend(own.uploads().cloned());
            replaced.retain(|u| Upload::decode(u).is_ok_and(|u| u.manifest().live(now).is_ok()));
        }
        let mut step = Ok(());
        for upload in uploads.iter_mut().filter(|u| !u.is_complete()) {
            let links = match upload.take_links() {
                Some(links) => links,
                None => upload.links(&own.image)?,
            };
            step = self.put_next_chunk(upload, &own.image, &links).await.map(drop);
            if step.is_err() {
                break;
            }
        }
        let done = uploads.iter().all(Upload::is_complete);
        if let Some(image) = slot.own_mut(&mut self.state.ext).as_mut() {
            let mut records = uploads.iter().map(|u| u.encode().to_vec());
            image.upload = records.next().unwrap_or_default();
            image.more_uploads = records.collect();
            image.given = given;
            image.replaced = replaced;
            if let Some(first) = uploads.first().filter(|_| done) {
                image.given = Vec::new();
                image.restored = false;
                image.renew_at_ms = renewal_ms(first.manifest().expiry().hours(), now);
            }
        }
        self.dirty = true;
        if done {
            let key = [slot.entry_key()];
            match slot.own(&self.state.ext).and_then(address_entry) {
                // Renewed or restored, it is still the same choice of the user.
                Some(value) if own.renew_at_ms > 0 || own.restored => self.state.ext.latest.renew(KIND_PROFILE, &key, value),
                Some(value) => self.date_change(&key, value)?,
                None => {}
            }
            self.schedule_profiles();
        }
        match step {
            Err(e) if is_transient(&e) => Ok(()),
            other => other,
        }
    }

    /// Our profile images put already are due again now (tests: the
    /// clock cannot jump days). False when none was put.
    #[cfg(feature = "hostile")]
    pub fn renew_own_images_now(&mut self) -> bool {
        let ext = &mut self.state.ext;
        let mut any = false;
        for own in [ext.avatar.as_mut(), ext.banner.as_mut(), ext.voice_hello.as_mut()].into_iter().flatten().filter(|o| o.renew_at_ms > 0) {
            own.renew_at_ms = 1;
            any = true;
        }
        any
    }

    /// Whether our profile images were all put at least once (tests).
    #[cfg(feature = "hostile")]
    #[must_use]
    pub fn own_images_put(&self) -> bool {
        [self.state.ext.avatar.as_ref(), self.state.ext.banner.as_ref(), self.state.ext.voice_hello.as_ref()].into_iter().flatten().all(|o| o.renew_at_ms > 0)
    }

    /// Fetches the contacts' avatars and banners not in the media cache.
    pub(super) async fn avatars_due(&mut self) -> Result<()> {
        let now = self.now();
        let mut due = Vec::new();
        for p in &self.state.ext.peer_profiles {
            for (slot, max_px) in FileSlot::PICTURES {
                let retry_at = if slot == FileSlot::Avatar { p.avatar_retry_at } else { p.banner_retry_at };
                if let Some(m) = slot.peer(p).filter(|_| retry_at <= now) {
                    if self.peer_file(&p.contact_id, slot).is_none() {
                        due.push((p.contact_id.clone(), slot, max_px, m.clone()));
                    }
                }
            }
        }
        for (contact_id, slot, max_px, manifest) in due {
            match self.fetch_image(&contact_id, slot, max_px, &manifest).await {
                Ok(()) => {
                    self.picture_arrived(&contact_id, slot);
                    self.push_event(ClientEvent::ProfileChanged { contact_id });
                }
                Err(e) if is_transient(&e) => return Ok(()),
                Err(_) => {
                    if let Some(p) = self.state.ext.peer_profiles.iter_mut().find(|p| p.contact_id == contact_id) {
                        let retry_at = if slot == FileSlot::Avatar { &mut p.avatar_retry_at } else { &mut p.banner_retry_at };
                        *retry_at = now.saturating_add(AVATAR_RETRY_MS);
                    }
                    self.dirty = true;
                }
            }
        }
        Ok(())
    }

    async fn fetch_image(&mut self, contact_id: &str, slot: FileSlot, max_px: (u32, u32), manifest_bytes: &[u8]) -> Result<()> {
        let data = self.fetch_image_object(manifest_bytes, max_px).await?;
        let conversation = Self::conversation_of(contact_id)?;
        self.cache_part(conversation, slot.cache_id(contact_id, manifest_bytes), MediaPart::Full, FileKind::Avatar, &data)
    }

    /// Fetches a profile-kind image object (one replica) and checks it is
    /// a WebP within `max_px`.
    pub(super) async fn fetch_image_object(&mut self, manifest_bytes: &[u8], max_px: (u32, u32)) -> Result<Zeroizing<Vec<u8>>> {
        let data = self.fetch_profile_object(manifest_bytes).await?;
        if self.render_decision(FileKind::Avatar, &data).policy != RenderPolicy::InlineImage {
            return Err(CoreError::Invalid);
        }
        let (max_width, max_height) = max_px;
        if webp_size(&data).is_none_or(|(w, h)| w > max_width || h > max_height) {
            return Err(CoreError::Invalid);
        }
        Ok(data)
    }

    /// Fetches an object of the profile kind; what it holds is still to be
    /// checked.
    async fn fetch_profile_object(&mut self, manifest_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let manifest = Manifest::decode(manifest_bytes).map_err(|_| CoreError::StateCorrupted)?;
        manifest.live(self.now())?;
        let mut download = Download::new(manifest, ReplicaIndex::new(0))?;
        let mut data = Zeroizing::new(Vec::new());
        while let Some((_, plain)) = self.download_chunk(&mut download).await? {
            data.extend_from_slice(&plain);
        }
        self.finish_download(&download, &data)?;
        Ok(data)
    }

    pub(super) fn forget_profile_of(&mut self, contact_id: &str) {
        self.state.ext.peer_profiles.retain(|p| p.contact_id != contact_id);
        self.state.ext.profile_due.retain(|(c, _)| c != contact_id);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::attachment::ChunkIndex;
    use crate::client::bench::client;
    use crate::household::sync::latest::{Entry, Extent};
    use crate::model::ConversationSettings;

    const PICTURE: &[u8] = include_bytes!("../../tests/data/media/meta.webp");

    /// A client with a name, this many contacts and its picture put.
    fn with_picture(contacts: usize) -> Client {
        let mut c = client().unwrap();
        c.set_profile(Profile { display_name: "Alice".into(), ..Profile::default() }).unwrap();
        for _ in 0..contacts {
            add_contact(&mut c);
        }
        c.set_avatar(Some(PICTURE.to_vec())).unwrap();
        put(&mut c);
        c
    }

    /// One more contact, without a group of its own: only counted here.
    fn add_contact(c: &mut Client) {
        if c.state.contacts.is_empty() {
            c.bench_conversation(1).unwrap();
            return;
        }
        let mut more = c.state.contacts[0].clone();
        more.id = ConversationId::from_bytes(kdf::random().unwrap()).to_text();
        more.peer_ik = kdf::random().unwrap();
        c.state.contacts.push(more);
    }

    fn put(c: &mut Client) {
        let renew_at_ms = c.now() + 100 * HOUR_MS;
        let own = c.state.ext.avatar.as_mut().unwrap();
        for record in std::iter::once(&mut own.upload).chain(&mut own.more_uploads) {
            let mut upload = Upload::decode(record).unwrap();
            upload.mark_done(ReplicaIndex::new(0), ChunkIndex::new(0));
            *record = upload.encode().to_vec();
        }
        own.renew_at_ms = renew_at_ms;
    }

    /// The contacts given each copy.
    fn readers(c: &Client) -> Vec<Vec<String>> {
        let mut by_copy = std::collections::BTreeMap::<Vec<u8>, Vec<String>>::new();
        for contact in &c.state.contacts {
            if let Some(m) = c.shared_profile(&contact.id).0.avatar {
                by_copy.entry(m).or_default().push(contact.id.clone());
            }
        }
        let mut readers: Vec<_> = by_copy.into_values().collect();
        readers.sort();
        readers
    }

    #[test]
    fn no_copy_is_given_to_more_contacts_than_it_is_for() {
        let mut c = with_picture(65);
        assert_eq!(c.state.ext.avatar.as_ref().unwrap().copies(), 4);
        let first = readers(&c);
        let mut counts: Vec<usize> = first.iter().map(Vec::len).collect();
        counts.sort_unstable();
        assert_eq!(counts, [16, 16, 16, 17]);
        assert_eq!(readers(&c), first, "the same copy each time it is sent");
        // The next objects are read by other groups of contacts.
        c.set_avatar(Some(PICTURE.to_vec())).unwrap();
        assert!(readers(&c).is_empty(), "nothing is given before it is put");
        put(&mut c);
        assert_ne!(readers(&c), first);

        // A contact that gets the name only takes no copy.
        let one = Client::conversation_of(&c.state.contacts[0].id).unwrap();
        c.set_conversation_settings(one, ConversationSettings { profile: ProfileSharing::NameOnly, ..ConversationSettings::default() }).unwrap();
        assert_eq!(c.file_readers().count(), 64);
        assert_eq!(readers(&c).iter().map(Vec::len).sum::<usize>(), 64);

        // Chosen on another device, for a conversation without a setting
        // here: it counts the same.
        let peer = c.state.contacts[1].peer_ik;
        let chosen = Entry { kind: KIND_PROFILE, key: [&[9][..], &peer].concat(), changed_ms: c.now(), value: vec![1], unsent: false };
        c.take_latest(Extent::Changes, vec![chosen]);
        assert_eq!(c.file_readers().count(), 63);
        let mut counts: Vec<usize> = readers(&c).iter().map(Vec::len).collect();
        counts.sort_unstable();
        assert_eq!(counts, [15, 16, 16, 16]);
    }

    #[test]
    fn copies_follow_the_number_of_contacts() {
        for (contacts, copies) in [(0, 1), (1, 1), (32, 1), (33, 2), (64, 2), (65, 4), (128, 4), (129, 8), (257, 16), (512, 16), (513, 16), (100_000, 16)] {
            assert_eq!(copies_for(contacts), copies, "{contacts}");
        }
        let mut c = with_picture(32);
        let planned = |c: &Client| c.state.ext.avatar.as_ref().unwrap().renew_at_ms;
        let before = planned(&c);
        c.more_copies();
        assert_eq!(planned(&c), before);
        add_contact(&mut c);
        c.more_copies();
        let soon = planned(&c);
        assert!(soon < before && soon <= c.now() + MORE_COPIES_MS);
        c.more_copies();
        assert_eq!(planned(&c), soon, "planned once");
    }

    #[test]
    fn the_devices_pass_on_one_to_sixteen_different_copies() {
        let now = client().unwrap().now();
        let copies = |file: &[u8], n: usize| -> Vec<Vec<u8>> {
            prepare_copies(FileSlot::Avatar, file, n, now).unwrap().iter().map(|u| u.manifest().encode().to_vec()).collect()
        };
        let entry = |given: Vec<Vec<u8>>| {
            address_entry(&OwnFile {
                image: Vec::new(), waveform: Vec::new(), duration_ms: 0, given, fetch_at_ms: 0, upload: Vec::new(), more_uploads: Vec::new(), replaced: Vec::new(), restored: false, renew_at_ms: 1,
            })
            .unwrap()
        };
        let sixteen = copies(PICTURE, 16);
        for n in [1, 2, 16] {
            assert_eq!(read_addresses(FileSlot::Avatar, &entry(sixteen[..n].to_vec())).unwrap().given, sixteen[..n]);
        }
        let good = entry(sixteen[..2].to_vec());
        let mut none = good[..5].to_vec();
        none[4] = 0;
        let mut later = good.clone();
        later[3] ^= 1;
        let cases = [
            ("none", none),
            ("seventeen", entry(copies(PICTURE, 17))),
            ("the same twice", entry(vec![sixteen[0].clone(), sixteen[1].clone(), sixteen[0].clone()])),
            ("two files", entry(vec![sixteen[0].clone(), copies(b"another", 1).remove(0)])),
            ("another hour", later),
            ("a byte more", [&good[..], &[0]].concat()),
            ("cut", good[..good.len() - 1].to_vec()),
        ];
        for (what, value) in cases {
            assert!(read_addresses(FileSlot::Avatar, &value).is_none(), "{what}");
        }
        assert!(read_addresses(FileSlot::Voice, &good).is_none(), "a picture is no recording");

        // Refused, it leaves what the device had.
        let mut c = with_picture(1);
        let mine = c.state.ext.avatar.as_ref().unwrap().addresses();
        assert_eq!(c.take_own_file(FileSlot::Avatar, &entry(copies(PICTURE, 17))), Err(CoreError::Invalid));
        assert_eq!(c.state.ext.avatar.as_ref().unwrap().addresses(), mine);
        c.take_own_file(FileSlot::Avatar, &entry(sixteen.clone())).unwrap();
        assert_eq!(c.state.ext.avatar.as_ref().unwrap().addresses(), sixteen);
    }

    #[test]
    fn a_contact_keeps_its_picture_until_the_new_one_is_here() {
        let mut c = client().unwrap();
        let conversation = c.bench_conversation(1).unwrap().conversation;
        let id = conversation.to_text();
        let slot = FileSlot::Avatar;
        let now = c.now();
        let manifest = |file: &[u8]| prepare_file(slot, file, now).unwrap().manifest().encode().to_vec();
        let (old, new) = (manifest(PICTURE), manifest(b"another"));
        let mut seq = 0;
        let mut shares = |c: &mut Client, avatar: Option<&Vec<u8>>| {
            seq += 1;
            c.apply_peer_profile(&id, seq, 0, ProfileContent { display_name: "Bob".into(), avatar: avatar.cloned(), ..ProfileContent::default() });
        };
        let arrives = |c: &mut Client, m: &[u8]| {
            c.cache_part(conversation, slot.cache_id(&id, m), MediaPart::Full, FileKind::Avatar, PICTURE).unwrap();
            c.picture_arrived(&id, slot);
        };
        let seen = |c: &Client| c.contact_profile(conversation).unwrap().avatar;
        shares(&mut c, Some(&old));
        assert_eq!(seen(&c), None);
        arrives(&mut c, &old);
        let first = seen(&c);
        assert!(first.is_some());
        shares(&mut c, Some(&new));
        assert_eq!(seen(&c), first, "the new one is not here");
        // A third one before the second came, then the first again.
        shares(&mut c, Some(&manifest(b"third")));
        assert_eq!(seen(&c), first);
        shares(&mut c, Some(&old));
        assert_eq!((seen(&c), c.state.ext.peer_profiles[0].shown.len()), (first, 0));
        shares(&mut c, Some(&new));
        arrives(&mut c, &new);
        assert_ne!(seen(&c), first);
        assert!(c.media().cache.find(&slot.cache_id(&id, &old), MediaPart::Full).is_none(), "the replaced one is gone");
        // Removed by the contact, it goes at once, the one waited for too.
        shares(&mut c, Some(&old));
        assert!(seen(&c).is_some());
        shares(&mut c, None);
        assert_eq!(seen(&c), None);
        assert!(c.media().cache.find(&slot.cache_id(&id, &new), MediaPart::Full).is_none());
    }

    /// Offline, nothing ever waits.
    fn now<T>(work: impl std::future::Future<Output = T>) -> T {
        match std::pin::pin!(work).poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
            std::task::Poll::Ready(done) => done,
            std::task::Poll::Pending => panic!("waits"),
        }
    }

    /// A contact can still read the copies a renewal replaced.
    #[test]
    fn a_removed_picture_takes_its_replaced_copies_with_it() {
        let mut c = with_picture(33);
        let old: Vec<Vec<u8>> = c.state.ext.avatar.as_ref().unwrap().uploads().cloned().collect();
        assert_eq!(old.len(), 2);
        c.state.ext.avatar.as_mut().unwrap().renew_at_ms = 1;
        now(c.file_due(FileSlot::Avatar)).unwrap();
        put(&mut c);
        let new: Vec<Vec<u8>> = c.state.ext.avatar.as_ref().unwrap().uploads().cloned().collect();
        assert!(new.iter().all(|u| !old.contains(u)));
        assert!(c.media().object_deletes.is_empty(), "contacts read them until they have the new address");
        c.set_avatar(None).unwrap();
        let deleted = &c.media().object_deletes;
        assert!(old.iter().chain(&new).all(|u| deleted.contains(u)), "{} deleted", deleted.len());

        // Expired, they are forgotten.
        let mut c = with_picture(1);
        let long_ago = prepare_file(FileSlot::Avatar, PICTURE, c.now() - 200 * HOUR_MS).unwrap().encode().to_vec();
        let own = c.state.ext.avatar.as_mut().unwrap();
        (own.replaced, own.renew_at_ms) = (vec![long_ago.clone()], 1);
        now(c.file_due(FileSlot::Avatar)).unwrap();
        let kept = &c.state.ext.avatar.as_ref().unwrap().replaced;
        assert!(kept.len() == 1 && !kept.contains(&long_ago));
    }

    /// The pictures come back with a backup, and no contact is told that
    /// there are none meanwhile.
    #[test]
    fn a_backup_brings_the_pictures_back_before_any_profile_leaves() {
        let mut old = with_picture(1);
        old.set_banner(Some(PICTURE.to_vec())).unwrap();
        let files = old.backup_files();
        assert_eq!(files.iter().map(|(key, _)| *key).collect::<Vec<_>>(), [6, 7]);
        let mut c = client().unwrap();
        c.set_profile(Profile { display_name: "Alice".into(), ..Profile::default() }).unwrap();
        add_contact(&mut c);
        c.take_backup_files(&files);
        assert_eq!((c.avatar(), c.banner()), (old.avatar(), old.banner()));
        assert!(c.holds_profile());
        put(&mut c);
        c.state.ext.avatar.as_mut().unwrap().restored = false;
        assert!(c.holds_profile(), "the banner is not put");
        // It is no new choice: one made since on another device wins.
        let removed = Entry { kind: KIND_PROFILE, key: vec![7], changed_ms: 1, value: Vec::new(), unsent: false };
        c.take_latest(Extent::Changes, vec![removed]);
        assert!(c.banner().is_none() && !c.holds_profile());

        // What this device has stays; what is no picture, or of a later
        // kind, is left out.
        let mut c = client().unwrap();
        c.set_avatar(Some(PICTURE.to_vec())).unwrap();
        c.take_backup_files(&[(6, b"no picture".to_vec()), (7, b"no picture".to_vec()), (8, vec![1]), (40, vec![1])]);
        assert!(c.avatar().is_some() && c.banner().is_none() && c.last_error.is_some() && !c.holds_profile());
    }

    #[test]
    fn the_largest_image_accepted_is_one_chunk() {
        let one = prepare_file(FileSlot::Avatar, &vec![7; MAX_IMAGE_BYTES], 0).unwrap();
        assert_eq!(one.manifest().chunks.get(), 1);
        let over = prepare_file(FileSlot::Avatar, &vec![7; MAX_IMAGE_BYTES + 1], 0).unwrap();
        assert_eq!(over.manifest().chunks.get(), 2);
    }

    #[test]
    fn contact_text_loses_controls_and_overrides() {
        assert_eq!(clean("  Ali\u{202e}ce\u{0007}  ", false).as_deref(), Some("Alice"));
        assert_eq!(clean("line one\nline two\r", true).as_deref(), Some("line one\nline two"));
        assert_eq!(clean("line one\nline two", false).as_deref(), Some("line oneline two"));
        assert_eq!(clean("\u{2066}\u{2069} \t", false), None);
        // A line separator is a line break; a text of which nothing shows
        // is none, whoever the name is of.
        assert_eq!(clean("a\u{2028}b\u{2029}c", true).as_deref(), Some("a\nb\nc"));
        assert_eq!(clean("a\u{2028}b\u{2029}c", false).as_deref(), Some("abc"));
        for blank in ["\u{3164}", "\u{200b}\u{2060}", " \u{2800} "] {
            assert_eq!((clean(blank, false), sanitize_display_name(blank)), (None, String::new()), "{blank:?}");
        }
        assert_eq!(sanitize_display_name("Bo\u{202e}b\u{2028} "), "Bob");
        assert_eq!(sanitize_display_name(&"n".repeat(65)).len(), 64);
        let mut c = client().unwrap();
        let name = |n: &str| Profile { display_name: n.into(), ..Profile::default() };
        assert_eq!(c.set_profile(name("\u{3164}")), Err(CoreError::Invalid));
        assert_eq!(bounded(Some("é".repeat(96)), MAX_BIO_BYTES, true), Err(CoreError::TooLarge));
        assert_eq!(bounded(Some("é".repeat(95)), MAX_BIO_BYTES, true), Ok(Some("é".repeat(95))));
        assert_eq!(bounded(Some("   ".into()), MAX_BIO_BYTES, true), Ok(None));
    }
}

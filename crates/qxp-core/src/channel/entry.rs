//! Channel entries and their leaves.
//!
//! Entry: `version ‖ kind ‖ body ‖ signature`, every field fixed or
//! length-prefixed, integers big-endian, nothing after the signature.
//! Signed message: `"qxp/channel/v1" ‖ channel_id ‖ version ‖ kind ‖ body`,
//! under the context string of the kind. Bodies:
//!
//! | kind | signer | body |
//! |---|---|---|
//! | 1 genesis | root | `created_day:u32 ‖ name_len:u8 ‖ name ‖ desc_len:u16 ‖ desc` |
//! | 2 moderator cert | root | `pk[1312] ‖ serial:u64 ‖ not_before:u32 ‖ not_after:u32 ‖ name_len:u8 ‖ name` |
//! | 3 moderator revoke | root | `moderator[32] ‖ last_valid_seq:u64 ‖ reason:u8` |
//! | 4 post | moderator | `moderator[32] ‖ seq:u64 ‖ day:u32 ‖ reply_to:u64 (0 = none) ‖ text_len:u16 ‖ text` |
//! | 5 retract | moderator | `moderator[32] ‖ seq:u64 ‖ target:u64` |
//! | 6 root retract | root | `target:u64` |
//! | 7 sealed | moderator | `moderator[32] ‖ seq:u64 ‖ day:u32 ‖ len:u16 ‖ sealed[len]` |
//!
//! Leaf: `kind ‖ part ‖ parts ‖ len:u16 ‖ payload`. An entry is cut into
//! full leaves followed by one non-empty last leaf, so each entry has one
//! leaf sequence only.

use core::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{ChannelId, ModeratorId};
use crate::sig::{verify_identity, IdentityKey, MlDsa44Key, MlDsa44Public, MLDSA44_PK_LEN, MLDSA44_SIG_LEN, SLHDSA_PK_LEN, SLHDSA_SIG_LEN};
use crate::{kdf, CoreError, Result};

pub const ENTRY_VERSION: u8 = 1;
/// Domain prefix of every signed entry message.
pub const ENTRY_DOMAIN: &[u8] = b"qxp/channel/v1";
/// One feed-sized leaf: it travels in an `ITEM` envelope.
pub const LEAF_MAX_LEN: usize = qxp_wire::body::ENVELOPE_LEN;
pub const LEAF_HEADER_LEN: usize = 5;
pub const LEAF_MAX_PAYLOAD: usize = LEAF_MAX_LEN - LEAF_HEADER_LEN;
pub const MAX_PARTS: u8 = qxp_wire::body::CHANNEL_MAX_LEAVES;
/// Largest entry the Poste accepts in one append.
pub const MAX_ENTRY_LEN: usize = qxp_wire::body::CHANNEL_ENTRY_MAX_LEN;
/// Post text budget: a post with its ML-DSA-44 signature fits one leaf.
pub const MAX_TEXT_LEN: usize = 1_400;
pub const MAX_NAME_LEN: usize = 64;
/// Largest body of a sealed entry: with its 48 bytes of header and its
/// ML-DSA-44 signature the entry then has [`MAX_ENTRY_LEN`] bytes.
pub const MAX_SEALED_LEN: usize = MAX_ENTRY_LEN - 48 - MLDSA44_SIG_LEN;

/// Why an entry or leaf was refused. Static, no peer data.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntryError {
    #[error("malformed leaf")]
    BadLeaf,
    #[error("leaf parts out of order")]
    PartsOutOfOrder,
    #[error("leaf part without its first part")]
    OrphanPart,
    #[error("entry not complete under the checkpoint")]
    Truncated,
    #[error("malformed entry")]
    Malformed,
    #[error("unknown entry version")]
    UnknownVersion,
    #[error("unknown entry kind")]
    UnknownKind,
    #[error("text refused")]
    BadText,
    #[error("name refused")]
    BadName,
    #[error("entry before the genesis")]
    MissingGenesis,
    #[error("genesis not first")]
    DuplicateGenesis,
    #[error("signature verification failed")]
    BadSignature,
    #[error("moderator not certified")]
    UnknownModerator,
    #[error("moderator revoked")]
    Revoked,
    #[error("moderator already revoked")]
    AlreadyRevoked,
    #[error("outside the certificate validity")]
    OutsideValidity,
    #[error("certificate validity empty")]
    BadValidity,
    #[error("certificate serial not above the previous one")]
    StaleSerial,
    #[error("too many moderators")]
    TooManyModerators,
    #[error("sequence number already used")]
    SeqReplay,
    #[error("sequence number skips a post")]
    SeqGap,
    #[error("sequence number beyond the revocation cut-off")]
    BeyondCutoff,
    #[error("target is not a post")]
    UnknownTarget,
    #[error("target already removed")]
    AlreadyRetracted,
    #[error("moderators remove only their own posts")]
    NotOwnPost,
    /// Refused by the Poste only: a post dated more than a day away from
    /// the Poste's clock.
    #[error("post not dated today")]
    WrongDay,
}

type EntryResult<T> = core::result::Result<T, EntryError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EntryKind {
    Genesis = 1,
    ModeratorCert = 2,
    ModeratorRevoke = 3,
    Post = 4,
    Retract = 5,
    RootRetract = 6,
    /// A body only its readers can open (a Kêr state log); the Poste and
    /// a public reader never look inside.
    Sealed = 7,
}

impl EntryKind {
    fn from_u8(value: u8) -> EntryResult<Self> {
        Ok(match value {
            1 => Self::Genesis,
            2 => Self::ModeratorCert,
            3 => Self::ModeratorRevoke,
            4 => Self::Post,
            5 => Self::Retract,
            6 => Self::RootRetract,
            7 => Self::Sealed,
            _ => return Err(EntryError::UnknownKind),
        })
    }

    /// Signed by the channel root (SLH-DSA), else by a moderator (ML-DSA-44).
    #[must_use]
    pub const fn root_signed(self) -> bool {
        !matches!(self, Self::Post | Self::Retract | Self::Sealed)
    }

    /// FIPS 204/205 context string, one per signed type.
    #[must_use]
    pub const fn sig_context(self) -> &'static [u8] {
        match self {
            Self::Genesis => b"qxp.2 channel genesis",
            Self::ModeratorCert => b"qxp.2 channel moderator",
            Self::ModeratorRevoke => b"qxp.2 channel revoke",
            Self::Post => b"qxp.2 channel post",
            Self::Retract => b"qxp.2 channel retract",
            Self::RootRetract => b"qxp.2 channel root retract",
            Self::Sealed => b"qxp.2 channel sealed",
        }
    }

    const fn signature_len(self) -> usize {
        if self.root_signed() {
            SLHDSA_SIG_LEN
        } else {
            MLDSA44_SIG_LEN
        }
    }
}

fn text_ok(text: &str, max: usize, allow_newlines: bool) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.chars().all(|c| !c.is_control() || (allow_newlines && (c == '\n' || c == '\t')))
}

/// Post or description text: UTF-8, 1 to [`MAX_TEXT_LEN`] bytes, no control
/// character but newline and tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ChannelText(String);

impl ChannelText {
    pub fn new(text: String) -> EntryResult<Self> {
        if text_ok(&text, MAX_TEXT_LEN, true) {
            Ok(Self(text))
        } else {
            Err(EntryError::BadText)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ChannelText {
    type Error = EntryError;
    fn try_from(text: String) -> EntryResult<Self> {
        Self::new(text)
    }
}

impl From<ChannelText> for String {
    fn from(text: ChannelText) -> Self {
        text.0
    }
}

/// Channel or moderator name: UTF-8, 1 to [`MAX_NAME_LEN`] bytes, no control
/// character, no surrounding whitespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DisplayName(String);

impl DisplayName {
    pub fn new(name: String) -> EntryResult<Self> {
        if text_ok(&name, MAX_NAME_LEN, false) && name.trim() == name {
            Ok(Self(name))
        } else {
            Err(EntryError::BadName)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for DisplayName {
    type Error = EntryError;
    fn try_from(name: String) -> EntryResult<Self> {
        Self::new(name)
    }
}

impl From<DisplayName> for String {
    fn from(name: DisplayName) -> Self {
        name.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    pub created_day: u32,
    pub name: DisplayName,
    pub description: ChannelText,
    /// The Poste lists the log in `channel-logs`, where anyone finds it.
    /// Signed by the root: the Poste cannot list an unlisted log, nor
    /// unlist a listed one, without a witness seeing it.
    pub listed: bool,
}

/// Certifies one moderator key for the days `not_before_day..=not_after_day`.
/// A later certificate of the same key with a higher serial replaces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeratorCert {
    pub public: [u8; MLDSA44_PK_LEN],
    pub serial: u64,
    pub not_before_day: u32,
    pub not_after_day: u32,
    pub display_name: DisplayName,
}

impl ModeratorCert {
    #[must_use]
    pub fn moderator(&self) -> ModeratorId {
        ModeratorId(kdf::sha256(&[&self.public]))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RevokeReason {
    Compromised = 1,
    Retired = 2,
}

/// Ends a moderator: nothing it signs after this entry counts, and its
/// actions with a sequence number above `last_valid_seq` stop counting
/// wherever they sit in the log, so a stolen key cannot backdate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeratorRevoke {
    pub moderator: ModeratorId,
    pub last_valid_seq: u64,
    pub reason: RevokeReason,
}

/// `seq` counts the moderator's posts and retracts from 1, without gaps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Post {
    pub moderator: ModeratorId,
    pub seq: u64,
    pub day: u32,
    /// Entry index of the post answered.
    pub reply_to: Option<NonZeroU64>,
    pub text: ChannelText,
}

/// A moderator removes one of its own posts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retract {
    pub moderator: ModeratorId,
    pub seq: u64,
    pub target: u64,
}

/// The opaque body of a sealed entry: 1 to [`MAX_SEALED_LEN`] bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBytes(Vec<u8>);

impl SealedBytes {
    pub fn new(bytes: Vec<u8>) -> EntryResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_SEALED_LEN {
            return Err(EntryError::Malformed);
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// An entry whose body is sealed to its readers. `seq` is the next
/// number of the moderator, shared with its posts and retracts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub moderator: ModeratorId,
    pub seq: u64,
    pub day: u32,
    pub sealed: SealedBytes,
}

/// The root removes any post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRetract {
    pub target: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryBody {
    Genesis(Genesis),
    ModeratorCert(Box<ModeratorCert>),
    ModeratorRevoke(ModeratorRevoke),
    Post(Post),
    Retract(Retract),
    RootRetract(RootRetract),
    Sealed(Sealed),
}

/// Consumes a byte string exactly.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> EntryResult<&'a [u8]> {
        if self.0.len() < n {
            return Err(EntryError::Malformed);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> EntryResult<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| EntryError::Malformed)
    }

    fn u8(&mut self) -> EntryResult<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> EntryResult<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> EntryResult<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> EntryResult<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn string(&mut self, len: usize) -> EntryResult<String> {
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| EntryError::Malformed)
    }
}

fn put_name(out: &mut Vec<u8>, name: &DisplayName) {
    // At most MAX_NAME_LEN bytes, checked by DisplayName.
    out.push(name.as_str().len() as u8);
    out.extend_from_slice(name.as_str().as_bytes());
}

fn put_text(out: &mut Vec<u8>, text: &ChannelText) {
    out.extend_from_slice(&(text.as_str().len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_str().as_bytes());
}

impl EntryBody {
    #[must_use]
    pub fn kind(&self) -> EntryKind {
        match self {
            Self::Genesis(_) => EntryKind::Genesis,
            Self::ModeratorCert(_) => EntryKind::ModeratorCert,
            Self::ModeratorRevoke(_) => EntryKind::ModeratorRevoke,
            Self::Post(_) => EntryKind::Post,
            Self::Retract(_) => EntryKind::Retract,
            Self::RootRetract(_) => EntryKind::RootRetract,
            Self::Sealed(_) => EntryKind::Sealed,
        }
    }

    /// The moderator whose key must have signed this body.
    #[must_use]
    pub fn moderator(&self) -> Option<ModeratorId> {
        match self {
            Self::Post(p) => Some(p.moderator),
            Self::Retract(r) => Some(r.moderator),
            Self::Sealed(s) => Some(s.moderator),
            _ => None,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Genesis(g) => {
                out.extend_from_slice(&g.created_day.to_be_bytes());
                put_name(out, &g.name);
                put_text(out, &g.description);
                out.push(u8::from(g.listed));
            }
            Self::ModeratorCert(c) => {
                out.extend_from_slice(&c.public);
                out.extend_from_slice(&c.serial.to_be_bytes());
                out.extend_from_slice(&c.not_before_day.to_be_bytes());
                out.extend_from_slice(&c.not_after_day.to_be_bytes());
                put_name(out, &c.display_name);
            }
            Self::ModeratorRevoke(r) => {
                out.extend_from_slice(&r.moderator.0);
                out.extend_from_slice(&r.last_valid_seq.to_be_bytes());
                out.push(r.reason as u8);
            }
            Self::Post(p) => {
                out.extend_from_slice(&p.moderator.0);
                out.extend_from_slice(&p.seq.to_be_bytes());
                out.extend_from_slice(&p.day.to_be_bytes());
                out.extend_from_slice(&p.reply_to.map_or(0, NonZeroU64::get).to_be_bytes());
                put_text(out, &p.text);
            }
            Self::Retract(r) => {
                out.extend_from_slice(&r.moderator.0);
                out.extend_from_slice(&r.seq.to_be_bytes());
                out.extend_from_slice(&r.target.to_be_bytes());
            }
            Self::RootRetract(r) => out.extend_from_slice(&r.target.to_be_bytes()),
            Self::Sealed(s) => {
                out.extend_from_slice(&s.moderator.0);
                out.extend_from_slice(&s.seq.to_be_bytes());
                out.extend_from_slice(&s.day.to_be_bytes());
                // At most MAX_SEALED_LEN bytes, checked by SealedBytes.
                out.extend_from_slice(&(s.sealed.0.len() as u16).to_be_bytes());
                out.extend_from_slice(&s.sealed.0);
            }
        }
    }

    fn decode(kind: EntryKind, r: &mut Reader<'_>) -> EntryResult<Self> {
        Ok(match kind {
            EntryKind::Genesis => {
                let created_day = r.u32()?;
                let len = r.u8()?;
                let name = DisplayName::new(r.string(len.into())?)?;
                let len = r.u16()?;
                let description = ChannelText::new(r.string(len.into())?)?;
                // One spelling: 0 or 1.
                let listed = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(EntryError::Malformed),
                };
                Self::Genesis(Genesis { created_day, name, description, listed })
            }
            EntryKind::ModeratorCert => {
                let public = r.array()?;
                let serial = r.u64()?;
                let not_before_day = r.u32()?;
                let not_after_day = r.u32()?;
                let len = r.u8()?;
                let display_name = DisplayName::new(r.string(len.into())?)?;
                Self::ModeratorCert(Box::new(ModeratorCert { public, serial, not_before_day, not_after_day, display_name }))
            }
            EntryKind::ModeratorRevoke => {
                let moderator = ModeratorId(r.array()?);
                let last_valid_seq = r.u64()?;
                let reason = match r.u8()? {
                    1 => RevokeReason::Compromised,
                    2 => RevokeReason::Retired,
                    _ => return Err(EntryError::Malformed),
                };
                Self::ModeratorRevoke(ModeratorRevoke { moderator, last_valid_seq, reason })
            }
            EntryKind::Post => {
                let moderator = ModeratorId(r.array()?);
                let seq = r.u64()?;
                let day = r.u32()?;
                let reply_to = NonZeroU64::new(r.u64()?);
                let len = r.u16()?;
                let text = ChannelText::new(r.string(len.into())?)?;
                Self::Post(Post { moderator, seq, day, reply_to, text })
            }
            EntryKind::Retract => {
                let moderator = ModeratorId(r.array()?);
                let seq = r.u64()?;
                let target = r.u64()?;
                Self::Retract(Retract { moderator, seq, target })
            }
            EntryKind::RootRetract => Self::RootRetract(RootRetract { target: r.u64()? }),
            EntryKind::Sealed => {
                let moderator = ModeratorId(r.array()?);
                let seq = r.u64()?;
                let day = r.u32()?;
                let len = r.u16()?;
                let sealed = SealedBytes::new(r.take(len.into())?.to_vec())?;
                Self::Sealed(Sealed { moderator, seq, day, sealed })
            }
        })
    }

    fn signed_message(&self, channel: &ChannelId) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENTRY_DOMAIN.len() + 34 + MLDSA44_PK_LEN + 128);
        out.extend_from_slice(ENTRY_DOMAIN);
        out.extend_from_slice(&channel.0);
        out.push(ENTRY_VERSION);
        out.push(self.kind() as u8);
        self.encode_into(&mut out);
        out
    }
}

/// A decoded entry with its signature (not verified by decoding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEntry {
    pub body: EntryBody,
    pub signature: Vec<u8>,
}

impl SignedEntry {
    /// Signs a root entry for the channel of `root`.
    ///
    /// # Errors
    /// `Invalid` for a moderator kind.
    pub fn sign_root(body: EntryBody, root: &IdentityKey) -> Result<Self> {
        let kind = body.kind();
        if !kind.root_signed() {
            return Err(CoreError::Invalid);
        }
        let channel = ChannelId::of_root(&root.public());
        let signature = root.sign(&body.signed_message(&channel), kind.sig_context())?;
        Ok(Self { body, signature })
    }

    /// Signs a moderator entry.
    ///
    /// # Errors
    /// `Invalid` for a root kind or a body naming another moderator.
    pub fn sign_moderator(body: EntryBody, channel: &ChannelId, key: &MlDsa44Key) -> Result<Self> {
        let kind = body.kind();
        if body.moderator() != Some(ModeratorId(key.key_id())) {
            return Err(CoreError::Invalid);
        }
        let signature = key.sign(&body.signed_message(channel), kind.sig_context())?;
        Ok(Self { body, signature: signature.to_vec() })
    }

    /// Checks a root entry against the channel root key.
    pub fn verify_root(&self, root: &[u8; SLHDSA_PK_LEN]) -> EntryResult<()> {
        let kind = self.body.kind();
        if !kind.root_signed() {
            return Err(EntryError::BadSignature);
        }
        let message = self.body.signed_message(&ChannelId::of_root(root));
        verify_identity(root, &message, kind.sig_context(), &self.signature).map_err(|_| EntryError::BadSignature)
    }

    /// Checks a moderator entry against the certified key of the moderator
    /// it names.
    pub fn verify_moderator(&self, channel: &ChannelId, key: &MlDsa44Public) -> EntryResult<()> {
        let kind = self.body.kind();
        if self.body.moderator() != Some(ModeratorId(key.key_id())) {
            return Err(EntryError::BadSignature);
        }
        key.verify(&self.body.signed_message(channel), kind.sig_context(), &self.signature)
            .map_err(|_| EntryError::BadSignature)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ENTRY_VERSION, self.body.kind() as u8];
        self.body.encode_into(&mut out);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses one entry; the encoding is canonical (re-encodes to `bytes`).
    pub fn decode(bytes: &[u8]) -> EntryResult<Self> {
        if bytes.len() > MAX_ENTRY_LEN {
            return Err(EntryError::Malformed);
        }
        let mut r = Reader(bytes);
        if r.u8()? != ENTRY_VERSION {
            return Err(EntryError::UnknownVersion);
        }
        let kind = EntryKind::from_u8(r.u8()?)?;
        let body = EntryBody::decode(kind, &mut r)?;
        if r.0.len() != kind.signature_len() {
            return Err(EntryError::Malformed);
        }
        Ok(Self { body, signature: r.0.to_vec() })
    }
}

/// One leaf of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf<'a> {
    pub kind: EntryKind,
    pub part: u8,
    pub parts: u8,
    pub payload: &'a [u8],
}

impl<'a> Leaf<'a> {
    pub fn decode(bytes: &'a [u8]) -> EntryResult<Self> {
        let mut r = Reader(bytes);
        let kind = EntryKind::from_u8(r.u8().map_err(|_| EntryError::BadLeaf)?).map_err(|_| EntryError::BadLeaf)?;
        let part = r.u8().map_err(|_| EntryError::BadLeaf)?;
        let parts = r.u8().map_err(|_| EntryError::BadLeaf)?;
        let len = usize::from(r.u16().map_err(|_| EntryError::BadLeaf)?);
        if !(1..=MAX_PARTS).contains(&parts) || part >= parts {
            return Err(EntryError::BadLeaf);
        }
        let full = part + 1 < parts;
        let len_ok = if full { len == LEAF_MAX_PAYLOAD } else { (1..=LEAF_MAX_PAYLOAD).contains(&len) };
        if !len_ok || r.0.len() != len {
            return Err(EntryError::BadLeaf);
        }
        Ok(Self { kind, part, parts, payload: r.0 })
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEAF_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&[self.kind as u8, self.part, self.parts]);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(self.payload);
        out
    }
}

/// A leaf in an `ITEM` envelope, zero-padded to the envelope size.
///
/// # Errors
/// `BadLeaf` when `leaf` is not a well-formed leaf.
pub fn envelope_of_leaf(leaf: &[u8]) -> EntryResult<[u8; LEAF_MAX_LEN]> {
    Leaf::decode(leaf)?;
    let mut out = [0u8; LEAF_MAX_LEN];
    out[..leaf.len()].copy_from_slice(leaf);
    Ok(out)
}

/// The leaf inside an `ITEM` envelope; the padding must be zero, so one
/// leaf has one envelope.
///
/// # Errors
/// `BadLeaf` for a malformed header, a length past the envelope or a
/// non-zero byte after the leaf.
pub fn leaf_of_envelope(envelope: &[u8; LEAF_MAX_LEN]) -> EntryResult<&[u8]> {
    let len = usize::from(u16::from_be_bytes([envelope[3], envelope[4]]));
    let end = LEAF_HEADER_LEN.checked_add(len).filter(|e| *e <= LEAF_MAX_LEN).ok_or(EntryError::BadLeaf)?;
    if envelope[end..].iter().any(|b| *b != 0) {
        return Err(EntryError::BadLeaf);
    }
    let leaf = &envelope[..end];
    Leaf::decode(leaf)?;
    Ok(leaf)
}

/// Cuts an encoded entry into its leaves.
pub fn split_into_leaves(entry: &[u8]) -> EntryResult<Vec<Vec<u8>>> {
    let kind = EntryKind::from_u8(*entry.get(1).ok_or(EntryError::Malformed)?)?;
    if entry.len() > MAX_ENTRY_LEN {
        return Err(EntryError::Malformed);
    }
    let parts = u8::try_from(entry.len().div_ceil(LEAF_MAX_PAYLOAD)).map_err(|_| EntryError::Malformed)?;
    Ok(entry
        .chunks(LEAF_MAX_PAYLOAD)
        .zip(0..)
        .map(|(payload, part)| Leaf { kind, part, parts, payload }.encode())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn post_body(text: &str) -> EntryBody {
        EntryBody::Post(Post {
            moderator: ModeratorId([7; 32]),
            seq: 3,
            day: 20_400,
            reply_to: NonZeroU64::new(9),
            text: ChannelText::new(text.into()).unwrap(),
        })
    }

    #[test]
    fn largest_post_fits_one_leaf_and_largest_root_entry_fits_max_parts() {
        let post = SignedEntry { body: post_body(&"é".repeat(MAX_TEXT_LEN / 2)), signature: vec![0; MLDSA44_SIG_LEN] };
        assert_eq!(split_into_leaves(&post.encode()).unwrap().len(), 1);
        let genesis = SignedEntry {
            body: EntryBody::Genesis(Genesis {
                created_day: 1,
                name: DisplayName::new("n".repeat(MAX_NAME_LEN)).unwrap(),
                description: ChannelText::new("d".repeat(MAX_TEXT_LEN)).unwrap(),
                listed: false,
            }),
            signature: vec![0; SLHDSA_SIG_LEN],
        };
        let bytes = genesis.encode();
        assert!(bytes.len() <= MAX_ENTRY_LEN);
        assert!(split_into_leaves(&bytes).unwrap().len() <= usize::from(MAX_PARTS));
    }

    #[test]
    fn a_leaf_has_exactly_one_envelope() {
        let entry = SignedEntry { body: post_body("hi"), signature: vec![1; MLDSA44_SIG_LEN] }.encode();
        let leaf = split_into_leaves(&entry).unwrap().remove(0);
        let envelope = envelope_of_leaf(&leaf).unwrap();
        assert_eq!(leaf_of_envelope(&envelope).unwrap(), &leaf[..]);
        let mut padded = envelope;
        padded[LEAF_MAX_LEN - 1] = 1;
        assert_eq!(leaf_of_envelope(&padded), Err(EntryError::BadLeaf));
        let mut long = envelope;
        long[3..5].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(leaf_of_envelope(&long), Err(EntryError::BadLeaf));
        assert_eq!(leaf_of_envelope(&[0; LEAF_MAX_LEN]), Err(EntryError::BadLeaf));
        assert_eq!(envelope_of_leaf(&leaf[..leaf.len() - 1]), Err(EntryError::BadLeaf));
    }

    #[test]
    fn texts_and_names_outside_the_rules_are_refused() {
        assert_eq!(ChannelText::new(String::new()), Err(EntryError::BadText));
        assert_eq!(ChannelText::new("a".repeat(MAX_TEXT_LEN + 1)), Err(EntryError::BadText));
        assert_eq!(ChannelText::new("a\u{0}b".into()), Err(EntryError::BadText));
        assert_eq!(ChannelText::new("a\u{85}b".into()), Err(EntryError::BadText));
        assert!(ChannelText::new("line\nnext\ttab".into()).is_ok());
        assert_eq!(DisplayName::new("two\nlines".into()), Err(EntryError::BadName));
        assert_eq!(DisplayName::new(" padded".into()), Err(EntryError::BadName));
        assert_eq!(DisplayName::new("n".repeat(MAX_NAME_LEN + 1)), Err(EntryError::BadName));
    }

    #[test]
    fn non_canonical_leaves_are_refused() {
        let leaf = |kind: u8, part: u8, parts: u8, len: u16, payload: usize| {
            let mut out = vec![kind, part, parts];
            out.extend_from_slice(&len.to_be_bytes());
            out.extend(std::iter::repeat_n(0xAB, payload));
            out
        };
        let full = LEAF_MAX_PAYLOAD as u16;
        assert!(Leaf::decode(&leaf(4, 0, 1, 10, 10)).is_ok());
        assert!(Leaf::decode(&leaf(2, 0, 3, full, LEAF_MAX_PAYLOAD)).is_ok());
        for (bytes, what) in [
            (leaf(4, 0, 1, 10, 11), "trailing byte"),
            (leaf(4, 0, 1, 10, 9), "short payload"),
            (leaf(4, 0, 1, 0, 0), "empty payload"),
            (leaf(4, 1, 1, 10, 10), "part beyond parts"),
            (leaf(4, 0, 0, 10, 10), "zero parts"),
            (leaf(4, 0, MAX_PARTS + 1, full, LEAF_MAX_PAYLOAD), "too many parts"),
            (leaf(2, 0, 2, 10, 10), "short leaf before the last"),
            (leaf(4, 0, 1, full + 1, LEAF_MAX_PAYLOAD + 1), "leaf over 4096 bytes"),
            (leaf(9, 0, 1, 10, 10), "unknown kind"),
            (vec![4, 0, 1, 0], "short header"),
            (leaf(4, 255, 1, 10, 10), "last possible part number"),
        ] {
            assert_eq!(Leaf::decode(&bytes), Err(EntryError::BadLeaf), "{what}");
        }
    }

    #[test]
    fn entry_with_trailing_or_missing_bytes_is_refused() {
        let post = SignedEntry { body: post_body("hello"), signature: vec![1; MLDSA44_SIG_LEN] }.encode();
        assert!(SignedEntry::decode(&post).is_ok());
        let mut long = post.clone();
        long.push(0);
        assert_eq!(SignedEntry::decode(&long), Err(EntryError::Malformed));
        assert_eq!(SignedEntry::decode(&post[..post.len() - 1]), Err(EntryError::Malformed));
        let mut version = post.clone();
        version[0] = 2;
        assert_eq!(SignedEntry::decode(&version), Err(EntryError::UnknownVersion));
        let mut kind = post;
        kind[1] = 0;
        assert_eq!(SignedEntry::decode(&kind), Err(EntryError::UnknownKind));
    }

    fn arb_text() -> impl Strategy<Value = ChannelText> {
        "[a-zA-Z0-9 éàü\u{1f44b}\n]{1,300}".prop_map(|s| ChannelText::new(s).unwrap())
    }

    fn arb_name() -> impl Strategy<Value = DisplayName> {
        "[a-zA-Z0-9éü][a-zA-Z0-9 éü]{0,14}[a-zA-Z0-9]".prop_map(|s| DisplayName::new(s).unwrap())
    }

    fn arb_body() -> impl Strategy<Value = EntryBody> {
        prop_oneof![
            (any::<u32>(), arb_name(), arb_text())
                .prop_map(|(created_day, name, description)| EntryBody::Genesis(Genesis { created_day, name, description, listed: created_day % 2 == 0 })),
            (any::<[u8; 32]>(), any::<u64>(), any::<u32>(), any::<u32>(), arb_name()).prop_map(|(seed, serial, a, b, n)| {
                let mut public = [0u8; MLDSA44_PK_LEN];
                public[..32].copy_from_slice(&seed);
                EntryBody::ModeratorCert(Box::new(ModeratorCert { public, serial, not_before_day: a, not_after_day: b, display_name: n }))
            }),
            (any::<[u8; 32]>(), any::<u64>(), any::<bool>()).prop_map(|(m, s, c)| EntryBody::ModeratorRevoke(ModeratorRevoke {
                moderator: ModeratorId(m),
                last_valid_seq: s,
                reason: if c { RevokeReason::Compromised } else { RevokeReason::Retired },
            })),
            (any::<[u8; 32]>(), any::<u64>(), any::<u32>(), any::<u64>(), arb_text()).prop_map(|(m, seq, day, reply, text)| {
                EntryBody::Post(Post { moderator: ModeratorId(m), seq, day, reply_to: NonZeroU64::new(reply), text })
            }),
            (any::<[u8; 32]>(), any::<u64>(), any::<u64>())
                .prop_map(|(m, seq, target)| EntryBody::Retract(Retract { moderator: ModeratorId(m), seq, target })),
            any::<u64>().prop_map(|target| EntryBody::RootRetract(RootRetract { target })),
        ]
    }

    proptest! {
        #[test]
        fn entries_round_trip_through_leaves(body in arb_body(), sig_byte in any::<u8>()) {
            let signature = vec![sig_byte; body.kind().signature_len()];
            let entry = SignedEntry { body, signature };
            let bytes = entry.encode();
            let leaves = split_into_leaves(&bytes).unwrap();
            let mut joined = Vec::new();
            for (i, leaf) in leaves.iter().enumerate() {
                prop_assert!(leaf.len() <= LEAF_MAX_LEN);
                let parsed = Leaf::decode(leaf).unwrap();
                prop_assert_eq!((usize::from(parsed.part), usize::from(parsed.parts)), (i, leaves.len()));
                prop_assert_eq!(parsed.kind, entry.body.kind());
                joined.extend_from_slice(parsed.payload);
            }
            prop_assert_eq!(&joined, &bytes);
            prop_assert_eq!(SignedEntry::decode(&joined).unwrap(), entry);
        }

        #[test]
        fn decode_never_accepts_a_non_canonical_entry(bytes in proptest::collection::vec(any::<u8>(), 0..3000)) {
            if let Ok(entry) = SignedEntry::decode(&bytes) {
                prop_assert_eq!(entry.encode(), bytes);
            }
        }
    }
}

//! Household messages that keep the user's devices in step: the Guichet
//! session they share (the Guichet sees one session per
//! household, never the devices) and the pointer to a transfer of the
//! address book, settings and recent history.
//!
//! Both travel only as household MLS application messages, so they are
//! authenticated by the sending device's leaf and read by the household
//! alone. The transfer itself is a bundle of chunks whose key is inside
//! the pointer; the Poste stores ciphertext it cannot open.
//!
//! ```text
//! session:  0x01 ‖ 0x20 ‖ id[16] ‖ seed[32] ‖ expires_ms u64 ‖ len u32 ‖ login
//! transfer: 0x01 ‖ 0x21 ‖ Carried (a chunked bundle of kind History)
//! devices:  0x01 ‖ 0x23 ‖ n u16 ‖ n × (key_hash[32] ‖ len u32 ‖ name)
//! group:    0x01 ‖ 0x24 ‖ len u32 ‖ name ‖ invitation
//! latest:   0x01 ‖ 0x26 ‖ extent u8 ‖ list ([`latest`])
//! ```

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::enrol::{put_len, Reader};
use crate::backup::{BackupContact, BackupProfile};
use crate::household::delegate::CapabilityId;
use crate::household::enrol::GroupId;
use crate::bundle::{BundleKind, Carried};
use crate::model::{MessageRecord, Settings};
use crate::{CoreError, Result};

const VERSION: u8 = 1;
const TAG_SESSION: u8 = 32;
const TAG_TRANSFER: u8 = 33;
const TAG_CHAT_FLAGS: u8 = 34;
const TAG_DEVICES: u8 = 35;
const TAG_GROUP_INVITE: u8 = 36;
const TAG_TRANSFER_TO: u8 = 37;
const TAG_LATEST: u8 = 38;

/// Longest group invitation carried (three bundle pointers and the id).
pub const MAX_GROUP_INVITE: usize = 16 << 10;
/// Longest group name carried, in bytes.
pub const MAX_GROUP_NAME: usize = 256;

/// Most devices one [`SyncMessage::Devices`] names.
pub const MAX_NAMED_DEVICES: usize = 1_024;
/// Longest device name carried, in bytes.
pub const MAX_DEVICE_NAME: usize = 64;

mod chat_flags;
pub mod latest;
pub use chat_flags::{ChatFlags, ChatKey, FlagUpdate, MAX_FLAG_UPDATES, MAX_NICKNAME_LEN};
/// Longest canonical login carried (the Guichet's bound is lower).
pub const MAX_LOGIN_LEN: usize = 256;
/// History a new device receives by default (web value; the
/// feed keeps 7 days too).
pub const HISTORY_DAYS: u64 = 7;
/// Largest transfer content: the oldest messages are left out first.
pub const MAX_TRANSFER_LEN: usize = 8 << 20;
/// Most messages per conversation in a transfer.
pub const MAX_TRANSFER_MESSAGES: usize = 1_000;
/// Most conversations in a transfer.
pub const MAX_TRANSFER_CONVERSATIONS: usize = 1_024;
/// Longest a transfer stays on the Poste.
pub const TRANSFER_TTL_HOURS: u16 = 48;
/// Most contacts, and most blocked keys, in a transfer.
pub const MAX_TRANSFER_CONTACTS: usize = 4_096;
/// Format of [`Transfer`].
pub const TRANSFER_FORMAT: u8 = 1;
/// Upload rate of a transfer: the Poste sees a new device's
/// arrival as a slow trickle of objects, not as one burst.
pub const TRANSFER_BYTES_PER_MINUTE: u64 = 2 << 20;
/// Longest random wait before the first chunk.
pub const TRANSFER_DELAY_MAX_MS: u64 = 10 * 60_000;

/// When to put each of `chunks` chunks of `chunk_len` bytes, as waits
/// before each one in milliseconds: a random start within
/// [`TRANSFER_DELAY_MAX_MS`], then [`TRANSFER_BYTES_PER_MINUTE`] at most;
/// all at once when the user asked for "now".
pub fn transfer_waits(chunks: usize, chunk_len: usize, urgency: super::enrol::Urgency) -> Result<Vec<u64>> {
    if urgency == super::enrol::Urgency::Now {
        return Ok(vec![0; chunks]);
    }
    let len = u64::try_from(chunk_len).map_err(|_| CoreError::Invalid)?;
    let gap = (len * 60_000).div_ceil(TRANSFER_BYTES_PER_MINUTE);
    let first = crate::kdf::random_below(TRANSFER_DELAY_MAX_MS)?;
    Ok((0..chunks).map(|i| if i == 0 { first } else { gap }).collect())
}

/// The household's Guichet session: whoever holds it acts for the account.
pub struct SessionShare {
    pub login: String,
    pub id: [u8; 16],
    pub seed: Zeroizing<[u8; 32]>,
    pub expires_ms: u64,
}

impl std::fmt::Debug for SessionShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionShare").field("expires_ms", &self.expires_ms).finish_non_exhaustive()
    }
}

/// One household message of this module.
#[derive(Debug)]
pub enum SyncMessage {
    Session(SessionShare),
    /// A chunked bundle of kind [`BundleKind::History`].
    Transfer(Carried),
    /// Chat-list flags of the sending device (`sync/chat_flags.rs`).
    ChatFlags(Vec<FlagUpdate>),
    /// The household's devices as the sender lists them: the `SHA-256` of
    /// each one's household signature key and its name.
    Devices(Vec<([u8; 32], String)>),
    /// A group the device of the account added the receiver to: the
    /// group's name and the invitation (`Client::group_invitations`).
    GroupInvite { name: String, invitation: Vec<u8> },
    /// A [`Self::Transfer`] for one device only (the `SHA-256` of its
    /// household signature key): its history, or the catch-up of the 1:1s
    /// it was just added to. No other device takes it: its chunks serve
    /// two reads.
    TransferTo { device: [u8; 32], carried: Carried },
    /// Dated entries of the account's state ([`latest`]).
    Latest(latest::Extent, Vec<latest::Entry>),
}

impl SyncMessage {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(vec![VERSION]);
        match self {
            Self::Session(s) => {
                if s.login.is_empty() || s.login.len() > MAX_LOGIN_LEN {
                    return Err(CoreError::Invalid);
                }
                out.push(TAG_SESSION);
                out.extend_from_slice(&s.id);
                out.extend_from_slice(&*s.seed);
                out.extend_from_slice(&s.expires_ms.to_be_bytes());
                put_len(&mut out, s.login.len())?;
                out.extend_from_slice(s.login.as_bytes());
            }
            Self::Transfer(carried) => {
                if !matches!(carried, Carried::Chunked { manifest, .. } if manifest.kind == BundleKind::History) {
                    return Err(CoreError::Invalid);
                }
                out.push(TAG_TRANSFER);
                out.extend_from_slice(&carried.encode());
            }
            Self::TransferTo { device, carried } => {
                if !matches!(carried, Carried::Chunked { manifest, .. } if manifest.kind == BundleKind::History) {
                    return Err(CoreError::Invalid);
                }
                out.push(TAG_TRANSFER_TO);
                out.extend_from_slice(device);
                out.extend_from_slice(&carried.encode());
            }
            Self::ChatFlags(updates) => {
                out.push(TAG_CHAT_FLAGS);
                chat_flags::encode(&mut out, updates)?;
            }
            Self::Devices(devices) => {
                if devices.is_empty() || devices.len() > MAX_NAMED_DEVICES {
                    return Err(CoreError::Invalid);
                }
                out.push(TAG_DEVICES);
                out.extend_from_slice(&u16::try_from(devices.len()).map_err(|_| CoreError::Invalid)?.to_be_bytes());
                for (hash, name) in devices {
                    if name.is_empty() || name.len() > MAX_DEVICE_NAME {
                        return Err(CoreError::Invalid);
                    }
                    out.extend_from_slice(hash);
                    put_len(&mut out, name.len())?;
                    out.extend_from_slice(name.as_bytes());
                }
            }
            Self::Latest(extent, entries) => {
                if *extent == latest::Extent::Ask && !entries.is_empty() {
                    return Err(CoreError::Invalid);
                }
                out.push(TAG_LATEST);
                out.push(*extent as u8);
                out.extend_from_slice(&latest::encode(entries)?);
            }
            Self::GroupInvite { name, invitation } => {
                if name.is_empty() || name.len() > MAX_GROUP_NAME || invitation.is_empty() || invitation.len() > MAX_GROUP_INVITE {
                    return Err(CoreError::Invalid);
                }
                out.push(TAG_GROUP_INVITE);
                put_len(&mut out, name.len())?;
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(invitation);
            }
        }
        Ok(out)
    }

    /// Strict decoder: known version and tag, nothing left over.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { rest: bytes };
        let head = r.take(2)?;
        if head[0] != VERSION {
            return Err(CoreError::Invalid);
        }
        match head[1] {
            TAG_SESSION => {
                let id = r.take(16)?.try_into().map_err(|_| CoreError::Invalid)?;
                let seed = Zeroizing::new(r.take(32)?.try_into().map_err(|_| CoreError::Invalid)?);
                let expires_ms = u64::from_be_bytes(r.take(8)?.try_into().map_err(|_| CoreError::Invalid)?);
                let login = r.bytes(MAX_LOGIN_LEN)?;
                if !r.rest.is_empty() {
                    return Err(CoreError::Invalid);
                }
                let login = String::from_utf8(login.to_vec()).map_err(|_| CoreError::Invalid)?;
                Ok(Self::Session(SessionShare { login, id, seed, expires_ms }))
            }
            TAG_TRANSFER => {
                let carried = Carried::decode(r.rest).map_err(|_| CoreError::Invalid)?;
                if !matches!(&carried, Carried::Chunked { manifest, .. } if manifest.kind == BundleKind::History) {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::Transfer(carried))
            }
            TAG_TRANSFER_TO => {
                let (device, rest) = r.rest.split_first_chunk::<32>().ok_or(CoreError::Invalid)?;
                let carried = Carried::decode(rest).map_err(|_| CoreError::Invalid)?;
                if !matches!(&carried, Carried::Chunked { manifest, .. } if manifest.kind == BundleKind::History) {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::TransferTo { device: *device, carried })
            }
            TAG_LATEST => {
                let extent = match r.take(1)?[0] {
                    0 => latest::Extent::Changes,
                    1 => latest::Extent::Everything,
                    2 => latest::Extent::Ask,
                    _ => return Err(CoreError::Invalid),
                };
                let entries = latest::decode(r.rest)?;
                if extent == latest::Extent::Ask && !entries.is_empty() {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::Latest(extent, entries))
            }
            TAG_CHAT_FLAGS => chat_flags::decode(&mut r).map(Self::ChatFlags),
            TAG_DEVICES => {
                let n = usize::from(u16::from_be_bytes(r.take(2)?.try_into().map_err(|_| CoreError::Invalid)?));
                if n == 0 || n > MAX_NAMED_DEVICES {
                    return Err(CoreError::Invalid);
                }
                let mut devices = Vec::with_capacity(n);
                for _ in 0..n {
                    let hash: [u8; 32] = r.take(32)?.try_into().map_err(|_| CoreError::Invalid)?;
                    let name = String::from_utf8(r.bytes(MAX_DEVICE_NAME)?.to_vec()).map_err(|_| CoreError::Invalid)?;
                    devices.push((hash, name));
                }
                if !r.rest.is_empty() {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::Devices(devices))
            }
            TAG_GROUP_INVITE => {
                let name = String::from_utf8(r.bytes(MAX_GROUP_NAME)?.to_vec()).map_err(|_| CoreError::Invalid)?;
                if name.is_empty() || r.rest.is_empty() || r.rest.len() > MAX_GROUP_INVITE {
                    return Err(CoreError::Invalid);
                }
                Ok(Self::GroupInvite { name, invitation: r.rest.to_vec() })
            }
            _ => Err(CoreError::Invalid),
        }
    }
}

/// What a device sends a new device of the household.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transfer {
    pub format: u8,
    /// Name of the sending device, shown with every imported message.
    pub source: String,
    /// Our name and profile: a paired device has none of its own.
    pub display_name: String,
    pub profile: BackupProfile,
    pub settings: Settings,
    pub contacts: Vec<TransferContact>,
    pub blocked: Vec<[u8; 32]>,
    pub history: Vec<ConversationHistory>,
    /// The entries the devices keep alike, last: fields are only ever added
    /// at the end, and [`ADDED_FIELDS`] counts them.
    pub latest: latest::LatestList,
}

/// Fields added at the end of [`Transfer`] since its first form.
const ADDED_FIELDS: usize = 1;

/// A contact of the address book as a transfer carries it: a
/// [`BackupContact`] without its key-transparency state, which only the
/// authority device's backup holds (a household device gets it per
/// conversation when it joins).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferContact {
    pub display_name: String,
    pub peer_key: [u8; 32],
    pub verified: bool,
    pub conversation: Option<GroupId>,
    pub delegated: Option<(CapabilityId, u8)>,
}

impl From<&BackupContact> for TransferContact {
    fn from(c: &BackupContact) -> Self {
        Self { display_name: c.display_name.clone(), peer_key: c.peer_key, verified: c.verified, conversation: c.conversation, delegated: c.delegated }
    }
}

impl From<&TransferContact> for BackupContact {
    fn from(c: &TransferContact) -> Self {
        Self {
            display_name: c.display_name.clone(),
            peer_key: c.peer_key,
            verified: c.verified,
            conversation: c.conversation,
            delegated: c.delegated,
            kt: None,
        }
    }
}

/// The recent messages of one conversation, oldest first.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConversationHistory {
    /// The contact key of the other side, which names the conversation
    /// across devices (the local conversation ids differ).
    pub peer_key: [u8; 32],
    pub messages: Vec<MessageRecord>,
}

impl Transfer {
    /// Keeps the messages seen at or after `since_ms` (checkpoint time,
    /// else the sender's clock), at most [`MAX_TRANSFER_MESSAGES`] per
    /// conversation, and of those the newest that fit
    /// [`MAX_TRANSFER_LEN`].
    pub fn bounded(mut self, since_ms: u64) -> Result<Self> {
        if self.history.len() > MAX_TRANSFER_CONVERSATIONS {
            return Err(CoreError::TooLarge);
        }
        let seen = |m: &MessageRecord| m.committed_at_ms.unwrap_or(m.sent_at_ms);
        let mut all = Vec::new();
        for (c, h) in self.history.iter_mut().enumerate() {
            h.messages.retain(|m| seen(m) >= since_ms);
            let extra = h.messages.len().saturating_sub(MAX_TRANSFER_MESSAGES);
            h.messages.drain(..extra);
            for (i, m) in h.messages.iter().enumerate() {
                let len = postcard::to_allocvec(m).map_err(|_| CoreError::Serialization)?.len();
                all.push((seen(m), c, i, len));
            }
        }
        let frame = Self {
            format: self.format,
            source: self.source.clone(),
            display_name: self.display_name.clone(),
            profile: self.profile.clone(),
            settings: self.settings,
            contacts: self.contacts.clone(),
            blocked: self.blocked.clone(),
            history: self.history.iter().map(|h| ConversationHistory { peer_key: h.peer_key, messages: Vec::new() }).collect(),
            latest: self.latest.clone(),
        };
        // Each list length grows by at most 4 bytes of varint.
        let mut budget = MAX_TRANSFER_LEN
            .checked_sub(frame.encode()?.len() + 4 * frame.history.len())
            .ok_or(CoreError::TooLarge)?;
        all.sort_unstable_by(|a, b| b.cmp(a));
        let mut keep = vec![Vec::new(); self.history.len()];
        for (_, c, i, len) in all {
            if len > budget {
                break;
            }
            budget -= len;
            keep[c].push(i);
        }
        for (h, mut kept) in self.history.iter_mut().zip(keep) {
            kept.sort_unstable();
            let mut messages = std::mem::take(&mut h.messages).into_iter().enumerate();
            h.messages = kept.into_iter().filter_map(|k| messages.find(|(i, _)| *i == k).map(|(_, m)| m)).collect();
        }
        self.history.retain(|h| !h.messages.is_empty());
        Ok(self)
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(postcard::to_allocvec(self).map_err(|_| CoreError::Serialization)?))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_TRANSFER_LEN {
            return Err(CoreError::TooLarge);
        }
        let t: Self = match bytes.first() {
            // The zeros past the end, ignored after a complete transfer,
            // are the empty fields of one written before they existed.
            Some(&TRANSFER_FORMAT) => {
                postcard::from_bytes(&Zeroizing::new([bytes, &[0; ADDED_FIELDS]].concat())).map_err(|_| CoreError::Serialization)?
            }
            _ => return Err(CoreError::Invalid),
        };
        if t.history.len() > MAX_TRANSFER_CONVERSATIONS
            || t.history.iter().any(|h| h.messages.len() > MAX_TRANSFER_MESSAGES)
            || t.contacts.len() > MAX_TRANSFER_CONTACTS
            || t.blocked.len() > MAX_TRANSFER_CONTACTS
        {
            return Err(CoreError::TooLarge);
        }
        Ok(t)
    }
}

/// Messages of one conversation imported from another household device,
/// shown apart from those this device received itself.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportedConversation {
    pub peer_key: [u8; 32],
    /// The device they were imported from ("imported from Pixel phone").
    pub source: String,
    pub messages: Vec<MessageRecord>,
}

/// What a transfer from another household device brought.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    pub source: String,
    pub contacts: usize,
    pub messages: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::household::enrol::Urgency;

    #[test]
    fn the_device_list_round_trips_and_a_bad_one_is_refused() {
        let list = vec![([1u8; 32], "Pixel phone".to_owned()), ([2u8; 32], "Laptop".to_owned())];
        let bytes = SyncMessage::Devices(list.clone()).encode().unwrap();
        assert!(matches!(SyncMessage::decode(&bytes).unwrap(), SyncMessage::Devices(l) if l == list));
        assert!(SyncMessage::decode(&[bytes.as_slice(), &[0]].concat()).is_err(), "trailing byte");
        assert!(SyncMessage::decode(&bytes[..bytes.len() - 1]).is_err(), "cut");
        assert!(SyncMessage::Devices(Vec::new()).encode().is_err());
        assert!(SyncMessage::Devices(vec![([0; 32], String::new())]).encode().is_err());
        assert!(SyncMessage::Devices(vec![([0; 32], "x".repeat(MAX_DEVICE_NAME + 1))]).encode().is_err());
    }

    #[test]
    fn a_group_invite_round_trips_and_a_bad_one_is_refused() {
        let message = SyncMessage::GroupInvite { name: "Climbing".into(), invitation: vec![7; 300] };
        let bytes = message.encode().unwrap();
        assert!(matches!(SyncMessage::decode(&bytes).unwrap(), SyncMessage::GroupInvite { name, invitation } if name == "Climbing" && invitation == vec![7; 300]));
        assert!(SyncMessage::decode(&bytes[..bytes.len() - 300]).is_err(), "no invitation");
        assert!(SyncMessage::GroupInvite { name: String::new(), invitation: vec![1] }.encode().is_err());
        assert!(SyncMessage::GroupInvite { name: "g".into(), invitation: vec![1; MAX_GROUP_INVITE + 1] }.encode().is_err());
        assert!(SyncMessage::GroupInvite { name: "g".repeat(MAX_GROUP_NAME + 1), invitation: vec![1] }.encode().is_err());
    }

    #[test]
    fn a_transfer_starts_at_a_random_time_and_stays_under_two_mib_a_minute() {
        let chunk = crate::bundle::CHUNK_LEN;
        let chunks = MAX_TRANSFER_LEN.div_ceil(chunk) + 1;
        let mut starts = std::collections::HashSet::new();
        for _ in 0..8 {
            let waits = transfer_waits(chunks, chunk, Urgency::Spread).unwrap();
            assert_eq!(waits.len(), chunks);
            assert!(waits[0] < TRANSFER_DELAY_MAX_MS);
            starts.insert(waits[0]);
            // Every window from the first chunk on: bytes put within it
            // never exceed the rate times its length (plus one chunk).
            let mut at = 0u64;
            let times: Vec<u64> = waits.iter().map(|w| {
                at += w;
                at
            }).collect();
            for (i, t0) in times.iter().enumerate() {
                for (j, t1) in times.iter().enumerate().skip(i) {
                    let bytes = (j - i) as u64 * chunk as u64;
                    assert!(bytes * 60_000 <= (t1 - t0) * TRANSFER_BYTES_PER_MINUTE, "{i}..{j}");
                }
            }
        }
        assert!(starts.len() > 1, "the start is random");
        assert_eq!(transfer_waits(chunks, chunk, Urgency::Now).unwrap(), vec![0; chunks]);
    }
    use crate::bundle::{self, Audience, ReplicaCount, ReplicaIndex};
    use crate::client::MessageStatus;
    use crate::model::{Author, ConversationId, MessageId, StoredContent, TextFormat};

    fn share() -> SyncMessage {
        SyncMessage::Session(SessionShare { login: "ines".into(), id: [1; 16], seed: Zeroizing::new([2; 32]), expires_ms: 99 })
    }

    fn record(n: u32, at_ms: u64, body_len: usize) -> MessageRecord {
        let mut id = [0; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        MessageRecord {
            id: MessageId::from_bytes(id),
            conversation: ConversationId::from_bytes([3; 16]),
            author: Author::Me,
            content: StoredContent::Text { body: "x".repeat(body_len), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false },
            sent_at_ms: at_ms,
            seq: None,
            status: MessageStatus::Included,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: Default::default(),
        }
    }

    #[test]
    fn a_message_of_entries_says_what_it_is() {
        use latest::{Entry, Extent};
        let entry = Entry { kind: 4, key: vec![1], changed_ms: 5, value: b"Ana".to_vec(), unsent: false };
        // "I have nothing" is not "send me yours".
        for (extent, byte) in [(Extent::Changes, 0), (Extent::Everything, 1), (Extent::Ask, 2)] {
            let message = SyncMessage::Latest(extent, Vec::new());
            let bytes = message.encode().unwrap();
            assert_eq!(&bytes[..], [1, 38, byte, 0, 0]);
            assert!(matches!(SyncMessage::decode(&bytes).unwrap(), SyncMessage::Latest(e, l) if e == extent && l.is_empty()));
        }
        let mut bytes = SyncMessage::Latest(Extent::Everything, vec![entry.clone()]).encode().unwrap().to_vec();
        assert!(matches!(SyncMessage::decode(&bytes).unwrap(), SyncMessage::Latest(Extent::Everything, l) if l == [entry.clone()]));
        assert!(SyncMessage::Latest(Extent::Ask, vec![entry]).encode().is_err());
        for refused in [2, 3, 255] {
            bytes[2] = refused;
            assert!(SyncMessage::decode(&bytes).is_err(), "{refused}");
        }
    }

    fn transfer(history: Vec<ConversationHistory>) -> Transfer {
        Transfer { format: TRANSFER_FORMAT, source: "phone".into(), display_name: "Ana".into(), profile: BackupProfile::default(), settings: Settings::default(), contacts: Vec::new(), blocked: Vec::new(), history, latest: latest::LatestList::default() }
    }

    fn carried(kind: BundleKind) -> Carried {
        let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: 1 };
        bundle::seal(kind, b"content", audience, 1_000_000).unwrap().carried(ReplicaIndex::new(0)).unwrap()
    }

    #[test]
    fn session_round_trips_and_strict_decoding_refuses_changes() {
        let bytes = share().encode().unwrap();
        let SyncMessage::Session(s) = SyncMessage::decode(&bytes).unwrap() else { panic!() };
        assert_eq!((s.login.as_str(), s.id, *s.seed, s.expires_ms), ("ines", [1; 16], [2; 32], 99));
        let mut longer = bytes.to_vec();
        longer.push(0);
        let mut version = bytes.to_vec();
        version[0] = 2;
        let mut tag = bytes.to_vec();
        tag[1] = 1;
        let mut not_utf8 = bytes.to_vec();
        *not_utf8.last_mut().unwrap() = 0xff;
        for bad in [longer, version, tag, not_utf8, bytes[..bytes.len() - 1].to_vec(), Vec::new()] {
            assert!(SyncMessage::decode(&bad).is_err());
        }
        for login in [String::new(), "l".repeat(MAX_LOGIN_LEN + 1)] {
            let SyncMessage::Session(mut s) = share() else { panic!() };
            s.login = login;
            assert!(SyncMessage::Session(s).encode().is_err());
        }
    }

    #[test]
    fn a_transfer_points_only_to_a_chunked_history_bundle() {
        let ok = SyncMessage::Transfer(carried(BundleKind::History)).encode().unwrap();
        assert!(matches!(SyncMessage::decode(&ok).unwrap(), SyncMessage::Transfer(_)));
        assert!(SyncMessage::Transfer(carried(BundleKind::Household)).encode().is_err());
        assert!(SyncMessage::Transfer(Carried::Inline(b"x".to_vec())).encode().is_err());
        let mut household = vec![VERSION, TAG_TRANSFER];
        household.extend_from_slice(&carried(BundleKind::Household).encode());
        assert!(SyncMessage::decode(&household).is_err());
        let mut inline = vec![VERSION, TAG_TRANSFER];
        inline.extend_from_slice(&Carried::Inline(b"x".to_vec()).encode());
        assert!(SyncMessage::decode(&inline).is_err());
    }

    #[test]
    fn a_catch_up_names_its_device_and_points_only_to_a_history_bundle() {
        let ok = SyncMessage::TransferTo { device: [7; 32], carried: carried(BundleKind::History) }.encode().unwrap();
        assert!(matches!(SyncMessage::decode(&ok).unwrap(), SyncMessage::TransferTo { device: [7, ..], .. }));
        assert!(SyncMessage::TransferTo { device: [7; 32], carried: carried(BundleKind::Household) }.encode().is_err());
        assert!(SyncMessage::decode(&ok[..2 + 31]).is_err(), "no device");
        let mut household = vec![VERSION, TAG_TRANSFER_TO];
        household.extend_from_slice(&[7; 32]);
        household.extend_from_slice(&carried(BundleKind::Household).encode());
        assert!(SyncMessage::decode(&household).is_err());
    }

    #[test]
    fn bounded_keeps_the_newest_week_and_fits_the_size() {
        let day = 86_400_000;
        let now = 30 * day;
        let since = now - HISTORY_DAYS * day;
        // Older than the week, then more than the per-conversation cap.
        let mut messages = vec![record(0, since - 1, 10)];
        messages.extend((1..=1_100).map(|n| record(n, since + u64::from(n), 10)));
        let t = transfer(vec![ConversationHistory { peer_key: [5; 32], messages }]).bounded(since).unwrap();
        assert_eq!(t.history[0].messages.len(), MAX_TRANSFER_MESSAGES);
        assert_eq!(t.history[0].messages[0].sent_at_ms, since + 101);
        // Ten conversations of a thousand 1 KiB messages: over the size;
        // what stays is the newest, still in order, within the bound.
        let history = (0..10u8)
            .map(|c| ConversationHistory {
                peer_key: [c; 32],
                messages: (0..1_000u32).map(|n| record(n, since + u64::from(n) * 10 + u64::from(c), 1_024)).collect(),
            })
            .collect();
        let t = transfer(history).bounded(since).unwrap();
        let len = t.encode().unwrap().len();
        assert!(len <= MAX_TRANSFER_LEN && len > MAX_TRANSFER_LEN - 4 * 1_100, "{len}");
        let oldest_kept = t.history.iter().map(|h| h.messages[0].sent_at_ms).min().unwrap();
        for h in &t.history {
            assert!(h.messages.windows(2).all(|w| w[0].sent_at_ms < w[1].sent_at_ms));
            assert_eq!(h.messages.last().unwrap().id, record(999, 0, 0).id);
            assert!(h.messages[0].sent_at_ms >= oldest_kept);
        }
        assert_eq!(Transfer::decode(&t.encode().unwrap()).unwrap(), t);
        // Nothing within the week: no conversation left.
        let t = transfer(vec![ConversationHistory { peer_key: [5; 32], messages: vec![record(0, since - 1, 1)] }]).bounded(since).unwrap();
        assert!(t.history.is_empty());
    }

    #[test]
    fn decoding_a_transfer_refuses_another_format_and_oversized_lists() {
        let mut t = transfer(Vec::new());
        t.format = 3;
        assert!(Transfer::decode(&t.encode().unwrap()).is_err());
        let many = vec![ConversationHistory { peer_key: [1; 32], messages: (0..1_001).map(|n| record(n, 0, 0)).collect() }];
        assert_eq!(Transfer::decode(&transfer(many).encode().unwrap()), Err(CoreError::TooLarge));
        let mut t = transfer(Vec::new());
        t.blocked = vec![[0; 32]; MAX_TRANSFER_CONTACTS + 1];
        assert_eq!(Transfer::decode(&t.encode().unwrap()), Err(CoreError::TooLarge));
        assert!(Transfer::decode(&[TRANSFER_FORMAT, 0xff]).is_err());
        assert_eq!(Transfer::decode(&vec![TRANSFER_FORMAT; MAX_TRANSFER_LEN + 1]), Err(CoreError::TooLarge));
    }
}

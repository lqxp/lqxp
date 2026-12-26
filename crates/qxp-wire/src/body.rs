//! Fixed-layout bodies of the `qxp.2` operations (big-endian integers,
//! rule 2). Every decoder checks the exact length first and never
//! allocates; variable bodies borrow the message buffer.

use crate::{Plane, WireError};

mod studio;

pub use studio::*;

/// Length of a Privacy Pass token, RFC 9578 type 0x0002 (2048-bit blind RSA):
/// `token_type`(2) + `nonce`(32) + `challenge_digest`(32) + `token_key_id`(32) +
/// `authenticator`(256).
pub const TOKEN_LEN: usize = 354;
/// Fixed envelope length (ML-DSA-44 signatures need 4 KiB).
pub const ENVELOPE_LEN: usize = 4096;
/// Capability label length.
pub const LABEL_LEN: usize = 32;
/// Deposit idempotency identifier length.
pub const DEPOSIT_ID_LEN: usize = 16;
/// Generation identifier length.
pub const GENERATION_ID_LEN: usize = 32;
/// ML-DSA-65 signature length (FIPS 204).
pub const MLDSA65_SIG_LEN: usize = 3309;
/// SHA-256 output length.
pub const HASH_LEN: usize = 32;
/// Object identifier length.
pub const OBJECT_ID_LEN: usize = 32;
/// Maximum number of hashes in a proof or frontier (tree of up to 2^64 leaves).
pub const MAX_PROOF_HASHES: usize = 64;

pub const HELLO_LEN: usize = 2 + 2 + 8 + 1;
pub const WELCOME_LEN: usize = 2 + 8 + 8 + 4 + 4 + 4 + HASH_LEN;
pub const PING_LEN: usize = 8;
pub const ERROR_LEN: usize = 2 + 4;
pub const GOAWAY_LEN: usize = 2 + 4;
pub const SUBSCRIBE_LEN: usize = 4 + 1 + 2 + 8 + TOKEN_LEN;
pub const SUBSCRIBED_LEN: usize = 2 + 8;
pub const ITEM_LEN: usize = 8 + LABEL_LEN + ENVELOPE_LEN;
pub const SEAL_LEN: usize = 4 + 8 + 8 + HASH_LEN;
pub const CHECKPOINT_LEN: usize = 4 + 8 + 8 + 8 + HASH_LEN + 8 + HASH_LEN + MLDSA65_SIG_LEN;
pub const GAP_LEN: usize = 8 + 8;
/// `FEED_COSIGNATURE`: `feed_id:u32 || epoch:u64 || tree_size:u64 ||
/// witness key id:32 || time_ms:u64 || ML-DSA-65 signature`, the 4 608
/// tier with one per message.
pub const FEED_COSIGNATURE_LEN: usize = 4 + 8 + 8 + HASH_LEN + 8 + MLDSA65_SIG_LEN;
/// `FEED_COSIGNATURES_GET`: `feed_id:u32 || epoch:u64 || window:u8`.
pub const FEED_COSIGNATURES_GET_LEN: usize = 4 + 8 + 1;
/// `CHECKPOINT_GET`: `feed_id:u32 || epoch:u64 || window:u8`.
pub const CHECKPOINT_GET_LEN: usize = 4 + 8 + 1;
/// `CHECKPOINT_GET` epoch asking for the latest checkpoint (window 1).
pub const LATEST_EPOCH: u64 = u64::MAX;
/// Final checkpoints one `CHECKPOINT_GET` may ask for.
pub const MAX_EPOCH_WINDOW: u8 = 16;
/// `id:16 + label:32 + envelope:4096 + token:354 + generation_id:32`.
pub const DEPOSIT_LEN: usize =
    DEPOSIT_ID_LEN + LABEL_LEN + ENVELOPE_LEN + TOKEN_LEN + GENERATION_ID_LEN;
pub const DEPOSIT_ACK_LEN: usize = DEPOSIT_ID_LEN + 8;
pub const PROOF_REQ_LEN: usize = 1 + 4 + 8 + 8 + 8;
pub const PROOF_MAX_LEN: usize = 2 + MAX_PROOF_HASHES * HASH_LEN;
/// The 4 608 tier minus the worst record header (op, flags, a 10-byte rid,
/// a 2-byte length): a batch of inclusion paths always fits that tier.
pub const PROOF_BATCH_MAX_LEN: usize = 4_608 - (2 + 10 + 2);
/// `kind || epoch || tree_size || count` before the paths of a batch.
pub const PROOF_BATCH_HEAD_LEN: usize = 1 + 8 + 8 + 1;
/// Entries in one `WATCH_SET`/`WATCH_ADD`/`WATCH_DEL`.
pub const WATCH_MAX_ENTRIES: usize = 1_024;
/// `bits:u8 || prefix:u64`.
pub const WATCH_ENTRY_LEN: usize = 9;
pub const WATCH_MAX_LEN: usize = 2 + WATCH_MAX_ENTRIES * WATCH_ENTRY_LEN;
/// Largest channel entry in one `CHANNEL_APPEND`: a root-signed entry
/// (SLH-DSA-SHA2-128s signature, 7 856 bytes) with its fields, inside the
/// 16 384 tier.
pub const CHANNEL_ENTRY_MAX_LEN: usize = 15_360;
pub const CHANNEL_APPEND_MAX_LEN: usize = CHANNEL_ENTRY_MAX_LEN;
pub const CHANNEL_APPEND_ACK_LEN: usize = 8 + 1;
/// Leaves of one channel entry at most (each fits an `ITEM` envelope).
pub const CHANNEL_MAX_LEAVES: u8 = 4;
/// Length of a log id and of the SLH-DSA-SHA2-128s root key it is the
/// hash of.
pub const LOG_ID_LEN: usize = 32;
pub const LOG_ROOT_LEN: usize = 32;
/// `LOG_APPEND`: `root ‖ token ‖ entry`.
pub const LOG_APPEND_MAX_LEN: usize = LOG_ROOT_LEN + TOKEN_LEN + CHANNEL_ENTRY_MAX_LEN;
/// `LOG_SUBSCRIBE`: `log ‖ from_seq:u64 ‖ token`.
pub const LOG_SUBSCRIBE_LEN: usize = LOG_ID_LEN + 8 + TOKEN_LEN;

/// `SIGNAL` (typing indicator): relayed at once to the feed connections
/// watching its label, never stored. `sealed` is opaque to the Poste:
/// `nonce:12 ‖ AEAD ciphertext of the 5-byte signal ‖ tag:16`.
pub const SIGNAL_SEALED_LEN: usize = 12 + 5 + 16;
/// Server to client: `label ‖ sealed`.
pub const SIGNAL_RELAY_LEN: usize = LABEL_LEN + SIGNAL_SEALED_LEN;
/// Client to server: `token ‖ label ‖ sealed`.
pub const SIGNAL_LEN: usize = TOKEN_LEN + SIGNAL_RELAY_LEN;
/// Signals one token pays for on a request connection: the first carries
/// the token, the next ones an all-zero token field. The connection links
/// them anyway; a token per signal would cost a token request per 3 s of
/// typing.
pub const SIGNALS_PER_TOKEN: u32 = 20;

/// Object size classes: handshake messages of MLS (`KeyPackage`,
/// Welcome, commits) do not fit an envelope and travel as objects of a
/// fixed size class; the class is visible, the real size is not.
pub const OBJECT_CLASS_SMALL: u8 = 1;
pub const OBJECT_CLASS_LARGE: u8 = 2;
/// Content length of a small object (fits the 16 KiB tier with its fields).
pub const OBJECT_SMALL_LEN: usize = 15_360;
/// Content length of a large object (fits the 60 KiB tier with its fields).
pub const OBJECT_LARGE_LEN: usize = 59_392;
const OBJECT_PUT_FIELDS: usize = OBJECT_ID_LEN + 1 + 2 + 2 + HASH_LEN + HASH_LEN + TOKEN_LEN;
pub const OBJECT_PUT_MAX_LEN: usize = OBJECT_PUT_FIELDS + OBJECT_LARGE_LEN;
pub const OBJECT_PUT_ACK_LEN: usize = OBJECT_ID_LEN + 8;
pub const OBJECT_GET_LEN: usize = OBJECT_ID_LEN + 32 + TOKEN_LEN;
pub const OBJECT_MAX_LEN: usize = OBJECT_ID_LEN + 1 + OBJECT_LARGE_LEN;
pub const OBJECT_DELETE_LEN: usize = OBJECT_ID_LEN + 32;
pub const OBJECT_DELETE_ACK_LEN: usize = OBJECT_ID_LEN;

/// Account backups: a slot on the Poste, named by an id
/// derived from the recovery words, holding one committed version made of
/// `parts` chunks of [`BACKUP_CHUNK_LEN`]; `parts` is one of
/// [`BACKUP_PART_COUNTS`] (the size class is visible, the real size not).
pub const BACKUP_CHUNK_LEN: usize = OBJECT_LARGE_LEN;
pub const BACKUP_PART_COUNTS: [u8; 5] = [1, 2, 4, 8, 16];
pub const BACKUP_PUT_LEN: usize = OBJECT_ID_LEN + 32 + 8 + 1 + 1 + TOKEN_LEN + BACKUP_CHUNK_LEN;
pub const BACKUP_PUT_ACK_LEN: usize = OBJECT_ID_LEN + 8 + 1;
pub const BACKUP_GET_LEN: usize = OBJECT_ID_LEN + 1 + TOKEN_LEN;
pub const BACKUP_PART_LEN: usize = OBJECT_ID_LEN + 8 + 1 + 1 + 4 + BACKUP_CHUNK_LEN;
/// `index` of a `BACKUP_PUT` that deletes the slot (with `parts` 0 and an
/// all-zero chunk).
pub const BACKUP_DELETE_INDEX: u8 = 0xff;
/// ML-DSA-44 public key and signature lengths (FIPS 204).
pub const MLDSA44_PK_LEN: usize = 1312;
pub const MLDSA44_SIG_LEN: usize = 2420;
/// `BACKUP_LOG`: token, the ML-DSA-44 key of the recovery words, version,
/// SHA-256 of the sealed version, signature.
pub const BACKUP_LOG_LEN: usize = TOKEN_LEN + MLDSA44_PK_LEN + 8 + HASH_LEN + MLDSA44_SIG_LEN;
pub const BACKUP_LOG_ACK_LEN: usize = 8;
/// `KT_PUT`: token, label, commitment.
pub const KT_PUT_LEN: usize = TOKEN_LEN + HASH_LEN + HASH_LEN;
pub const KT_PUT_ACK_LEN: usize = 8;
/// SLH-DSA-SHA2-128s public key and signature lengths (FIPS 205).
pub const SLHDSA_PK_LEN: usize = 32;
pub const SLHDSA_SIG_LEN: usize = 7856;
/// `KEY_REVOKE`: token, contact key, its signature over its revocation.
pub const KEY_REVOKE_LEN: usize = TOKEN_LEN + SLHDSA_PK_LEN + SLHDSA_SIG_LEN;
pub const KEY_REVOKE_ACK_LEN: usize = 8;
/// X-Wing public key of an admin device that reads reports.
pub const REPORT_KEY_LEN: usize = 1_216;
/// Admin devices that read reports at most.
pub const REPORT_MAX_READERS: usize = 10;
/// `REPORT_KEYS` answer: a count and as many keys (the request is empty).
pub const REPORT_KEYS_MAX_LEN: usize = 1 + REPORT_MAX_READERS * REPORT_KEY_LEN;
/// A report sealed to one reader: X-Wing encapsulation, then 4 096 bytes
/// of padded text and their tag. The same for every report.
pub const REPORT_PART_LEN: usize = 1_120 + 4_096 + 16;
/// `REPORT`: a token, the hash of the readers it was sealed for, one part
/// for each. Three readers fit the 16 384 tier.
pub const REPORT_HEAD_LEN: usize = TOKEN_LEN + HASH_LEN + 1;
pub const REPORT_MAX_LEN: usize = REPORT_HEAD_LEN + REPORT_MAX_READERS * REPORT_PART_LEN;
pub const REPORT_ACK_LEN: usize = 1;
/// `KT_LOOKUP`: a label.
pub const KT_LOOKUP_LEN: usize = HASH_LEN;
/// Longest map proof: siblings below the root (labels are keyed hashes,
/// so honest proofs are about log2(labels) long).
pub const KT_MAX_DEPTH: usize = 96;
/// `KT_PROOF`: epoch, sibling count, siblings, terminal kind and leaf.
pub const KT_PROOF_MAX_LEN: usize = 8 + 1 + KT_MAX_DEPTH * HASH_LEN + 1 + 2 * HASH_LEN;

/// Content length of an object class.
#[must_use]
pub const fn object_class_len(class: u8) -> Option<usize> {
    match class {
        OBJECT_CLASS_SMALL => Some(OBJECT_SMALL_LEN),
        OBJECT_CLASS_LARGE => Some(OBJECT_LARGE_LEN),
        _ => None,
    }
}

/// Smallest object class holding `len` bytes.
#[must_use]
pub const fn object_class_for(len: usize) -> Option<u8> {
    if len <= OBJECT_SMALL_LEN {
        Some(OBJECT_CLASS_SMALL)
    } else if len <= OBJECT_LARGE_LEN {
        Some(OBJECT_CLASS_LARGE)
    } else {
        None
    }
}

/// Stable numeric error codes (`ERROR` body). Never reflect
/// peer data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ErrorCode {
    Invalid = 1,
    Unsupported = 2,
    Unauthorized = 3,
    Quota = 4,
    PowRequired = 5,
    Conflict = 6,
    Unavailable = 7,
    Upgrade = 8,
    DoubleSpend = 9,
    NotFound = 10,
    WrongPlane = 11,
    Expired = 12,
    /// A slot the connection or deposit may not use now.
    WrongSlot = 13,
}

impl ErrorCode {
    #[must_use]
    pub const fn from_u16(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::Invalid,
            2 => Self::Unsupported,
            3 => Self::Unauthorized,
            4 => Self::Quota,
            5 => Self::PowRequired,
            6 => Self::Conflict,
            7 => Self::Unavailable,
            8 => Self::Upgrade,
            9 => Self::DoubleSpend,
            10 => Self::NotFound,
            11 => Self::WrongPlane,
            12 => Self::Expired,
            13 => Self::WrongSlot,
            _ => return None,
        })
    }
}

/// Cursor over a fixed-length body.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8], expected: usize) -> Result<Self, WireError> {
        if buf.len() != expected {
            return Err(WireError::BadBodyLength);
        }
        Ok(Self { buf, pos: 0 })
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let out = self
            .buf
            .get(self.pos..self.pos + n)
            .ok_or(WireError::BadBodyLength)?;
        self.pos += n;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

/// Writer into a fixed array.
struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn put(&mut self, data: &[u8]) {
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        self.pos += data.len();
    }
}

/// `HELLO` (client, first record, alone, at the 512 tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub version_min: u16,
    pub version_max: u16,
    pub features: u64,
    pub plane: Plane,
}

impl Hello {
    #[must_use]
    pub fn encode(&self) -> [u8; HELLO_LEN] {
        let mut out = [0u8; HELLO_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.version_min.to_be_bytes());
        w.put(&self.version_max.to_be_bytes());
        w.put(&self.features.to_be_bytes());
        w.put(&[self.plane.code()]);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, HELLO_LEN)?;
        let version_min = r.u16()?;
        let version_max = r.u16()?;
        let features = r.u64()?;
        let plane = Plane::from_code(r.u8()?).ok_or(WireError::BadField)?;
        if version_min > version_max {
            return Err(WireError::BadField);
        }
        Ok(Self {
            version_min,
            version_max,
            features,
            plane,
        })
    }
}

/// `WELCOME` (server): chosen version and the limits that are identical for
/// every client (no per-client parameter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Welcome {
    pub version: u16,
    pub features: u64,
    pub server_time_ms: u64,
    pub max_tier: u32,
    pub credits: u32,
    pub checkpoint_interval_ms: u32,
    pub config_digest: [u8; HASH_LEN],
}

impl Welcome {
    #[must_use]
    pub fn encode(&self) -> [u8; WELCOME_LEN] {
        let mut out = [0u8; WELCOME_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.version.to_be_bytes());
        w.put(&self.features.to_be_bytes());
        w.put(&self.server_time_ms.to_be_bytes());
        w.put(&self.max_tier.to_be_bytes());
        w.put(&self.credits.to_be_bytes());
        w.put(&self.checkpoint_interval_ms.to_be_bytes());
        w.put(&self.config_digest);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, WELCOME_LEN)?;
        Ok(Self {
            version: r.u16()?,
            features: r.u64()?,
            server_time_ms: r.u64()?,
            max_tier: r.u32()?,
            credits: r.u32()?,
            checkpoint_interval_ms: r.u32()?,
            config_digest: r.array()?,
        })
    }
}

/// `ERROR` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: u16,
    pub retry_after_ms: u32,
}

impl ErrorBody {
    #[must_use]
    pub fn new(code: ErrorCode, retry_after_ms: u32) -> Self {
        Self {
            code: code as u16,
            retry_after_ms,
        }
    }

    #[must_use]
    pub fn encode(&self) -> [u8; ERROR_LEN] {
        let mut out = [0u8; ERROR_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.code.to_be_bytes());
        w.put(&self.retry_after_ms.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, ERROR_LEN)?;
        Ok(Self {
            code: r.u16()?,
            retry_after_ms: r.u32()?,
        })
    }
}

/// `GOAWAY` body: the server ends the connection. `reason` is an
/// [`ErrorCode`]: `Expired` when a live connection reached the end of its
/// slot and rotation window, `Unavailable` when the server failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Goaway {
    pub reason: u16,
    pub retry_after_ms: u32,
}

impl Goaway {
    #[must_use]
    pub fn encode(&self) -> [u8; GOAWAY_LEN] {
        let mut out = [0u8; GOAWAY_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.reason.to_be_bytes());
        w.put(&self.retry_after_ms.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, GOAWAY_LEN)?;
        Ok(Self {
            reason: r.u16()?,
            retry_after_ms: r.u32()?,
        })
    }
}

/// `SUBSCRIBE` mode of a live connection: the items of its slot as they
/// are deposited.
pub const SUBSCRIBE_LIVE: u8 = 1;
/// `SUBSCRIBE` mode of a catch-up connection: the stored items of slots
/// before the one named, nothing live. The answer to each `WATCH_SET`/
/// `WATCH_ADD` ends with a record carrying its request id and `END`.
pub const SUBSCRIBE_CATCH_UP: u8 = 2;
/// `SUBSCRIBE` mode of a reader of the public channel log: its leaves
/// from `from_seq` on, then live ones.
pub const SUBSCRIBE_CHANNEL: u8 = 3;
/// `from_seq` of a channel reader that wants only new leaves.
pub const FROM_LATEST_CHECKPOINT: u64 = u64::MAX;

/// `SUBSCRIBE` body: one connection for one slot, paid by one token. A
/// feed subscription names no position in the feed (`from_seq` is zero),
/// so it carries nothing of an earlier connection; a channel reader names
/// the leaf it starts from and no slot (zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subscribe<'a> {
    pub feed_id: u32,
    pub mode: u8,
    /// Low 16 bits of the slot index, as in labels.
    pub slot: u16,
    pub from_seq: u64,
    pub token: &'a [u8],
}

impl<'a> Subscribe<'a> {
    pub fn encode(&self, out: &mut [u8; SUBSCRIBE_LEN]) -> Result<(), WireError> {
        if self.token.len() != TOKEN_LEN || !Self::fields_valid(self.mode, self.slot, self.from_seq) {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(&self.feed_id.to_be_bytes());
        w.put(&[self.mode]);
        w.put(&self.slot.to_be_bytes());
        w.put(&self.from_seq.to_be_bytes());
        w.put(self.token);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, SUBSCRIBE_LEN)?;
        let feed_id = r.u32()?;
        let mode = r.u8()?;
        let slot = r.u16()?;
        let from_seq = r.u64()?;
        if !Self::fields_valid(mode, slot, from_seq) {
            return Err(WireError::BadField);
        }
        Ok(Self {
            feed_id,
            mode,
            slot,
            from_seq,
            token: r.bytes(TOKEN_LEN)?,
        })
    }

    fn fields_valid(mode: u8, slot: u16, from_seq: u64) -> bool {
        match mode {
            SUBSCRIBE_LIVE | SUBSCRIBE_CATCH_UP => from_seq == 0,
            SUBSCRIBE_CHANNEL => slot == 0,
            _ => false,
        }
    }
}

/// `SUBSCRIBED` body: the slot served and the next sequence number of the
/// feed when the subscription started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subscribed {
    pub slot: u16,
    pub head_seq: u64,
}

impl Subscribed {
    #[must_use]
    pub fn encode(&self) -> [u8; SUBSCRIBED_LEN] {
        let mut out = [0u8; SUBSCRIBED_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.slot.to_be_bytes());
        w.put(&self.head_seq.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, SUBSCRIBED_LEN)?;
        Ok(Self {
            slot: r.u16()?,
            head_seq: r.u64()?,
        })
    }
}

/// `ITEM` body (built once, broadcast to every subscriber).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item<'a> {
    pub seq: u64,
    pub label: &'a [u8],
    pub envelope: &'a [u8],
}

impl<'a> Item<'a> {
    pub fn encode(&self, out: &mut [u8; ITEM_LEN]) -> Result<(), WireError> {
        if self.label.len() != LABEL_LEN || self.envelope.len() != ENVELOPE_LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(&self.seq.to_be_bytes());
        w.put(self.label);
        w.put(self.envelope);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, ITEM_LEN)?;
        Ok(Self {
            seq: r.u64()?,
            label: r.bytes(LABEL_LEN)?,
            envelope: r.bytes(ENVELOPE_LEN)?,
        })
    }
}

/// `SEAL` body: unsigned progress hint (never enough to act on an item).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seal {
    pub feed_id: u32,
    pub epoch: u64,
    pub tree_size: u64,
    pub root: [u8; HASH_LEN],
}

impl Seal {
    #[must_use]
    pub fn encode(&self) -> [u8; SEAL_LEN] {
        let mut out = [0u8; SEAL_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.feed_id.to_be_bytes());
        w.put(&self.epoch.to_be_bytes());
        w.put(&self.tree_size.to_be_bytes());
        w.put(&self.root);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, SEAL_LEN)?;
        Ok(Self {
            feed_id: r.u32()?,
            epoch: r.u64()?,
            tree_size: r.u64()?,
            root: r.array()?,
        })
    }
}

/// Domain separation of signed checkpoints.
pub const CHECKPOINT_CONTEXT: &[u8] = b"qxp/checkpoint/v1";

/// `CHECKPOINT` body: tree head signed with ML-DSA-65.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint<'a> {
    pub feed_id: u32,
    pub epoch: u64,
    /// Global sequence number of leaf 0 of this epoch's tree.
    pub first_seq: u64,
    pub tree_size: u64,
    pub root: [u8; HASH_LEN],
    pub time_ms: u64,
    /// SHA-256 of the encoded ML-DSA-65 verifying key.
    pub key_id: [u8; HASH_LEN],
    pub signature: &'a [u8],
}

/// Length of [`Checkpoint::signed_message`].
pub const CHECKPOINT_SIGNED_LEN: usize = CHECKPOINT_CONTEXT.len() + 4 + 8 + 8 + 8 + HASH_LEN + 8;

impl<'a> Checkpoint<'a> {
    /// Bytes covered by the signature: context, feed, epoch, first sequence,
    /// size, root, time. (plus `first_seq`, which binds the epoch tree
    /// to the global sequence numbers carried by `ITEM`.)
    #[must_use]
    pub fn signed_message(
        feed_id: u32,
        epoch: u64,
        first_seq: u64,
        tree_size: u64,
        root: &[u8; HASH_LEN],
        time_ms: u64,
    ) -> [u8; CHECKPOINT_SIGNED_LEN] {
        let mut out = [0u8; CHECKPOINT_SIGNED_LEN];
        let mut w = Writer::new(&mut out);
        w.put(CHECKPOINT_CONTEXT);
        w.put(&feed_id.to_be_bytes());
        w.put(&epoch.to_be_bytes());
        w.put(&first_seq.to_be_bytes());
        w.put(&tree_size.to_be_bytes());
        w.put(root);
        w.put(&time_ms.to_be_bytes());
        out
    }

    #[must_use]
    pub fn to_signed_message(&self) -> [u8; CHECKPOINT_SIGNED_LEN] {
        Self::signed_message(
            self.feed_id,
            self.epoch,
            self.first_seq,
            self.tree_size,
            &self.root,
            self.time_ms,
        )
    }

    pub fn encode(&self, out: &mut [u8; CHECKPOINT_LEN]) -> Result<(), WireError> {
        if self.signature.len() != MLDSA65_SIG_LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(&self.feed_id.to_be_bytes());
        w.put(&self.epoch.to_be_bytes());
        w.put(&self.first_seq.to_be_bytes());
        w.put(&self.tree_size.to_be_bytes());
        w.put(&self.root);
        w.put(&self.time_ms.to_be_bytes());
        w.put(&self.key_id);
        w.put(self.signature);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, CHECKPOINT_LEN)?;
        Ok(Self {
            feed_id: r.u32()?,
            epoch: r.u64()?,
            first_seq: r.u64()?,
            tree_size: r.u64()?,
            root: r.array()?,
            time_ms: r.u64()?,
            key_id: r.array()?,
            signature: r.bytes(MLDSA65_SIG_LEN)?,
        })
    }
}

/// `FEED_COSIGNATURE` body: a witness's cosignature of the feed tree
/// head `(epoch, tree_size)`, the witness named by the SHA-256 of its
/// ML-DSA-65 key. Sent after an anchor checkpoint on the feed connection,
/// and after each final checkpoint of a window on the request channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedCosignature<'a> {
    pub feed_id: u32,
    pub epoch: u64,
    pub tree_size: u64,
    pub witness: [u8; HASH_LEN],
    pub time_ms: u64,
    pub signature: &'a [u8],
}

impl<'a> FeedCosignature<'a> {
    pub fn encode(&self) -> Result<[u8; FEED_COSIGNATURE_LEN], WireError> {
        if self.signature.len() != MLDSA65_SIG_LEN {
            return Err(WireError::BadField);
        }
        let mut out = [0u8; FEED_COSIGNATURE_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.feed_id.to_be_bytes());
        w.put(&self.epoch.to_be_bytes());
        w.put(&self.tree_size.to_be_bytes());
        w.put(&self.witness);
        w.put(&self.time_ms.to_be_bytes());
        w.put(self.signature);
        Ok(out)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, FEED_COSIGNATURE_LEN)?;
        Ok(Self {
            feed_id: r.u32()?,
            epoch: r.u64()?,
            tree_size: r.u64()?,
            witness: r.array()?,
            time_ms: r.u64()?,
            signature: r.bytes(MLDSA65_SIG_LEN)?,
        })
    }
}

/// `FEED_COSIGNATURES_GET` body: the witness cosignatures of the final
/// checkpoints of the `window` epochs (1 to [`MAX_EPOCH_WINDOW`]) ending at
/// `epoch`, asked in one request on a catch-up feed connection by a client
/// that missed them on the live one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedCosignaturesGet {
    pub feed_id: u32,
    pub epoch: u64,
    pub window: u8,
}

impl FeedCosignaturesGet {
    #[must_use]
    pub fn encode(&self) -> [u8; FEED_COSIGNATURES_GET_LEN] {
        let mut out = [0u8; FEED_COSIGNATURES_GET_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.feed_id.to_be_bytes());
        w.put(&self.epoch.to_be_bytes());
        w.put(&[self.window]);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, FEED_COSIGNATURES_GET_LEN)?;
        let get = Self { feed_id: r.u32()?, epoch: r.u64()?, window: r.u8()? };
        if !(1..=MAX_EPOCH_WINDOW).contains(&get.window) || get.epoch == LATEST_EPOCH {
            return Err(WireError::BadField);
        }
        Ok(get)
    }
}

/// `GAP` body: items `[from_seq, to_seq)` will not be delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    pub from_seq: u64,
    pub to_seq: u64,
}

impl Gap {
    #[must_use]
    pub fn encode(&self) -> [u8; GAP_LEN] {
        let mut out = [0u8; GAP_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.from_seq.to_be_bytes());
        w.put(&self.to_seq.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, GAP_LEN)?;
        let gap = Self {
            from_seq: r.u64()?,
            to_seq: r.u64()?,
        };
        if gap.from_seq > gap.to_seq {
            return Err(WireError::BadField);
        }
        Ok(gap)
    }
}

/// `DEPOSIT` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deposit<'a> {
    pub id: &'a [u8],
    pub label: &'a [u8],
    pub envelope: &'a [u8],
    pub token: &'a [u8],
    pub generation_id: &'a [u8],
}

impl<'a> Deposit<'a> {
    pub fn encode(&self, out: &mut [u8; DEPOSIT_LEN]) -> Result<(), WireError> {
        if self.id.len() != DEPOSIT_ID_LEN
            || self.label.len() != LABEL_LEN
            || self.envelope.len() != ENVELOPE_LEN
            || self.token.len() != TOKEN_LEN
            || self.generation_id.len() != GENERATION_ID_LEN
        {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.id);
        w.put(self.label);
        w.put(self.envelope);
        w.put(self.token);
        w.put(self.generation_id);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, DEPOSIT_LEN)?;
        Ok(Self {
            id: r.bytes(DEPOSIT_ID_LEN)?,
            label: r.bytes(LABEL_LEN)?,
            envelope: r.bytes(ENVELOPE_LEN)?,
            token: r.bytes(TOKEN_LEN)?,
            generation_id: r.bytes(GENERATION_ID_LEN)?,
        })
    }
}

/// `DEPOSIT_ACK` body: a promise (not a receipt); the receipt is the
/// inclusion in a signed checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositAck {
    pub id: [u8; DEPOSIT_ID_LEN],
    pub seq: u64,
}

impl DepositAck {
    #[must_use]
    pub fn encode(&self) -> [u8; DEPOSIT_ACK_LEN] {
        let mut out = [0u8; DEPOSIT_ACK_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.id);
        w.put(&self.seq.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, DEPOSIT_ACK_LEN)?;
        Ok(Self {
            id: r.array()?,
            seq: r.u64()?,
        })
    }
}

/// `SIGNAL` from a client: paid with a token of its own context, or by
/// the token of an earlier signal on the connection ([`SIGNALS_PER_TOKEN`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal<'a> {
    pub token: &'a [u8],
    pub label: &'a [u8],
    pub sealed: &'a [u8],
}

impl<'a> Signal<'a> {
    pub fn encode(&self, out: &mut [u8; SIGNAL_LEN]) -> Result<(), WireError> {
        if self.token.len() != TOKEN_LEN || self.label.len() != LABEL_LEN || self.sealed.len() != SIGNAL_SEALED_LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.token);
        w.put(self.label);
        w.put(self.sealed);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, SIGNAL_LEN)?;
        Ok(Self {
            token: r.bytes(TOKEN_LEN)?,
            label: r.bytes(LABEL_LEN)?,
            sealed: r.bytes(SIGNAL_SEALED_LEN)?,
        })
    }

    /// An all-zero token field: paid by an earlier signal's token.
    #[must_use]
    pub fn prepaid(&self) -> bool {
        self.token.iter().all(|b| *b == 0)
    }

    /// The body relayed to the watchers (the token stays at the Poste).
    #[must_use]
    pub fn relay(&self) -> SignalRelay<'a> {
        SignalRelay {
            label: self.label,
            sealed: self.sealed,
        }
    }
}

/// `SIGNAL` from the Poste: to a feed connection watching `label`, and as
/// the answer on the request connection that sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalRelay<'a> {
    pub label: &'a [u8],
    pub sealed: &'a [u8],
}

impl<'a> SignalRelay<'a> {
    pub fn encode(&self) -> Result<[u8; SIGNAL_RELAY_LEN], WireError> {
        if self.label.len() != LABEL_LEN || self.sealed.len() != SIGNAL_SEALED_LEN {
            return Err(WireError::BadField);
        }
        let mut out = [0u8; SIGNAL_RELAY_LEN];
        let mut w = Writer::new(&mut out);
        w.put(self.label);
        w.put(self.sealed);
        Ok(out)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, SIGNAL_RELAY_LEN)?;
        Ok(Self {
            label: r.bytes(LABEL_LEN)?,
            sealed: r.bytes(SIGNAL_SEALED_LEN)?,
        })
    }
}

/// `CHECKPOINT_GET` body. [`LATEST_EPOCH`] with a window of 1 asks for the
/// latest checkpoint. Any other epoch asks for the final checkpoints of
/// the `window` epochs ending at it: the Poste answers those it has
/// rotated, oldest first, one `CHECKPOINT` record per message, the last
/// one flagged `END`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointGet {
    pub feed_id: u32,
    pub epoch: u64,
    pub window: u8,
}

impl CheckpointGet {
    #[must_use]
    pub fn latest(feed_id: u32) -> Self {
        Self {
            feed_id,
            epoch: LATEST_EPOCH,
            window: 1,
        }
    }

    #[must_use]
    pub fn encode(&self) -> [u8; CHECKPOINT_GET_LEN] {
        let mut out = [0u8; CHECKPOINT_GET_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.feed_id.to_be_bytes());
        w.put(&self.epoch.to_be_bytes());
        w.put(&[self.window]);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, CHECKPOINT_GET_LEN)?;
        let get = Self {
            feed_id: r.u32()?,
            epoch: r.u64()?,
            window: r.u8()?,
        };
        let valid = (1..=MAX_EPOCH_WINDOW).contains(&get.window) && (get.epoch != LATEST_EPOCH || get.window == 1);
        if !valid {
            return Err(WireError::BadField);
        }
        Ok(get)
    }
}

/// Proof kinds of `PROOF_REQ`/`PROOF`.
pub const PROOF_CONSISTENCY: u8 = 1;
pub const PROOF_INCLUSION: u8 = 2;
/// Inclusion paths of several items at one tree size, pushed by the Poste
/// after the checkpoint that covers them; never an answer to `PROOF_REQ`.
pub const PROOF_INCLUSION_BATCH: u8 = 3;

/// `PROOF_REQ` body. Consistency: from `size_a` to `size_b`. Inclusion: leaf
/// index `size_a` in the tree of size `size_b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofReq {
    pub kind: u8,
    pub feed_id: u32,
    pub epoch: u64,
    pub size_a: u64,
    pub size_b: u64,
}

impl ProofReq {
    #[must_use]
    pub fn encode(&self) -> [u8; PROOF_REQ_LEN] {
        let mut out = [0u8; PROOF_REQ_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&[self.kind]);
        w.put(&self.feed_id.to_be_bytes());
        w.put(&self.epoch.to_be_bytes());
        w.put(&self.size_a.to_be_bytes());
        w.put(&self.size_b.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, PROOF_REQ_LEN)?;
        let req = Self {
            kind: r.u8()?,
            feed_id: r.u32()?,
            epoch: r.u64()?,
            size_a: r.u64()?,
            size_b: r.u64()?,
        };
        let valid = match req.kind {
            PROOF_CONSISTENCY => req.size_a <= req.size_b,
            PROOF_INCLUSION => req.size_a < req.size_b,
            _ => false,
        };
        if !valid {
            return Err(WireError::BadField);
        }
        Ok(req)
    }
}

/// Encodes a list of 32-byte hashes behind `prefix` into `out`; returns the
/// number of bytes written.
fn encode_hash_list(
    prefix: &[u8],
    hashes: &[[u8; HASH_LEN]],
    out: &mut [u8],
) -> Result<usize, WireError> {
    if hashes.len() > MAX_PROOF_HASHES {
        return Err(WireError::BadField);
    }
    let total = prefix.len() + 1 + hashes.len() * HASH_LEN;
    let dest = out.get_mut(..total).ok_or(WireError::TooLarge)?;
    let count = u8::try_from(hashes.len()).map_err(|_| WireError::BadField)?;
    let mut w = Writer::new(dest);
    w.put(prefix);
    w.put(&[count]);
    for hash in hashes {
        w.put(hash);
    }
    Ok(total)
}

/// Borrowed list of hashes in a proof or frontier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashList<'a>(&'a [u8]);

impl<'a> HashList<'a> {
    fn parse(count: u8, rest: &'a [u8]) -> Result<Self, WireError> {
        let count = usize::from(count);
        if count > MAX_PROOF_HASHES || rest.len() != count * HASH_LEN {
            return Err(WireError::BadBodyLength);
        }
        Ok(Self(rest))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len() / HASH_LEN
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The hashes, in order.
    pub fn iter(&self) -> impl Iterator<Item = [u8; HASH_LEN]> + 'a {
        self.0.as_chunks::<HASH_LEN>().0.iter().copied()
    }
}

/// `PROOF` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof<'a> {
    pub kind: u8,
    pub hashes: HashList<'a>,
}

impl<'a> Proof<'a> {
    pub fn encode(
        kind: u8,
        hashes: &[[u8; HASH_LEN]],
        out: &mut [u8; PROOF_MAX_LEN],
    ) -> Result<usize, WireError> {
        encode_hash_list(&[kind], hashes, out)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        if body.len() < 2 || body.len() > PROOF_MAX_LEN {
            return Err(WireError::BadBodyLength);
        }
        if !matches!(body[0], PROOF_CONSISTENCY | PROOF_INCLUSION) {
            return Err(WireError::BadField);
        }
        Ok(Self {
            kind: body[0],
            hashes: HashList::parse(body[1], &body[2..])?,
        })
    }
}

/// `PROOF` body of kind `PROOF_INCLUSION_BATCH`: `kind || epoch:u64 ||
/// tree_size:u64 || count:u8 || (seq:u64 || n:u8 || hashes[n])[count]`,
/// `count >= 1`, `seq` strictly ascending, `n <= MAX_PROOF_HASHES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofBatch<'a> {
    pub epoch: u64,
    pub tree_size: u64,
    count: u8,
    paths: &'a [u8],
}

/// Splits the first `seq || n || hashes[n]` off `rest`.
fn split_path(rest: &[u8]) -> Result<(u64, HashList<'_>, &[u8]), WireError> {
    let (seq, tail) = rest.split_first_chunk::<8>().ok_or(WireError::BadBodyLength)?;
    let (&count, tail) = tail.split_first().ok_or(WireError::BadBodyLength)?;
    let (hashes, tail) = tail
        .split_at_checked(usize::from(count) * HASH_LEN)
        .ok_or(WireError::BadBodyLength)?;
    Ok((u64::from_be_bytes(*seq), HashList::parse(count, hashes)?, tail))
}

impl<'a> ProofBatch<'a> {
    pub fn encode(
        epoch: u64,
        tree_size: u64,
        paths: &[(u64, &[[u8; HASH_LEN]])],
        out: &mut [u8; PROOF_BATCH_MAX_LEN],
    ) -> Result<usize, WireError> {
        let count = u8::try_from(paths.len()).map_err(|_| WireError::BadField)?;
        if count == 0 || paths.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(WireError::BadField);
        }
        let mut total = PROOF_BATCH_HEAD_LEN;
        for (_, hashes) in paths {
            if hashes.len() > MAX_PROOF_HASHES {
                return Err(WireError::BadField);
            }
            total += 9 + hashes.len() * HASH_LEN;
        }
        let dest = out.get_mut(..total).ok_or(WireError::TooLarge)?;
        let mut w = Writer::new(dest);
        w.put(&[PROOF_INCLUSION_BATCH]);
        w.put(&epoch.to_be_bytes());
        w.put(&tree_size.to_be_bytes());
        w.put(&[count]);
        for (seq, hashes) in paths {
            w.put(&seq.to_be_bytes());
            w.put(&[u8::try_from(hashes.len()).map_err(|_| WireError::BadField)?]);
            for hash in *hashes {
                w.put(hash);
            }
        }
        Ok(total)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        if body.len() < PROOF_BATCH_HEAD_LEN || body.len() > PROOF_BATCH_MAX_LEN {
            return Err(WireError::BadBodyLength);
        }
        let mut r = Reader { buf: &body[..PROOF_BATCH_HEAD_LEN], pos: 0 };
        let kind = r.u8()?;
        let batch = Self {
            epoch: r.u64()?,
            tree_size: r.u64()?,
            count: r.u8()?,
            paths: &body[PROOF_BATCH_HEAD_LEN..],
        };
        if kind != PROOF_INCLUSION_BATCH || batch.count == 0 {
            return Err(WireError::BadField);
        }
        let mut rest = batch.paths;
        let mut last = None;
        for _ in 0..batch.count {
            let (seq, _, tail) = split_path(rest)?;
            if last.is_some_and(|l| l >= seq) {
                return Err(WireError::BadField);
            }
            last = Some(seq);
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(WireError::BadBodyLength);
        }
        Ok(batch)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        usize::from(self.count)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// `(seq, path)` in ascending `seq`.
    pub fn iter(&self) -> impl Iterator<Item = (u64, HashList<'a>)> + 'a {
        let mut rest = self.paths;
        core::iter::from_fn(move || {
            let (seq, hashes, tail) = split_path(rest).ok()?;
            rest = tail;
            Some((seq, hashes))
        })
    }
}

/// A watch entry: the labels whose first `bits` bits equal those of
/// `prefix`. Canonical form: `bits` in `1..=64`, every bit of `prefix`
/// below the first `bits` zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WatchEntry {
    bits: u8,
    prefix: u64,
}

impl WatchEntry {
    /// Refuses a non-canonical entry.
    pub fn new(bits: u8, prefix: u64) -> Result<Self, WireError> {
        if !(1..=64).contains(&bits) || prefix & !Self::mask(bits) != 0 {
            return Err(WireError::BadField);
        }
        Ok(Self { bits, prefix })
    }

    /// The entry of the first `bits` bits of `label`.
    pub fn of_label(label: &[u8; LABEL_LEN], bits: u8) -> Result<Self, WireError> {
        if !(1..=64).contains(&bits) {
            return Err(WireError::BadField);
        }
        Ok(Self {
            bits,
            prefix: Self::head(label) & Self::mask(bits),
        })
    }

    /// The longest entry of `label`: its first 64 bits.
    #[must_use]
    pub fn full(label: &[u8; LABEL_LEN]) -> Self {
        Self {
            bits: 64,
            prefix: Self::head(label),
        }
    }

    /// The first 64 bits of `label`, the part an entry compares.
    #[must_use]
    pub fn head(label: &[u8; LABEL_LEN]) -> u64 {
        let mut head = [0u8; 8];
        head.copy_from_slice(&label[..8]);
        u64::from_be_bytes(head)
    }

    /// The top `bits` bits set (`bits` in `1..=64`).
    #[must_use]
    pub fn mask(bits: u8) -> u64 {
        u64::MAX << (64 - u32::from(bits.clamp(1, 64)))
    }

    #[must_use]
    pub fn bits(&self) -> u8 {
        self.bits
    }

    #[must_use]
    pub fn prefix(&self) -> u64 {
        self.prefix
    }

    #[must_use]
    pub fn matches(&self, label: &[u8; LABEL_LEN]) -> bool {
        Self::head(label) & Self::mask(self.bits) == self.prefix
    }

    /// The labels of this entry are those in `[lo, hi)` in byte order;
    /// `None` for `hi` when the range runs to the end (prefix all ones).
    #[must_use]
    pub fn label_range(&self) -> ([u8; 8], Option<[u8; 8]>) {
        let step = 1u64 << (64 - u32::from(self.bits));
        let hi = self.prefix.checked_add(step).map(u64::to_be_bytes);
        (self.prefix.to_be_bytes(), hi)
    }
}

/// `WATCH_SET`, `WATCH_ADD`, `WATCH_DEL` body: the entries whose items a
/// feed connection receives. `count:u16 || (bits:u8 || prefix:u64)[count]`,
/// canonical, distinct, at most [`WATCH_MAX_ENTRIES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch<'a>(&'a [u8]);

impl<'a> Watch<'a> {
    /// Encodes `entries` into `out`; returns the body length.
    pub fn encode(entries: &[WatchEntry], out: &mut [u8]) -> Result<usize, WireError> {
        if entries.len() > WATCH_MAX_ENTRIES {
            return Err(WireError::BadField);
        }
        let total = 2 + entries.len() * WATCH_ENTRY_LEN;
        let dest = out.get_mut(..total).ok_or(WireError::TooLarge)?;
        let count = u16::try_from(entries.len()).map_err(|_| WireError::BadField)?;
        let mut w = Writer::new(dest);
        w.put(&count.to_be_bytes());
        for e in entries {
            w.put(&[e.bits]);
            w.put(&e.prefix.to_be_bytes());
        }
        Ok(total)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        if body.len() < 2 || body.len() > WATCH_MAX_LEN {
            return Err(WireError::BadBodyLength);
        }
        let count = usize::from(u16::from_be_bytes([body[0], body[1]]));
        if count > WATCH_MAX_ENTRIES || body.len() != 2 + count * WATCH_ENTRY_LEN {
            return Err(WireError::BadBodyLength);
        }
        let watch = Self(&body[2..]);
        let mut sorted = [WatchEntry { bits: 0, prefix: 0 }; WATCH_MAX_ENTRIES];
        let sorted = &mut sorted[..count];
        for (slot, raw) in sorted.iter_mut().zip(watch.raw()) {
            *slot = WatchEntry::new(raw.0, raw.1)?;
        }
        // Distinct, in O(n log n) without allocation (16 KiB on the stack).
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| w[0] == w[1]) {
            return Err(WireError::BadField);
        }
        Ok(watch)
    }

    fn raw(&self) -> impl Iterator<Item = (u8, u64)> + 'a {
        self.0.as_chunks::<WATCH_ENTRY_LEN>().0.iter().map(|c| {
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&c[1..]);
            (c[0], u64::from_be_bytes(prefix))
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len() / WATCH_ENTRY_LEN
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The entries, in order (checked canonical by `decode`).
    pub fn iter(&self) -> impl Iterator<Item = WatchEntry> + 'a {
        self.raw().map(|(bits, prefix)| WatchEntry { bits, prefix })
    }
}

/// `CHANNEL_APPEND` body: one encoded channel entry, parsed and verified
/// by the Poste, not by the framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelAppend<'a> {
    pub entry: &'a [u8],
}

impl<'a> ChannelAppend<'a> {
    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        if body.is_empty() || body.len() > CHANNEL_APPEND_MAX_LEN {
            return Err(WireError::BadBodyLength);
        }
        Ok(Self { entry: body })
    }
}

/// `CHANNEL_APPEND_ACK` body: the entry is stored as leaves
/// `first_index..first_index + leaves`. A promise, like `DEPOSIT_ACK`: the
/// receipt is a cosigned channel checkpoint covering them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelAppendAck {
    pub first_index: u64,
    pub leaves: u8,
}

impl ChannelAppendAck {
    #[must_use]
    pub fn encode(&self) -> [u8; CHANNEL_APPEND_ACK_LEN] {
        let mut out = [0u8; CHANNEL_APPEND_ACK_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.first_index.to_be_bytes());
        w.put(&[self.leaves]);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, CHANNEL_APPEND_ACK_LEN)?;
        let first_index = r.u64()?;
        let leaves = r.u8()?;
        if !(1..=CHANNEL_MAX_LEAVES).contains(&leaves) || first_index.checked_add(u64::from(leaves)).is_none() {
            return Err(WireError::BadField);
        }
        Ok(Self { first_index, leaves })
    }
}

/// `LOG_APPEND` body: the root public key of a user-created log, one
/// deposit token and one encoded entry (parsed and verified by the Poste).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogAppend<'a> {
    pub root: &'a [u8],
    pub token: &'a [u8],
    pub entry: &'a [u8],
}

impl<'a> LogAppend<'a> {
    /// Writes the body at the start of `out`; returns its length.
    pub fn encode(&self, out: &mut [u8; LOG_APPEND_MAX_LEN]) -> Result<usize, WireError> {
        if self.root.len() != LOG_ROOT_LEN || self.token.len() != TOKEN_LEN || self.entry.is_empty() || self.entry.len() > CHANNEL_ENTRY_MAX_LEN {
            return Err(WireError::BadField);
        }
        let len = LOG_ROOT_LEN + TOKEN_LEN + self.entry.len();
        let mut w = Writer::new(&mut out[..len]);
        w.put(self.root);
        w.put(self.token);
        w.put(self.entry);
        Ok(len)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let head = LOG_ROOT_LEN + TOKEN_LEN;
        if body.len() <= head || body.len() > LOG_APPEND_MAX_LEN {
            return Err(WireError::BadBodyLength);
        }
        let (root, rest) = body.split_at(LOG_ROOT_LEN);
        let (token, entry) = rest.split_at(TOKEN_LEN);
        Ok(Self { root, token, entry })
    }
}

/// `LOG_SUBSCRIBE` body: a reader of the log `log` from leaf `from_seq`
/// ([`FROM_LATEST_CHECKPOINT`]: only new leaves), paid by one token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogSubscribe<'a> {
    pub log: &'a [u8],
    pub from_seq: u64,
    pub token: &'a [u8],
}

impl<'a> LogSubscribe<'a> {
    pub fn encode(&self, out: &mut [u8; LOG_SUBSCRIBE_LEN]) -> Result<(), WireError> {
        if self.log.len() != LOG_ID_LEN || self.token.len() != TOKEN_LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.log);
        w.put(&self.from_seq.to_be_bytes());
        w.put(self.token);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, LOG_SUBSCRIBE_LEN)?;
        Ok(Self { log: r.bytes(LOG_ID_LEN)?, from_seq: r.u64()?, token: r.bytes(TOKEN_LEN)? })
    }
}

/// Lifetime of a short object (`OBJECT_PUT` with `ttl_hours` 0).
pub const SHORT_OBJECT_TTL_MINUTES: u16 = 10;

/// `OBJECT_PUT` body: write-once object of a fixed size class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectPut<'a> {
    pub id: &'a [u8],
    pub class: u8,
    /// Lifetime in hours; 0 asks for a short object of
    /// [`SHORT_OBJECT_TTL_MINUTES`] (invite codes).
    pub ttl_hours: u16,
    pub max_reads: u16,
    pub read_cap_hash: &'a [u8],
    pub delete_cap_hash: &'a [u8],
    pub token: &'a [u8],
    pub content: &'a [u8],
}

impl<'a> ObjectPut<'a> {
    /// Encoded length for a class.
    #[must_use]
    pub const fn encoded_len(class: u8) -> Option<usize> {
        match object_class_len(class) {
            Some(n) => Some(OBJECT_PUT_FIELDS + n),
            None => None,
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let class_len = object_class_len(self.class).ok_or(WireError::BadField)?;
        if self.id.len() != OBJECT_ID_LEN
            || self.read_cap_hash.len() != HASH_LEN
            || self.delete_cap_hash.len() != HASH_LEN
            || self.token.len() != TOKEN_LEN
            || self.content.len() != class_len
        {
            return Err(WireError::BadField);
        }
        let total = OBJECT_PUT_FIELDS + class_len;
        let dest = out.get_mut(..total).ok_or(WireError::TooLarge)?;
        let mut w = Writer::new(dest);
        w.put(self.id);
        w.put(&[self.class]);
        w.put(&self.ttl_hours.to_be_bytes());
        w.put(&self.max_reads.to_be_bytes());
        w.put(self.read_cap_hash);
        w.put(self.delete_cap_hash);
        w.put(self.token);
        w.put(self.content);
        Ok(total)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let class = *body.get(OBJECT_ID_LEN).ok_or(WireError::BadBodyLength)?;
        let class_len = object_class_len(class).ok_or(WireError::BadField)?;
        let mut r = Reader::new(body, OBJECT_PUT_FIELDS + class_len)?;
        let id = r.bytes(OBJECT_ID_LEN)?;
        let _class = r.u8()?;
        Ok(Self {
            id,
            class,
            ttl_hours: r.u16()?,
            max_reads: r.u16()?,
            read_cap_hash: r.bytes(HASH_LEN)?,
            delete_cap_hash: r.bytes(HASH_LEN)?,
            token: r.bytes(TOKEN_LEN)?,
            content: r.bytes(class_len)?,
        })
    }
}

/// `OBJECT_PUT_ACK` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectPutAck {
    pub id: [u8; OBJECT_ID_LEN],
    pub expires_at_s: u64,
}

impl ObjectPutAck {
    #[must_use]
    pub fn encode(&self) -> [u8; OBJECT_PUT_ACK_LEN] {
        let mut out = [0u8; OBJECT_PUT_ACK_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.id);
        w.put(&self.expires_at_s.to_be_bytes());
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, OBJECT_PUT_ACK_LEN)?;
        Ok(Self {
            id: r.array()?,
            expires_at_s: r.u64()?,
        })
    }
}

/// `OBJECT_GET` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectGet<'a> {
    pub id: &'a [u8],
    pub read_cap: &'a [u8],
    pub token: &'a [u8],
}

impl<'a> ObjectGet<'a> {
    pub fn encode(&self, out: &mut [u8; OBJECT_GET_LEN]) -> Result<(), WireError> {
        if self.id.len() != OBJECT_ID_LEN || self.read_cap.len() != 32 || self.token.len() != TOKEN_LEN
        {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.id);
        w.put(self.read_cap);
        w.put(self.token);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, OBJECT_GET_LEN)?;
        Ok(Self {
            id: r.bytes(OBJECT_ID_LEN)?,
            read_cap: r.bytes(32)?,
            token: r.bytes(TOKEN_LEN)?,
        })
    }
}

/// `OBJECT` body (response to `OBJECT_GET`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Object<'a> {
    pub id: &'a [u8],
    pub class: u8,
    pub content: &'a [u8],
}

impl<'a> Object<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let class_len = object_class_len(self.class).ok_or(WireError::BadField)?;
        if self.id.len() != OBJECT_ID_LEN || self.content.len() != class_len {
            return Err(WireError::BadField);
        }
        let total = OBJECT_ID_LEN + 1 + class_len;
        let dest = out.get_mut(..total).ok_or(WireError::TooLarge)?;
        let mut w = Writer::new(dest);
        w.put(self.id);
        w.put(&[self.class]);
        w.put(self.content);
        Ok(total)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let class = *body.get(OBJECT_ID_LEN).ok_or(WireError::BadBodyLength)?;
        let class_len = object_class_len(class).ok_or(WireError::BadField)?;
        let mut r = Reader::new(body, OBJECT_ID_LEN + 1 + class_len)?;
        let id = r.bytes(OBJECT_ID_LEN)?;
        let _ = r.u8()?;
        Ok(Self {
            id,
            class,
            content: r.bytes(class_len)?,
        })
    }
}

/// `OBJECT_DELETE` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectDelete<'a> {
    pub id: &'a [u8],
    pub delete_cap: &'a [u8],
}

impl<'a> ObjectDelete<'a> {
    pub fn encode(&self, out: &mut [u8; OBJECT_DELETE_LEN]) -> Result<(), WireError> {
        if self.id.len() != OBJECT_ID_LEN || self.delete_cap.len() != 32 {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.id);
        w.put(self.delete_cap);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, OBJECT_DELETE_LEN)?;
        Ok(Self {
            id: r.bytes(OBJECT_ID_LEN)?,
            delete_cap: r.bytes(32)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_specification() {
        // DEPOSIT = 4 530 bytes.
        assert_eq!(DEPOSIT_LEN, 4_530);
        assert_eq!(TOKEN_LEN, 354);
        assert_eq!(ITEM_LEN, 4_136);
        // A DEPOSIT with a worst-case header still fits the 4 608 tier with
        // room for padding ("il tient dans le palier de 4 608 o").
        let worst = 2 + 10 + crate::varint_len(DEPOSIT_LEN as u64) + DEPOSIT_LEN;
        assert_eq!(crate::tier_for(worst), Some(4_608));
        let worst_item = 2 + 1 + crate::varint_len(ITEM_LEN as u64) + ITEM_LEN;
        assert_eq!(crate::tier_for(worst_item), Some(4_608));
        let checkpoint = 2 + 1 + crate::varint_len(CHECKPOINT_LEN as u64) + CHECKPOINT_LEN;
        assert_eq!(crate::tier_for(checkpoint), Some(4_608));
        let put_small =
            2 + 10 + 3 + ObjectPut::encoded_len(OBJECT_CLASS_SMALL).unwrap();
        assert_eq!(crate::tier_for(put_small), Some(16_384));
        let put_large =
            2 + 10 + 3 + ObjectPut::encoded_len(OBJECT_CLASS_LARGE).unwrap();
        assert_eq!(crate::tier_for(put_large), Some(61_440));
    }

    #[test]
    fn fixed_bodies_round_trip_and_reject_wrong_lengths() {
        let hello = Hello {
            version_min: 2,
            version_max: 3,
            features: 0xdead_beef,
            plane: Plane::Guichet,
        };
        assert_eq!(Hello::decode(&hello.encode()).unwrap(), hello);
        assert_eq!(Hello::decode(&[0; HELLO_LEN - 1]), Err(WireError::BadBodyLength));
        let mut bad_plane = hello.encode();
        bad_plane[HELLO_LEN - 1] = 9;
        assert_eq!(Hello::decode(&bad_plane), Err(WireError::BadField));
        let mut inverted = hello.encode();
        inverted[0..2].copy_from_slice(&5u16.to_be_bytes());
        assert_eq!(Hello::decode(&inverted), Err(WireError::BadField));

        let token = [7u8; TOKEN_LEN];
        let mut buf = [0u8; DEPOSIT_LEN];
        Deposit {
            id: &[1; 16],
            label: &[2; 32],
            envelope: &[3; ENVELOPE_LEN],
            token: &token,
            generation_id: &[4; 32],
        }
        .encode(&mut buf)
        .unwrap();
        let d = Deposit::decode(&buf).unwrap();
        assert_eq!(d.token, &token[..]);
        assert_eq!(d.generation_id, &[4u8; 32][..]);

        let entries = [
            WatchEntry::new(64, 1).unwrap(),
            WatchEntry::new(1, 1 << 63).unwrap(),
            WatchEntry::new(17, 0xabcd_8000_0000_0000).unwrap(),
        ];
        let mut watch = alloc::vec![0u8; WATCH_MAX_LEN];
        let n = Watch::encode(&entries, &mut watch).unwrap();
        assert_eq!(n, 2 + 27);
        assert_eq!(Watch::decode(&watch[..n]).unwrap().iter().collect::<Vec<_>>(), entries);
        // A repeated entry, a wrong count, too many entries: refused.
        let n2 = Watch::encode(&[entries[0], entries[0]], &mut watch).unwrap();
        assert_eq!(Watch::decode(&watch[..n2]), Err(WireError::BadField));
        assert_eq!(Watch::decode(&[0, 2, 1]), Err(WireError::BadBodyLength));
        assert!(Watch::encode(&alloc::vec![entries[0]; WATCH_MAX_ENTRIES + 1], &mut alloc::vec![0u8; 40_000]).is_err());
        assert_eq!(Watch::decode(&[0, 0]).unwrap().len(), 0);
        // Bits out of range, a set bit below the prefix length.
        for (bits, prefix) in [(0u8, 0u64), (65, 0), (255, 0), (63, 1), (1, 1 << 62), (8, 0x00ff_0000_0000_0000)] {
            let mut body = [0u8; 11];
            body[1] = 1;
            body[2] = bits;
            body[3..].copy_from_slice(&prefix.to_be_bytes());
            assert_eq!(Watch::decode(&body), Err(WireError::BadField), "bits {bits} prefix {prefix:#x}");
            assert_eq!(WatchEntry::new(bits, prefix), Err(WireError::BadField));
        }
    }

    #[test]
    fn a_feed_cosignature_takes_the_4608_tier_alone() {
        assert_eq!(FEED_COSIGNATURE_LEN, 3_369);
        assert_eq!(crate::tier_for(2 + 10 + 2 + FEED_COSIGNATURE_LEN), Some(4_608));
        // Two never share a message: each costs one 4 608 message.
        assert_eq!(crate::tier_for(2 * (2 + 1 + 2 + FEED_COSIGNATURE_LEN)), Some(16_384));
        let signature = [9u8; MLDSA65_SIG_LEN];
        let cosig = FeedCosignature { feed_id: 1, epoch: 7, tree_size: 42, witness: [3; HASH_LEN], time_ms: 1_000, signature: &signature };
        let body = cosig.encode().unwrap();
        assert_eq!(&body[..20], &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 42]);
        assert_eq!(FeedCosignature::decode(&body).unwrap(), cosig);
        assert_eq!(FeedCosignature::decode(&body[1..]), Err(WireError::BadBodyLength));
        assert_eq!(FeedCosignature { signature: &signature[1..], ..cosig }.encode(), Err(WireError::BadField));
        let get = FeedCosignaturesGet { feed_id: 1, epoch: 7, window: 4 };
        assert_eq!(FeedCosignaturesGet::decode(&get.encode()).unwrap(), get);
        assert_eq!(FeedCosignaturesGet::decode(&get.encode()[1..]), Err(WireError::BadBodyLength));
        for bad in [FeedCosignaturesGet { window: 0, ..get }, FeedCosignaturesGet { window: MAX_EPOCH_WINDOW + 1, ..get }, FeedCosignaturesGet { epoch: LATEST_EPOCH, ..get }] {
            assert_eq!(FeedCosignaturesGet::decode(&bad.encode()), Err(WireError::BadField));
        }
        assert_eq!(crate::tier_for(2 + 10 + 1 + FEED_COSIGNATURES_GET_LEN), Some(512));
    }

    #[test]
    fn channel_bodies_fit_their_tiers_and_refuse_bad_values() {
        // Worst-case header: op, flags, 10-byte rid, 2-byte length.
        assert_eq!(crate::tier_for(2 + 10 + 2 + CHANNEL_APPEND_MAX_LEN), Some(16_384));
        assert_eq!(crate::tier_for(2 + 10 + 1 + CHANNEL_APPEND_ACK_LEN), Some(512));
        let entry = [7u8; CHANNEL_APPEND_MAX_LEN];
        assert_eq!(ChannelAppend::decode(&entry).unwrap().entry, &entry[..]);
        assert_eq!(ChannelAppend::decode(&[]), Err(WireError::BadBodyLength));
        assert_eq!(ChannelAppend::decode(&[0; CHANNEL_APPEND_MAX_LEN + 1]), Err(WireError::BadBodyLength));

        let ack = ChannelAppendAck { first_index: 41, leaves: 3 };
        assert_eq!(ack.encode(), [0, 0, 0, 0, 0, 0, 0, 41, 3]);
        assert_eq!(ChannelAppendAck::decode(&ack.encode()).unwrap(), ack);
        for bad in [ChannelAppendAck { first_index: 0, leaves: 0 }, ChannelAppendAck { first_index: 0, leaves: CHANNEL_MAX_LEAVES + 1 }, ChannelAppendAck { first_index: u64::MAX, leaves: 1 }] {
            assert_eq!(ChannelAppendAck::decode(&bad.encode()), Err(WireError::BadField));
        }
        assert_eq!(ChannelAppendAck::decode(&[0; CHANNEL_APPEND_ACK_LEN + 1]), Err(WireError::BadBodyLength));
    }

    #[test]
    fn log_bodies_fit_their_tiers_and_refuse_bad_lengths() {
        assert_eq!(crate::tier_for(2 + 10 + 2 + LOG_APPEND_MAX_LEN), Some(16_384));
        assert_eq!(crate::tier_for(2 + 10 + 2 + LOG_SUBSCRIBE_LEN), Some(512));
        let (root, token, entry) = ([1u8; LOG_ROOT_LEN], [2u8; TOKEN_LEN], [3u8; CHANNEL_ENTRY_MAX_LEN]);
        let append = LogAppend { root: &root, token: &token, entry: &entry };
        let mut body = [0u8; LOG_APPEND_MAX_LEN];
        assert_eq!(append.encode(&mut body), Ok(LOG_APPEND_MAX_LEN));
        assert_eq!(LogAppend::decode(&body).unwrap(), append);
        // No entry, an entry too long, a short key or token.
        assert_eq!(LogAppend::decode(&body[..LOG_ROOT_LEN + TOKEN_LEN]), Err(WireError::BadBodyLength));
        assert_eq!(LogAppend::decode(&[0u8; LOG_APPEND_MAX_LEN + 1]), Err(WireError::BadBodyLength));
        let mut out = [0u8; LOG_APPEND_MAX_LEN];
        assert_eq!(LogAppend { root: &root[1..], token: &token, entry: &entry }.encode(&mut out), Err(WireError::BadField));
        assert_eq!(LogAppend { root: &root, token: &token, entry: &[] }.encode(&mut out), Err(WireError::BadField));
        let sub = LogSubscribe { log: &root, from_seq: FROM_LATEST_CHECKPOINT, token: &token };
        let mut out = [0u8; LOG_SUBSCRIBE_LEN];
        sub.encode(&mut out).unwrap();
        assert_eq!(LogSubscribe::decode(&out).unwrap(), sub);
        assert_eq!(LogSubscribe::decode(&out[1..]), Err(WireError::BadBodyLength));
        assert_eq!(LogSubscribe { log: &root[1..], from_seq: 0, token: &token }.encode(&mut out), Err(WireError::BadField));
    }

    #[test]
    fn proof_batch_holds_six_paths_at_the_epoch_cap() {
        // 2^22 leaves: 22 hashes, 23 at most once the tree is ragged.
        let path = [[7u8; HASH_LEN]; 23];
        let paths: Vec<(u64, &[[u8; HASH_LEN]])> = (0..6).map(|i| (100 + i, &path[..])).collect();
        let mut out = [0u8; PROOF_BATCH_MAX_LEN];
        let n = ProofBatch::encode(3, 1 << 22, &paths, &mut out).unwrap();
        assert_eq!(n, PROOF_BATCH_HEAD_LEN + 6 * (9 + 23 * HASH_LEN));
        let batch = ProofBatch::decode(&out[..n]).unwrap();
        assert_eq!((batch.epoch, batch.tree_size, batch.len()), (3, 1 << 22, 6));
        let mut seqs = Vec::new();
        for (seq, hashes) in batch.iter() {
            assert!(hashes.iter().eq(path.iter().copied()));
            seqs.push(seq);
        }
        assert_eq!(seqs, [100, 101, 102, 103, 104, 105]);
        let seven: Vec<(u64, &[[u8; HASH_LEN]])> = (0..7).map(|i| (i, &path[..])).collect();
        assert_eq!(ProofBatch::encode(3, 1 << 22, &seven, &mut out), Err(WireError::TooLarge));
        // A batch is not a PROOF of the other kinds, nor they a batch.
        let none: &[[u8; HASH_LEN]] = &[];
        let n = ProofBatch::encode(1, 1, &[(0, none)], &mut out).unwrap();
        assert_eq!(Proof::decode(&out[..n]), Err(WireError::BadField));
        let mut single = [0u8; PROOF_MAX_LEN];
        let m = Proof::encode(PROOF_INCLUSION, &[[1; 32]], &mut single).unwrap();
        assert_eq!(ProofBatch::decode(&single[..m]), Err(WireError::BadField));
    }

    #[test]
    fn proof_batch_refuses_disorder_and_trailing_bytes() {
        let h = [[1u8; HASH_LEN]; 2];
        let mut out = [0u8; PROOF_BATCH_MAX_LEN];
        assert_eq!(ProofBatch::encode(1, 9, &[], &mut out), Err(WireError::BadField));
        for (a, b) in [(5, 5), (6, 5)] {
            let paths = [(a, &h[..]), (b, &h[..1])];
            assert_eq!(ProofBatch::encode(1, 9, &paths, &mut out), Err(WireError::BadField));
        }
        let n = ProofBatch::encode(1, 9, &[(4, &h[..]), (5, &h[..1])], &mut out).unwrap();
        assert!(ProofBatch::decode(&out[..n]).is_ok());
        // Same lengths, seqs swapped.
        let mut swapped = out;
        swapped[18..26].copy_from_slice(&5u64.to_be_bytes());
        swapped[91..99].copy_from_slice(&4u64.to_be_bytes());
        assert_eq!(ProofBatch::decode(&swapped[..n]), Err(WireError::BadField));
        assert_eq!(ProofBatch::decode(&out[..n + 1]), Err(WireError::BadBodyLength));
        assert_eq!(ProofBatch::decode(&out[..n - 1]), Err(WireError::BadBodyLength));
        // count says one path, two follow; then none.
        let mut miscounted = out;
        miscounted[17] = 1;
        assert_eq!(ProofBatch::decode(&miscounted[..n]), Err(WireError::BadBodyLength));
        miscounted[17] = 0;
        assert_eq!(ProofBatch::decode(&miscounted[..n]), Err(WireError::BadField));
        let mut long = out;
        long[26] = 65;
        assert_eq!(ProofBatch::decode(&long[..n]), Err(WireError::BadBodyLength));
    }

    #[test]
    fn watch_entry_matches_its_label_range() {
        let mut label = [0u8; LABEL_LEN];
        label[..8].copy_from_slice(&0xdead_beef_0123_4567u64.to_be_bytes());
        label[8] = 0xff;
        for bits in 1..=64u8 {
            let e = WatchEntry::of_label(&label, bits).unwrap();
            assert!(e.matches(&label));
            assert_eq!(WatchEntry::new(bits, e.prefix()), Ok(e));
            let (lo, hi) = e.label_range();
            assert!(label[..8] >= lo[..]);
            assert!(hi.is_none_or(|hi| label[..8] < hi[..]));
            // The label with bit `bits - 1` flipped is outside the entry.
            let mut other = label;
            let bit = usize::from(bits - 1);
            other[bit / 8] ^= 0x80 >> (bit % 8);
            assert!(!e.matches(&other), "bits {bits}");
        }
        assert_eq!(WatchEntry::full(&label), WatchEntry::of_label(&label, 64).unwrap());
        let top = WatchEntry::new(4, 0xf << 60).unwrap();
        assert_eq!(top.label_range(), ([0xf0, 0, 0, 0, 0, 0, 0, 0], None));
        assert_eq!(WatchEntry::of_label(&label, 0), Err(WireError::BadField));
        assert_eq!(WatchEntry::of_label(&label, 65), Err(WireError::BadField));
    }

    #[test]
    fn signal_bodies_round_trip_and_fit_the_smallest_tier() {
        assert_eq!(SIGNAL_LEN, 419);
        assert_eq!(SIGNAL_RELAY_LEN, 65);
        // Worst-case header: op, flags, 10-byte rid, 2-byte length.
        assert_eq!(crate::tier_for(2 + 10 + 2 + SIGNAL_LEN), Some(512));
        let token = [5u8; TOKEN_LEN];
        let mut buf = [0u8; SIGNAL_LEN];
        let signal = Signal {
            token: &token,
            label: &[6; LABEL_LEN],
            sealed: &[7; SIGNAL_SEALED_LEN],
        };
        signal.encode(&mut buf).unwrap();
        let decoded = Signal::decode(&buf).unwrap();
        assert_eq!(decoded, signal);
        assert!(!decoded.prepaid());
        assert!(Signal { token: &[0; TOKEN_LEN], ..signal }.prepaid());
        let relay = decoded.relay().encode().unwrap();
        assert_eq!(&relay[..], &buf[TOKEN_LEN..]);
        assert_eq!(SignalRelay::decode(&relay).unwrap(), signal.relay());
        // The two directions never parse as each other.
        assert_eq!(Signal::decode(&relay), Err(WireError::BadBodyLength));
        assert_eq!(SignalRelay::decode(&buf), Err(WireError::BadBodyLength));
        assert_eq!(Signal::decode(&buf[1..]), Err(WireError::BadBodyLength));
        let short = Signal {
            sealed: &[7; SIGNAL_SEALED_LEN - 1],
            ..signal
        };
        assert_eq!(short.encode(&mut buf), Err(WireError::BadField));
        assert!(SignalRelay { label: &[0; 31], sealed: &[0; SIGNAL_SEALED_LEN] }.encode().is_err());
    }

    #[test]
    fn object_bodies_enforce_their_class() {
        let content = [9u8; OBJECT_SMALL_LEN];
        let token = [0u8; TOKEN_LEN];
        let mut out = vec![0u8; OBJECT_PUT_MAX_LEN];
        let n = ObjectPut {
            id: &[1; 32],
            class: OBJECT_CLASS_SMALL,
            ttl_hours: 24,
            max_reads: 4,
            read_cap_hash: &[2; 32],
            delete_cap_hash: &[3; 32],
            token: &token,
            content: &content,
        }
        .encode(&mut out)
        .unwrap();
        let p = ObjectPut::decode(&out[..n]).unwrap();
        assert_eq!(p.content.len(), OBJECT_SMALL_LEN);
        // Declaring the large class with small content is rejected.
        out[OBJECT_ID_LEN] = OBJECT_CLASS_LARGE;
        assert_eq!(ObjectPut::decode(&out[..n]), Err(WireError::BadBodyLength));
        out[OBJECT_ID_LEN] = 7;
        assert_eq!(ObjectPut::decode(&out[..n]), Err(WireError::BadField));
    }
}

/// `BACKUP_PUT` body: one chunk of a new backup version, or (index
/// [`BACKUP_DELETE_INDEX`]) the deletion of the slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupPut<'a> {
    pub slot: &'a [u8],
    /// Proves the right to write the slot; the Poste stores its hash.
    pub write_cap: &'a [u8],
    pub version: u64,
    pub parts: u8,
    pub index: u8,
    pub token: &'a [u8],
    pub chunk: &'a [u8],
}

impl<'a> BackupPut<'a> {
    pub fn encode(&self, out: &mut [u8; BACKUP_PUT_LEN]) -> Result<(), WireError> {
        if self.slot.len() != OBJECT_ID_LEN
            || self.write_cap.len() != 32
            || self.token.len() != TOKEN_LEN
            || self.chunk.len() != BACKUP_CHUNK_LEN
        {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.slot);
        w.put(self.write_cap);
        w.put(&self.version.to_be_bytes());
        w.put(&[self.parts, self.index]);
        w.put(self.token);
        w.put(self.chunk);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, BACKUP_PUT_LEN)?;
        let put = Self {
            slot: r.bytes(OBJECT_ID_LEN)?,
            write_cap: r.bytes(32)?,
            version: r.u64()?,
            parts: r.u8()?,
            index: r.u8()?,
            token: r.bytes(TOKEN_LEN)?,
            chunk: r.bytes(BACKUP_CHUNK_LEN)?,
        };
        let delete = put.index == BACKUP_DELETE_INDEX && put.parts == 0;
        if !delete && (!BACKUP_PART_COUNTS.contains(&put.parts) || put.index >= put.parts || put.version == 0) {
            return Err(WireError::BadField);
        }
        Ok(put)
    }
}

/// `BACKUP_PUT_ACK` body: the slot, its committed version after this
/// chunk, and whether this chunk completed (committed) a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupPutAck {
    pub slot: [u8; OBJECT_ID_LEN],
    pub committed: u64,
    pub done: bool,
}

impl BackupPutAck {
    #[must_use]
    pub fn encode(&self) -> [u8; BACKUP_PUT_ACK_LEN] {
        let mut out = [0u8; BACKUP_PUT_ACK_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.slot);
        w.put(&self.committed.to_be_bytes());
        w.put(&[u8::from(self.done)]);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, BACKUP_PUT_ACK_LEN)?;
        Ok(Self {
            slot: r.array()?,
            committed: r.u64()?,
            done: match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(WireError::BadField),
            },
        })
    }
}

/// `BACKUP_GET` body: one chunk of the committed version of a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupGet<'a> {
    pub slot: &'a [u8],
    pub index: u8,
    pub token: &'a [u8],
}

impl<'a> BackupGet<'a> {
    pub fn encode(&self, out: &mut [u8; BACKUP_GET_LEN]) -> Result<(), WireError> {
        if self.slot.len() != OBJECT_ID_LEN || self.token.len() != TOKEN_LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.slot);
        w.put(&[self.index]);
        w.put(self.token);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, BACKUP_GET_LEN)?;
        Ok(Self {
            slot: r.bytes(OBJECT_ID_LEN)?,
            index: r.u8()?,
            token: r.bytes(TOKEN_LEN)?,
        })
    }
}

/// `BACKUP_PART` body (answer to `BACKUP_GET`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupPart<'a> {
    pub slot: &'a [u8],
    pub version: u64,
    pub parts: u8,
    pub index: u8,
    /// Day of the commit (day number, for display).
    pub day: u32,
    pub chunk: &'a [u8],
}

impl<'a> BackupPart<'a> {
    pub fn encode(&self, out: &mut [u8; BACKUP_PART_LEN]) -> Result<(), WireError> {
        if self.slot.len() != OBJECT_ID_LEN || self.chunk.len() != BACKUP_CHUNK_LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.slot);
        w.put(&self.version.to_be_bytes());
        w.put(&[self.parts, self.index]);
        w.put(&self.day.to_be_bytes());
        w.put(self.chunk);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, BACKUP_PART_LEN)?;
        let part = Self {
            slot: r.bytes(OBJECT_ID_LEN)?,
            version: r.u64()?,
            parts: r.u8()?,
            index: r.u8()?,
            day: r.u32()?,
            chunk: r.bytes(BACKUP_CHUNK_LEN)?,
        };
        if !BACKUP_PART_COUNTS.contains(&part.parts) || part.index >= part.parts || part.version == 0 {
            return Err(WireError::BadField);
        }
        Ok(part)
    }
}

/// `BACKUP_LOG` body: appends a backup version to the transparency log.
/// Paid with an `object-put` token like the chunks of the version; the
/// key, not any slot id, names the log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupLog<'a> {
    pub token: &'a [u8],
    pub public_key: &'a [u8],
    pub version: u64,
    pub blob_sha256: [u8; HASH_LEN],
    pub signature: &'a [u8],
}

impl<'a> BackupLog<'a> {
    pub fn encode(&self, out: &mut [u8; BACKUP_LOG_LEN]) -> Result<(), WireError> {
        if self.token.len() != TOKEN_LEN
            || self.public_key.len() != MLDSA44_PK_LEN
            || self.signature.len() != MLDSA44_SIG_LEN
            || self.version == 0
        {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.token);
        w.put(self.public_key);
        w.put(&self.version.to_be_bytes());
        w.put(&self.blob_sha256);
        w.put(self.signature);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, BACKUP_LOG_LEN)?;
        let log = Self {
            token: r.bytes(TOKEN_LEN)?,
            public_key: r.bytes(MLDSA44_PK_LEN)?,
            version: r.u64()?,
            blob_sha256: r.array()?,
            signature: r.bytes(MLDSA44_SIG_LEN)?,
        };
        if log.version == 0 {
            return Err(WireError::BadField);
        }
        Ok(log)
    }
}

/// `BACKUP_LOG_ACK` body: index of the entry in the transparency log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupLogAck {
    pub index: u64,
}

impl BackupLogAck {
    #[must_use]
    pub fn encode(&self) -> [u8; BACKUP_LOG_ACK_LEN] {
        self.index.to_be_bytes()
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        Ok(Self { index: Reader::new(body, BACKUP_LOG_ACK_LEN)?.u64()? })
    }
}

/// `KT_PUT` body: appends a contact-key entry to the transparency log.
/// Paid with an `object-put` token; label and commitment are opaque to
/// the server, which stores the entry under a hash of the label that only
/// `KT_PUT` writes (`qxp_core::translog::kt_put_label`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtPut<'a> {
    pub token: &'a [u8],
    pub label: [u8; HASH_LEN],
    pub commitment: [u8; HASH_LEN],
}

impl<'a> KtPut<'a> {
    pub fn encode(&self, out: &mut [u8; KT_PUT_LEN]) -> Result<(), WireError> {
        if self.token.len() != TOKEN_LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.token);
        w.put(&self.label);
        w.put(&self.commitment);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, KT_PUT_LEN)?;
        Ok(Self {
            token: r.bytes(TOKEN_LEN)?,
            label: r.array()?,
            commitment: r.array()?,
        })
    }
}

/// `KT_PUT_ACK` body: the latest map epoch when the entry was accepted;
/// the entry is in the map of a later epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtPutAck {
    pub epoch: u64,
}

impl KtPutAck {
    #[must_use]
    pub fn encode(&self) -> [u8; KT_PUT_ACK_LEN] {
        self.epoch.to_be_bytes()
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        Ok(Self { epoch: Reader::new(body, KT_PUT_ACK_LEN)?.u64()? })
    }
}

/// `KEY_REVOKE` body: revokes a contact key in the key-transparency map.
/// Paid with an `object-put` token; the map holds only a hash of the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRevoke<'a> {
    pub token: &'a [u8],
    pub contact_key: [u8; SLHDSA_PK_LEN],
    pub signature: &'a [u8],
}

impl<'a> KeyRevoke<'a> {
    pub fn encode(&self, out: &mut [u8; KEY_REVOKE_LEN]) -> Result<(), WireError> {
        if self.token.len() != TOKEN_LEN || self.signature.len() != SLHDSA_SIG_LEN {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.token);
        w.put(&self.contact_key);
        w.put(self.signature);
        Ok(())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body, KEY_REVOKE_LEN)?;
        Ok(Self {
            token: r.bytes(TOKEN_LEN)?,
            contact_key: r.array()?,
            signature: r.bytes(SLHDSA_SIG_LEN)?,
        })
    }
}

/// `KEY_REVOKE_ACK` body: the key-transparency map epoch when the
/// revocation was taken (a later epoch holds it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRevokeAck {
    pub epoch: u64,
}

impl KeyRevokeAck {
    #[must_use]
    pub fn encode(&self) -> [u8; KEY_REVOKE_ACK_LEN] {
        self.epoch.to_be_bytes()
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        Ok(Self { epoch: Reader::new(body, KEY_REVOKE_ACK_LEN)?.u64()? })
    }
}

/// `REPORT_KEYS` answer: the keys of the admin devices that read reports,
/// in the order a report is sealed for them. None: nobody reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportKeys<'a> {
    /// `REPORT_KEY_LEN` bytes each.
    pub keys: &'a [u8],
}

impl<'a> ReportKeys<'a> {
    /// Writes the body at the start of `out`; returns its length.
    pub fn encode(&self, out: &mut [u8; REPORT_KEYS_MAX_LEN]) -> Result<usize, WireError> {
        let count = self.keys.len() / REPORT_KEY_LEN;
        if !self.keys.len().is_multiple_of(REPORT_KEY_LEN) || count > REPORT_MAX_READERS {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(&[u8::try_from(count).map_err(|_| WireError::BadField)?]);
        w.put(self.keys);
        Ok(1 + self.keys.len())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        let (count, keys) = body.split_first().ok_or(WireError::BadBodyLength)?;
        let count = usize::from(*count);
        if count > REPORT_MAX_READERS {
            return Err(WireError::BadField);
        }
        if keys.len() != count * REPORT_KEY_LEN {
            return Err(WireError::BadBodyLength);
        }
        Ok(Self { keys })
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &'a [u8]> {
        self.keys.as_chunks::<REPORT_KEY_LEN>().0.iter().map(|key| &key[..])
    }
}

/// `REPORT` body: a report to the server's admins, sealed for each of
/// them. The Poste reads only which list of readers it was made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report<'a> {
    pub token: &'a [u8],
    pub list_hash: [u8; HASH_LEN],
    /// `REPORT_PART_LEN` bytes for each reader, in the list's order.
    pub parts: &'a [u8],
}

impl<'a> Report<'a> {
    /// Writes the body at the start of `out`; returns its length.
    pub fn encode(&self, out: &mut [u8; REPORT_MAX_LEN]) -> Result<usize, WireError> {
        let count = self.parts.len() / REPORT_PART_LEN;
        if self.token.len() != TOKEN_LEN || !self.parts.len().is_multiple_of(REPORT_PART_LEN) || !(1..=REPORT_MAX_READERS).contains(&count) {
            return Err(WireError::BadField);
        }
        let mut w = Writer::new(out);
        w.put(self.token);
        w.put(&self.list_hash);
        w.put(&[u8::try_from(count).map_err(|_| WireError::BadField)?]);
        w.put(self.parts);
        Ok(REPORT_HEAD_LEN + self.parts.len())
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        if body.len() < REPORT_HEAD_LEN {
            return Err(WireError::BadBodyLength);
        }
        let (head, parts) = body.split_at(REPORT_HEAD_LEN);
        let mut r = Reader::new(head, REPORT_HEAD_LEN)?;
        let (token, list_hash, count) = (r.bytes(TOKEN_LEN)?, r.array()?, usize::from(r.u8()?));
        if !(1..=REPORT_MAX_READERS).contains(&count) {
            return Err(WireError::BadField);
        }
        if parts.len() != count * REPORT_PART_LEN {
            return Err(WireError::BadBodyLength);
        }
        Ok(Self { token, list_hash, parts })
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &'a [u8]> {
        self.parts.as_chunks::<REPORT_PART_LEN>().0.iter().map(|part| &part[..])
    }
}

/// `REPORT_ACK` body. In every case but `Kept` the token is not spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReportAck {
    /// Stored, or stored before: the same report sent again.
    Kept = 0,
    /// Sealed for readers that are not today's: ask for the keys again.
    ListChanged = 1,
    /// The Poste holds as many reports as it may.
    Full = 2,
    /// No admin device reads reports.
    Nobody = 3,
}

impl ReportAck {
    #[must_use]
    pub const fn encode(self) -> [u8; REPORT_ACK_LEN] {
        [self as u8]
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        Ok(match Reader::new(body, REPORT_ACK_LEN)?.u8()? {
            0 => Self::Kept,
            1 => Self::ListChanged,
            2 => Self::Full,
            3 => Self::Nobody,
            _ => return Err(WireError::BadField),
        })
    }
}

/// `KT_LOOKUP` body: the label looked up in the key-transparency map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtLookup {
    pub label: [u8; HASH_LEN],
}

impl KtLookup {
    #[must_use]
    pub fn encode(&self) -> [u8; KT_LOOKUP_LEN] {
        self.label
    }

    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        Ok(Self { label: Reader::new(body, KT_LOOKUP_LEN)?.array()? })
    }
}

/// `KT_PROOF` body: `epoch:u64 ‖ proof`, the proof of what the map of
/// that epoch holds under the label (`qxp_core::ktmap::MapProof`, checked
/// by the client, not by the framing beyond its length).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtProof<'a> {
    pub epoch: u64,
    pub proof: &'a [u8],
}

impl<'a> KtProof<'a> {
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, WireError> {
        if self.proof.len() < 2 || 8 + self.proof.len() > KT_PROOF_MAX_LEN {
            return Err(WireError::BadField);
        }
        let mut out = alloc::vec::Vec::with_capacity(8 + self.proof.len());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(self.proof);
        Ok(out)
    }

    pub fn decode(body: &'a [u8]) -> Result<Self, WireError> {
        if body.len() < 8 + 2 || body.len() > KT_PROOF_MAX_LEN {
            return Err(WireError::BadBodyLength);
        }
        let (epoch, proof) = body.split_at(8);
        Ok(Self { epoch: u64::from_be_bytes(epoch.try_into().map_err(|_| WireError::BadBodyLength)?), proof })
    }
}

#[cfg(test)]
mod backup_tests {
    use super::*;

    #[test]
    fn backup_bodies_round_trip_and_fit_the_largest_tier() {
        const { assert!(BACKUP_PUT_LEN + 16 <= crate::message::MAX_TIER) };
        const { assert!(BACKUP_PART_LEN + 16 <= crate::message::MAX_TIER) };
        let chunk = vec![5u8; BACKUP_CHUNK_LEN];
        let token = [1u8; TOKEN_LEN];
        let mut out = [0u8; BACKUP_PUT_LEN];
        let put = BackupPut { slot: &[2; 32], write_cap: &[3; 32], version: 7, parts: 4, index: 3, token: &token, chunk: &chunk };
        put.encode(&mut out).unwrap();
        assert_eq!(BackupPut::decode(&out).unwrap(), put);
        // parts not a class, index out of range, version 0: refused.
        for (parts, index, version) in [(3u8, 0u8, 1u64), (4, 4, 1), (4, 0, 0)] {
            BackupPut { parts, index, version, ..put }.encode(&mut out).unwrap();
            assert_eq!(BackupPut::decode(&out), Err(WireError::BadField));
        }
        BackupPut { parts: 0, index: BACKUP_DELETE_INDEX, version: 0, ..put }.encode(&mut out).unwrap();
        assert!(BackupPut::decode(&out).is_ok(), "deletion");
        let ack = BackupPutAck { slot: [9; 32], committed: 7, done: true };
        assert_eq!(BackupPutAck::decode(&ack.encode()).unwrap(), ack);
        let mut part_out = [0u8; BACKUP_PART_LEN];
        let part = BackupPart { slot: &[2; 32], version: 7, parts: 4, index: 1, day: 20_000, chunk: &chunk };
        part.encode(&mut part_out).unwrap();
        assert_eq!(BackupPart::decode(&part_out).unwrap(), part);
        let mut get_out = [0u8; BACKUP_GET_LEN];
        let get = BackupGet { slot: &[2; 32], index: 1, token: &token };
        get.encode(&mut get_out).unwrap();
        assert_eq!(BackupGet::decode(&get_out).unwrap(), get);
    }

    #[test]
    fn backup_log_bodies_round_trip_and_refuse_version_zero() {
        const { assert!(BACKUP_LOG_LEN + 16 <= 4_608) };
        let token = [1u8; TOKEN_LEN];
        let key = [2u8; MLDSA44_PK_LEN];
        let sig = [3u8; MLDSA44_SIG_LEN];
        let log = BackupLog { token: &token, public_key: &key, version: 9, blob_sha256: [4; 32], signature: &sig };
        let mut out = [0u8; BACKUP_LOG_LEN];
        log.encode(&mut out).unwrap();
        assert_eq!(BackupLog::decode(&out).unwrap(), log);
        assert_eq!(BackupLog { version: 0, ..log }.encode(&mut out), Err(WireError::BadField));
        out[TOKEN_LEN + MLDSA44_PK_LEN..TOKEN_LEN + MLDSA44_PK_LEN + 8].fill(0);
        assert_eq!(BackupLog::decode(&out), Err(WireError::BadField));
        assert_eq!(BackupLog::decode(&out[1..]), Err(WireError::BadBodyLength));
        assert_eq!(BackupLog { signature: &sig[1..], ..log }.encode(&mut out), Err(WireError::BadField));
        let ack = BackupLogAck { index: 77 };
        assert_eq!(BackupLogAck::decode(&ack.encode()).unwrap(), ack);
        assert_eq!(BackupLogAck::decode(&[0; 7]), Err(WireError::BadBodyLength));
    }

    #[test]
    fn report_bodies_round_trip_and_refuse_other_lengths() {
        // Up to three readers in the 16 384 tier, ten in the largest.
        let framed = |readers: usize| crate::tier_for(2 + crate::MAX_VARINT_LEN + 3 + REPORT_HEAD_LEN + readers * REPORT_PART_LEN);
        assert_eq!([1, 2, 3, 4, 10].map(framed), [16_384, 16_384, 16_384, 61_440, 61_440].map(Some));
        assert_eq!(crate::tier_for(2 + crate::MAX_VARINT_LEN + 3 + REPORT_KEYS_MAX_LEN), Some(16_384));

        let token = [1u8; TOKEN_LEN];
        let parts = [7u8; 2 * REPORT_PART_LEN];
        let report = Report { token: &token, list_hash: [2; 32], parts: &parts };
        let mut out = [0u8; REPORT_MAX_LEN];
        let n = report.encode(&mut out).unwrap();
        assert_eq!(n, REPORT_HEAD_LEN + parts.len());
        assert_eq!(Report::decode(&out[..n]).unwrap(), report);
        assert_eq!(report.iter().len(), 2);
        for bad in [0, REPORT_HEAD_LEN - 1, REPORT_HEAD_LEN, n - 1, n + 1] {
            assert_eq!(Report::decode(&out[..bad]), Err(WireError::BadBodyLength), "{bad}");
        }
        for count in [0, 11, 255] {
            let mut wrong = out;
            wrong[REPORT_HEAD_LEN - 1] = count;
            assert_eq!(Report::decode(&wrong[..n]), Err(WireError::BadField), "{count} readers");
        }
        for parts in [&[][..], &parts[1..]] {
            assert_eq!(Report { parts, ..report }.encode(&mut out), Err(WireError::BadField));
        }
        assert_eq!(Report { token: &token[1..], ..report }.encode(&mut out), Err(WireError::BadField));

        let mut out = [0u8; REPORT_KEYS_MAX_LEN];
        for readers in [0, 1, 10] {
            let keys = vec![3u8; readers * REPORT_KEY_LEN];
            let n = ReportKeys { keys: &keys }.encode(&mut out).unwrap();
            assert_eq!(ReportKeys::decode(&out[..n]).unwrap().iter().len(), readers);
            assert_eq!(ReportKeys::decode(&out[..n - 1]), Err(WireError::BadBodyLength));
        }
        assert_eq!(ReportKeys { keys: &[3; 11 * REPORT_KEY_LEN] }.encode(&mut out), Err(WireError::BadField));
        assert_eq!(ReportKeys::decode(&[11]), Err(WireError::BadField));

        for (code, ack) in [ReportAck::Kept, ReportAck::ListChanged, ReportAck::Full, ReportAck::Nobody].into_iter().enumerate() {
            assert_eq!(ack.encode(), [code as u8]);
            assert_eq!(ReportAck::decode(&ack.encode()), Ok(ack));
        }
        assert_eq!(ReportAck::decode(&[4]), Err(WireError::BadField));
        assert_eq!(ReportAck::decode(&[0, 0]), Err(WireError::BadBodyLength));
    }

    #[test]
    fn key_revoke_bodies_round_trip() {
        const { assert!(KEY_REVOKE_LEN + 16 <= 16_384) };
        let token = [1u8; TOKEN_LEN];
        let sig = [7u8; SLHDSA_SIG_LEN];
        let revoke = KeyRevoke { token: &token, contact_key: [2; 32], signature: &sig };
        let mut out = [0u8; KEY_REVOKE_LEN];
        revoke.encode(&mut out).unwrap();
        assert_eq!(&out[TOKEN_LEN..TOKEN_LEN + 32], &[2; 32]);
        assert_eq!(KeyRevoke::decode(&out).unwrap(), revoke);
        assert_eq!(KeyRevoke::decode(&out[1..]), Err(WireError::BadBodyLength));
        assert_eq!(KeyRevoke { signature: &sig[1..], ..revoke }.encode(&mut out), Err(WireError::BadField));
        assert_eq!(KeyRevoke { token: &token[1..], ..revoke }.encode(&mut out), Err(WireError::BadField));
        let ack = KeyRevokeAck { epoch: 41 };
        assert_eq!(KeyRevokeAck::decode(&ack.encode()).unwrap(), ack);
        assert_eq!(KeyRevokeAck::decode(&[0; 7]), Err(WireError::BadBodyLength));
    }

    #[test]
    fn kt_put_bodies_round_trip() {
        const { assert!(KT_PUT_LEN + 16 <= 512) };
        let token = [1u8; TOKEN_LEN];
        let put = KtPut { token: &token, label: [2; 32], commitment: [3; 32] };
        let mut out = [0u8; KT_PUT_LEN];
        put.encode(&mut out).unwrap();
        assert_eq!(KtPut::decode(&out).unwrap(), put);
        assert_eq!(KtPut::decode(&out[1..]), Err(WireError::BadBodyLength));
        assert_eq!(KtPut { token: &token[1..], ..put }.encode(&mut out), Err(WireError::BadField));
        let ack = KtPutAck { epoch: 9 };
        assert_eq!(KtPutAck::decode(&ack.encode()).unwrap(), ack);
        assert_eq!(KtPutAck::decode(&[0; 9]), Err(WireError::BadBodyLength));
    }

    #[test]
    fn kt_lookup_and_proof_round_trip_within_their_tiers() {
        assert_eq!(crate::tier_for(2 + 10 + 2 + KT_LOOKUP_LEN), Some(512));
        assert_eq!(crate::tier_for(2 + 10 + 2 + KT_PROOF_MAX_LEN), Some(4_608));
        let lookup = KtLookup { label: [4; 32] };
        assert_eq!(KtLookup::decode(&lookup.encode()).unwrap(), lookup);
        assert_eq!(KtLookup::decode(&[4; 31]), Err(WireError::BadBodyLength));
        let proof = [1u8; KT_PROOF_MAX_LEN - 8];
        let full = KtProof { epoch: 3, proof: &proof };
        let bytes = full.encode().unwrap();
        assert_eq!(KtProof::decode(&bytes).unwrap(), full);
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(KtProof::decode(&long), Err(WireError::BadBodyLength));
        assert_eq!(KtProof { epoch: 3, proof: &long[8..] }.encode(), Err(WireError::BadField));
        assert_eq!(KtProof::decode(&bytes[..9]), Err(WireError::BadBodyLength));
    }
}

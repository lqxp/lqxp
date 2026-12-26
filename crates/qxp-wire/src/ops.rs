//! The normative operation table: one row per operation code, with its plane,
//! direction and body length rule (a single table drives both the
//! decoder bounds and the encoder).

use crate::body::{
    BACKUP_GET_LEN, BACKUP_LOG_ACK_LEN, BACKUP_LOG_LEN, BACKUP_PART_LEN, BACKUP_PUT_ACK_LEN, BACKUP_PUT_LEN, CALL_JOINED_LEN, CALL_JOIN_LEN, CALL_LEAVE_LEN, CALL_REFUSED_LEN, CALL_ROSTER_LEN, CALL_SIGNAL_LEN, CALL_TOKEN_LEN, CHANNEL_APPEND_ACK_LEN, CHANNEL_APPEND_MAX_LEN, CHECKPOINT_GET_LEN, CHECKPOINT_LEN, DEPOSIT_ACK_LEN, DEPOSIT_LEN, ERROR_LEN, FEED_COSIGNATURES_GET_LEN, FEED_COSIGNATURE_LEN, GAP_LEN, LOG_APPEND_MAX_LEN, LOG_SUBSCRIBE_LEN, GOAWAY_LEN, HELLO_LEN, ITEM_LEN, KEY_REVOKE_ACK_LEN, KEY_REVOKE_LEN, KT_LOOKUP_LEN, KT_PROOF_MAX_LEN, KT_PUT_ACK_LEN, KT_PUT_LEN, LAYER_SELECT_LEN, MEDIA_STATE_LEN, OBJECT_DELETE_ACK_LEN, OBJECT_DELETE_LEN, OBJECT_GET_LEN, OBJECT_MAX_LEN, OBJECT_PUT_ACK_LEN, OBJECT_PUT_MAX_LEN, PING_LEN, PROOF_BATCH_MAX_LEN, PROOF_REQ_LEN, REPORT_ACK_LEN, REPORT_KEYS_MAX_LEN, REPORT_MAX_LEN, SEAL_LEN, SIGNAL_LEN, SUBSCRIBED_LEN, SUBSCRIBE_LEN, WATCH_MAX_LEN, WELCOME_LEN,
};
use crate::message::Direction;

/// Server plane an operation belongs to (one opcode range per
/// plane; a plane refuses the operations of the other ranges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Plane {
    /// 0x00-0x0F, valid on every plane.
    Common,
    /// 0x10-0x2F and 0x60-0x6F: anonymous relay (feed, deposits,
    /// objects, the public channel log).
    Poste,
    /// 0x30-0x4F: identity (OPAQUE, sessions, token issuance).
    Guichet,
    /// 0x50-0x5F: media signalling.
    Studio,
}

impl Plane {
    /// Byte used in `HELLO` to name the plane the client wants.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Common => 0,
            Self::Poste => 1,
            Self::Guichet => 2,
            Self::Studio => 3,
        }
    }

    /// Inverse of [`Plane::code`].
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Poste),
            2 => Some(Self::Guichet),
            3 => Some(Self::Studio),
            _ => None,
        }
    }

    /// Plane owning an operation code by range.
    #[must_use]
    pub const fn of_code(code: u8) -> Option<Self> {
        match code {
            0x00..=0x0f => Some(Self::Common),
            0x10..=0x2f => Some(Self::Poste),
            0x30..=0x4f => Some(Self::Guichet),
            0x50..=0x5f => Some(Self::Studio),
            0x60..=0x6f => Some(Self::Poste),
            _ => None,
        }
    }
}

/// Body length rule of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLen {
    /// Exactly this many bytes.
    Fixed(usize),
    /// At most this many bytes.
    Max(usize),
}

impl BodyLen {
    /// Largest accepted body.
    #[must_use]
    pub const fn max(self) -> usize {
        match self {
            Self::Fixed(n) | Self::Max(n) => n,
        }
    }
}

/// Which side may send an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Client,
    Server,
    Both,
}

/// One row of the operation table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpSpec {
    pub code: u8,
    pub name: &'static str,
    pub plane: Plane,
    pub sender: Sender,
    pub body: BodyLen,
    /// Implemented in this protocol version. Unimplemented rows are known
    /// (so they are never silently skipped) but refused by the planes.
    pub implemented: bool,
}

impl OpSpec {
    /// Whether this operation may travel in `direction`.
    #[must_use]
    pub const fn allowed(&self, direction: Direction) -> bool {
        matches!(
            (self.sender, direction),
            (Sender::Both, _)
                | (Sender::Client, Direction::ClientToServer)
                | (Sender::Server, Direction::ServerToClient)
        )
    }
}

/// Operation codes.
pub mod op {
    pub const HELLO: u8 = 0x00;
    pub const WELCOME: u8 = 0x01;
    pub const PING: u8 = 0x02;
    pub const PONG: u8 = 0x03;
    pub const COVER: u8 = 0x04;
    pub const CREDIT: u8 = 0x05;
    pub const ERROR: u8 = 0x06;
    pub const GOAWAY: u8 = 0x07;

    pub const SUBSCRIBE: u8 = 0x10;
    pub const ITEM: u8 = 0x11;
    pub const SEAL: u8 = 0x12;
    pub const CHECKPOINT: u8 = 0x13;
    pub const GAP: u8 = 0x14;
    pub const DEPOSIT: u8 = 0x15;
    pub const DEPOSIT_ACK: u8 = 0x16;
    pub const SIGNAL: u8 = 0x17;
    pub const PIR_QUERY: u8 = 0x18;
    pub const PIR_ANSWER: u8 = 0x19;
    pub const PROOF_REQ: u8 = 0x1a;
    pub const PROOF: u8 = 0x1b;
    pub const KEYPACKAGE_GET: u8 = 0x1c;
    /// Looks a label up in the key-transparency map, on the anonymous
    /// Poste so that no lookup is tied to an account or shows in an HTTP
    /// log. Answered by `KT_PROOF`.
    pub const KT_LOOKUP: u8 = 0x1d;
    pub const SUBSCRIBED: u8 = 0x1e;
    pub const OBJECT_PUT: u8 = 0x1f;
    pub const OBJECT_PUT_ACK: u8 = 0x20;
    pub const OBJECT_GET: u8 = 0x21;
    pub const OBJECT: u8 = 0x22;
    pub const OBJECT_DELETE: u8 = 0x23;
    pub const OBJECT_DELETE_ACK: u8 = 0x24;
    /// Account backups on the Poste (anonymous, under an id
    /// derived from the recovery words; the Guichet rows 0x37, 0x38 and
    /// 0x3e of stay unimplemented).
    pub const BACKUP_SLOT_PUT: u8 = 0x25;
    pub const BACKUP_SLOT_ACK: u8 = 0x26;
    pub const BACKUP_SLOT_GET: u8 = 0x27;
    pub const BACKUP_SLOT_PART: u8 = 0x28;
    /// Latest signed checkpoint of the feed: a sender proves the inclusion
    /// of its deposits against it (it does not receive its own items).
    pub const CHECKPOINT_GET: u8 = 0x29;
    /// Feed connection: the label prefixes it receives the items of.
    /// `WATCH_SET` replaces the set, `WATCH_ADD` and `WATCH_DEL` change it;
    /// the set lives in the Poste's memory only.
    pub const WATCH_SET: u8 = 0x2a;
    pub const WATCH_ADD: u8 = 0x2b;
    pub const WATCH_DEL: u8 = 0x2c;
    /// The keys of the admin devices that read reports: an empty request,
    /// and the list as the answer.
    pub const REPORT_KEYS: u8 = 0x2d;
    /// A message, person, room or bug reported to the server's admins,
    /// sealed for each of them, paid with one `report` token. Answered
    /// with `REPORT_ACK`.
    pub const REPORT: u8 = 0x2e;
    pub const REPORT_ACK: u8 = 0x2f;

    pub const OPAQUE_KE1: u8 = 0x30;
    pub const OPAQUE_KE2: u8 = 0x31;
    pub const OPAQUE_KE3: u8 = 0x32;
    pub const SESSION_PROOF: u8 = 0x33;
    pub const TOKENS_REQ: u8 = 0x34;
    pub const TOKENS: u8 = 0x35;
    pub const KEYPACKAGE_PUT: u8 = 0x36;
    pub const BACKUP_PUT: u8 = 0x37;
    pub const BACKUP_GET: u8 = 0x38;
    /// Blind issuance of anonymous badge proofs, answered with `TOKENS`
    /// (one blind signature per request).
    pub const BADGE_ISSUE: u8 = 0x39;
    pub const ACCOUNT: u8 = 0x3a;
    pub const RECOVERY: u8 = 0x3b;
    pub const ACCOUNT_REPLY: u8 = 0x3c;
    pub const SESSION_REPLY: u8 = 0x3d;
    pub const BACKUP: u8 = 0x3e;
    /// Replaces the session's key (on every device removal, and at a
    /// random time well before its expiry): signed by the old and
    /// the new key, answered with
    /// `SESSION_REPLY` under a new session id. The old key stops working.
    pub const SESSION_ROTATE: u8 = 0x3f;
    /// Ends a session: signed by its key over the channel, answered with
    /// an empty `SESSION_REPLY`. A device ends the session it logged in
    /// with once it takes the household's.
    pub const SESSION_END: u8 = 0x40;

    /// Appends one signed entry to the public channel log. Authorised by
    /// the entry's own signature (channel root or a certified moderator),
    /// checked by the Poste against the stored log before it is appended.
    /// Readers use the feed operations under the channel's `feed_id`.
    pub const CHANNEL_APPEND: u8 = 0x60;
    pub const CHANNEL_APPEND_ACK: u8 = 0x61;
    /// Studio: call signalling. `CALL_SIGNAL` and `MEDIA_STATE` carry
    /// boxes sealed under a key of the call capability; the Studio relays
    /// them between the members of one call reference.
    pub const CALL_JOIN: u8 = 0x50;
    pub const CALL_SIGNAL: u8 = 0x51;
    pub const MEDIA_STATE: u8 = 0x52;
    pub const LAYER_SELECT: u8 = 0x53;
    pub const CALL_LEAVE: u8 = 0x54;
    pub const CALL_JOINED: u8 = 0x55;
    pub const CALL_ROSTER: u8 = 0x56;
    pub const CALL_TOKEN: u8 = 0x57;
    pub const CALL_REFUSED: u8 = 0x58;
    /// Drops every member of the sender's call reference, the sender
    /// included (`CALL_REFUSED` `Closed` to the others). A host sends it
    /// on the old reference when it removes a member.
    pub const CALL_CLOSE: u8 = 0x59;

    /// Appends a version of the account backup to the transparency log, so
    /// that a device restoring from the recovery words alone can refuse an
    /// older version (the Poste forwards it to the Vitrine).
    pub const BACKUP_LOG: u8 = 0x62;
    pub const BACKUP_LOG_ACK: u8 = 0x63;

    /// Appends a contact key, under a label only the two contacts can
    /// compute, to the transparency log (the Poste forwards it to the
    /// Vitrine).
    pub const KT_PUT: u8 = 0x64;
    pub const KT_PUT_ACK: u8 = 0x65;

    /// Answer to `KT_LOOKUP` (0x1d): a proof of presence or absence under
    /// the latest key-transparency map root (the Poste asks the Vitrine).
    pub const KT_PROOF: u8 = 0x66;

    /// Revokes a contact key in the key-transparency map, signed by that
    /// key (the Poste forwards it to the Vitrine, which checks the
    /// signature).
    pub const KEY_REVOKE: u8 = 0x67;
    pub const KEY_REVOKE_ACK: u8 = 0x68;

    /// A witness cosignature of an anchor checkpoint, after it on the
    /// feed connection, and of each final checkpoint of a window (after
    /// it, in the answer to `CHECKPOINT_GET`).
    pub const FEED_COSIGNATURE: u8 = 0x69;
    /// The cosignatures of the final checkpoints of a window of epochs, in
    /// one request, on a catch-up feed connection only (it already shows
    /// the slots missed); answered by `FEED_COSIGNATURE` records (the last
    /// one flagged `END`), or `ERROR(NotFound)`. Refused anywhere else.
    pub const FEED_COSIGNATURES_GET: u8 = 0x6a;
    /// Appends one signed entry to a user-created log, paid with
    /// one deposit token. The body names the log by its root public key:
    /// the Poste derives the log id from it, and creates the log when
    /// there is none and the entry is its genesis. Authorised by the
    /// entry's signature under that root or a moderator it certified.
    /// Answered with `CHANNEL_APPEND_ACK`.
    pub const LOG_APPEND: u8 = 0x6b;
    /// Opens a reader of a user-created log on the feed endpoint, from
    /// the leaf it names, paid with one subscription token. Answered
    /// with `SUBSCRIBED`, then the leaves as `ITEM` and the heads as
    /// `CHECKPOINT`, as for the default channel.
    pub const LOG_SUBSCRIBE: u8 = 0x6c;
}

/// Guichet bodies are Protobuf messages bounded by this length.
pub const GUICHET_MAX_BODY: usize = 16_000;
/// Token batches and backups may use the largest tier.
pub const GUICHET_LARGE_BODY: usize = 60_000;

const fn row(
    code: u8,
    name: &'static str,
    plane: Plane,
    sender: Sender,
    body: BodyLen,
    implemented: bool,
) -> OpSpec {
    OpSpec {
        code,
        name,
        plane,
        sender,
        body,
        implemented,
    }
}

use BodyLen::{Fixed, Max};
use Plane::{Common, Guichet, Poste, Studio};
use Sender::{Both, Client, Server};

/// The operation table. Order is irrelevant; lookups go through [`Op::spec`].
pub const TABLE: &[OpSpec] = &[
    row(op::HELLO, "HELLO", Common, Client, Fixed(HELLO_LEN), true),
    row(op::WELCOME, "WELCOME", Common, Server, Fixed(WELCOME_LEN), true),
    row(op::PING, "PING", Common, Both, Fixed(PING_LEN), true),
    row(op::PONG, "PONG", Common, Both, Fixed(PING_LEN), true),
    row(op::COVER, "COVER", Common, Both, Max(crate::message::MAX_TIER), true),
    row(op::CREDIT, "CREDIT", Common, Client, Fixed(4), true),
    row(op::ERROR, "ERROR", Common, Server, Fixed(ERROR_LEN), true),
    row(op::GOAWAY, "GOAWAY", Common, Server, Fixed(GOAWAY_LEN), true),
    row(op::SUBSCRIBE, "SUBSCRIBE", Poste, Client, Fixed(SUBSCRIBE_LEN), true),
    row(op::ITEM, "ITEM", Poste, Server, Fixed(ITEM_LEN), true),
    row(op::SEAL, "SEAL", Poste, Server, Fixed(SEAL_LEN), true),
    row(op::CHECKPOINT, "CHECKPOINT", Poste, Server, Fixed(CHECKPOINT_LEN), true),
    // A live connection serves its slot, always retained: nothing to report.
    row(op::GAP, "GAP", Poste, Server, Fixed(GAP_LEN), false),
    row(op::DEPOSIT, "DEPOSIT", Poste, Client, Fixed(DEPOSIT_LEN), true),
    row(op::DEPOSIT_ACK, "DEPOSIT_ACK", Poste, Server, Fixed(DEPOSIT_ACK_LEN), true),
    // Client to server on the request connection (`SIGNAL_LEN`), server to
    // client on the feed connection and as the answer (`SIGNAL_RELAY_LEN`).
    row(op::SIGNAL, "SIGNAL", Poste, Both, Max(SIGNAL_LEN), true),
    row(op::PIR_QUERY, "PIR_QUERY", Poste, Client, Max(60_000), false),
    row(op::PIR_ANSWER, "PIR_ANSWER", Poste, Server, Max(60_000), false),
    row(op::PROOF_REQ, "PROOF_REQ", Poste, Client, Fixed(PROOF_REQ_LEN), true),
    row(op::PROOF, "PROOF", Poste, Server, Max(PROOF_BATCH_MAX_LEN), true),
    row(op::KEYPACKAGE_GET, "KEYPACKAGE_GET", Poste, Client, Max(256), false),
    row(op::KT_LOOKUP, "KT_LOOKUP", Poste, Client, Fixed(KT_LOOKUP_LEN), true),
    row(op::SUBSCRIBED, "SUBSCRIBED", Poste, Server, Fixed(SUBSCRIBED_LEN), true),
    row(op::OBJECT_PUT, "OBJECT_PUT", Poste, Client, Max(OBJECT_PUT_MAX_LEN), true),
    row(op::OBJECT_PUT_ACK, "OBJECT_PUT_ACK", Poste, Server, Fixed(OBJECT_PUT_ACK_LEN), true),
    row(op::OBJECT_GET, "OBJECT_GET", Poste, Client, Fixed(OBJECT_GET_LEN), true),
    row(op::OBJECT, "OBJECT", Poste, Server, Max(OBJECT_MAX_LEN), true),
    row(op::OBJECT_DELETE, "OBJECT_DELETE", Poste, Client, Fixed(OBJECT_DELETE_LEN), true),
    row(op::OBJECT_DELETE_ACK, "OBJECT_DELETE_ACK", Poste, Server, Fixed(OBJECT_DELETE_ACK_LEN), true),
    row(op::BACKUP_SLOT_PUT, "BACKUP_SLOT_PUT", Poste, Client, Fixed(BACKUP_PUT_LEN), true),
    row(op::BACKUP_SLOT_ACK, "BACKUP_SLOT_ACK", Poste, Server, Fixed(BACKUP_PUT_ACK_LEN), true),
    row(op::BACKUP_SLOT_GET, "BACKUP_SLOT_GET", Poste, Client, Fixed(BACKUP_GET_LEN), true),
    row(op::BACKUP_SLOT_PART, "BACKUP_SLOT_PART", Poste, Server, Fixed(BACKUP_PART_LEN), true),
    row(op::CHECKPOINT_GET, "CHECKPOINT_GET", Poste, Client, Fixed(CHECKPOINT_GET_LEN), true),
    row(op::WATCH_SET, "WATCH_SET", Poste, Client, Max(WATCH_MAX_LEN), true),
    row(op::WATCH_ADD, "WATCH_ADD", Poste, Client, Max(WATCH_MAX_LEN), true),
    row(op::WATCH_DEL, "WATCH_DEL", Poste, Client, Max(WATCH_MAX_LEN), true),
    row(op::REPORT_KEYS, "REPORT_KEYS", Poste, Both, Max(REPORT_KEYS_MAX_LEN), true),
    row(op::REPORT, "REPORT", Poste, Client, Max(REPORT_MAX_LEN), true),
    row(op::REPORT_ACK, "REPORT_ACK", Poste, Server, Fixed(REPORT_ACK_LEN), true),
    row(op::OPAQUE_KE1, "OPAQUE_KE1", Guichet, Client, Max(GUICHET_MAX_BODY), true),
    row(op::OPAQUE_KE2, "OPAQUE_KE2", Guichet, Server, Max(GUICHET_MAX_BODY), true),
    row(op::OPAQUE_KE3, "OPAQUE_KE3", Guichet, Client, Max(GUICHET_MAX_BODY), true),
    row(op::SESSION_PROOF, "SESSION_PROOF", Guichet, Client, Max(GUICHET_MAX_BODY), true),
    row(op::TOKENS_REQ, "TOKENS_REQ", Guichet, Client, Max(GUICHET_LARGE_BODY), true),
    row(op::TOKENS, "TOKENS", Guichet, Server, Max(GUICHET_LARGE_BODY), true),
    row(op::KEYPACKAGE_PUT, "KEYPACKAGE_PUT", Guichet, Client, Max(GUICHET_LARGE_BODY), false),
    row(op::BACKUP_PUT, "BACKUP_PUT", Guichet, Client, Max(GUICHET_LARGE_BODY), false),
    row(op::BACKUP_GET, "BACKUP_GET", Guichet, Client, Max(GUICHET_MAX_BODY), false),
    row(op::BADGE_ISSUE, "BADGE_ISSUE", Guichet, Client, Max(GUICHET_MAX_BODY), true),
    row(op::ACCOUNT, "ACCOUNT", Guichet, Client, Max(GUICHET_MAX_BODY), true),
    row(op::RECOVERY, "RECOVERY", Guichet, Client, Max(GUICHET_MAX_BODY), true),
    row(op::ACCOUNT_REPLY, "ACCOUNT_REPLY", Guichet, Server, Max(GUICHET_MAX_BODY), true),
    row(op::SESSION_REPLY, "SESSION_REPLY", Guichet, Server, Max(GUICHET_MAX_BODY), true),
    row(op::BACKUP, "BACKUP", Guichet, Server, Max(GUICHET_LARGE_BODY), false),
    row(op::SESSION_ROTATE, "SESSION_ROTATE", Guichet, Client, Max(GUICHET_MAX_BODY), true),
    row(op::SESSION_END, "SESSION_END", Guichet, Client, Max(GUICHET_MAX_BODY), true),
    row(op::CALL_JOIN, "CALL_JOIN", Studio, Client, Fixed(CALL_JOIN_LEN), true),
    row(op::CALL_SIGNAL, "CALL_SIGNAL", Studio, Both, Fixed(CALL_SIGNAL_LEN), true),
    row(op::MEDIA_STATE, "MEDIA_STATE", Studio, Both, Fixed(MEDIA_STATE_LEN), true),
    row(op::LAYER_SELECT, "LAYER_SELECT", Studio, Client, Fixed(LAYER_SELECT_LEN), true),
    row(op::CALL_LEAVE, "CALL_LEAVE", Studio, Client, Fixed(CALL_LEAVE_LEN), true),
    row(op::CALL_JOINED, "CALL_JOINED", Studio, Server, Fixed(CALL_JOINED_LEN), true),
    row(op::CALL_ROSTER, "CALL_ROSTER", Studio, Server, Fixed(CALL_ROSTER_LEN), true),
    row(op::CALL_TOKEN, "CALL_TOKEN", Studio, Client, Fixed(CALL_TOKEN_LEN), true),
    row(op::CALL_REFUSED, "CALL_REFUSED", Studio, Server, Fixed(CALL_REFUSED_LEN), true),
    row(op::CALL_CLOSE, "CALL_CLOSE", Studio, Client, Fixed(CALL_LEAVE_LEN), true),
    row(op::CHANNEL_APPEND, "CHANNEL_APPEND", Poste, Client, Max(CHANNEL_APPEND_MAX_LEN), true),
    row(op::CHANNEL_APPEND_ACK, "CHANNEL_APPEND_ACK", Poste, Server, Fixed(CHANNEL_APPEND_ACK_LEN), true),
    row(op::BACKUP_LOG, "BACKUP_LOG", Poste, Client, Fixed(BACKUP_LOG_LEN), true),
    row(op::BACKUP_LOG_ACK, "BACKUP_LOG_ACK", Poste, Server, Fixed(BACKUP_LOG_ACK_LEN), true),
    row(op::KT_PUT, "KT_PUT", Poste, Client, Fixed(KT_PUT_LEN), true),
    row(op::KT_PUT_ACK, "KT_PUT_ACK", Poste, Server, Fixed(KT_PUT_ACK_LEN), true),
    row(op::KT_PROOF, "KT_PROOF", Poste, Server, Max(KT_PROOF_MAX_LEN), true),
    row(op::KEY_REVOKE, "KEY_REVOKE", Poste, Client, Fixed(KEY_REVOKE_LEN), true),
    row(op::KEY_REVOKE_ACK, "KEY_REVOKE_ACK", Poste, Server, Fixed(KEY_REVOKE_ACK_LEN), true),
    row(op::FEED_COSIGNATURE, "FEED_COSIGNATURE", Poste, Server, Fixed(FEED_COSIGNATURE_LEN), true),
    row(op::FEED_COSIGNATURES_GET, "FEED_COSIGNATURES_GET", Poste, Client, Fixed(FEED_COSIGNATURES_GET_LEN), true),
    row(op::LOG_APPEND, "LOG_APPEND", Poste, Client, Max(LOG_APPEND_MAX_LEN), true),
    row(op::LOG_SUBSCRIBE, "LOG_SUBSCRIBE", Poste, Client, Fixed(LOG_SUBSCRIBE_LEN), true),
];

/// A known operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Op;

impl Op {
    /// The table row of `code`, if the code is assigned.
    #[must_use]
    pub fn spec(code: u8) -> Option<&'static OpSpec> {
        TABLE.iter().find(|row| row.code == code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_consistent() {
        for (i, a) in TABLE.iter().enumerate() {
            assert_eq!(Plane::of_code(a.code), Some(a.plane), "{} range", a.name);
            assert!(a.body.max() <= crate::message::MAX_TIER, "{} too large", a.name);
            for b in &TABLE[i + 1..] {
                assert_ne!(a.code, b.code, "duplicate code {}", a.name);
            }
        }
    }

    /// Codes are assigned densely from the start of each plane's block.
    #[test]
    fn codes_are_dense_in_each_block() {
        for block in [0x00..0x10, 0x10..0x30, 0x30..0x50, 0x50..0x60, 0x60..0x70] {
            let mut codes: Vec<u8> = TABLE.iter().map(|r| r.code).filter(|c| block.contains(c)).collect();
            codes.sort_unstable();
            let expected: Vec<u8> = (block.start..).take(codes.len()).collect();
            assert_eq!(codes, expected, "block {:#04x}", block.start);
        }
    }

    #[test]
    fn channel_block_is_poste() {
        assert_eq!(Plane::of_code(0x60), Some(Plane::Poste));
        assert_eq!(Plane::of_code(0x6f), Some(Plane::Poste));
        assert_eq!(Plane::of_code(0x70), None);
        assert_eq!(Op::spec(op::CHANNEL_APPEND).map(|s| s.body), Some(BodyLen::Max(15_360)));
    }

    #[test]
    fn every_fixed_op_fits_its_tier_with_padding_room() {
        for spec in TABLE {
            // Worst-case header: op, flags, 10-byte rid, varint len.
            let worst = 2 + crate::MAX_VARINT_LEN + crate::varint_len(spec.body.max() as u64)
                + spec.body.max();
            if spec.code != op::COVER {
                assert!(
                    crate::tier_for(worst).is_some(),
                    "{} cannot be framed",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn a_full_watch_fits_the_16k_tier() {
        let spec = TABLE.iter().find(|s| s.code == op::WATCH_ADD).unwrap();
        let worst = 2 + crate::MAX_VARINT_LEN + crate::varint_len(spec.body.max() as u64) + spec.body.max();
        assert_eq!(crate::tier_for(worst), Some(16_384));
    }
}

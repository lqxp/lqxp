//! Persistent client state (encrypted at rest by the platform vault: the
//! encrypted IndexedDB `qxp-store` on the web).

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::household::sync::latest::Latest;
use crate::feed::{FeedState, Head};
use crate::mls::DeviceRecord;
use crate::model::ContentType;
use crate::translog::{LogHead, LogView};

/// Format version of the persisted state (`62` §2.2: migrations are pure
/// functions `vN -> vN+1`).
pub const STATE_FORMAT: u32 = 1;
/// Messages kept per conversation.
pub const MAX_MESSAGES_PER_CONTACT: usize = 1000;
/// Message ids remembered per group for deduplication.
pub const MAX_SEEN_IDS: usize = 512;

#[derive(Clone, Serialize, Deserialize)]
pub struct SessionState {
    pub id: [u8; 16],
    /// ML-DSA-44 seed of the device-bound session key.
    pub seed: [u8; 32],
    pub expires_ms: u64,
}

impl Drop for SessionState {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredToken {
    pub context: u8,
    pub day: u32,
    pub token: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ContactState {
    /// We accepted their invitation; waiting for their first message.
    AwaitingPeer,
    Active,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Contact {
    pub id: String,
    pub group_id: Vec<u8>,
    pub peer_ik: [u8; 32],
    pub display_name: String,
    /// Safety number compared out of band.
    pub verified: bool,
    pub state: ContactState,
    pub created_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MessageStatus {
    /// Encrypted, deposit not yet acknowledged.
    Pending,
    /// Acknowledged by the Poste (a promise).
    Acked,
    /// Seen in the verified feed (included under a signed checkpoint).
    Included,
    /// Received from the contact.
    Received,
}

/// A counter a sender skipped and that has not arrived yet: an item
/// withheld from this client shows as one that never comes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterGap {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub leaf: u32,
    pub n: u64,
    pub since_ms: u64,
    pub alarmed: bool,
}

/// Label keys of one epoch of a conversation and the counters received in
/// it. Kept after a newer epoch replaces it: a peer keeps writing in the
/// old epoch until it sees the commit.
#[derive(Clone, Serialize, Deserialize)]
pub struct EpochRecord {
    pub keys: crate::label::EpochKeys,
    pub replaced_ms: Option<u64>,
    /// Next expected counter per sender leaf.
    pub next_recv: BTreeMap<u32, u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GroupMeta {
    pub group_id: Vec<u8>,
    pub contact_id: String,
    pub epoch: u64,
    /// Next counter for our own deposits in this epoch.
    pub sent: u64,
    /// Label of our commit pointer awaiting ordering by the feed.
    pub pending_commit_label: Option<[u8; 32]>,
    /// Application messages sent and received in the current epochs since
    /// our last self update was merged (or since we joined).
    pub msgs_since_update: u32,
    pub last_update_ms: u64,
    pub seen_ids: VecDeque<[u8; 16]>,
    /// Live epochs, oldest first.
    pub epochs: Vec<EpochRecord>,
}

impl GroupMeta {
    /// Whether our next self update is due.
    #[must_use]
    pub fn self_update_due(&self, now_ms: u64) -> bool {
        now_ms >= self.self_update_due_at()
    }

    /// When our next self update becomes due (0: now), as long as no
    /// message is sent or received meanwhile.
    #[must_use]
    pub fn self_update_due_at(&self) -> u64 {
        use super::messaging::{SELF_UPDATE_INTERVAL_MS, SELF_UPDATE_MAX_AGE_MS, SELF_UPDATE_MESSAGES};
        if self.msgs_since_update >= SELF_UPDATE_MESSAGES {
            return 0;
        }
        let after = if self.msgs_since_update > 0 { SELF_UPDATE_INTERVAL_MS } else { SELF_UPDATE_MAX_AGE_MS };
        self.last_update_ms.saturating_add(after)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Invite {
    pub secret: [u8; 32],
    pub created_ms: u64,
    pub used: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DepositKind {
    Message { msg_id: [u8; 16] },
    Commit { group_id: Vec<u8> },
    InviteReply,
    Profile,
    /// A parcel ([`super::parcel`]): nothing to do once included.
    Parcel,
    /// A message of a group held by the group engine, sealed under the
    /// keys of its epoch.
    GroupMessage { msg_id: [u8; 16] },
    /// Our vote in or close of a group poll, applied once the feed orders it.
    PollAction { conversation: crate::model::ConversationId, poll: crate::model::MessageId, action: super::polls::PollAction },
    /// A receipt that left on its own: where deposits are linked it waits
    /// for another deposit of its conversation.
    Receipt { conversation: crate::model::ConversationId },
}

/// Keys a deposit was sealed with: it can be sealed again under a later
/// slot's label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SealRef {
    Group { group_id: Vec<u8>, epoch: u64 },
    InviteReply { secret: [u8; 32] },
    /// A parcel ([`super::parcel`]): the keys its caller gave.
    Parcel { keys: crate::label::EpochKeys },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PendingDeposit {
    pub id: [u8; 16],
    pub label: [u8; 32],
    pub envelope: Vec<u8>,
    pub generation_id: [u8; 32],
    pub token: Vec<u8>,
    pub kind: DepositKind,
    pub created_ms: u64,
    pub acked_seq: Option<u64>,
    pub sends: u32,
    pub seal: SealRef,
    /// What the envelope holds (the MLS message, or the invitation reply).
    pub payload: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ClientState {
    pub format: u32,
    pub device: Option<DeviceRecord>,
    pub login: Option<String>,
    pub display_name: String,
    pub session: Option<SessionState>,
    pub tokens: Vec<StoredToken>,
    pub feed: FeedState,
    pub log_head: Option<LogHead>,
    pub contacts: Vec<Contact>,
    pub groups: Vec<GroupMeta>,
    pub invites: Vec<Invite>,
    pub pending: Vec<PendingDeposit>,
    /// Verified items whose processing hit a transient error (network,
    /// tokens); replayed in order before newer items.
    pub retry: Vec<RetryItem>,
    /// First global sequence number this client verified since it last
    /// (re)initialized from a frontier: deposits acknowledged below it
    /// cannot be checked for inclusion.
    pub feed_stream_start: u64,
    /// Fields added after format 1, persisted after it (see [`StateExt`]).
    #[serde(skip)]
    pub ext: StateExt,
}

/// The recovery words of the account as the Guichet last named them
/// ([`crate::recovery::words_id`]), never the words.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WordsBook {
    /// 0: not told yet, or no words.
    pub version: u32,
    pub id: Option<[u8; 16]>,
    /// The words whose vault key the backup uses: written only while they
    /// are the account's. `None`: not known, taken from the next status.
    pub backup_id: Option<[u8; 16]>,
    /// Oldest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sent: Vec<SentWords>,
    /// Not shown to the user yet.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "told_change")]
    pub told: Option<crate::model::RecoveryChange>,
}

impl WordsBook {
    fn is_empty(&self) -> bool {
        self.version == 0 && self.id.is_none() && self.backup_id.is_none() && self.sent.is_empty() && self.told.is_none()
    }
}

/// Words sent to the Guichet and not known to be the account's.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SentWords {
    /// Their vault key (base64url), for the backup once they are.
    pub vault_key: super::personas::SecretText,
    /// One per request: any of them may be the one that arrived.
    pub ids: Vec<[u8; 16]>,
    #[serde(deserialize_with = "known_change")]
    pub state: crate::model::RecoveryChange,
    /// Another phrase was shown since.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub older: bool,
}

/// A value of a newer version reads as `Asked` (not known yet, keep both)
/// and never makes the state unreadable.
fn known_change<'de, D: serde::Deserializer<'de>>(d: D) -> Result<crate::model::RecoveryChange, D::Error> {
    Ok(serde_json::from_value(serde_json::Value::deserialize(d)?).unwrap_or_default())
}

fn told_change<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<crate::model::RecoveryChange>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(d)?;
    Ok(value.map(|v| serde_json::from_value(v).unwrap_or_default()))
}

/// Backup bookkeeping.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupState {
    /// Vault key of the recovery words (base64url).
    pub vault_key: super::personas::SecretText,
    /// Highest committed version seen (written or fetched): an older one
    /// served later is a rollback.
    pub version: u64,
    /// Digest of the content last written (nothing to write while equal).
    pub written: [u8; 32],
    /// When the last version was written.
    pub written_ms: u64,
    /// When the next write is due (0: none scheduled).
    pub due_at: u64,
}

/// Where key transparency stands for one 1:1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KtState {
    /// The peer's entry is not checked yet.
    #[default]
    Pending,
    /// The peer's logged commitment is the key this device talks to.
    Proven,
    /// Another key is logged for the peer or under our own label.
    Mismatch,
    /// The peer's key is revoked in the key-transparency map: nothing is
    /// sent or shown.
    Revoked,
}

/// Key transparency of one 1:1.
#[derive(Clone, Serialize, Deserialize)]
pub struct KtContact {
    pub contact_id: String,
    /// Key of the labels and commitments (base64url), from the invitation
    /// secret.
    pub key: super::personas::SecretText,
    pub role: crate::translog::KtRole,
    /// Own generations appended (all of them once a conflict is found).
    pub logged: u32,
    pub state: KtState,
    /// When the peer's entries are looked up next.
    pub check_at: u64,
    /// Map epoch the Poste reported when it took the last own entry: a
    /// later epoch must hold it.
    #[serde(default)]
    pub put_epoch: Option<u64>,
    /// Own contact keys, one per generation; the last one is in use.
    #[serde(default)]
    pub own_keys: Vec<[u8; 32]>,
    /// The peer's contact keys this device accepted, one per generation.
    #[serde(default)]
    pub peer_keys: Vec<[u8; 32]>,
    /// Index in `peer_keys` of the key the contact's last restore from the
    /// words brought (0: none since its first key here). The keys before
    /// it were not replaced by a commit they signed. Absent, or beyond the
    /// list: no earlier key counts for the contact's first device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_since: Option<u32>,
    /// SHA-256 of each member credential this household's devices hold in
    /// the conversation, in issue order.
    #[serde(default)]
    pub device_certs: Vec<[u8; 32]>,
    /// Device certificates appended.
    #[serde(default)]
    pub devices_logged: u32,
    /// When the device certificates are looked up next.
    #[serde(default)]
    pub devices_check_at: u64,
    /// When the peer's key was last looked up among the revocations.
    #[serde(default)]
    pub revocation_checked: u64,
    /// The peer's devices certified for this conversation alone, each of
    /// which its household must have logged.
    #[serde(default)]
    pub peer_devices: Vec<PeerDevice>,
    /// When the peer's device certificates are looked up next.
    #[serde(default)]
    pub peer_devices_check_at: u64,
    /// This device joined the conversation from the household: the
    /// authority device logs our side's keys, and our series may run ahead
    /// of a rotation commit not read yet.
    #[serde(default)]
    pub joined: bool,
}

/// One of the peer's leaves that carries a per-conversation certificate.
#[derive(Clone, Serialize, Deserialize)]
pub struct PeerDevice {
    /// SHA-256 of its member credential.
    pub hash: [u8; 32],
    pub state: PeerDeviceState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerDeviceState {
    /// Not looked up yet.
    Unchecked,
    /// Absent from the map at this epoch, the first time it was looked up.
    AbsentSince(u64),
    /// Logged by the peer's household.
    Logged,
    /// Still absent long after it joined: alarmed.
    Unlogged,
}

impl PeerDeviceState {
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Unchecked | Self::AbsentSince(_))
    }
}

fn settings_when_absent() -> crate::model::Settings {
    crate::model::Settings { read_receipts: false, ..crate::model::Settings::default() }
}

/// A delete for everyone whose target may be in a page that could not be
/// read (`client::changes`): applied if the page opens again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LateDelete {
    pub conversation: crate::model::ConversationId,
    pub target: crate::model::MessageId,
    /// Who asked, checked against the message then; absent for a group
    /// moderator, whose right was checked on arrival.
    pub by: Option<crate::model::Author>,
    /// Checkpoint time of the delete.
    pub at_ms: u64,
}

/// One of our messages, or a change to it, that will not be sent. An
/// object, so that a field (why) can be added later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotSentEntry {
    pub conversation: crate::model::ConversationId,
    pub message: crate::model::MessageId,
    pub what: NotSentWord,
}

/// What a newer version wrote and this one does not know is kept as it was
/// written: an account opened again by an older version still opens, and
/// the newer one finds its word back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NotSentWord {
    Known(crate::model::NotSent),
    Later(serde_json::Value),
}

impl NotSentWord {
    #[must_use]
    pub fn view(&self) -> crate::model::NotSent {
        match self {
            Self::Known(what) => *what,
            Self::Later(_) => crate::model::NotSent::Unknown,
        }
    }
}

/// When the contact's side replaced an epoch of a 1:1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochReplaced {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    /// Checkpoint time of the commit, 0 when the contact reads nothing of
    /// this epoch any more.
    pub at_ms: u64,
}

/// Messages without those of a content type this version does not know: an
/// account opened again by an older version still opens. The deposit of one
/// is already sealed and leaves without it.
fn known_types<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<OutgoingMessage>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Type {
        Known(crate::model::ContentType),
        Later(serde::de::IgnoredAny),
    }
    #[derive(Deserialize)]
    struct Written {
        group_id: Vec<u8>,
        contact_id: String,
        content_type: Type,
        content_schema: u16,
        body: Vec<u8>,
        msg_id: [u8; 16],
        #[serde(default)]
        sent: Option<crate::model::SentId>,
        sent_at_ms: u64,
    }
    let known = |w: Written| {
        let Type::Known(content_type) = w.content_type else { return None };
        let Written { group_id, contact_id, content_schema, body, msg_id, sent, sent_at_ms, .. } = w;
        Some(OutgoingMessage { group_id, contact_id, content_type, content_schema, body, msg_id, sent, sent_at_ms })
    };
    Ok(Vec::<Written>::deserialize(d)?.into_iter().filter_map(known).collect())
}

/// State added after `STATE_FORMAT` 1. Stored as JSON after the postcard
/// encoding of [`ClientState`] so that older states load unchanged (absent:
/// default) and new fields can be added with `#[serde(default)]`.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StateExt {
    /// Every entry of the transparency log, verified.
    pub log: LogView,
    /// Log size covered by enough witness cosignatures; keys
    /// beyond it are not used when witnesses are required.
    pub witnessed_size: u64,
    /// Background token refills: context code and due time.
    pub refill_at: Vec<(u8, u64)>,
    /// Contexts asked for in a fixed number each day: code and last day
    /// asked for. Left out when empty, so older states keep their bytes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fixed_asked: Vec<(u8, u32)>,
    /// Day whose tokens were fetched in advance, and when the next advance
    /// refill is due.
    pub advance_day: u32,
    pub advance_at: u64,
    /// Refill failures in a row (backoff).
    pub refill_failures: u32,
    /// Pending deposits are sent again after this time (after a refill:
    /// never right after the Guichet saw us; after a failure: backoff).
    pub flush_at: u64,
    pub flush_failures: u32,
    /// Heads reported by contacts that need a consistency proof,
    /// checked at a random later time.
    pub feed_gossip: Vec<(Head, u32)>,
    pub log_gossip: Vec<(u64, [u8; 32], u32)>,
    pub gossip_at: u64,
    /// Badges of the account, as the Guichet
    /// listed them at the last login.
    pub badges: Vec<String>,
    /// The account has no recovery record yet (REC: setup mandatory).
    pub recovery_missing: bool,
    /// The Guichet has not said yet whether it has one: after a login, or
    /// when the answer to words we sent was lost.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub recovery_unknown: bool,
    /// Which recovery words the account has, and those we sent.
    #[serde(skip_serializing_if = "WordsBook::is_empty")]
    pub words: WordsBook,
    /// Blocked peer keys (CON, local trust anchors).
    pub blocked: Vec<BlockedPeer>,
    /// Last signed configuration accepted (VIA anti-replay).
    pub config_pin: Option<crate::signedconfig::ConfigPin>,
    /// Message deposits held back until their shaped send time.
    pub send_at: Vec<([u8; 16], u64)>,
    /// Per-conversation contact keys.
    pub personas: Vec<super::personas::PersonaRecord>,
    /// Persistent Kêr records (`client::ker::KerRecord`, versioned).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ker: Vec<super::ker::KerRecord>,
    /// Account backup, once the recovery words are known here.
    pub backup: Option<BackupState>,
    /// Key transparency of 1:1 conversations.
    pub kt: Vec<KtContact>,
    /// Progress of the label feed.
    pub feed_progress: crate::feed::FeedProgress,
    /// Counters skipped in a conversation and not received yet.
    pub counter_gaps: Vec<CounterGap>,
    /// Earliest slot whose items may not all have been received: a new
    /// feed connection watches every slot from there.
    pub watch_from_slot: Option<u64>,
    /// Address book restored from a backup, waiting to reconnect.
    pub restored_contacts: Vec<crate::backup::BackupContact>,
    /// Household conversations, each with what a restore from the words
    /// needs to sign there again (its id, and the capability its contact
    /// key was delegated under).
    pub household_conversations: Vec<crate::backup::BackupContact>,
    /// Public identity key of the household those conversations belong
    /// to, from the restored backup: a device keeping another identity
    /// key cannot sign there again.
    pub household_identity: Option<[u8; crate::sig::SLHDSA_PK_LEN]>,
    /// Two channels of the Poste showed different trees for one size: the
    /// feed is not followed until the user acknowledges it.
    pub feed_split_view: bool,
    /// Feed epoch at the last check of the final checkpoints: every epoch
    /// boundary up to it was checked (`client::epochs`). Absent until the
    /// first check, so older states write back the same bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feed_epochs_checked: Option<u64>,
    /// The final checkpoints of that check, verified: a later window must
    /// show the same ones. Absent until the first check, as above.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) feed_epoch_finals: Option<Vec<super::epochs::EpochFinal>>,
    /// Time that check was dated by (`epochs::check_clock`): the next one
    /// waits for the next UTC day. Absent until the first check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) feed_epochs_clock_ms: Option<u64>,
    /// Base64 `FEED_COSIGNATURE` bodies of the largest head of each epoch
    /// not yet checked (its final once it rotated), as received on the
    /// feed: a restart before the check keeps them. Absent when none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) feed_final_cosignatures: Option<Vec<String>>,
    /// Finals of the last check whose cosignatures this client did not
    /// hold, counted unchecked: asked at the next catch-up connection.
    /// Absent when none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) feed_finals_unwitnessed: Option<Vec<super::epochs::EpochFinal>>,
    /// Pinned messages (`features/pin.rs`). Left out when empty, so
    /// states without pins keep their bytes.
    #[serde(skip_serializing_if = "PinState::is_empty")]
    pub pins: PinState,
    /// Own messages not yet encrypted (written by states that held them
    /// for a self update), sent in creation order.
    #[serde(deserialize_with = "known_types")]
    pub held: Vec<OutgoingMessage>,
    /// What each 1:1 deposit still queued says, oldest first. The body only
    /// where nothing else keeps it (a reaction, a delete, a pin, a timer,
    /// an invitation), empty otherwise. An older state has none.
    #[serde(skip_serializing_if = "Vec::is_empty", deserialize_with = "known_types")]
    pub queued: Vec<OutgoingMessage>,
    /// The contact counts an epoch's day from there, while
    /// `EpochRecord::replaced_ms` is when this device read the commit.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub epochs_replaced: Vec<EpochReplaced>,
    /// Our messages, and changes to messages, that a contact will never
    /// read (`Client::approve_key`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_sent: Vec<NotSentEntry>,
    /// Absent from older states, whose read receipts were off: an update
    /// must not start telling contacts when the user reads.
    #[serde(default = "settings_when_absent")]
    pub settings: crate::model::Settings,
    /// Whether the user has set the settings of this device; false after a
    /// sign-in on a device without any (`Client::profile_choice_due`).
    /// Absent where the account was created and nothing was changed, and
    /// from older states.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_chosen: Option<bool>,
    pub device_settings: crate::model::DeviceSettings,
    /// Conversations whose settings differ from the default, at most one
    /// entry per contact.
    pub conversation_settings: Vec<(crate::model::ConversationId, crate::model::ConversationSettings)>,
    /// Commit pointers of contacts already decrypted, whose object could
    /// not be fetched: each applied before any later item of its
    /// conversation.
    #[serde(rename = "deferred_commit", with = "null_when_empty")]
    pub deferred_commits: Vec<DeferredCommit>,
    /// Group names, verification marks and badges (`client::group_trust`).
    #[serde(skip_serializing_if = "super::group_trust::GroupTrust::is_empty")]
    pub group_trust: super::group_trust::GroupTrust,
    /// The same for held groups, at most one per position: the pointer's
    /// item waits in `retry` and is read from here when it comes again.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) deferred_pointers: Vec<super::groups::DeferredPointer>,
    /// What this client could not keep and still has to read.
    #[serde(skip_serializing_if = "super::backlog::Backlog::is_empty")]
    pub(crate) backlog: super::backlog::Backlog,
    /// The default public channel as verified so far.
    pub channel: Option<super::channel::ChannelRecord>,
    /// Read receipts of each conversation that has used them, at most one
    /// entry per contact.
    pub receipts: Vec<ReceiptState>,
    /// How deposits were linked when the times in `receipts` were drawn.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_times_linked: Option<bool>,
    /// Disappearing-message timers, one entry per conversation that set
    /// one.
    pub timers: Vec<ConversationTimer>,
    /// Feed position of the newest message of the contact the user has
    /// seen, per conversation; at most one entry per contact. A
    /// conversation without one has nothing unread before its next
    /// message.
    pub seen: Vec<(crate::model::ConversationId, crate::model::Seq)>,
    /// Time of the newest verified checkpoint this client had caught up
    /// with, nothing left to fetch or prove: every item received later was
    /// deposited after about that time.
    pub caught_up_ms: u64,
    /// Media settings, cache index, downloads waiting and our uploads.
    pub media: super::media::MediaBook,
    /// Our profile beyond the display name.
    pub profile: super::profile::ProfileFields,
    /// What each contact shared, at most one entry per contact.
    pub peer_profiles: Vec<super::profile::PeerProfile>,
    /// Profile messages planned: contact and time, at most one per contact.
    pub profile_due: Vec<(String, u64)>,
    /// Our poll votes and closes until the feed is handled up to them.
    pub own_poll_actions: Vec<super::polls::OwnPollAction>,
    /// The items of [`ClientState::retry`]: position, and time of the
    /// checkpoint each was proven under.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) retry_times: Vec<(u64, u64)>,
    /// Our messages in Kêr rooms until the members are known to have read
    /// them ([`super::resend`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) ker_in_flight: Vec<super::resend::InFlight>,
    /// Groups this device was removed from: their MLS state is erased,
    /// their name and messages stay.
    pub left_groups: Vec<LeftGroup>,
    /// When each group's current epoch is due for a self update (first seen
    /// here plus a day and a jitter), kept across restarts.
    pub epoch_renewals: Vec<EpochRenewal>,
    /// Our group changes in flight (at most one pending and the lost ones
    /// per group): a restart between a lost race and the next maintenance
    /// still makes them again.
    pub(crate) group_changes: Vec<super::groups::GroupChangeRecord>,
    /// Direct invitations received from contacts, joined by the next
    /// maintenance run.
    pub group_offers: Vec<GroupOffer>,
    /// Our avatar and the upload of its object.
    pub avatar: Option<super::profile::OwnFile>,
    /// Our banner, likewise (absent from the blobs of earlier versions,
    /// which keep their bytes while none is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<super::profile::OwnFile>,
    /// Our voice hello, likewise; there only while the page has its block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_hello: Option<super::profile::OwnFile>,
    /// A device linked to the account received all of them once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub latest_received: bool,
    /// Another device asked for all of ours.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub latest_wanted: bool,
    /// When to ask the other devices for theirs again (server time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_again_ms: Option<u64>,
    /// Since when changes of the other devices may be missing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_behind_ms: Option<u64>,
    /// When this device last sent a contact our profile, by the clock that
    /// dates the entries.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub profile_sent_ms: u64,
    /// The self view of calls on this device, once the user chose one
    /// (absent before: earlier blobs keep their bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_self_view: Option<super::call_prefs::CallSelfView>,
    /// Badge proofs this device shows, per conversation.
    pub shown_badges: Vec<ShownBadge>,
    /// Badge proofs of each contact's last profile, as received: checked
    /// when read, since their key may reach the log view later.
    pub peer_badges: Vec<PeerBadges>,
    /// Revocations of own contact keys waiting for their random send time.
    pub revocations_out: Vec<PendingRevocation>,
    /// When peer keys are next looked up among the revocations.
    pub revoked_check_at: u64,
    /// Replay records of the certificates this authority device issued to
    /// the household's devices (base64url of `Issuer::records`).
    pub issuer_records: Option<String>,
    /// Our leaves in 1:1s this device joined as a household device; their
    /// signers are in the MLS storage.
    pub joined: Vec<JoinedLeaf>,
    /// Restores of a 1:1 this device asked for after a restore from the
    /// words.
    pub rejoins: Vec<super::rejoin::Rejoin>,
    /// Restores of a contact's side we committed, not ordered yet.
    pub accepted_restores: Vec<super::rejoin::AcceptedRestore>,
    /// Left out when empty, so states without one keep their bytes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub late_deletes: Vec<LateDelete>,
    /// History another household device sent this one, per conversation.
    pub imported_history: Vec<crate::household::sync::ImportedConversation>,
    /// Contacts whose key changed since the user last verified them, or
    /// whose last check failed.
    pub key_changed: Vec<String>,
    /// When this device learned of each of those changes (local time).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_changed_at: Vec<(String, u64)>,
    /// The key each contact ever verified may be written to under. Absent
    /// in states written before it: `ClientState::adopt_key_approvals`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_approvals: Option<Vec<KeyApproval>>,
    /// What the account's devices keep alike (`super::latest`). Travels in a
    /// transfer and in the backup.
    #[serde(skip_serializing_if = "Latest::is_empty")]
    pub latest: Latest,
    /// The user's devices as this device knows them (for display only:
    /// the household group and its certificates decide membership).
    pub household_devices: Vec<HouseholdDevice>,
    /// Id of the session this device logged in with, while it was never
    /// shared with the household (it is ended when the household's is
    /// adopted).
    pub unshared_session: Option<[u8; 16]>,
    /// The enrolment of this device into the household's conversations,
    /// between its key request and the Welcomes (signers in the MLS
    /// storage).
    pub enrolment: Option<crate::household::enrol::EnrolleeRecord>,
    /// This device's leaf in the household group, once paired (its signer
    /// is in the MLS storage, the group too).
    pub household_seat: Option<HouseholdSeat>,
    /// Group images this device may renew (`client::group_info`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub group_images: Vec<super::group_info::GroupImageCopy>,
    /// Chat-list flags of the conversations (`client::chat_flags`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chat_flags: Vec<super::chat_flags::ChatFlagsEntry>,
    /// Emoji picker recents and skin tone (`client::emoji_prefs`).
    #[serde(skip_serializing_if = "super::emoji_prefs::EmojiPrefsState::is_empty")]
    pub emoji: super::emoji_prefs::EmojiPrefsState,
    /// Call history (`client::call_log`), oldest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub call_log: Vec<super::call_log::CallLogEntry>,
    /// The history transfer this device owes a new household device, and
    /// the one it fetches (`client::household_history`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_out: Option<super::household_history::HistoryOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_in: Option<super::household_history::HistoryIn>,
    /// The household's Guichet session is to be sent to the other devices,
    /// or rotated first (after a revocation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_due: Option<super::household_feed::SessionDue>,
    /// Device of the account: when the household session is rotated next
    /// (0: not planned yet).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub session_rotate_at: u64,
    /// The session this device holds is not its own to rotate: adopted
    /// from the household, or kept after this device was removed from it.
    /// Rotating it would log the devices that still hold it out.
    #[serde(default, skip_serializing_if = "is_false")]
    pub session_not_mine: bool,
    /// A session rotation whose answer never came: the new key is kept so
    /// the same rotation is sent again, and the Guichet answers the same
    /// reply instead of refusing the old key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_rotation: Option<PendingSessionRotation>,
    /// Adds of a household device to our groups, at their random times,
    /// and the groups whose invitation it waits for (`client::household_groups`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub group_adds: Vec<super::household_groups::GroupAdd>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub group_invites_due: Vec<crate::model::ConversationId>,
    /// Device of the account: the household devices it added to 1:1s, for
    /// the catch-up of messages written in the epoch before
    /// (`client::household_groups`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_adds: Vec<super::household_groups::DirectAdd>,
    /// Household device: group invitations from the device of the
    /// account it has not joined with yet (a fetch failed), tried again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_invites_in: Vec<super::household_groups::InviteIn>,
    /// This device joined a household and has imported no transfer yet.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub history_wanted: bool,
    /// Device of the account: the 1:1s (contact key, and the device added
    /// to it) whose catch-up is due after the transfer under way
    /// (`client::household_history`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_catch_up: Vec<([u8; 32], [u8; 32])>,
    /// Device of the account: devices (`SHA-256` of their household key)
    /// whose history follows the transfer under way.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_full: Vec<[u8; 32]>,
    /// Household device: transfers that arrived while one was fetched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_queue: Vec<super::household_history::HistoryIn>,
    /// Messages of the 1:1s that came from another household device's
    /// history transfer, shown as imported (`client::household_history`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported_marks: Vec<super::household_history::ImportedMark>,
    /// User-created channels this account follows, as verified so far.
    /// Left out when empty, so that a state without channels encodes as
    /// before they existed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub followed_channels: Vec<super::channel::FollowedChannel>,
    /// Channels this account created: their keys.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub own_channels: Vec<super::channel::OwnChannel>,
    /// Reports to the admins waiting to leave. Absent when none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reports_out: Vec<super::reports::PendingReport>,
    /// Admin devices that read reports, and the day they were counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_readers: Option<(u32, u8)>,
}

/// The contact key the user last verified or confirmed in a 1:1. Another
/// key in use there holds everything back until the user confirms it. A
/// contact never verified has none, unless a check of it failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyApproval {
    pub contact_id: String,
    /// `None`: a change of the past nobody recorded an answer to, or a
    /// check that failed. No key satisfies it.
    pub key: Option<[u8; 32]>,
}

/// A contact-key revocation to log, then to find in the map.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingRevocation {
    pub revocation: crate::translog::KeyRevocation,
    /// When it is sent, or once taken, looked up.
    pub send_at: u64,
    /// Map epoch the Poste reported when it took the revocation: a later
    /// epoch must hold it.
    #[serde(default)]
    pub taken_epoch: Option<u64>,
}

/// The last pin or unpin the feed ordered for a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinMark {
    pub conversation: crate::model::ConversationId,
    pub target: crate::model::MessageId,
    /// Feed position of that pin or unpin: a later one replaces it, an
    /// earlier one read afterwards changes nothing.
    pub seq: u64,
    pub pinned: bool,
}

/// Pins of every conversation (`features/pin.rs`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PinState {
    pub marks: Vec<PinMark>,
    /// Our one-to-one pins and unpins the feed has not ordered yet, by
    /// the id of the message that carries each (`seq` unset).
    pub pending: Vec<(crate::model::MessageId, PinMark)>,
}

impl PinState {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty() && self.pending.is_empty()
    }
}

/// The disappearing-message timer of a conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationTimer {
    pub conversation: crate::model::ConversationId,
    /// Changes the feed ordered, by feed position: the latest
    /// `MAX_TIMER_CHANGES`. Items are released one by one as their proofs
    /// arrive, not always in feed order, so a message looks up the timer
    /// at its own position.
    pub changes: Vec<(crate::model::Seq, crate::model::ExpiryTimer)>,
    /// The timer in force before the first change kept.
    pub before: crate::model::ExpiryTimer,
    /// Our changes not yet seen in the feed, oldest first.
    pub pending: Vec<(crate::model::MessageId, crate::model::ExpiryTimer)>,
}

impl ConversationTimer {
    /// The timer of a message at feed position `seq`.
    #[must_use]
    pub fn at(&self, seq: crate::model::Seq) -> crate::model::ExpiryTimer {
        self.changes.iter().rev().find(|(s, _)| *s < seq).map_or(self.before, |c| c.1)
    }

    /// The timer of the last change the feed ordered.
    #[must_use]
    pub fn ordered(&self) -> crate::model::ExpiryTimer {
        self.changes.last().map_or(self.before, |c| c.1)
    }

    /// Adds the change at `seq`; false when it changes nothing (already
    /// known, or the timer already in force at that position).
    pub fn record(&mut self, seq: crate::model::Seq, timer: crate::model::ExpiryTimer) -> bool {
        if self.changes.iter().any(|(s, _)| *s == seq) || self.at(seq) == timer {
            return false;
        }
        let pos = self.changes.iter().position(|(s, _)| *s > seq).unwrap_or(self.changes.len());
        self.changes.insert(pos, (seq, timer));
        while self.changes.len() > super::expiry::MAX_TIMER_CHANGES {
            self.before = self.changes.remove(0).1;
        }
        true
    }
}

/// Receipts of one conversation. Fields after `last_sent_ms` came with
/// delivered receipts; states written before load them empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptState {
    pub conversation: crate::model::ConversationId,
    /// Feed position up to which the contact (one-to-one) has read.
    pub peer_read: Option<crate::model::Seq>,
    /// Feed position of the newest message our last read receipt named.
    pub sent: Option<crate::model::Seq>,
    /// The read receipt waiting for its random send time.
    pub due: Option<DueReceipt>,
    pub last_sent_ms: u64,
    /// Feed position up to which the contact (one-to-one) has received.
    #[serde(default)]
    pub peer_delivered: Option<crate::model::Seq>,
    /// Feed position of the newest message our receipts said delivered.
    #[serde(default)]
    pub delivered_sent: Option<crate::model::Seq>,
    /// The delivered receipt waiting; it leaves with the read one.
    #[serde(default)]
    pub delivered_due: Option<DueReceipt>,
    /// Positions of each group member that sent a receipt, at most one
    /// entry per member (groups are capped at `MAX_RECEIPT_DEVICES`).
    #[serde(default)]
    pub members: Vec<MemberReceipt>,
    /// When each position of `peer_delivered`, `peer_read` and `members`
    /// was reached, oldest first, at most
    /// [`MAX_RECEIPT_TIMES`](super::message_info::MAX_RECEIPT_TIMES). Left
    /// out when empty, so states without one keep their bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub times: Vec<ReceiptTime>,
    /// What each device of the others last said it wants, current
    /// leaves only. Left out when empty, like `times`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepts: Vec<DeviceAccepts>,
}

/// What one device wants from us, as it said in its newest message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAccepts {
    /// The group member; `None` in a one-to-one conversation.
    pub member: Option<crate::model::MemberRef>,
    pub leaf: u32,
    /// Feed position of that message.
    pub seq: u64,
    /// `proto::ACCEPTS_*` bits.
    pub accepts: u32,
}

/// A recipient reached feed position `seq` at `at_ms` (our clock when the
/// receipt arrived): it had then received, or read, every message up to
/// there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptTime {
    /// The group member; `None` for the contact of a one-to-one
    /// conversation.
    pub member: Option<crate::model::MemberRef>,
    pub read: bool,
    pub seq: crate::model::Seq,
    pub at_ms: u64,
}

impl ReceiptState {
    #[must_use]
    pub fn new(conversation: crate::model::ConversationId) -> Self {
        Self {
            conversation,
            peer_read: None,
            sent: None,
            due: None,
            last_sent_ms: 0,
            peer_delivered: None,
            delivered_sent: None,
            delivered_due: None,
            members: Vec::new(),
            times: Vec::new(),
            accepts: Vec::new(),
        }
    }
}

/// How far one group member has received and read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberReceipt {
    pub member: crate::model::MemberRef,
    pub delivered: Option<crate::model::Seq>,
    pub read: Option<crate::model::Seq>,
}

/// A read receipt to send at `at_ms`, naming `up_to` (feed position `seq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DueReceipt {
    pub up_to: crate::model::MessageId,
    pub seq: crate::model::Seq,
    pub at_ms: u64,
}

/// A household device's place in the household group.
#[derive(Clone, Serialize, Deserialize)]
pub struct HouseholdSeat {
    /// The user's identity key (`IK`), which certified this device.
    pub identity_key: [u8; 32],
    pub group_id: Vec<u8>,
    pub signature_public: Vec<u8>,
    /// Credential identity: `IK_pub ‖ device certificate`.
    pub credential: Vec<u8>,
    /// Removed leaves' signature keys with their certificate expiry, and
    /// the recent removals (epoch, leaf, feed position), saved with the
    /// group ([`crate::household::group::DeviceGroup::load`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<(Vec<u8>, u32)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removals: Vec<(u64, u32, Option<u64>)>,
}

/// A leaf this household device holds in a 1:1, certified for it by our
/// contact key there (which only the authority device holds).
#[derive(Clone, Serialize, Deserialize)]
pub struct JoinedLeaf {
    pub contact_id: String,
    pub signature_public: Vec<u8>,
    /// Member credential identity: `CK_pub ‖ certificate`.
    pub credential: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HouseholdDevice {
    /// SHA-256 of the device's household signature key.
    pub key_hash: [u8; 32],
    pub name: String,
    pub added_day: u32,
    pub this_device: bool,
}

/// A badge proof shown in one conversation.
#[derive(Clone, Serialize, Deserialize)]
pub struct ShownBadge {
    pub contact_id: String,
    pub badge: String,
    pub month: u32,
    pub proof: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PeerBadges {
    pub contact_id: String,
    pub proofs: Vec<Vec<u8>>,
}

/// An empty list is written `null`: states without one keep their bytes.
mod null_when_empty {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T: Serialize, S: Serializer>(list: &[T], s: S) -> Result<S::Ok, S::Error> {
        (!list.is_empty()).then_some(list).serialize(s)
    }

    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Vec<T>, D::Error> {
        Ok(Option::deserialize(d)?.unwrap_or_default())
    }
}

/// The MLS message carrying the pointer is consumed (its ratchet secret
/// and label are gone), so only the reference can be replayed.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeferredCommit {
    pub group_id: Vec<u8>,
    pub seq: u64,
    /// Slot of the pointer's label: the new epoch's items come after it.
    pub slot: u64,
    pub reference: crate::envelope::ObjectRef,
    /// Checkpoint time of the pointer: the contact counts the day of the
    /// epoch it replaces from there. Absent in states written before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftGroup {
    pub conversation: crate::model::ConversationId,
    pub name: String,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochRenewal {
    pub conversation: crate::model::ConversationId,
    pub epoch: u64,
    pub due_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupOffer {
    pub link: crate::model::GroupLinkSecret,
    pub title: String,
    pub from: String,
    pub failures: u32,
    /// Made with a later version: it waits for ours to be updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newer: Option<NewerOffer>,
}

/// Why a direct invitation waits for an update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewerOffer {
    /// The invitations we could open then (`invites_known`): its card is
    /// not read again before that changes.
    pub known: u32,
    /// Day we first read the card.
    pub day: u32,
}

/// An application message not yet encrypted.
#[derive(Clone, Serialize, Deserialize)]
pub struct OutgoingMessage {
    pub group_id: Vec<u8>,
    pub contact_id: String,
    /// Written as the type's name.
    pub content_type: ContentType,
    /// Layout of `body`.
    pub content_schema: u16,
    pub body: Vec<u8>,
    pub msg_id: [u8; 16],
    /// The id it is sent under; `None` when an older build left it, which
    /// sends `msg_id` itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent: Option<crate::model::SentId>,
    pub sent_at_ms: u64,
}

/// A blocked peer: the hash of its key in the conversation (never its
/// name: a new conversation with another key is not blocked).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockedPeer {
    pub peer_key: [u8; 32],
    pub since_ms: u64,
}

/// A verified feed item kept for a later attempt.
#[derive(Clone, Serialize, Deserialize)]
pub struct RetryItem {
    pub seq: u64,
    pub label: [u8; 32],
    pub envelope: Vec<u8>,
}

impl ClientState {
    #[must_use]
    pub fn new(feed_id: u32) -> Self {
        Self {
            format: STATE_FORMAT,
            device: None,
            login: None,
            display_name: String::new(),
            session: None,
            tokens: Vec::new(),
            feed: FeedState::new(feed_id),
            log_head: None,
            contacts: Vec::new(),
            groups: Vec::new(),
            invites: Vec::new(),
            pending: Vec::new(),
            retry: Vec::new(),
            feed_stream_start: 0,
            ext: StateExt { key_approvals: Some(Vec::new()), ..StateExt::default() },
        }
    }

    /// A state written before `key_approvals` does not say who was
    /// verified before a change: every contact counts as verified. The
    /// ones marked changed ask before the next send, the others at their
    /// next change. Done before anything it depends on is written: until
    /// then `Client::unconfirmed_key` reads such a state the same way.
    pub(crate) fn adopt_key_approvals(&mut self) {
        if self.ext.key_approvals.is_some() {
            return;
        }
        let changed = &self.ext.key_changed;
        let known = self.contacts.iter().map(|c| KeyApproval {
            contact_id: c.id.clone(),
            key: (!changed.contains(&c.id)).then_some(c.peer_ik),
        });
        self.ext.key_approvals = Some(known.collect());
    }

    pub fn group_mut(&mut self, group_id: &[u8]) -> Option<&mut GroupMeta> {
        self.groups.iter_mut().find(|g| g.group_id == group_id)
    }

    pub fn contact_mut(&mut self, id: &str) -> Option<&mut Contact> {
        self.contacts.iter_mut().find(|c| c.id == id)
    }
}

/// Events for the user interface.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ClientEvent {
    ContactAdded { contact_id: String },
    Message { contact_id: String, message_id: String },
    MessageChanged { contact_id: String, message_id: String },
    /// The contact or a group member read our messages up to this one.
    MessagesRead { contact_id: String, message_id: String },
    /// The contact or a group member received our messages up to this one.
    MessagesDelivered { contact_id: String, message_id: String },
    /// A disappearing message was erased.
    MessageExpired { contact_id: String, message_id: String },
    /// A contact's profile changed.
    ProfileChanged { contact_id: String },
    /// Another device of the account changed our profile.
    OwnProfileChanged,
    MessageStatus { message_id: String, status: MessageStatus },
    /// `silent`: the sender asked for no sound.
    Notify {
        contact_id: String,
        message_id: String,
        unread: u32,
        content: crate::model::NotificationContent,
        #[serde(default)]
        silent: bool,
    },
    /// Something the user must see (split view, omission, forged reply...).
    Alarm { kind: String },
    /// Messages of these slots (full indexes) are lost: the server no
    /// longer has them (retention).
    Lost { from_slot: u64, to_slot: u64 },
    Typing { contact_id: String, typing: bool },
    /// Posts of the default channel changed.
    ChannelUpdated,
    /// An attachment's transfer or cache state changed.
    Attachment { message_id: String },
    /// Members, roles or epoch of a group changed.
    GroupChanged { conversation: String },
    /// A group message names this member, or everyone.
    Mentioned { conversation: String, message_id: String },
    PollUpdated { conversation: String, poll: String },
    /// A join request waits for an admin's decision.
    JoinRequested { conversation: String },
    /// Something in this conversation (a group invitation, a join request
    /// or its answer) was made with a later version of the app.
    UpdateNeeded { conversation: String },
    /// A change by member `by` broke the group policy: every member
    /// skipped it.
    GroupChangeRefused { conversation: String, by: String },
    /// A change of ours lost to a concurrent commit, or a message one
    /// overtook, and could not be made again.
    /// `message`: that message, when it is one shown here.
    GroupChangeLost { conversation: String, message: Option<String> },
    /// A contact came back from its recovery words: its lost devices were
    /// replaced by a new one under the same contact key (base64url of the
    /// key's SHA-256).
    ContactRestored { contact_key: String },
    /// The user's device list changed (`householdDevices`).
    DevicesChanged,
}

#[allow(clippy::trivially_copy_pass_by_ref, reason = "serde's skip_serializing_if passes a reference")]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[allow(clippy::trivially_copy_pass_by_ref, reason = "serde's skip_serializing_if passes a reference")]
fn is_false(b: &bool) -> bool {
    !*b
}

/// A session rotation this device started and may have to send again:
/// same old session id, same new key, so the Guichet's answer is the
/// reply of the rotation it already applied.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingSessionRotation {
    /// Session the rotation started from.
    pub old_id: [u8; 16],
    /// ML-DSA-44 seed of the new session key.
    pub new_seed: [u8; 32],
}

impl Drop for PendingSessionRotation {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.new_seed.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NotSent;
    use crate::client::messaging::{SELF_UPDATE_INTERVAL_MS, SELF_UPDATE_MAX_AGE_MS, SELF_UPDATE_MESSAGES};

    fn meta(msgs: u32, last_update_ms: u64) -> GroupMeta {
        GroupMeta {
            group_id: vec![1],
            contact_id: "c".into(),
            epoch: 1,
            sent: 0,
            pending_commit_label: None,
            msgs_since_update: msgs,
            last_update_ms,
            seen_ids: VecDeque::new(),
            epochs: Vec::new(),
        }
    }

    #[test]
    fn self_update_rhythm_bounds() {
        let t0 = 1_000_000;
        assert!(!meta(SELF_UPDATE_MESSAGES - 1, t0).self_update_due(t0 + 1));
        assert!(meta(SELF_UPDATE_MESSAGES, t0).self_update_due(t0 + 1));
        assert!(!meta(1, t0).self_update_due(t0 + SELF_UPDATE_INTERVAL_MS - 1));
        assert!(meta(1, t0).self_update_due(t0 + SELF_UPDATE_INTERVAL_MS));
        assert!(!meta(0, t0).self_update_due(t0 + SELF_UPDATE_MAX_AGE_MS - 1));
        assert!(meta(0, t0).self_update_due(t0 + SELF_UPDATE_MAX_AGE_MS));
        // A clock set back never makes an update due on its own.
        assert!(!meta(1, t0).self_update_due(0));
    }

    fn not_sent(what: impl Into<serde_json::Value>) -> serde_json::Value {
        let (conversation, message) = (crate::model::ConversationId::from_bytes([1; 16]), crate::model::MessageId::from_bytes([2; 16]));
        serde_json::json!({ "conversation": conversation, "message": message, "what": what.into() })
    }

    #[test]
    fn a_not_sent_entry_is_an_object_a_newer_version_may_extend() {
        let mut newer = not_sent("edit");
        let written = serde_json::json!([newer]);
        newer["why"] = "refused".into();
        let ext: StateExt = serde_json::from_value(serde_json::json!({ "not_sent": [newer] })).unwrap();
        assert_eq!(serde_json::to_value(&ext).unwrap()["not_sent"], written);
    }

    #[test]
    fn a_not_sent_word_of_a_newer_version_is_kept_as_written() {
        let entries = [not_sent("given up"), not_sent(serde_json::json!({ "later": 1 })), not_sent("delete"), not_sent("maybeMessage")];
        let ext: StateExt = serde_json::from_value(serde_json::json!({ "not_sent": entries })).unwrap();
        assert_eq!(serde_json::to_value(&ext).unwrap()["not_sent"], serde_json::json!(entries));
        let read: Vec<_> = ext.not_sent.iter().map(|n| n.what.view()).collect();
        assert_eq!(read, [NotSent::Unknown, NotSent::Unknown, NotSent::Delete, NotSent::MaybeMessage]);
    }

    fn message(content_type: impl Into<serde_json::Value>, id: u8) -> serde_json::Value {
        serde_json::json!({ "group_id": [1], "contact_id": "c", "content_type": content_type.into(), "content_schema": 1, "body": [7], "msg_id": vec![id; 16], "sent_at_ms": 5 })
    }

    #[test]
    fn a_waiting_message_of_a_later_type_never_refuses_the_account() {
        let mut newer = message("delete", 3);
        newer["why"] = "later".into();
        let mut text = message("text", 1);
        text["sent"] = serde_json::to_value(crate::model::SentId::from_bytes([5; 16])).unwrap();
        let list = [text.clone(), message("hologram", 2), newer, message(serde_json::json!({ "later": 1 }), 4)];
        let ext: StateExt = serde_json::from_value(serde_json::json!({ "queued": list, "held": list })).unwrap();
        for kept in [&ext.queued, &ext.held] {
            assert_eq!(kept.iter().map(|m| (m.content_type, m.msg_id[0])).collect::<Vec<_>>(), [(ContentType::Text, 1), (ContentType::Delete, 3)]);
        }
        assert_eq!(serde_json::to_value(&ext).unwrap()["queued"], serde_json::json!([text, message("delete", 3)]));
        // Damage is not a later version.
        let damaged = serde_json::json!({ "queued": [{ "content_type": "text" }] });
        assert!(serde_json::from_value::<StateExt>(damaged).is_err());
    }

    #[test]
    fn a_replaced_epoch_is_an_object_a_newer_version_may_extend() {
        let mut newer = serde_json::json!({ "group_id": [1, 2], "epoch": 3, "at_ms": 4 });
        let written = serde_json::json!([newer]);
        newer["by"] = "a restore".into();
        let ext: StateExt = serde_json::from_value(serde_json::json!({ "epochs_replaced": [newer] })).unwrap();
        assert_eq!(ext.epochs_replaced, [EpochReplaced { group_id: vec![1, 2], epoch: 3, at_ms: 4 }]);
        assert_eq!(serde_json::to_value(&ext).unwrap()["epochs_replaced"], written);
    }

    #[test]
    fn a_deferred_commit_keeps_its_checkpoint_time_when_it_has_one() {
        let reference = crate::envelope::ObjectRef { id: [1; 32], read_cap: [2; 32], key: [3; 32], class: 1, digest: [4; 32] };
        let commit = DeferredCommit { group_id: vec![1], seq: 2, slot: 3, reference, checkpoint_ms: Some(4) };
        let mut written = serde_json::to_value(&commit).unwrap();
        written["later"] = true.into();
        assert_eq!(serde_json::from_value::<DeferredCommit>(written.clone()).unwrap().checkpoint_ms, Some(4));
        written.as_object_mut().unwrap().remove("checkpoint_ms");
        assert_eq!(serde_json::from_value::<DeferredCommit>(written).unwrap().checkpoint_ms, None);
    }
}

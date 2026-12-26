//! Diagnostic counters of the client (`diagnostics()`): no secret, no
//! content. A drop of anything addressed to us is never silent: it is
//! counted here or raises an [`super::Alarm`].

use serde::{Deserialize, Serialize};

/// Items addressed to us (watched labels) or our own deposits that were not
/// shown or not proven, by reason (memory only, not persisted).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct DropCounts {
    /// The label's MAC was ours but the envelope did not open (forged or
    /// damaged).
    pub wrong_key: u64,
    /// MLS refused an authentic envelope (replay, too old, forged).
    pub mls_refused: u64,
    /// A message already shown (same id).
    pub duplicates: u64,
    /// From a blocked contact (on purpose).
    pub blocked: u64,
    /// Items whose label slot is not one the connection watches (an old
    /// item replayed under a new sequence number, or a hostile Poste).
    pub wrong_slot: u64,
    /// Skipped counters not tracked for the withheld-message alarm (bound
    /// reached).
    pub counter_gaps_dropped: u64,
    /// Items received under an entry of ours whose epoch keys were dropped
    /// before the item was processed.
    pub epoch_keys_expired: u64,
    /// Items covered by a verified checkpoint whose inclusion path the
    /// Poste did not push with it: never shown, fetched again on the next
    /// connection (with the `feed-proof-refused` alarm).
    pub proof_missing: u64,
    /// Items older than any checkpoint the client can still prove against.
    pub too_old: u64,
    /// Items refused because too many were waiting for their proof; asked
    /// again from their position on the next connection.
    pub pending_overflow: u64,
    /// Own acknowledged deposits that could not be proven (no covering
    /// checkpoint, or the Poste refused the proof): never `included`.
    pub own_unprovable: u64,
    /// Application messages of a content type this version does not know
    /// (sent by a newer client): shown as "update to read".
    pub unsupported: u64,
    /// Authentic application messages that are not a valid encoding of a
    /// known schema (refused whole, never shown).
    pub malformed: u64,
    /// Messages of a one-to-one conversation whose sides this device does
    /// not know, so that it cannot name them: lost, a fault of ours.
    pub side_unknown: u64,
    /// Badge proofs of a profile that do not verify for this conversation
    /// and sender when they arrive (copied, forged, or expired).
    pub badge_proofs_refused: u64,
    /// Edits and reactions whose target this conversation does not have.
    pub unknown_target: u64,
    /// Edits of a message the sender did not write (wrong sender leaf or
    /// contact key), or of a message that is not a text.
    pub rejected_not_author: u64,
    /// Edits ordered more than 24 hours after their target, including our
    /// own when the feed ordered them too late.
    pub edit_window_closed: u64,
    /// Edits beyond the per-message bound, reactions beyond the distinct
    /// emoji bound of a message.
    pub over_limit: u64,
    /// File chunks the Poste served that did not authenticate (another
    /// object, altered bytes, wrong class or length).
    pub attachment_chunks_refused: u64,
    /// File chunks the Poste answered `NotFound` for before the manifest's
    /// expiry (withheld, or read too often by others on the replica).
    pub attachment_chunks_missing: u64,
    /// File chunk reads or writes put off because the Guichet gave no
    /// tokens beyond the reserve kept for single operations.
    pub transfers_held_for_reserve: u64,
    /// Parcels refused because too many were waiting to be taken.
    pub parcels_overflow: u64,
    /// Typing signals refused: label not expected, AEAD not opening
    /// (forged, altered, another epoch), replayed or stale send time.
    pub signals_refused: u64,
    /// Typing signals not sent: no signal token, or refused by the Poste.
    pub signals_unsent: u64,
    /// Read positions received while our own read receipts are off (on
    /// purpose: they are seen only by a user who sends them), and
    /// receipts of our other devices.
    pub receipts_ignored: u64,
    /// Receipts naming a message of their own sender, or received in a
    /// conversation of more than `MAX_RECEIPT_DEVICES` devices.
    pub receipts_refused: u64,
    /// Our receipts dropped after an error that a retry would not fix.
    pub receipts_unsent: u64,
    /// Our receipts no message of ours carried within a week, where
    /// deposits are tied to connections (they never leave alone there).
    pub receipts_expired: u64,
    /// Messages whose disappearing timer had run out before they reached
    /// this device (never shown).
    pub expired_on_arrival: u64,
    /// Received files not shown because their bytes are not what their
    /// kind announced (`RenderPolicy::Refused`).
    pub attachments_refused: u64,
    /// Automatic downloads not scheduled because the queue was full (the
    /// file stays one tap away).
    pub media_jobs_dropped: u64,
    /// Attachment manifests that name no replica for this device (a sender
    /// that counted the conversation's devices wrong).
    pub attachments_unassigned: u64,
    /// Group items not taken by the group engine before the queue filled:
    /// the oldest are dropped.
    #[serde(default)]
    pub group_items_overflow: u64,
    /// Items of a held group refused by the group engine (each also counted
    /// by cause in the group).
    #[serde(default)]
    pub group_refused: u64,
    /// Of those, proposals, commits and moderation events refused by the
    /// group policy.
    #[serde(default)]
    pub group_policy_rejected: u64,
    /// `@everyone` from a member not allowed to use it: the message is
    /// kept, nobody is notified.
    #[serde(default)]
    pub mention_everyone_refused: u64,
    /// Poll votes and closes refused: unknown poll, choices the poll does
    /// not offer, a close by someone other than the author.
    #[serde(default)]
    pub poll_refused: u64,
    /// Votes ordered after their poll closed.
    #[serde(default)]
    pub poll_votes_after_close: u64,
    /// Group messages not shown: their author was muted, or wrote against
    /// the lock or the slow mode.
    #[serde(default)]
    pub group_hidden: u64,
    /// Direct invitations to a group dropped after failing to join.
    #[serde(default)]
    pub group_offers_dropped: u64,
    #[serde(default)]
    /// Stored downloads that could not go on after a reload (a record that
    /// does not decode or does not match the cache, or a file without
    /// links): their part is fetched again from the start on a tap.
    pub attachment_resumes_dropped: u64,
    /// Changes of ours whose commit lost to a concurrent one and that this
    /// device could not make again on the new epoch (`groupChangeLost`).
    #[serde(default)]
    pub group_changes_lost: u64,
    /// Second profile messages (banner and links) from a contact whose
    /// first profile message never arrived.
    #[serde(default)]
    pub profile_extras_orphaned: u64,
    /// Verified items, or peer commits deferred earlier, whose processing
    /// failed for good (malformed or hostile content, an object that does
    /// not match its reference).
    #[serde(default)]
    pub items_dropped: u64,
}

/// Feed records received since start (memory only, not persisted).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct FeedCounts {
    pub frames: u64,
    pub items: u64,
    pub checkpoints: u64,
    pub verified: u64,
    pub rejected: u64,
    /// Entry sets the Poste refused (over its watch limit).
    pub watch_refused: u64,
    /// Items dropped unproven: another conversation's item in one of our
    /// buckets (its MAC is not ours), or one pushed after its entry was
    /// removed.
    pub foreign: u64,
    /// Connections replaced because they left a checkpoint request
    /// unanswered while the head was ahead of them.
    pub stalls: u64,
    /// Items of ours received again and handled once: every new connection
    /// of a slot gets the slot's items from its start.
    pub repeated: u64,
    /// Catch-up connections opened for missed slots.
    pub catch_ups: u64,
    /// Checks of the final checkpoints after a rotation that found an epoch
    /// ending before the next one starts (`feed-epoch-gap`).
    pub epoch_gaps: u64,
    /// Not checked after a rotation, since only a request naming the
    /// client's own past could: epoch boundaries older than the window (an
    /// absence longer than it), and heads behind their epoch's final.
    pub epochs_unchecked: u64,
    /// Epoch checks dated by the device's UTC clock: the latest signed
    /// checkpoint time was more than a day away from it.
    pub check_clock_skews: u64,
}

/// The default channel's refusals and drops since start (memory only,
/// except the verifier's own counters, kept with its state).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ChannelCounts {
    /// Heads refused as a whole (bad signature, not witnessed, rollback,
    /// split view, missing or mismatching leaves).
    pub refused_updates: u64,
    /// Entries under a verified head that break the rules.
    pub rejected_entries: u64,
    /// Posts withdrawn by a revocation with an earlier cut-off.
    pub withdrawn: u64,
    pub split_views: u64,
    /// `ITEM`s received on reader connections.
    pub items: u64,
    /// `ITEM`s ignored: already verified, malformed, or for another log.
    pub ignored_items: u64,
    /// Cosignature checks of a head that came short (the head is kept and
    /// asked again).
    pub unwitnessed: u64,
    /// Heads given up on after asking for their cosignatures for
    /// `WITNESS_GIVE_UP_MS`.
    pub witness_timeouts: u64,
    /// Reader connections refused before spending a token, because too
    /// many recent ones ended early.
    pub reconnects_deferred: u64,
    /// Oldest posts dropped from the local list (bound reached).
    pub posts_evicted: u64,
    /// Heads refused because their witnesses cosigned them too long ago.
    pub stale: u64,
}

/// Call signalling refused or dropped, by reason (memory only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct CallCounts {
    /// Boxes that did not open under the call key: forged, of another call
    /// or attributed to another member.
    pub forged: u64,
    /// Boxes seen before, older than the member's last, or reusing a
    /// closed sender stream.
    pub replayed: u64,
    /// Boxes for another member.
    pub misdirected: u64,
    /// Boxes that opened but whose content is not valid.
    pub malformed: u64,
    /// Entry announcements that did not verify against the conversation.
    pub announcements_refused: u64,
    /// Call messages of the conversation (invite, accept...) dropped:
    /// unknown call, expired, duplicate, or over the call limit.
    pub messages_dropped: u64,
    /// Studio records that were not expected (`ERROR`, unknown member).
    pub studio_errors: u64,
    /// Invitations read in another epoch than the one they name: they end
    /// as missed calls unless the caller sends them again in time.
    pub stale_invites: u64,
    /// Invitations of a call already seen on this device.
    pub replayed_invites: u64,
    /// Call messages from a member with no say at that point (an answer
    /// from the caller, a cancel from another leaf...).
    pub wrong_party: u64,
    /// Answers that came second in the feed.
    pub superseded: u64,
    /// Messages about a call of another device of this account.
    pub elsewhere: u64,
    /// Invitations that crossed our own call to the same contact: one of
    /// the two calls was kept on both sides.
    pub crossed: u64,
    /// Our invitations sent again because a commit was ordered before them.
    pub reinvites: u64,
    /// Host controls and key grants refused: from a member that is no
    /// host, against a host, of a member not waiting, past the waiting
    /// limit.
    #[serde(default)]
    pub host_refused: u64,
}

/// Account backup versions and the transparency log since start (memory
/// only, not persisted).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct BackupLogCounts {
    /// Versions written then logged.
    pub logged: u64,
    /// Versions written whose log append failed (written again later).
    pub log_failures: u64,
    /// Logged entries of this backup whose signature does not verify.
    pub forged_entries: u64,
    /// Restores refused: the backup served is below the highest logged
    /// version.
    pub rollbacks_refused: u64,
    /// Restores refused: the backup served differs from the one logged
    /// for its version.
    pub digest_mismatches: u64,
    /// Restores of a version above every logged one (its log append failed,
    /// or the log lookup left it out): unverifiable.
    pub unlogged: u64,
}

/// Key transparency of 1:1 conversations since start (memory only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct KtCounts {
    /// Own entries appended.
    pub logged: u64,
    /// Appends that failed (tried again later).
    pub log_failures: u64,
    /// Peers whose logged commitment matched.
    pub proven: u64,
    /// Lookups that found no peer entry yet (tried again later).
    pub peer_absent: u64,
    /// Peer commitments that are not the key seen.
    pub mismatches: u64,
    /// Another commitment under an own label.
    pub conflicts: u64,
    /// Lookups answered under a map epoch that is not the latest one
    /// witnessed (tried again later).
    pub stale_epochs: u64,
    /// Own entries taken by the Poste and still absent from the map
    /// several epochs later.
    pub withheld: u64,
    /// Checks that found a peer generation logged beyond the keys this
    /// device accepted (its rotation commit not read yet; tried again).
    pub peer_ahead: u64,
    /// Own contact-key rotations merged.
    pub rotations: u64,
    /// Own rotations dropped because a commit of the peer came first.
    pub rotations_lost: u64,
    /// Peer contact-key rotations accepted.
    pub peer_rotations: u64,
    /// Rotations of our contact key by the household device holding it,
    /// accepted by this device in a conversation it joined.
    pub sibling_rotations: u64,
    /// Restores from the words: asked by this device, contacts' accepted
    /// (their key was their next logged generation), refused or dropped,
    /// and conversations this device joined back.
    pub restores_asked: u64,
    pub restores_accepted: u64,
    pub restores_refused: u64,
    pub restores_joined: u64,
    /// Checks of a contact's restore request whose key was not in the map
    /// yet (checked again later).
    pub restores_delayed: u64,
    /// Restores of the contact's side committed by our authority device
    /// and followed by this household device after the same check.
    pub restores_followed: u64,
    /// Device certificates appended.
    pub devices_logged: u64,
    /// Device certificates in the map that this household did not issue.
    pub devices_unknown: u64,
    /// Invitations refused and conversations stopped on a revoked peer key.
    pub revoked: u64,
    /// Own revocations logged.
    pub revocations_logged: u64,
    /// Revocation appends that failed (tried again later).
    pub revocation_failures: u64,
    /// Device certificates issued by this authority device.
    pub devices_certified: u64,
    /// Peer devices found logged by the peer's household.
    pub peer_devices_logged: u64,
    /// Peer devices still unlogged after the grace period, or beyond the
    /// number a conversation tracks.
    pub peer_devices_unlogged: u64,
}

/// What a check of the peer's device certificates found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum PeerDevices {
    /// Every per-conversation device of the peer is logged.
    Logged,
    /// Some are not logged yet; looked up again later.
    Waiting,
    /// One stayed unlogged past the grace period (alarm raised).
    Unlogged,
}

/// Counters for support and tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct Diagnostics {
    pub open_invites: usize,
    /// Conversation epochs whose items are watched (current and past).
    pub live_epochs: usize,
    /// Entries the feed connections watch: one per conversation epoch and
    /// open invitation for each slot they serve.
    pub watch_entries: usize,
    /// Wanted entries left out to stay within one connection's limit (the
    /// oldest slots first): their items are not received.
    pub watch_left_out: usize,
    /// Counters skipped by a sender and not received yet.
    pub counter_gaps: usize,
    pub retry_items: usize,
    pub pending_deposits: usize,
    pub tokens: usize,
    pub feed_initialized: bool,
    pub feed_epoch: u64,
    pub feed_size: u64,
    /// Items received after the last verified checkpoint (kept across a
    /// reconnection).
    pub unverified_items: usize,
    /// Contexts whose token request failed in a login channel (register,
    /// login, recovery); a background refill takes over.
    pub login_refill_failures: u64,
    /// Log syncs repeated because an entry the client needed was not yet
    /// under a cosigned head (bounded wait, then the usual alarm).
    pub witness_waits: u64,
    /// Tokens dropped before use because a newer key generation of their
    /// `(context, day)` was logged.
    pub stale_tokens_dropped: u64,
    /// Log heads refused because the witnesses cosigned them more than
    /// an hour ago (a view the server stopped updating).
    pub stale_log_heads: u64,
    /// Receipts deposited (delivered and read together count once).
    pub receipts_sent: u64,
    /// Receipts carried by one of our messages instead.
    pub receipts_carried: u64,
    pub last_error: Option<String>,
    pub feed_counts: FeedCounts,
    pub drops: DropCounts,
    pub channel: ChannelCounts,
    #[serde(default)]
    pub calls: CallCounts,
    pub backup_log: BackupLogCounts,
    pub kt: KtCounts,
}
